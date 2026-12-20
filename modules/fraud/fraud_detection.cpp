
#include "finshield/fraud/fraud_detection.hpp"
#include "finshield/dsa/running_median.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <unordered_set>
#include <vector>

namespace finshield::fraud {

namespace {

// Validate basic transaction information.
void validateTransaction(const Transaction& transaction) {

    if (transaction.id == 0) {
        throw std::invalid_argument(
            "Transaction ID must be positive."
        );
    }

    if (transaction.senderId == 0 ||
        transaction.receiverId == 0) {
        throw std::invalid_argument(
            "Sender and receiver IDs must be positive."
        );
    }

    if (transaction.amount <= 0) {
        throw std::invalid_argument(
            "Transaction amount must be positive."
        );
    }
}

// Check whether an earlier transaction falls within
// the requested time window.
bool fallsWithinWindow(
    Timestamp previous,
    Timestamp current,
    std::chrono::system_clock::duration window
) {
    return previous <= current &&
           current - previous <= window;
}

// Milliseconds since the Unix epoch.
std::int64_t toMilliseconds(Timestamp timestamp) {
    return timestamp.time_since_epoch().count();
}

// Whole UTC days since the Unix epoch.
std::int64_t toUtcDay(Timestamp timestamp) {
    return std::chrono::floor<std::chrono::days>(timestamp)
        .time_since_epoch()
        .count();
}

// Validate before constructing members that depend on the configuration.
const FraudDetectionConfig& checkedConfig(
    const FraudDetectionConfig& config,
    void (*validate)(const FraudDetectionConfig&)
) {
    validate(config);
    return config;
}

} // namespace


// =====================================================
// Sender Profile
// =====================================================

FraudDetectionEngine::SenderProfile::SenderProfile(
    std::size_t velocityLimit,
    std::size_t amountSamples,
    std::size_t hyperLogLogPrecision
)
    : recentTimes(velocityLimit),
      successfulAmounts(amountSamples),
      receiversToday(hyperLogLogPrecision) {}


// =====================================================
// Constructor
// =====================================================

FraudDetectionEngine::FraudDetectionEngine(
    FraudDetectionConfig config
)
    : config_(checkedConfig(config, &FraudDetectionEngine::validateConfig)),
      blacklistFilter_(
          config_.expectedBlacklistSize,
          config_.blacklistFalsePositiveRate
      ),
      network_(config_.network) {}


// =====================================================
// Configuration Validation
// =====================================================

void FraudDetectionEngine::validateConfig(
    const FraudDetectionConfig& config
) {

    if (config.highValueThreshold <= 0) {
        throw std::invalid_argument(
            "High-value threshold must be positive."
        );
    }

    if (config.velocityTransactionLimit == 0 ||
        config.velocityWindow <= std::chrono::seconds::zero()) {
        throw std::invalid_argument(
            "Transaction velocity configuration is invalid."
        );
    }

    if (config.repeatedPaymentWindow <=
        std::chrono::seconds::zero()) {
        throw std::invalid_argument(
            "Repeated payment window must be positive."
        );
    }

    if (config.minimumHistoricalTransactions == 0 ||
        !std::isfinite(config.unusualSpendingMultiplier) ||
        config.unusualSpendingMultiplier <= 1.0) {
        throw std::invalid_argument(
            "Unusual spending configuration is invalid."
        );
    }

    if (config.suspiciousRecipientSenderLimit == 0 ||
        config.suspiciousRecipientWindow <=
            std::chrono::minutes::zero()) {
        throw std::invalid_argument(
            "Suspicious recipient configuration is invalid."
        );
    }

    if (config.fanOutReceiverLimit == 0) {
        throw std::invalid_argument(
            "Receiver fan-out limit must be positive."
        );
    }

    if (config.expectedBlacklistSize == 0 ||
        !(config.blacklistFalsePositiveRate > 0.0 &&
          config.blacklistFalsePositiveRate < 1.0)) {
        throw std::invalid_argument(
            "Blacklist Bloom filter configuration is invalid."
        );
    }

    if (config.hyperLogLogPrecision < 4 ||
        config.hyperLogLogPrecision > 16) {
        throw std::invalid_argument(
            "HyperLogLog precision must be between 4 and 16."
        );
    }

    const int riskPoints[] = {
        config.highValueRiskPoints,
        config.velocityRiskPoints,
        config.repeatedPaymentRiskPoints,
        config.unusualSpendingRiskPoints,
        config.suspiciousRecipientRiskPoints,
        config.blacklistRiskPoints,
        config.fanOutRiskPoints,
        config.fraudRingRiskPoints,
        config.passThroughRiskPoints,
        config.sharedDeviceRiskPoints,
        config.lookalikePayeeRiskPoints
    };

    for (const int points : riskPoints) {
        if (points < 0 || points > 100) {
            throw std::invalid_argument(
                "Risk points must be between 0 and 100."
            );
        }
    }

    if (config.maxRecentTransactions == 0 ||
        config.maxAmountSamplesPerSender == 0 ||
        config.maxRecordedTransactionIds == 0) {
        throw std::invalid_argument(
            "Fraud detection memory limits must be positive."
        );
    }
}


// =====================================================
// Risk Classification
// =====================================================

RiskLevel FraudDetectionEngine::classifyRisk(int score) {

    if (score >= 70) {
        return RiskLevel::Critical;
    }

    if (score >= 40) {
        return RiskLevel::High;
    }

    if (score >= 20) {
        return RiskLevel::Medium;
    }

    return RiskLevel::Low;
}


// =====================================================
// Recommended Action
// =====================================================

RecommendedAction FraudDetectionEngine::determineAction(
    RiskLevel riskLevel
) {

    switch (riskLevel) {

        case RiskLevel::Low:
            return RecommendedAction::Allow;

        case RiskLevel::Medium:
            return RecommendedAction::Monitor;

        case RiskLevel::High:
            return RecommendedAction::ManualReview;

        case RiskLevel::Critical:
            return RecommendedAction::HoldForReview;
    }

    return RecommendedAction::HoldForReview;
}


// =====================================================
// Historical Median Calculation
// =====================================================

std::optional<long double> FraudDetectionEngine::calculateMedian(
    const SlidingWindow<Paise>& amounts
) {

    // Two heaps (max-heap below, min-heap above): O(k log k) for k samples.
    // Called once per recorded payment, so assess() reads the median in O(1).
    RunningMedian<Paise> median;

    for (const Paise amount : amounts.values()) {
        median.add(amount);
    }

    return median.median();
}


// =====================================================
// Add Fraud Rule Hit
// =====================================================

void FraudDetectionEngine::addRuleHit(
    FraudAssessment& assessment,
    FraudRule rule,
    int points,
    const std::string& description
) {

    assessment.triggeredRules.push_back({
        rule,
        points,
        description
    });

    // The combined risk score cannot exceed 100.
    assessment.riskScore = std::min(
        100,
        assessment.riskScore + points
    );
}


// =====================================================
// Main Fraud Assessment
// =====================================================

FraudAssessment FraudDetectionEngine::assess(
    const Transaction& transaction,
    const AssessmentContext& context
) const {

    validateTransaction(transaction);

    if (transaction.status != TxnStatus::Pending) {
        throw std::invalid_argument(
            "Only pending transactions can be assessed."
        );
    }

    std::lock_guard<std::mutex> lock(mutex_);

    if (recordedTransactionIds_.contains(transaction.id)) {
        throw std::invalid_argument(
            "Transaction has already been recorded."
        );
    }

    FraudAssessment assessment;


    // =================================================
    // RULE 1: HIGH-VALUE TRANSACTION
    // =================================================

    if (transaction.amount >= config_.highValueThreshold) {

        addRuleHit(
            assessment,
            FraudRule::HighValueTransaction,
            config_.highValueRiskPoints,
            "Transaction amount exceeds the high-value threshold."
        );
    }


    // =================================================
    // RULE 2: TRANSACTION VELOCITY
    // =================================================

    // The sliding window holds the sender's last N transaction times
    // (N = velocityTransactionLimit). If the window is full and even its
    // oldest time is inside the velocity window, the sender already made
    // N payments in that period, so this one exceeds the limit.
    // minimum() and maximum() come from monotonic deques in O(1).
    const auto profile =
        senderProfiles_.find(transaction.senderId);

    const SenderProfile* sender =
        profile != senderProfiles_.end()
            ? profile->second.get()
            : nullptr;

    bool velocityExceeded = false;

    if (sender != nullptr && sender->recentTimes.full()) {

        const std::int64_t now =
            toMilliseconds(transaction.timestamp);

        const std::int64_t oldest = *sender->recentTimes.minimum();
        const std::int64_t newest = *sender->recentTimes.maximum();

        const std::int64_t windowMilliseconds =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                config_.velocityWindow
            ).count();

        velocityExceeded =
            newest <= now &&
            now - oldest <= windowMilliseconds;
    }

    if (velocityExceeded) {

        addRuleHit(
            assessment,
            FraudRule::TransactionVelocity,
            config_.velocityRiskPoints,
            "Sender has exceeded the configured transaction frequency."
        );
    }


    // =================================================
    // RULE 3: REPEATED PAYMENT
    // =================================================

    bool repeatedPayment = false;

    for (const auto& previous : recentTransactions_) {

        if (previous.senderId != transaction.senderId ||
            previous.receiverId != transaction.receiverId ||
            previous.amount != transaction.amount) {
            continue;
        }

        if (fallsWithinWindow(
                previous.timestamp,
                transaction.timestamp,
                config_.repeatedPaymentWindow)) {

            repeatedPayment = true;
            break;
        }
    }

    if (repeatedPayment) {

        addRuleHit(
            assessment,
            FraudRule::RepeatedPayment,
            config_.repeatedPaymentRiskPoints,
            "A similar payment was recently made to the same recipient."
        );
    }


    // =================================================
    // RULE 4: UNUSUAL SPENDING
    // =================================================

    if (sender != nullptr &&
        sender->medianAmount.has_value() &&
        sender->successfulAmounts.size() >=
            config_.minimumHistoricalTransactions) {

        const long double medianAmount =
            *sender->medianAmount;

        const long double threshold =
            medianAmount *
            static_cast<long double>(
                config_.unusualSpendingMultiplier
            );

        if (static_cast<long double>(transaction.amount) >
            threshold) {

            addRuleHit(
                assessment,
                FraudRule::UnusualSpending,
                config_.unusualSpendingRiskPoints,
                "Transaction amount is significantly above the sender's historical median."
            );
        }
    }


    // =================================================
    // RULE 5: SUSPICIOUS RECIPIENT
    // =================================================

    std::unordered_set<AccountId> distinctSenders;

    for (const auto& previous : recentTransactions_) {

        if (previous.receiverId != transaction.receiverId) {
            continue;
        }

        if (fallsWithinWindow(
                previous.timestamp,
                transaction.timestamp,
                config_.suspiciousRecipientWindow)) {

            distinctSenders.insert(previous.senderId);
        }
    }

    // Include the sender of the current transaction.
    distinctSenders.insert(transaction.senderId);

    if (distinctSenders.size() >=
        config_.suspiciousRecipientSenderLimit) {

        addRuleHit(
            assessment,
            FraudRule::SuspiciousRecipient,
            config_.suspiciousRecipientRiskPoints,
            "Multiple distinct accounts are sending money to the same recipient."
        );
    }


    // =================================================
    // RULE 6: BLACKLISTED ACCOUNT
    // =================================================

    const bool senderBlacklisted =
        isBlacklistedLocked(transaction.senderId);

    const bool receiverBlacklisted =
        isBlacklistedLocked(transaction.receiverId);

    if (senderBlacklisted || receiverBlacklisted) {

        addRuleHit(
            assessment,
            FraudRule::BlacklistedAccount,
            config_.blacklistRiskPoints,
            senderBlacklisted && receiverBlacklisted
                ? "Both the sender and the receiver are on the fraud blacklist."
                : senderBlacklisted
                    ? "The sender account is on the fraud blacklist."
                    : "The receiver account is on the fraud blacklist."
        );
    }


    // =================================================
    // RULE 7: RECEIVER FAN-OUT
    // =================================================

    // Estimate how many distinct receivers the sender has paid today,
    // including this receiver. A copy of the HyperLogLog sketch is used
    // so assess() never changes the engine's state.
    const std::int64_t today = toUtcDay(transaction.timestamp);

    dsa::HyperLogLog<AccountId> receivers =
        sender != nullptr && sender->receiverDay == today
            ? sender->receiversToday
            : dsa::HyperLogLog<AccountId>(config_.hyperLogLogPrecision);

    receivers.add(transaction.receiverId);

    const double distinctReceivers = std::round(receivers.estimate());

    if (distinctReceivers >=
        static_cast<double>(config_.fanOutReceiverLimit)) {

        addRuleHit(
            assessment,
            FraudRule::ReceiverFanOut,
            config_.fanOutRiskPoints,
            "Sender has paid an unusually large number of distinct "
            "receivers today, a common mule-account pattern."
        );
    }


    // =================================================
    // RULE 8: FRAUD RING (Tarjan SCC)
    // =================================================

    // Either party already belongs to a group that passes money round in
    // a circle, or this payment would close such a circle.
    {
        const auto senderRing = network_.ringOf(transaction.senderId);
        const auto receiverRing = network_.ringOf(transaction.receiverId);
        const auto closedLoop = network_.closesRing(
            transaction.senderId, transaction.receiverId
        );

        if (!senderRing.empty() || !receiverRing.empty() || closedLoop) {
            std::string description;

            if (closedLoop) {
                description = "This payment closes a loop of " +
                    std::to_string(*closedLoop) +
                    " accounts passing money in a circle.";
            }
            else {
                const auto& ring = !senderRing.empty() ? senderRing : receiverRing;
                description =
                    std::string(!senderRing.empty() ? "The sender" : "The receiver") +
                    " belongs to a ring of " + std::to_string(ring.size()) +
                    " accounts passing money in a circle.";
            }

            addRuleHit(
                assessment,
                FraudRule::FraudRing,
                config_.fraudRingRiskPoints,
                description
            );
        }
    }


    // =================================================
    // RULE 9: PASS-THROUGH (MULE) ACCOUNT
    // =================================================

    if (const auto signal = network_.passThrough(transaction)) {
        addRuleHit(
            assessment,
            FraudRule::PassThrough,
            config_.passThroughRiskPoints,
            "The sender is forwarding most of the money it received in the "
            "last " + std::to_string(config_.network.passThroughWindow.count()) +
            " minutes, a typical money-mule pattern."
        );
    }


    // =================================================
    // RULE 10: SHARED DEVICE (DisjointSetUnion)
    // =================================================

    {
        const std::size_t clusterSize =
            network_.deviceClusterSize(transaction.senderId);

        if (clusterSize >= config_.network.sharedDeviceAccountLimit) {
            addRuleHit(
                assessment,
                FraudRule::SharedDevice,
                config_.sharedDeviceRiskPoints,
                "The sender's device is linked to " +
                    std::to_string(clusterSize) +
                    " accounts; mule operators run many accounts on one phone."
            );
        }
    }


    // =================================================
    // RULE 11: LOOKALIKE PAYEE (BK-tree)
    // =================================================

    if (!context.receiverUpiId.empty()) {
        if (const auto imitated =
                network_.lookalikeMerchant(context.receiverUpiId)) {
            addRuleHit(
                assessment,
                FraudRule::LookalikePayee,
                config_.lookalikePayeeRiskPoints,
                "Payee " + context.receiverUpiId +
                    " looks like the verified merchant " + *imitated +
                    " but is a different account."
            );
        }
    }


    // =================================================
    // FINAL RISK ASSESSMENT
    // =================================================

    assessment.riskLevel =
        classifyRisk(assessment.riskScore);

    assessment.recommendedAction =
        determineAction(assessment.riskLevel);

    return assessment;
}


// =====================================================
// Record Transaction
// =====================================================

bool FraudDetectionEngine::record(
    const Transaction& transaction
) {

    validateTransaction(transaction);

    std::lock_guard<std::mutex> lock(mutex_);

    // Prevent duplicate transaction recording.
    if (recordedTransactionIds_.contains(transaction.id)) {
        return false;
    }

    recordedTransactionIds_.insert(transaction.id);

    recordedTransactionOrder_.push_back(transaction.id);

    // Keep duplicate tracking bounded.
    while (recordedTransactionOrder_.size() >
           config_.maxRecordedTransactionIds) {

        const TxnId oldestId =
            recordedTransactionOrder_.front();

        recordedTransactionOrder_.pop_front();

        recordedTransactionIds_.erase(oldestId);
    }

    // Store transaction activity for future detection rules.
    recentTransactions_.push_back(transaction);

    network_.recordTransaction(transaction);

    while (recentTransactions_.size() >
           config_.maxRecentTransactions) {

        recentTransactions_.pop_front();
    }

    // Update the sender's profile.
    auto& slot = senderProfiles_[transaction.senderId];

    if (!slot) {
        slot = std::make_unique<SenderProfile>(
            config_.velocityTransactionLimit,
            config_.maxAmountSamplesPerSender,
            config_.hyperLogLogPrecision
        );
    }

    SenderProfile& sender = *slot;

    // Every transaction counts towards velocity.
    sender.recentTimes.push(toMilliseconds(transaction.timestamp));

    // Distinct receivers are counted per UTC day.
    const std::int64_t day = toUtcDay(transaction.timestamp);

    if (day > sender.receiverDay) {
        sender.receiversToday.clear();
        sender.receiverDay = day;
    }

    if (day == sender.receiverDay) {
        sender.receiversToday.add(transaction.receiverId);
    }

    // Only successful transactions contribute to
    // historical spending behaviour. The window keeps the most
    // recent maxAmountSamplesPerSender amounts.
    if (transaction.status == TxnStatus::Success) {

        sender.successfulAmounts.push(transaction.amount);

        sender.medianAmount =
            calculateMedian(sender.successfulAmounts);
    }

    return true;
}


// =====================================================
// Blacklist
// =====================================================

bool FraudDetectionEngine::addToBlacklist(AccountId accountId) {

    if (accountId == 0) {
        throw std::invalid_argument(
            "Account ID must be positive."
        );
    }

    std::lock_guard<std::mutex> lock(mutex_);

    if (!blacklist_.insert(accountId)) {
        return false;
    }

    blacklistFilter_.insert(accountId);
    return true;
}

bool FraudDetectionEngine::isBlacklisted(AccountId accountId) const {

    std::lock_guard<std::mutex> lock(mutex_);

    return isBlacklistedLocked(accountId);
}

bool FraudDetectionEngine::isBlacklistedLocked(AccountId accountId) const {

    // Most accounts are not blacklisted: the Bloom filter rules them out
    // without touching the hash set. A "maybe" is confirmed exactly.
    if (!blacklistFilter_.possiblyContains(accountId)) {
        return false;
    }

    return blacklist_.contains(accountId);
}

std::size_t FraudDetectionEngine::blacklistSize() const {

    std::lock_guard<std::mutex> lock(mutex_);

    return blacklist_.size();
}


// =====================================================
// Human-Readable Rule Names
// =====================================================

// =====================================================
// Network (Milestone 32)
// =====================================================

void FraudDetectionEngine::recordDevice(
    AccountId accountId,
    const std::string& deviceId
) {
    std::lock_guard<std::mutex> lock(mutex_);
    network_.recordDevice(accountId, deviceId);
}

bool FraudDetectionEngine::addVerifiedMerchant(const std::string& upiId) {
    std::lock_guard<std::mutex> lock(mutex_);
    return network_.addVerifiedMerchant(upiId);
}

bool FraudDetectionEngine::resolveHeld(
    const Transaction& transaction,
    bool settled
) {
    std::lock_guard<std::mutex> lock(mutex_);

    network_.resolvePending(transaction, settled);

    const auto stored = std::find_if(
        recentTransactions_.begin(), recentTransactions_.end(),
        [&](const Transaction& item) { return item.id == transaction.id; }
    );

    if (stored == recentTransactions_.end()) {
        return false;
    }

    stored->status = settled ? TxnStatus::Success : TxnStatus::Failed;

    // An approved payment now counts towards the sender's spending median.
    if (settled) {
        const auto profile = senderProfiles_.find(transaction.senderId);
        if (profile != senderProfiles_.end() && profile->second) {
            profile->second->successfulAmounts.push(transaction.amount);
            profile->second->medianAmount =
                calculateMedian(profile->second->successfulAmounts);
        }
    }

    return true;
}

bool FraudDetectionEngine::isVerifiedMerchant(const std::string& upiId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return network_.isVerifiedMerchant(upiId);
}

std::optional<std::string> FraudDetectionEngine::lookalikeMerchant(
    const std::string& upiId
) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return network_.lookalikeMerchant(upiId);
}

std::vector<std::vector<AccountId>> FraudDetectionEngine::fraudRings() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return network_.rings();
}

AccountNetworkReport FraudDetectionEngine::networkReport(
    AccountId accountId
) const {
    std::lock_guard<std::mutex> lock(mutex_);

    AccountNetworkReport report;
    report.ring = network_.ringOf(accountId);
    report.deviceCluster = network_.deviceCluster(accountId);
    report.muleChains = network_.muleChainsFrom(accountId);
    return report;
}


const char* toString(FraudRule rule) noexcept {

    switch (rule) {

        case FraudRule::HighValueTransaction:
            return "High Value Transaction";

        case FraudRule::TransactionVelocity:
            return "Transaction Velocity";

        case FraudRule::RepeatedPayment:
            return "Repeated Payment";

        case FraudRule::UnusualSpending:
            return "Unusual Spending";

        case FraudRule::SuspiciousRecipient:
            return "Suspicious Recipient";

        case FraudRule::BlacklistedAccount:
            return "Blacklisted Account";

        case FraudRule::ReceiverFanOut:
            return "Receiver Fan-Out";

        case FraudRule::FraudRing:
            return "Fraud Ring";

        case FraudRule::PassThrough:
            return "Pass-Through Account";

        case FraudRule::SharedDevice:
            return "Shared Device";

        case FraudRule::LookalikePayee:
            return "Lookalike Payee";
    }

    return "Unknown Rule";
}


// =====================================================
// Human-Readable Risk Levels
// =====================================================

const char* toString(RiskLevel riskLevel) noexcept {

    switch (riskLevel) {

        case RiskLevel::Low:
            return "Low";

        case RiskLevel::Medium:
            return "Medium";

        case RiskLevel::High:
            return "High";

        case RiskLevel::Critical:
            return "Critical";
    }

    return "Unknown";
}


// =====================================================
// Human-Readable Recommended Actions
// =====================================================

const char* toString(
    RecommendedAction action
) noexcept {

    switch (action) {

        case RecommendedAction::Allow:
            return "Allow";

        case RecommendedAction::Monitor:
            return "Monitor";

        case RecommendedAction::ManualReview:
            return "Manual Review";

        case RecommendedAction::HoldForReview:
            return "Hold for Review";
    }

    return "Unknown";
}

} // namespace finshield::fraud
