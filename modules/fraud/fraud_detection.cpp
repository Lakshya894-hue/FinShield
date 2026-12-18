
#include "finshield/fraud/fraud_detection.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>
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

} // namespace


// =====================================================
// Constructor
// =====================================================

FraudDetectionEngine::FraudDetectionEngine(
    FraudDetectionConfig config
)
    : config_(std::move(config)) {

    validateConfig(config_);
}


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

    const int riskPoints[] = {
        config.highValueRiskPoints,
        config.velocityRiskPoints,
        config.repeatedPaymentRiskPoints,
        config.unusualSpendingRiskPoints,
        config.suspiciousRecipientRiskPoints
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

long double FraudDetectionEngine::calculateMedian(
    const std::deque<Paise>& amounts
) {

    if (amounts.empty()) {
        return 0.0L;
    }

    std::vector<Paise> sortedAmounts(
        amounts.begin(),
        amounts.end()
    );

    std::sort(
        sortedAmounts.begin(),
        sortedAmounts.end()
    );

    const std::size_t middle =
        sortedAmounts.size() / 2;

    if (sortedAmounts.size() % 2 != 0) {
        return static_cast<long double>(
            sortedAmounts[middle]
        );
    }

    return (
        static_cast<long double>(sortedAmounts[middle - 1]) +
        static_cast<long double>(sortedAmounts[middle])
    ) / 2.0L;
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
    const Transaction& transaction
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

    std::size_t senderTransactionCount = 0;

    for (const auto& previous : recentTransactions_) {

        if (previous.senderId != transaction.senderId) {
            continue;
        }

        if (fallsWithinWindow(
                previous.timestamp,
                transaction.timestamp,
                config_.velocityWindow)) {

            ++senderTransactionCount;
        }
    }

    // The current transaction would be the next transaction.
    if (senderTransactionCount >=
        config_.velocityTransactionLimit) {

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

    const auto history =
        successfulAmountHistory_.find(transaction.senderId);

    if (history != successfulAmountHistory_.end() &&
        history->second.size() >=
            config_.minimumHistoricalTransactions) {

        const long double medianAmount =
            calculateMedian(history->second);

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

    while (recentTransactions_.size() >
           config_.maxRecentTransactions) {

        recentTransactions_.pop_front();
    }

    // Only successful transactions contribute to
    // historical spending behaviour.
    if (transaction.status == TxnStatus::Success) {

        auto& amounts =
            successfulAmountHistory_[transaction.senderId];

        amounts.push_back(transaction.amount);

        // Bound historical samples for every sender.
        while (amounts.size() >
               config_.maxAmountSamplesPerSender) {

            amounts.pop_front();
        }
    }

    return true;
}


// =====================================================
// Human-Readable Rule Names
// =====================================================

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
