
#pragma once

#include "finshield/core/types.hpp"
#include "finshield/dsa/bloom_filter.hpp"
#include "finshield/dsa/hash_set.hpp"
#include "finshield/dsa/hyperloglog.hpp"
#include "finshield/dsa/sliding_window.hpp"
#include "finshield/fraud/fraud_network.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace finshield::fraud {

// Rules that can identify suspicious transaction behaviour.
enum class FraudRule {
    HighValueTransaction,
    TransactionVelocity,
    RepeatedPayment,
    UnusualSpending,
    SuspiciousRecipient,
    BlacklistedAccount,
    ReceiverFanOut,
    // Milestone 32: network rules
    FraudRing,
    PassThrough,
    SharedDevice,
    LookalikePayee
};

// Overall risk classification.
enum class RiskLevel {
    Low,
    Medium,
    High,
    Critical
};

// Recommended action based on the risk assessment.
enum class RecommendedAction {
    Allow,
    Monitor,
    ManualReview,
    HoldForReview
};

// Configuration for the fraud detection engine.
struct FraudDetectionConfig {

    // High-value transaction threshold: ₹50,000.
    Paise highValueThreshold = 5'000'000;

    // More than 5 transactions from the same sender in 60 seconds.
    std::size_t velocityTransactionLimit = 5;
    std::chrono::seconds velocityWindow{60};

    // Same sender, receiver and amount within 2 minutes.
    std::chrono::seconds repeatedPaymentWindow{120};

    // Compare against the sender's previous successful payments.
    std::size_t minimumHistoricalTransactions = 5;
    double unusualSpendingMultiplier = 5.0;

    // Number of distinct senders paying the same recipient.
    std::size_t suspiciousRecipientSenderLimit = 5;
    std::chrono::minutes suspiciousRecipientWindow{10};

    // A sender paying this many distinct receivers in one UTC day
    // looks like a mule account spreading money out.
    std::size_t fanOutReceiverLimit = 20;

    // Risk points assigned to individual rules.
    int highValueRiskPoints = 25;
    int velocityRiskPoints = 25;
    int repeatedPaymentRiskPoints = 30;
    int unusualSpendingRiskPoints = 20;
    int suspiciousRecipientRiskPoints = 25;

    // A blacklisted sender or receiver is Critical on its own.
    int blacklistRiskPoints = 70;
    int fanOutRiskPoints = 25;

    // Milestone 32: network rules.
    int fraudRingRiskPoints = 35;
    int passThroughRiskPoints = 30;
    int sharedDeviceRiskPoints = 20;
    int lookalikePayeeRiskPoints = 30;

    NetworkConfig network;

    // Memory limits for the in-memory detection history.
    std::size_t maxRecentTransactions = 10'000;
    std::size_t maxAmountSamplesPerSender = 500;
    std::size_t maxRecordedTransactionIds = 50'000;

    // Sizing for the probabilistic structures.
    std::size_t expectedBlacklistSize = 10'000;
    double blacklistFalsePositiveRate = 0.01;
    std::size_t hyperLogLogPrecision = 10;
};

// Details of one triggered fraud rule.
struct FraudRuleHit {
    FraudRule rule{};
    int riskPoints = 0;
    std::string description;
};

// Complete result of analysing a transaction.
struct FraudAssessment {
    int riskScore = 0;

    RiskLevel riskLevel = RiskLevel::Low;

    RecommendedAction recommendedAction =
        RecommendedAction::Allow;

    std::vector<FraudRuleHit> triggeredRules;

    bool isSuspicious() const noexcept {
        return !triggeredRules.empty();
    }
};

// Extra facts about a payment that the transaction itself does not carry.
struct AssessmentContext {
    // Receiver's UPI ID, for the lookalike-payee rule. Empty if unknown.
    std::string receiverUpiId;
};

// Everything the network knows about one account (for investigators).
struct AccountNetworkReport {
    std::vector<AccountId> ring;
    std::vector<AccountId> deviceCluster;
    std::vector<std::vector<TransferHop>> muleChains;
};

// Stateful, rule-based transaction fraud detection engine.
//
// Data structures used:
//   SlidingWindow (monotonic deques) - per-sender velocity and amount history
//   RunningMedian (two heaps)        - median of a sender's recent payments
//   HyperLogLog                      - distinct receivers per sender per day
//   BloomFilter + HashSet            - blacklist lookup, confirmed exactly
//   HashSet                          - duplicate transaction IDs
class FraudDetectionEngine {

public:

    explicit FraudDetectionEngine(
        FraudDetectionConfig config = {}
    );

    FraudDetectionEngine(const FraudDetectionEngine&) = delete;
    FraudDetectionEngine& operator=(const FraudDetectionEngine&) = delete;

    // Analyse a transaction against previously recorded activity.
    // This function does not modify the engine's history.
    FraudAssessment assess(
        const Transaction& transaction,
        const AssessmentContext& context = {}
    ) const;

    // Record a transaction after it has been successfully persisted.
    // Returns false if the transaction ID has already been recorded.
    bool record(
        const Transaction& transaction
    );

    // A held payment was approved (settled = true) or rejected, cancelled
    // or expired (Milestone 33). Updates the stored copy and the network.
    // Returns false if the transaction is not in the recent history.
    bool resolveHeld(const Transaction& transaction, bool settled);

    // Add an account to the blacklist.
    // Returns false if it was already blacklisted.
    bool addToBlacklist(AccountId accountId);

    // Exact blacklist membership (Bloom filter first, then confirmed).
    bool isBlacklisted(AccountId accountId) const;

    std::size_t blacklistSize() const;

    // ---------------- Milestone 32: network ----------------

    void recordDevice(AccountId accountId, const std::string& deviceId);

    // Returns false if the UPI ID was already verified.
    bool addVerifiedMerchant(const std::string& upiId);

    bool isVerifiedMerchant(const std::string& upiId) const;

    std::optional<std::string> lookalikeMerchant(const std::string& upiId) const;

    std::vector<std::vector<AccountId>> fraudRings() const;

    AccountNetworkReport networkReport(AccountId accountId) const;

private:

    // Per-sender history. Heap-allocated because SlidingWindow
    // cannot be copied or moved.
    struct SenderProfile {
        SenderProfile(
            std::size_t velocityLimit,
            std::size_t amountSamples,
            std::size_t hyperLogLogPrecision
        );

        // Timestamps (milliseconds since epoch) of the sender's
        // last velocityLimit transactions, any status.
        SlidingWindow<std::int64_t> recentTimes;

        // Amounts of the sender's recent successful payments.
        SlidingWindow<Paise> successfulAmounts;

        // Median of successfulAmounts, refreshed on every record().
        std::optional<long double> medianAmount;

        // Distinct receivers paid on receiverDay (days since epoch, UTC).
        std::int64_t receiverDay = std::numeric_limits<std::int64_t>::min();
        dsa::HyperLogLog<AccountId> receiversToday;
    };

    // Validate configuration values.
    static void validateConfig(
        const FraudDetectionConfig& config
    );

    // Determine risk classification from the final score.
    static RiskLevel classifyRisk(int score);

    // Determine the recommended action from the risk classification.
    static RecommendedAction determineAction(
        RiskLevel riskLevel
    );

    // Median of the values in a sliding window, using RunningMedian.
    static std::optional<long double> calculateMedian(
        const SlidingWindow<Paise>& amounts
    );

    // Add a rule hit and update the combined risk score.
    static void addRuleHit(
        FraudAssessment& assessment,
        FraudRule rule,
        int points,
        const std::string& description
    );

    // Caller must hold mutex_.
    bool isBlacklistedLocked(AccountId accountId) const;

    FraudDetectionConfig config_;

    // Recent transactions used for repetition and
    // suspicious recipient analysis.
    std::deque<Transaction> recentTransactions_;

    // Velocity, spending and fan-out history, grouped by sender.
    std::unordered_map<AccountId, std::unique_ptr<SenderProfile>>
        senderProfiles_;

    // Prevent recording the same transaction ID more than once.
    HashSet<TxnId> recordedTransactionIds_;

    // Maintains insertion order so the recorded-ID set stays bounded.
    std::deque<TxnId> recordedTransactionOrder_;

    // Blacklist: the Bloom filter answers "definitely not" quickly;
    // the hash set confirms a possible match so there are no false positives.
    BloomFilter<AccountId> blacklistFilter_;
    HashSet<AccountId> blacklist_;

    // Rings, mule chains, device clusters and lookalike merchants.
    FraudNetwork network_;

    // Protect shared detection history when API requests run concurrently.
    mutable std::mutex mutex_;
};

// Human-readable names for API responses and reports.
const char* toString(FraudRule rule) noexcept;
const char* toString(RiskLevel riskLevel) noexcept;
const char* toString(RecommendedAction action) noexcept;

} // namespace finshield::fraud
