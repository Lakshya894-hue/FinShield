
#pragma once

#include "finshield/core/types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace finshield::fraud {

// Rules that can identify suspicious transaction behaviour.
enum class FraudRule {
    HighValueTransaction,
    TransactionVelocity,
    RepeatedPayment,
    UnusualSpending,
    SuspiciousRecipient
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

    // Risk points assigned to individual rules.
    int highValueRiskPoints = 25;
    int velocityRiskPoints = 25;
    int repeatedPaymentRiskPoints = 30;
    int unusualSpendingRiskPoints = 20;
    int suspiciousRecipientRiskPoints = 25;

    // Memory limits for the in-memory detection history.
    std::size_t maxRecentTransactions = 10'000;
    std::size_t maxAmountSamplesPerSender = 500;
    std::size_t maxRecordedTransactionIds = 50'000;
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

// Stateful, rule-based transaction fraud detection engine.
class FraudDetectionEngine {

public:

    explicit FraudDetectionEngine(
        FraudDetectionConfig config = {}
    );

    // Analyse a transaction against previously recorded activity.
    // This function does not modify the engine's history.
    FraudAssessment assess(
        const Transaction& transaction
    ) const;

    // Record a transaction after it has been successfully persisted.
    // Returns false if the transaction ID has already been recorded.
    bool record(
        const Transaction& transaction
    );

private:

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

    // Calculate the median of a sender's historical successful payments.
    static long double calculateMedian(
        const std::deque<Paise>& amounts
    );

    // Add a rule hit and update the combined risk score.
    static void addRuleHit(
        FraudAssessment& assessment,
        FraudRule rule,
        int points,
        const std::string& description
    );

    FraudDetectionConfig config_;

    // Recent transactions used for velocity, repetition,
    // and suspicious recipient analysis.
    std::deque<Transaction> recentTransactions_;

    // Historical successful transaction amounts, grouped by sender.
    std::unordered_map<AccountId, std::deque<Paise>>
        successfulAmountHistory_;

    // Prevent recording the same transaction ID more than once.
    std::unordered_set<TxnId> recordedTransactionIds_;

    // Maintains insertion order so the recorded-ID set stays bounded.
    std::deque<TxnId> recordedTransactionOrder_;

    // Protect shared detection history when API requests run concurrently.
    mutable std::mutex mutex_;
};

// Human-readable names for API responses and reports.
const char* toString(FraudRule rule) noexcept;
const char* toString(RiskLevel riskLevel) noexcept;
const char* toString(RecommendedAction action) noexcept;

} // namespace finshield::fraud
