
#include "finshield/fraud/fraud_detection.hpp"

#include <chrono>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace finshield;
using namespace finshield::fraud;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Timestamp timeAtSeconds(std::int64_t seconds) {
    return Timestamp{
        std::chrono::milliseconds{seconds * 1000}
    };
}

Transaction makeTransaction(
    TxnId id,
    AccountId sender,
    AccountId receiver,
    Paise amount,
    std::int64_t seconds,
    TxnStatus status = TxnStatus::Pending
) {
    Transaction transaction;
    transaction.id = id;
    transaction.senderId = sender;
    transaction.receiverId = receiver;
    transaction.amount = amount;
    transaction.timestamp = timeAtSeconds(seconds);
    transaction.status = status;
    return transaction;
}

void testLowRiskTransaction() {
    FraudDetectionEngine engine;

    const auto transaction =
        makeTransaction(1, 101, 201, 100'000, 100);

    const auto result = engine.assess(transaction);

    check(result.riskScore == 0,
          "Normal transaction should have zero risk points.");

    check(result.riskLevel == RiskLevel::Low,
          "Normal transaction should have Low risk.");

    check(result.recommendedAction == RecommendedAction::Allow,
          "Low-risk transaction should be allowed.");

    check(result.triggeredRules.empty(),
          "Normal transaction should not trigger fraud rules.");
}

void testHighValueTransaction() {
    FraudDetectionEngine engine;

    const auto transaction =
        makeTransaction(2, 101, 201, 5'000'000, 100);

    const auto result = engine.assess(transaction);

    check(result.riskScore == 25,
          "High-value transaction should add 25 risk points.");

    check(result.riskLevel == RiskLevel::Medium,
          "High-value transaction should have Medium risk.");

    check(result.triggeredRules.size() == 1,
          "High-value transaction should trigger exactly one rule.");

    check(result.triggeredRules[0].rule ==
              FraudRule::HighValueTransaction,
          "Incorrect rule triggered for high-value transaction.");
}

void testTransactionVelocity() {
    FraudDetectionEngine engine;

    for (TxnId id = 1; id <= 5; ++id) {
        const auto previous = makeTransaction(
            id, 101, 200 + id, 10'000 + static_cast<Paise>(id),
            static_cast<std::int64_t>(id),
            TxnStatus::Success
        );

        check(engine.record(previous),
              "Could not record historical transaction.");
    }

    const auto transaction =
        makeTransaction(6, 101, 999, 20'000, 6);

    const auto result = engine.assess(transaction);

    check(result.riskScore == 25,
          "Sixth transaction should trigger velocity detection.");

    check(result.triggeredRules[0].rule ==
              FraudRule::TransactionVelocity,
          "Transaction velocity rule was not triggered.");
}

void testRepeatedPayment() {
    FraudDetectionEngine engine;

    const auto previous =
        makeTransaction(1, 101, 201, 25'000, 100,
                        TxnStatus::Success);

    engine.record(previous);

    const auto repeated =
        makeTransaction(2, 101, 201, 25'000, 130);

    const auto result = engine.assess(repeated);

    check(result.riskScore == 30,
          "Repeated payment should add 30 risk points.");

    check(result.triggeredRules[0].rule ==
              FraudRule::RepeatedPayment,
          "Repeated payment rule was not triggered.");
}

void testUnusualSpending() {
    FraudDetectionEngine engine;

    // Establish five successful payments of 1,000 paise.
    for (TxnId id = 1; id <= 5; ++id) {
        const auto previous = makeTransaction(
            id, 101, 200 + id, 1'000,
            static_cast<std::int64_t>(id * 100),
            TxnStatus::Success
        );

        engine.record(previous);
    }

    // Six times the historical median.
    const auto unusual =
        makeTransaction(6, 101, 999, 6'000, 510);

    const auto result = engine.assess(unusual);

    check(result.riskScore == 20,
          "Unusual spending should add 20 risk points.");

    check(result.triggeredRules[0].rule ==
              FraudRule::UnusualSpending,
          "Unusual spending rule was not triggered.");
}

void testSuspiciousRecipient() {
    FraudDetectionEngine engine;

    // Four distinct accounts send money to one recipient.
    for (TxnId id = 1; id <= 4; ++id) {
        const auto previous = makeTransaction(
            id, 100 + id, 999, 10'000,
            static_cast<std::int64_t>(id),
            TxnStatus::Success
        );

        engine.record(previous);
    }

    // Fifth distinct sender.
    const auto transaction =
        makeTransaction(5, 105, 999, 12'000, 10);

    const auto result = engine.assess(transaction);

    check(result.riskScore == 25,
          "Suspicious recipient should add 25 risk points.");

    check(result.triggeredRules[0].rule ==
              FraudRule::SuspiciousRecipient,
          "Suspicious recipient rule was not triggered.");
}

void testFailedTransactionsDoNotAffectSpendingHistory() {
    FraudDetectionEngine engine;

    // Failed transactions must not establish a spending baseline.
    for (TxnId id = 1; id <= 5; ++id) {
        engine.record(
            makeTransaction(
                id, 101, 200 + id, 1'000,
                static_cast<std::int64_t>(id * 100),
                TxnStatus::Failed
            )
        );
    }

    const auto transaction =
        makeTransaction(6, 101, 999, 6'000, 510);

    const auto result = engine.assess(transaction);

    check(result.riskScore == 0,
          "Failed transactions must not affect spending history.");

    check(result.triggeredRules.empty(),
          "Failed transactions should not establish a spending baseline.");
}

void testDuplicateRecording() {
    FraudDetectionEngine engine;

    const auto transaction =
        makeTransaction(50, 101, 201, 10'000, 100,
                        TxnStatus::Success);

    check(engine.record(transaction),
          "First transaction recording should succeed.");

    check(!engine.record(transaction),
          "Duplicate transaction recording should be rejected.");
}

void testAssessmentDoesNotModifyHistory() {
    FraudDetectionEngine engine;

    const auto transaction =
        makeTransaction(60, 101, 201, 5'000'000, 100);

    const auto first = engine.assess(transaction);
    const auto second = engine.assess(transaction);

    check(first.riskScore == second.riskScore,
          "Assessment must not modify detection history.");

    check(first.triggeredRules.size() == second.triggeredRules.size(),
          "Repeated assessments should produce the same rule results.");
}

void testOnlyPendingTransactionsCanBeAssessed() {
    FraudDetectionEngine engine;

    const auto transaction =
        makeTransaction(70, 101, 201, 10'000, 100,
                        TxnStatus::Success);

    bool exceptionThrown = false;

    try {
        engine.assess(transaction);
    }
    catch (const std::invalid_argument&) {
        exceptionThrown = true;
    }

    check(exceptionThrown,
          "Successful transactions must not be assessed as pending payments.");
}

void testInvalidConfiguration() {
    FraudDetectionConfig config;
    config.highValueThreshold = 0;

    bool exceptionThrown = false;

    try {
        FraudDetectionEngine engine(config);
    }
    catch (const std::invalid_argument&) {
        exceptionThrown = true;
    }

    check(exceptionThrown,
          "Invalid fraud detection configuration should be rejected.");
}

// =====================================================
// Milestone 30: DSA-backed rules
// =====================================================

bool hasRule(const FraudAssessment& assessment, FraudRule rule) {
    for (const auto& hit : assessment.triggeredRules) {
        if (hit.rule == rule) {
            return true;
        }
    }
    return false;
}

void testVelocityIgnoresOldTransactions() {
    FraudDetectionEngine engine;

    // Five payments, but the oldest is 69 seconds before the new one.
    for (TxnId id = 1; id <= 5; ++id) {
        check(engine.record(makeTransaction(
                  id, 101, 200 + id, 10'000,
                  static_cast<std::int64_t>(id), TxnStatus::Success)),
              "Could not record historical transaction.");
    }

    const auto result =
        engine.assess(makeTransaction(6, 101, 999, 20'000, 70));

    check(!hasRule(result, FraudRule::TransactionVelocity),
          "Payments outside the 60-second window must not count.");
}

void testVelocitySlidingWindowEviction() {
    FraudDetectionEngine engine;

    // Ten old payments, then five recent ones. Only the last five
    // stay in the sender's sliding window.
    for (TxnId id = 1; id <= 10; ++id) {
        engine.record(makeTransaction(
            id, 101, 300 + id, 10'000,
            static_cast<std::int64_t>(id) * 1'000, TxnStatus::Success));
    }

    for (TxnId id = 11; id <= 15; ++id) {
        engine.record(makeTransaction(
            id, 101, 300 + id, 10'000,
            50'000 + static_cast<std::int64_t>(id), TxnStatus::Success));
    }

    const auto fast =
        engine.assess(makeTransaction(16, 101, 999, 20'000, 50'020));
    check(hasRule(fast, FraudRule::TransactionVelocity),
          "Five payments in the last minute should trigger velocity.");

    const auto later =
        engine.assess(makeTransaction(17, 101, 999, 20'000, 50'200));
    check(!hasRule(later, FraudRule::TransactionVelocity),
          "Velocity should clear once the window has passed.");
}

void testUnusualSpendingUsesRecentWindow() {
    FraudDetectionConfig config;
    config.maxAmountSamplesPerSender = 5;
    FraudDetectionEngine engine(config);

    // Five large payments followed by five small ones, far apart in time.
    TxnId id = 1;
    for (int i = 0; i < 5; ++i, ++id) {
        engine.record(makeTransaction(
            id, 101, 400 + id, 100'000,
            static_cast<std::int64_t>(id) * 1'000, TxnStatus::Success));
    }
    for (int i = 0; i < 5; ++i, ++id) {
        engine.record(makeTransaction(
            id, 101, 400 + id, 1'000,
            static_cast<std::int64_t>(id) * 1'000, TxnStatus::Success));
    }

    // The window now holds only the five small payments (median 1,000),
    // so 6,000 is more than 5x the median.
    const auto result =
        engine.assess(makeTransaction(100, 101, 999, 6'000, 20'000));

    check(hasRule(result, FraudRule::UnusualSpending),
          "Median should come from the most recent amounts only.");
}

void testBlacklistedReceiverIsHeld() {
    FraudDetectionEngine engine;

    check(engine.addToBlacklist(666),
          "First blacklist insert should succeed.");
    check(!engine.addToBlacklist(666),
          "Second blacklist insert should report a duplicate.");
    check(engine.blacklistSize() == 1,
          "Blacklist size should be 1.");

    const auto result =
        engine.assess(makeTransaction(1, 101, 666, 10'000, 100));

    check(result.riskScore == 70 &&
              result.riskLevel == RiskLevel::Critical &&
              result.recommendedAction == RecommendedAction::HoldForReview,
          "Payment to a blacklisted account must be held.");
    check(hasRule(result, FraudRule::BlacklistedAccount),
          "Blacklisted-account rule was not triggered.");
}

void testBlacklistedSender() {
    FraudDetectionEngine engine;
    engine.addToBlacklist(101);

    const auto result =
        engine.assess(makeTransaction(1, 101, 202, 10'000, 100));

    check(hasRule(result, FraudRule::BlacklistedAccount),
          "Payment from a blacklisted account must be flagged.");
}

void testBlacklistHasNoFalsePositives() {
    FraudDetectionConfig config;
    config.expectedBlacklistSize = 1'000;
    FraudDetectionEngine engine(config);

    for (AccountId account = 1; account <= 1'000; ++account) {
        engine.addToBlacklist(account);
    }

    for (AccountId account = 1; account <= 1'000; ++account) {
        check(engine.isBlacklisted(account),
              "Blacklisted account was missed (false negative).");
    }

    // The Bloom filter may say "maybe" for some of these, but the
    // exact hash set must reject every one.
    for (AccountId account = 1'001; account <= 100'000; ++account) {
        check(!engine.isBlacklisted(account),
              "Clean account reported as blacklisted (false positive).");
    }
}

void testReceiverFanOut() {
    FraudDetectionEngine engine;

    // 19 distinct receivers on one day, spaced to avoid the velocity rule.
    for (TxnId id = 1; id <= 19; ++id) {
        engine.record(makeTransaction(
            id, 101, 5'000 + id, 10'000,
            static_cast<std::int64_t>(id) * 100, TxnStatus::Success));
    }

    // Paying one of the same receivers again keeps the count at 19.
    const auto sameReceiver =
        engine.assess(makeTransaction(50, 101, 5'001, 10'000, 3'000));
    check(!hasRule(sameReceiver, FraudRule::ReceiverFanOut),
          "19 distinct receivers is below the fan-out limit.");

    // A 20th distinct receiver reaches the limit.
    const auto newReceiver =
        engine.assess(makeTransaction(51, 101, 9'999, 10'000, 3'000));
    check(hasRule(newReceiver, FraudRule::ReceiverFanOut),
          "20 distinct receivers in a day should trigger fan-out.");
}

void testReceiverFanOutResetsDaily() {
    FraudDetectionEngine engine;

    for (TxnId id = 1; id <= 25; ++id) {
        engine.record(makeTransaction(
            id, 101, 6'000 + id, 10'000,
            static_cast<std::int64_t>(id) * 100, TxnStatus::Success));
    }

    // The next UTC day starts a new count.
    const std::int64_t nextDay = 86'400 + 100;
    const auto result =
        engine.assess(makeTransaction(100, 101, 9'999, 10'000, nextDay));

    check(!hasRule(result, FraudRule::ReceiverFanOut),
          "Fan-out count must reset on a new day.");
}

} // namespace

int main() {

    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"Low-risk transaction", testLowRiskTransaction},
        {"High-value transaction", testHighValueTransaction},
        {"Transaction velocity", testTransactionVelocity},
        {"Repeated payment", testRepeatedPayment},
        {"Unusual spending", testUnusualSpending},
        {"Suspicious recipient", testSuspiciousRecipient},
        {"Failed transaction history", testFailedTransactionsDoNotAffectSpendingHistory},
        {"Duplicate recording", testDuplicateRecording},
        {"Non-mutating assessment", testAssessmentDoesNotModifyHistory},
        {"Pending transaction validation", testOnlyPendingTransactionsCanBeAssessed},
        {"Invalid configuration", testInvalidConfiguration},
        {"Velocity ignores old transactions", testVelocityIgnoresOldTransactions},
        {"Velocity sliding-window eviction", testVelocitySlidingWindowEviction},
        {"Unusual spending uses recent window", testUnusualSpendingUsesRecentWindow},
        {"Blacklisted receiver is held", testBlacklistedReceiverIsHeld},
        {"Blacklisted sender", testBlacklistedSender},
        {"Blacklist has no false positives", testBlacklistHasNoFalsePositives},
        {"Receiver fan-out", testReceiverFanOut},
        {"Receiver fan-out resets daily", testReceiverFanOutResetsDaily}
    };

    std::size_t passed = 0;

    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        }
        catch (const std::exception& exception) {
            std::cerr << "[FAIL] " << name
                      << ": " << exception.what() << '\n';
        }
    }

    std::cout << "\nResults: " << passed
              << "/" << tests.size() << " tests passed.\n";

    return passed == tests.size() ? 0 : 1;
}
