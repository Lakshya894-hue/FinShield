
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
        {"Invalid configuration", testInvalidConfiguration}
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
