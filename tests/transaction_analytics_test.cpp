#include "finshield/analytics/transaction_analytics.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>

using namespace finshield;
using namespace finshield::analytics;

#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "Test failed: " << #condition        \
                      << "\nFile: " << __FILE__               \
                      << "\nLine: " << __LINE__ << '\n';      \
            return 1;                                         \
        }                                                     \
    } while (false)

static Transaction makeTransaction(
    TxnId id,
    AccountId receiver,
    Paise amount,
    TxnStatus status = TxnStatus::Success
) {
    Transaction transaction;

    transaction.id = id;
    transaction.senderId = 1;
    transaction.receiverId = receiver;
    transaction.amount = amount;
    transaction.status = status;

    return transaction;
}

int main() {

    TransactionAnalyticsConfig config;
    config.recentWindowCapacity = 3;
    config.expectedUniqueRecipients = 1000;
    config.hyperLogLogPrecision = 10;

    TransactionAnalytics analytics(config);

    // Test 1: Empty analytics engine
    auto initial = analytics.snapshot();

    CHECK(initial.totalSuccessfulTransactions == 0);
    CHECK(initial.recentTransactionCount == 0);
    CHECK(initial.recentAmountSum == 0);
    CHECK(!initial.recentAverageAmount.has_value());
    CHECK(!initial.recentMinimumAmount.has_value());
    CHECK(!initial.lifetimeMedianAmount.has_value());

    CHECK(analytics.successfulTransactionCount() == 0);

    // Test 2: Ignore failed transactions
    auto failed = makeTransaction(
        90, 100, 10000, TxnStatus::Failed
    );

    CHECK(
        analytics.ingest(failed) ==
        IngestResult::IgnoredNonSuccessful
    );

    CHECK(analytics.successfulTransactionCount() == 0);

    // Test 3: Ignore pending transactions
    auto pending = makeTransaction(
        91, 100, 10000, TxnStatus::Pending
    );

    CHECK(
        analytics.ingest(pending) ==
        IngestResult::IgnoredNonSuccessful
    );

    // Test 4: Record the first successful transaction
    auto first = makeTransaction(1, 100, 10000);

    CHECK(
        analytics.ingest(first) == IngestResult::Recorded
    );

    CHECK(analytics.hasProcessedTransaction(1));
    CHECK(analytics.successfulTransactionCount() == 1);

    // Test 5: Duplicate transaction protection
    auto duplicate = makeTransaction(1, 200, 50000);

    CHECK(
        analytics.ingest(duplicate) == IngestResult::Duplicate
    );

    CHECK(analytics.successfulTransactionCount() == 1);

    // Test 6: Record more transactions
    CHECK(
        analytics.ingest(
            makeTransaction(2, 100, 20000)
        ) == IngestResult::Recorded
    );

    CHECK(
        analytics.ingest(
            makeTransaction(3, 200, 30000)
        ) == IngestResult::Recorded
    );

    auto threeTransactions = analytics.snapshot();

    CHECK(threeTransactions.totalSuccessfulTransactions == 3);
    CHECK(threeTransactions.recentTransactionCount == 3);
    CHECK(threeTransactions.recentAmountSum == 60000);

    CHECK(
        std::fabs(
            static_cast<double>(
                *threeTransactions.recentAverageAmount
            ) - 20000.0
        ) < 0.001
    );

    CHECK(*threeTransactions.recentMinimumAmount == 10000);
    CHECK(*threeTransactions.recentMaximumAmount == 30000);
    CHECK(*threeTransactions.lifetimeMedianAmount == 20000.0L);

    // Test 7: Sliding-window eviction
    CHECK(
        analytics.ingest(
            makeTransaction(4, 100, 40000)
        ) == IngestResult::Recorded
    );

    auto fourTransactions = analytics.snapshot();

    CHECK(fourTransactions.totalSuccessfulTransactions == 4);

    // The window now contains 20000, 30000, 40000.
    CHECK(fourTransactions.recentTransactionCount == 3);
    CHECK(fourTransactions.recentAmountSum == 90000);

    CHECK(*fourTransactions.recentAverageAmount == 30000.0L);
    CHECK(*fourTransactions.recentMinimumAmount == 20000);
    CHECK(*fourTransactions.recentMaximumAmount == 40000);

    // Median includes all four successful transactions:
    // 10000, 20000, 30000, 40000.
    CHECK(*fourTransactions.lifetimeMedianAmount == 25000.0L);

    // Test 8: Recipient frequency estimates
    CHECK(
        analytics.recipientTransactionEstimate(100) >= 3
    );

    CHECK(
        analytics.recipientTransactionEstimate(200) >= 1
    );

    // Test 9: Unique recipient estimate
    CHECK(fourTransactions.estimatedUniqueRecipients >= 1.0);
    CHECK(fourTransactions.estimatedUniqueRecipients <= 10.0);

    // Test 10: Bloom Filter advisory check
    // Test 10: Bloom Filter advisory check
    TransactionAnalytics emptyBloomAnalytics(config);

    CHECK(
        !emptyBloomAnalytics.recipientMayHaveBeenSeen(999999)
    );

    CHECK(analytics.recipientMayHaveBeenSeen(100));
    CHECK(analytics.recipientMayHaveBeenSeen(200));

    CHECK(
        fourTransactions.estimatedBloomFalsePositiveProbability
        >= 0.0
    );

    // Test 11: Reversed transactions are ignored
    auto reversed = makeTransaction(
        5, 300, 50000, TxnStatus::Reversed
    );

    CHECK(
        analytics.ingest(reversed) ==
        IngestResult::IgnoredNonSuccessful
    );

    CHECK(analytics.successfulTransactionCount() == 4);

    // Test 12: Zero amount is rejected
    bool zeroRejected = false;

    try {
        analytics.ingest(makeTransaction(6, 300, 0));
    }
    catch (const std::invalid_argument&) {
        zeroRejected = true;
    }

    CHECK(zeroRejected);
    CHECK(!analytics.hasProcessedTransaction(6));

    // Test 13: Negative amount is rejected
    bool negativeRejected = false;

    try {
        analytics.ingest(makeTransaction(7, 300, -100));
    }
    catch (const std::invalid_argument&) {
        negativeRejected = true;
    }

    CHECK(negativeRejected);
    CHECK(!analytics.hasProcessedTransaction(7));

    // Test 14: Reject recent-window sum overflow
    TransactionAnalyticsConfig overflowConfig;
    overflowConfig.recentWindowCapacity = 2;
    overflowConfig.expectedUniqueRecipients = 100;

    TransactionAnalytics overflowAnalytics(overflowConfig);

    const Paise maximum =
        std::numeric_limits<Paise>::max();

    CHECK(
        overflowAnalytics.ingest(
            makeTransaction(10, 100, maximum)
        ) == IngestResult::Recorded
    );

    bool overflowRejected = false;

    try {
        overflowAnalytics.ingest(
            makeTransaction(11, 200, 1)
        );
    }
    catch (const std::overflow_error&) {
        overflowRejected = true;
    }

    CHECK(overflowRejected);
    CHECK(overflowAnalytics.successfulTransactionCount() == 1);
    CHECK(!overflowAnalytics.hasProcessedTransaction(11));

    // Test 15: Safe insertion when the overflowing amount
    // is about to be evicted from a capacity-one window.
    TransactionAnalyticsConfig evictionConfig;
    evictionConfig.recentWindowCapacity = 1;
    evictionConfig.expectedUniqueRecipients = 100;

    TransactionAnalytics evictionAnalytics(evictionConfig);

    CHECK(
        evictionAnalytics.ingest(
            makeTransaction(20, 100, maximum)
        ) == IngestResult::Recorded
    );

    CHECK(
        evictionAnalytics.ingest(
            makeTransaction(21, 200, 1)
        ) == IngestResult::Recorded
    );

    CHECK(evictionAnalytics.snapshot().recentAmountSum == 1);
    CHECK(evictionAnalytics.snapshot().recentTransactionCount == 1);

    // Test 16: Duplicate IDs can be accepted later
    // when their earlier transaction was unsuccessful.
    TransactionAnalytics statusAnalytics(config);

    CHECK(
        statusAnalytics.ingest(
            makeTransaction(30, 100, 1000, TxnStatus::Failed)
        ) == IngestResult::IgnoredNonSuccessful
    );

    CHECK(
        statusAnalytics.ingest(
            makeTransaction(30, 100, 1000, TxnStatus::Success)
        ) == IngestResult::Recorded
    );

    CHECK(statusAnalytics.successfulTransactionCount() == 1);

    // Test 17: Custom window capacity
    CHECK(analytics.snapshot().recentTransactionCount == 3);
    CHECK(analytics.snapshot().recentAmountSum == 90000);

    // Test 18: Large transaction stream
    TransactionAnalyticsConfig largeConfig;
    largeConfig.recentWindowCapacity = 100;
    largeConfig.expectedUniqueRecipients = 20000;
    largeConfig.hyperLogLogPrecision = 12;

    TransactionAnalytics largeAnalytics(largeConfig);

    for (TxnId i = 1; i <= 10000; ++i) {
        const AccountId receiver =
            static_cast<AccountId>(i % 1000);

        CHECK(
            largeAnalytics.ingest(
                makeTransaction(
                    i,
                    receiver,
                    static_cast<Paise>(1000 + (i % 1000))
                )
            ) == IngestResult::Recorded
        );
    }

    auto largeSnapshot = largeAnalytics.snapshot();

    CHECK(largeSnapshot.totalSuccessfulTransactions == 10000);
    CHECK(largeSnapshot.recentTransactionCount == 100);

    CHECK(largeSnapshot.recentAmountSum > 0);
    CHECK(largeSnapshot.lifetimeMedianAmount.has_value());

    CHECK(
        largeSnapshot.estimatedUniqueRecipients >= 800.0
    );

    CHECK(
        largeSnapshot.estimatedUniqueRecipients <= 1200.0
    );

    // Test 19: Repeated large-stream transaction
    CHECK(
        largeAnalytics.ingest(
            makeTransaction(10000, 500, 999999)
        ) == IngestResult::Duplicate
    );

    CHECK(largeAnalytics.successfulTransactionCount() == 10000);

    std::cout
        << "All Transaction Analytics tests passed successfully!\n";

    return 0;
}