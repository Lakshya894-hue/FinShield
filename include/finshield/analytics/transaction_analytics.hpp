#pragma once

#include "finshield/core/types.hpp"

#include "finshield/dsa/count_min_sketch.hpp"
#include "finshield/dsa/hash_set.hpp"
#include "finshield/dsa/hyperloglog.hpp"

#include "finshield/dsa/bloom_filter.hpp"
#include "finshield/dsa/running_median.hpp"
#include "finshield/dsa/sliding_window.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>

namespace finshield::analytics {

// Configuration for the analytics engine.
struct TransactionAnalyticsConfig {
    std::size_t recentWindowCapacity = 100;

    std::size_t expectedUniqueRecipients = 100000;

    double bloomFalsePositiveProbability = 0.01;

    double countMinEpsilon = 0.01;

    double countMinConfidence = 0.99;

    std::size_t hyperLogLogPrecision = 10;
};

// Result returned when a transaction is submitted.
enum class IngestResult {
    Recorded,
    Duplicate,
    IgnoredNonSuccessful
};

// Combined analytics report.
struct TransactionAnalyticsSnapshot {

    // Exact number of successfully processed transactions.
    std::size_t totalSuccessfulTransactions = 0;

    // Recent transaction amount statistics.
    std::size_t recentTransactionCount = 0;

    Paise recentAmountSum = 0;

    std::optional<long double> recentAverageAmount;

    std::optional<Paise> recentMinimumAmount;

    std::optional<Paise> recentMaximumAmount;

    // Median across all accepted transactions since
    // this analytics engine was created.
    std::optional<long double> lifetimeMedianAmount;

    // Approximate number of distinct recipients.
    double estimatedUniqueRecipients = 0.0;

    // Bloom Filter's estimated false-positive probability.
    double estimatedBloomFalsePositiveProbability = 0.0;
};

class TransactionAnalytics {

public:

    explicit TransactionAnalytics(
        TransactionAnalyticsConfig config = {}
    );

    // Process one transaction.
    IngestResult ingest(const Transaction& transaction);

    // Obtain a combined analytics report.
    TransactionAnalyticsSnapshot snapshot() const;

    // Exact duplicate transaction lookup.
    bool hasProcessedTransaction(TxnId transactionId) const;

    // Approximate recipient transaction frequency.
    std::uint64_t recipientTransactionEstimate(
        AccountId recipientId
    ) const;

    // Advisory check only; never use to block a payment.
    bool recipientMayHaveBeenSeen(
        AccountId recipientId
    ) const;

    // Exact number of successfully processed transactions.
    std::size_t successfulTransactionCount() const;

private:

    // Exact transaction ID tracking.
    HashSet<TxnId> processedTransactionIds_;

    // Recent transaction amount statistics.
    SlidingWindow<Paise> recentAmounts_;

    // Median of all accepted transaction amounts.
    RunningMedian<Paise> lifetimeMedian_;

    // Estimated recipient transaction frequencies.
    dsa::CountMinSketch<AccountId> recipientFrequency_;

    // Estimated unique recipients.
    dsa::HyperLogLog<AccountId> uniqueRecipients_;

    // Probabilistic recipient membership check.
    BloomFilter<AccountId> seenRecipients_;
};

} // namespace finshield::analytics