#include "finshield/analytics/transaction_analytics.hpp"

#include <limits>
#include <stdexcept>

namespace finshield::analytics {

TransactionAnalytics::TransactionAnalytics(
    TransactionAnalyticsConfig config
)
    : recentAmounts_(config.recentWindowCapacity),
      recipientFrequency_(
          config.countMinEpsilon,
          config.countMinConfidence
      ),
      uniqueRecipients_(config.hyperLogLogPrecision),
      seenRecipients_(
          config.expectedUniqueRecipients,
          config.bloomFalsePositiveProbability
      ) {
}

IngestResult TransactionAnalytics::ingest(
    const Transaction& transaction
) {

    // Only successful transactions contribute to analytics.
    if (transaction.status != TxnStatus::Success) {
        return IngestResult::IgnoredNonSuccessful;
    }

    // Payment amounts must be positive.
    if (transaction.amount <= 0) {
        throw std::invalid_argument(
            "Transaction amount must be positive."
        );
    }

    // Prevent duplicate transaction processing.
    if (processedTransactionIds_.contains(transaction.id)) {
        return IngestResult::Duplicate;
    }

    // Check the prospective window sum before modifying
    // the data structures.
    Paise prospectiveSum = recentAmounts_.sum();

    if (recentAmounts_.full()) {

        const auto oldest = recentAmounts_.oldest();

        if (!oldest.has_value()) {
            throw std::logic_error(
                "Full sliding window has no oldest element."
            );
        }

        prospectiveSum -= *oldest;
    }

    constexpr Paise maximumAmount =
        std::numeric_limits<Paise>::max();

    if (prospectiveSum > maximumAmount - transaction.amount) {
        throw std::overflow_error(
            "Transaction amount would overflow the recent window sum."
        );
    }

    // Record the transaction ID.
    if (!processedTransactionIds_.insert(transaction.id)) {
        return IngestResult::Duplicate;
    }

    // Update recent transaction statistics.
    recentAmounts_.push(transaction.amount);

    // Update lifetime median.
    lifetimeMedian_.add(transaction.amount);

    // Update recipient frequency.
    recipientFrequency_.add(transaction.receiverId);

    // Update unique-recipient estimate.
    uniqueRecipients_.add(transaction.receiverId);

    // Add recipient to the probabilistic membership filter.
    seenRecipients_.insert(transaction.receiverId);

    return IngestResult::Recorded;
}

TransactionAnalyticsSnapshot
TransactionAnalytics::snapshot() const {

    TransactionAnalyticsSnapshot result;

    result.totalSuccessfulTransactions =
        processedTransactionIds_.size();

    result.recentTransactionCount =
        recentAmounts_.size();

    result.recentAmountSum =
        recentAmounts_.sum();

    result.recentAverageAmount =
        recentAmounts_.average();

    result.recentMinimumAmount =
        recentAmounts_.minimum();

    result.recentMaximumAmount =
        recentAmounts_.maximum();

    result.lifetimeMedianAmount =
        lifetimeMedian_.median();

    result.estimatedUniqueRecipients =
        uniqueRecipients_.estimate();

    result.estimatedBloomFalsePositiveProbability =
        seenRecipients_.estimatedFalsePositiveProbability();

    return result;
}

bool TransactionAnalytics::hasProcessedTransaction(
    TxnId transactionId
) const {
    return processedTransactionIds_.contains(transactionId);
}

std::uint64_t
TransactionAnalytics::recipientTransactionEstimate(
    AccountId recipientId
) const {
    return recipientFrequency_.estimate(recipientId);
}

bool TransactionAnalytics::recipientMayHaveBeenSeen(
    AccountId recipientId
) const {
    return seenRecipients_.possiblyContains(recipientId);
}

std::size_t
TransactionAnalytics::successfulTransactionCount() const {
    return processedTransactionIds_.size();
}

} // namespace finshield::analytics