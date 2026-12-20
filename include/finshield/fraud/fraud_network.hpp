#pragma once

// Milestone 32: network-level fraud signals.
//
// Single-payment rules (Milestone 30) look at one account at a time. Fraud
// in UPI usually involves groups of accounts, so this class keeps a picture
// of who pays whom and which accounts share a phone:
//
//   Graph + Tarjan SCC  - fraud rings: groups passing money round in circles
//   Time-ordered DFS    - mule chains: money hopping A -> B -> C -> D quickly
//   Sliding inflow log  - pass-through: an account forwarding money it just got
//   DisjointSetUnion    - device clusters: many accounts on one phone
//   BKTree              - lookalike UPI IDs of verified merchants
//
// Not thread-safe on its own: FraudDetectionEngine calls it under its mutex.

#include "finshield/core/types.hpp"
#include "finshield/dsa/bk_tree.hpp"
#include "finshield/dsa/disjoint_set_union.hpp"
#include "finshield/dsa/graph.hpp"

#include <chrono>
#include <cstddef>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace finshield::fraud {

struct NetworkConfig {
    // Smallest group counted as a fraud ring (A -> B -> C -> A).
    std::size_t minimumRingSize = 3;

    // Pass-through: an account that receives at least passThroughMinimum
    // and sends on at least passThroughShare of it within the window.
    std::chrono::minutes passThroughWindow{30};
    double passThroughShare = 0.8;
    Paise passThroughMinimum = 100'000;  // ₹1,000

    // Mule chains: each hop must follow the previous one within this time.
    std::chrono::minutes chainHopWindow{30};
    std::size_t maximumChainDepth = 5;
    std::size_t minimumChainHops = 3;

    // A device used by this many accounts or more is suspicious.
    std::size_t sharedDeviceAccountLimit = 3;

    // History kept per account for pass-through and chain analysis.
    std::size_t maximumTransfersPerAccount = 200;
};

// One money movement in the network.
struct TransferHop {
    TxnId transactionId{};
    AccountId from{};
    AccountId to{};
    Paise amount = 0;
    Timestamp at{};
};

// Inflow and outflow behind a pass-through signal.
struct PassThroughSignal {
    Paise receivedInWindow = 0;
    Paise forwardedInWindow = 0;
};

class FraudNetwork {
public:
    explicit FraudNetwork(NetworkConfig config = {});

    FraudNetwork(const FraudNetwork&) = delete;
    FraudNetwork& operator=(const FraudNetwork&) = delete;

    // ---------------- Recording ----------------

    // Successful payments become graph edges and inflow/outflow history.
    // Pending payments count only as outflow attempts.
    void recordTransaction(const Transaction& transaction);

    // Remember that an account was used from a device.
    // A held payment was decided (Milestone 33): it leaves the pending
    // list and, if approved, becomes a completed transfer.
    void resolvePending(const Transaction& transaction, bool settled);

    void recordDevice(AccountId accountId, const std::string& deviceId);

    // Returns false if the UPI ID was already verified.
    bool addVerifiedMerchant(const std::string& upiId);

    // ---------------- Queries ----------------

    // Members of the fraud ring containing the account (empty if none).
    std::vector<AccountId> ringOf(AccountId accountId) const;

    // All rings of at least minimumRingSize accounts, largest first.
    std::vector<std::vector<AccountId>> rings() const;

    // If paying sender -> receiver would close a loop of at least
    // minimumRingSize accounts, the loop's size; otherwise nothing.
    std::optional<std::size_t> closesRing(
        AccountId sender,
        AccountId receiver
    ) const;

    // Whether this payment forwards most of what the sender just received.
    std::optional<PassThroughSignal> passThrough(
        const Transaction& payment
    ) const;

    // Time-respecting chains of at least minimumChainHops hops that start
    // at the account (A -> B -> C -> D, each hop soon after the last).
    std::vector<std::vector<TransferHop>> muleChainsFrom(
        AccountId accountId,
        std::size_t maximumChains = 20
    ) const;

    // Accounts that share a device with this one, itself included.
    std::vector<AccountId> deviceCluster(AccountId accountId) const;
    std::size_t deviceClusterSize(AccountId accountId) const;

    bool isVerifiedMerchant(const std::string& upiId) const;

    // The verified merchant this UPI ID imitates, if any. IDs are compared
    // as "skeletons" in which look-alike characters are folded together
    // (rn -> m, vv -> w, 0 -> o, 1 and i -> l, separators dropped), so
    // paytrn@ybl matches paytm@ybl. On top of that, one edit is allowed
    // for short handles (under 8 characters) and two otherwise.
    std::optional<std::string> lookalikeMerchant(
        const std::string& upiId
    ) const;

    const NetworkConfig& config() const noexcept { return config_; }

    // The comparison form described above. Public so it can be tested.
    static std::string skeleton(const std::string& upiId);

private:
    void refreshRings() const;
    std::size_t deviceIndex(AccountId accountId);

    NetworkConfig config_;

    // Who paid whom; edge weight = total paise sent.
    Graph<AccountId, Paise> transfers_{true};

    // Recent successful hops per account, oldest first.
    std::unordered_map<AccountId, std::deque<TransferHop>> incoming_;
    std::unordered_map<AccountId, std::deque<TransferHop>> outgoing_;

    // Outgoing payments still held for review (they count as forwarding).
    std::unordered_map<AccountId, std::deque<TransferHop>> pendingOutgoing_;

    // Ring cache, rebuilt lazily after the graph changes.
    mutable bool ringsDirty_ = true;
    mutable std::vector<std::vector<AccountId>> rings_;
    mutable std::unordered_map<AccountId, std::size_t> ringIndex_;

    // Device clustering. find() compresses paths, so it is mutable.
    mutable DisjointSetUnion devices_;
    std::unordered_map<AccountId, std::size_t> accountToDevice_;
    std::vector<AccountId> deviceToAccount_;
    std::unordered_map<std::string, std::size_t> deviceFirstAccount_;

    // Exact verified UPI IDs, and a BK-tree of their skeletons.
    std::unordered_map<std::string, std::string> skeletonToMerchant_;
    std::unordered_map<std::string, bool> verifiedExact_;
    dsa::BKTree merchantSkeletons_;
};

} // namespace finshield::fraud
