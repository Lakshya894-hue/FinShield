#include "finshield/fraud/fraud_network.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <queue>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace finshield::fraud {

namespace {

// Drop the oldest entries beyond the per-account limit.
void trim(std::deque<TransferHop>& hops, std::size_t limit) {
    while (hops.size() > limit) {
        hops.pop_front();
    }
}

// Handle length of a UPI ID (the part before '@').
std::size_t handleLength(const std::string& upiId) {
    const auto at = upiId.find('@');
    return at == std::string::npos ? upiId.size() : at;
}

} // namespace


FraudNetwork::FraudNetwork(NetworkConfig config)
    : config_(std::move(config)) {

    if (config_.minimumRingSize < 2 ||
        config_.maximumChainDepth < config_.minimumChainHops ||
        config_.minimumChainHops == 0 ||
        config_.sharedDeviceAccountLimit < 2 ||
        config_.maximumTransfersPerAccount == 0 ||
        !(config_.passThroughShare > 0.0 && config_.passThroughShare <= 1.0) ||
        config_.passThroughMinimum <= 0) {
        throw std::invalid_argument("Fraud network configuration is invalid.");
    }
}


// =====================================================
// Recording
// =====================================================

void FraudNetwork::recordTransaction(const Transaction& transaction) {

    if (transaction.senderId == 0 || transaction.receiverId == 0 ||
        transaction.senderId == transaction.receiverId ||
        transaction.amount <= 0) {
        return;
    }

    const TransferHop hop{
        transaction.id,
        transaction.senderId,
        transaction.receiverId,
        transaction.amount,
        transaction.timestamp
    };

    if (transaction.status == TxnStatus::Pending) {
        auto& pending = pendingOutgoing_[transaction.senderId];
        pending.push_back(hop);
        trim(pending, config_.maximumTransfersPerAccount);
        return;
    }

    if (transaction.status != TxnStatus::Success) {
        return;
    }

    // Graph edge: total amount sent from sender to receiver.
    transfers_.addVertex(transaction.senderId);
    transfers_.addVertex(transaction.receiverId);

    const Paise previous =
        transfers_.edgeWeight(transaction.senderId, transaction.receiverId)
            .value_or(0);

    const Paise total =
        previous > std::numeric_limits<Paise>::max() - transaction.amount
            ? std::numeric_limits<Paise>::max()
            : previous + transaction.amount;

    transfers_.addEdge(transaction.senderId, transaction.receiverId, total);
    ringsDirty_ = true;

    auto& out = outgoing_[transaction.senderId];
    out.push_back(hop);
    trim(out, config_.maximumTransfersPerAccount);

    auto& in = incoming_[transaction.receiverId];
    in.push_back(hop);
    trim(in, config_.maximumTransfersPerAccount);
}

void FraudNetwork::resolvePending(const Transaction& transaction, bool settled) {
    const auto found = pendingOutgoing_.find(transaction.senderId);

    if (found != pendingOutgoing_.end()) {
        auto& pending = found->second;
        const auto hop = std::find_if(pending.begin(), pending.end(),
            [&](const TransferHop& item) {
                return item.transactionId == transaction.id;
            });

        if (hop != pending.end()) {
            pending.erase(hop);
        }
        if (pending.empty()) {
            pendingOutgoing_.erase(found);
        }
    }

    if (settled) {
        Transaction completed = transaction;
        completed.status = TxnStatus::Success;
        recordTransaction(completed);
    }
}

std::size_t FraudNetwork::deviceIndex(AccountId accountId) {
    const auto found = accountToDevice_.find(accountId);
    if (found != accountToDevice_.end()) {
        return found->second;
    }

    const std::size_t index = devices_.makeSet();
    accountToDevice_.emplace(accountId, index);
    deviceToAccount_.push_back(accountId);
    return index;
}

void FraudNetwork::recordDevice(
    AccountId accountId,
    const std::string& deviceId
) {
    if (accountId == 0 || deviceId.empty()) {
        return;
    }

    const std::size_t index = deviceIndex(accountId);

    const auto [entry, inserted] =
        deviceFirstAccount_.emplace(deviceId, index);

    // Every account seen on this device joins the first one's set.
    if (!inserted) {
        devices_.unite(entry->second, index);
    }
}

bool FraudNetwork::addVerifiedMerchant(const std::string& upiId) {
    if (upiId.empty() || !verifiedExact_.emplace(upiId, true).second) {
        return false;
    }

    const std::string folded = skeleton(upiId);
    merchantSkeletons_.insert(folded);
    skeletonToMerchant_.emplace(folded, upiId);
    return true;
}


// =====================================================
// Fraud rings (Tarjan SCC)
// =====================================================

void FraudNetwork::refreshRings() const {

    if (!ringsDirty_) {
        return;
    }

    rings_.clear();
    ringIndex_.clear();

    for (auto& component : transfers_.stronglyConnectedComponents()) {
        if (component.size() >= config_.minimumRingSize) {
            std::sort(component.begin(), component.end());
            rings_.push_back(std::move(component));
        }
    }

    std::sort(rings_.begin(), rings_.end(),
        [](const auto& first, const auto& second) {
            return first.size() != second.size()
                ? first.size() > second.size()
                : first < second;
        });

    for (std::size_t i = 0; i < rings_.size(); ++i) {
        for (const AccountId member : rings_[i]) {
            ringIndex_[member] = i;
        }
    }

    ringsDirty_ = false;
}

std::vector<AccountId> FraudNetwork::ringOf(AccountId accountId) const {
    refreshRings();

    const auto found = ringIndex_.find(accountId);
    if (found == ringIndex_.end()) {
        return {};
    }
    return rings_[found->second];
}

std::vector<std::vector<AccountId>> FraudNetwork::rings() const {
    refreshRings();
    return rings_;
}

std::optional<std::size_t> FraudNetwork::closesRing(
    AccountId sender,
    AccountId receiver
) const {
    if (sender == receiver ||
        !transfers_.hasVertex(sender) ||
        !transfers_.hasVertex(receiver)) {
        return std::nullopt;
    }

    // Breadth-first search from the receiver: the fewest hops back to the
    // sender. Paying sender -> receiver then closes a loop of hops + 1
    // accounts. Depth is capped so one payment stays cheap to assess.
    constexpr std::size_t maximumDepth = 10;

    std::unordered_map<AccountId, std::size_t> depth;
    std::queue<AccountId> pending;
    depth.emplace(receiver, 0);
    pending.push(receiver);

    while (!pending.empty()) {
        const AccountId current = pending.front();
        pending.pop();

        const std::size_t currentDepth = depth[current];
        if (currentDepth >= maximumDepth) {
            continue;
        }

        for (const auto& [next, weight] : transfers_.neighbors(current)) {
            (void)weight;

            if (next == sender) {
                const std::size_t loopSize = currentDepth + 2;
                if (loopSize >= config_.minimumRingSize) {
                    return loopSize;
                }
                continue;
            }

            if (depth.emplace(next, currentDepth + 1).second) {
                pending.push(next);
            }
        }
    }

    return std::nullopt;
}


// =====================================================
// Pass-through and mule chains
// =====================================================

std::optional<PassThroughSignal> FraudNetwork::passThrough(
    const Transaction& payment
) const {
    const auto inbound = incoming_.find(payment.senderId);
    if (inbound == incoming_.end()) {
        return std::nullopt;
    }

    const Timestamp windowStart = payment.timestamp - config_.passThroughWindow;

    PassThroughSignal signal;

    for (const auto& hop : inbound->second) {
        if (hop.at >= windowStart && hop.at <= payment.timestamp) {
            signal.receivedInWindow += hop.amount;
        }
    }

    if (signal.receivedInWindow < config_.passThroughMinimum) {
        return std::nullopt;
    }

    signal.forwardedInWindow = payment.amount;

    const auto addOutflow = [&](const auto& table) {
        const auto found = table.find(payment.senderId);
        if (found == table.end()) {
            return;
        }
        for (const auto& hop : found->second) {
            if (hop.at >= windowStart && hop.at <= payment.timestamp) {
                signal.forwardedInWindow += hop.amount;
            }
        }
    };

    addOutflow(outgoing_);
    addOutflow(pendingOutgoing_);

    const long double required =
        static_cast<long double>(signal.receivedInWindow) *
        config_.passThroughShare;

    if (static_cast<long double>(signal.forwardedInWindow) < required) {
        return std::nullopt;
    }

    return signal;
}

std::vector<std::vector<TransferHop>> FraudNetwork::muleChainsFrom(
    AccountId accountId,
    std::size_t maximumChains
) const {
    std::vector<std::vector<TransferHop>> chains;

    if (maximumChains == 0) {
        return chains;
    }

    // Depth-first search over hops in time order: each next hop leaves the
    // account it arrived at, after it arrived and within chainHopWindow.
    // Accounts are not revisited within one path.
    std::vector<TransferHop> path;
    std::unordered_set<AccountId> onPath{accountId};

    // Recursion keeps a pointer to path.back(); reserving up front means
    // push_back never reallocates and that pointer stays valid.
    path.reserve(config_.maximumChainDepth + 1);

    const auto explore = [&](const auto& self, AccountId at,
                             const TransferHop* arrivedBy) -> void {
        if (chains.size() >= maximumChains) {
            return;
        }

        bool extended = false;

        if (path.size() < config_.maximumChainDepth) {
            const auto out = outgoing_.find(at);

            if (out != outgoing_.end()) {
                for (const auto& hop : out->second) {
                    if (chains.size() >= maximumChains) {
                        return;
                    }

                    if (onPath.count(hop.to) != 0) {
                        continue;
                    }

                    if (arrivedBy != nullptr &&
                        (hop.at < arrivedBy->at ||
                         hop.at - arrivedBy->at > config_.chainHopWindow)) {
                        continue;
                    }

                    path.push_back(hop);
                    onPath.insert(hop.to);
                    self(self, hop.to, &path.back());
                    onPath.erase(hop.to);
                    path.pop_back();
                    extended = true;
                }
            }
        }

        // Report only maximal chains, so A->B->C->D is not also
        // reported as A->B->C.
        if (!extended && path.size() >= config_.minimumChainHops) {
            chains.push_back(path);
        }
    };

    explore(explore, accountId, nullptr);
    return chains;
}


// =====================================================
// Devices and merchants
// =====================================================

std::size_t FraudNetwork::deviceClusterSize(AccountId accountId) const {
    const auto found = accountToDevice_.find(accountId);
    if (found == accountToDevice_.end()) {
        return 0;
    }
    return devices_.componentSize(found->second);
}

std::vector<AccountId> FraudNetwork::deviceCluster(AccountId accountId) const {
    const auto found = accountToDevice_.find(accountId);
    if (found == accountToDevice_.end()) {
        return {};
    }

    std::vector<AccountId> members;
    for (std::size_t i = 0; i < deviceToAccount_.size(); ++i) {
        if (devices_.connected(found->second, i)) {
            members.push_back(deviceToAccount_[i]);
        }
    }

    std::sort(members.begin(), members.end());
    return members;
}

bool FraudNetwork::isVerifiedMerchant(const std::string& upiId) const {
    return verifiedExact_.count(upiId) != 0;
}

std::string FraudNetwork::skeleton(const std::string& upiId) {
    std::string folded;
    folded.reserve(upiId.size());

    for (std::size_t i = 0; i < upiId.size(); ++i) {
        const char current = static_cast<char>(
            std::tolower(static_cast<unsigned char>(upiId[i]))
        );
        const char next = i + 1 < upiId.size()
            ? static_cast<char>(std::tolower(static_cast<unsigned char>(upiId[i + 1])))
            : '\0';

        // Two-letter look-alikes.
        if (current == 'r' && next == 'n') { folded.push_back('m'); ++i; continue; }
        if (current == 'v' && next == 'v') { folded.push_back('w'); ++i; continue; }

        switch (current) {
            case '0': folded.push_back('o'); break;
            case '1':
            case 'i': folded.push_back('l'); break;
            case '5': folded.push_back('s'); break;
            case '.':
            case '_':
            case '-': break;  // separators are easy to slip in unnoticed
            default:  folded.push_back(current); break;
        }
    }

    return folded;
}

std::optional<std::string> FraudNetwork::lookalikeMerchant(
    const std::string& upiId
) const {
    if (upiId.empty() || merchantSkeletons_.empty() ||
        isVerifiedMerchant(upiId)) {
        return std::nullopt;
    }

    const std::size_t allowed = handleLength(upiId) < 8 ? 1 : 2;

    const auto matches = merchantSkeletons_.search(skeleton(upiId), allowed);

    // Closest verified merchant. Distance 0 here means the skeletons are
    // identical although the real IDs differ: a pure look-alike trick.
    const dsa::BKTree::Match* best = nullptr;
    for (const auto& match : matches) {
        if (best == nullptr || match.distance < best->distance) {
            best = &match;
        }
    }

    if (best == nullptr) {
        return std::nullopt;
    }

    const auto merchant = skeletonToMerchant_.find(best->value);
    if (merchant == skeletonToMerchant_.end() || merchant->second == upiId) {
        return std::nullopt;
    }

    return merchant->second;
}

} // namespace finshield::fraud
