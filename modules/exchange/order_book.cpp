#include "finshield/exchange/order_book.hpp"

#include <algorithm>

namespace finshield::exchange {

namespace {

bool crosses(Side incoming, Paise restingPrice, std::optional<Paise> limit) {
    if (!limit.has_value()) {
        return true;  // market order
    }
    return incoming == Side::Buy ? restingPrice <= *limit : restingPrice >= *limit;
}

bool sameUser(const std::optional<UserId>& first, const std::optional<UserId>& second) {
    // The market maker (no user) never self-trades.
    return first.has_value() && second.has_value() && *first == *second;
}

template <typename Levels>
void collectDepth(const Levels& levels, std::size_t count, std::vector<DepthLevel>& out) {
    for (const auto& [price, queue] : levels) {
        if (out.size() >= count) {
            break;
        }
        DepthLevel level;
        level.price = price;
        level.orders = queue.size();
        for (const auto& order : queue) {
            level.quantity += order.remaining;
        }
        out.push_back(level);
    }
}

template <typename Levels>
void collectOrders(const Levels& levels, const std::optional<UserId>& userId,
                   std::vector<BookOrder>& out) {
    for (const auto& [price, queue] : levels) {
        for (const auto& order : queue) {
            if (order.userId == userId) {
                out.push_back(order);
            }
        }
    }
}

} // namespace

MatchResult OrderBook::match(
    Side side,
    std::optional<UserId> userId,
    Quantity quantity,
    std::optional<Paise> limitPrice
) {
    MatchResult result;
    result.remaining = quantity > 0 ? quantity : 0;

    auto run = [&](auto& levels) {
        while (result.remaining > 0 && !levels.empty()) {
            auto level = levels.begin();

            if (!crosses(side, level->first, limitPrice)) {
                return;
            }

            auto& queue = level->second;

            while (result.remaining > 0 && !queue.empty()) {
                BookOrder& maker = queue.front();

                if (sameUser(maker.userId, userId)) {
                    result.selfTradePrevented = true;
                    return;
                }

                const Quantity traded = std::min(result.remaining, maker.remaining);
                maker.remaining -= traded;
                result.remaining -= traded;

                Fill fill;
                fill.makerOrderId = maker.id;
                fill.makerUserId = maker.userId;
                fill.price = level->first;   // trades at the resting price
                fill.quantity = traded;
                fill.makerRemaining = maker.remaining;
                result.fills.push_back(fill);

                if (maker.remaining == 0) {
                    index_.erase(maker.id);
                    queue.pop_front();
                }
            }

            if (queue.empty()) {
                levels.erase(level);
            }
        }
    };

    if (side == Side::Buy) {
        run(asks_);
    }
    else {
        run(bids_);
    }

    return result;
}

Quantity OrderBook::matchableQuantity(
    Side side,
    std::optional<UserId> userId,
    Quantity quantity,
    std::optional<Paise> limitPrice
) const {
    Quantity matched = 0;

    auto scan = [&](const auto& levels) {
        for (const auto& [price, queue] : levels) {
            if (!crosses(side, price, limitPrice)) {
                return;
            }
            for (const auto& maker : queue) {
                if (sameUser(maker.userId, userId) || matched >= quantity) {
                    return;
                }
                matched += std::min(quantity - matched, maker.remaining);
            }
        }
    };

    if (side == Side::Buy) {
        scan(asks_);
    }
    else {
        scan(bids_);
    }

    return matched;
}

bool OrderBook::add(const BookOrder& order) {
    if (order.id == 0 || order.remaining <= 0 || order.price <= 0 ||
        index_.count(order.id) != 0) {
        return false;
    }

    if (order.side == Side::Buy) {
        bids_[order.price].push_back(order);
    }
    else {
        asks_[order.price].push_back(order);
    }

    index_.emplace(order.id, std::make_pair(order.side, order.price));
    return true;
}

bool OrderBook::reduce(OrderId orderId, Quantity newRemaining) {
    const auto found = index_.find(orderId);
    if (found == index_.end() || newRemaining <= 0) {
        return false;
    }

    const auto [side, price] = found->second;

    auto update = [&](auto& levels) {
        const auto level = levels.find(price);
        if (level == levels.end()) {
            return false;
        }
        for (auto& order : level->second) {
            if (order.id == orderId) {
                if (newRemaining > order.remaining) {
                    return false;
                }
                order.remaining = newRemaining;
                return true;
            }
        }
        return false;
    };

    return side == Side::Buy ? update(bids_) : update(asks_);
}

std::optional<BookOrder> OrderBook::cancel(OrderId orderId) {
    const auto found = index_.find(orderId);
    if (found == index_.end()) {
        return std::nullopt;
    }

    const auto [side, price] = found->second;
    index_.erase(found);

    auto remove = [&](auto& levels) -> std::optional<BookOrder> {
        const auto level = levels.find(price);
        if (level == levels.end()) {
            return std::nullopt;
        }
        auto& queue = level->second;
        const auto order = std::find_if(queue.begin(), queue.end(),
            [&](const BookOrder& item) { return item.id == orderId; });
        if (order == queue.end()) {
            return std::nullopt;
        }
        BookOrder removed = *order;
        queue.erase(order);
        if (queue.empty()) {
            levels.erase(level);
        }
        return removed;
    };

    return side == Side::Buy ? remove(bids_) : remove(asks_);
}

bool OrderBook::contains(OrderId orderId) const {
    return index_.count(orderId) != 0;
}

std::optional<BookOrder> OrderBook::find(OrderId orderId) const {
    const auto found = index_.find(orderId);
    if (found == index_.end()) {
        return std::nullopt;
    }

    const auto [side, price] = found->second;

    auto search = [&](const auto& levels) -> std::optional<BookOrder> {
        const auto level = levels.find(price);
        if (level == levels.end()) {
            return std::nullopt;
        }
        for (const auto& order : level->second) {
            if (order.id == orderId) {
                return order;
            }
        }
        return std::nullopt;
    };

    return side == Side::Buy ? search(bids_) : search(asks_);
}

std::optional<Paise> OrderBook::bestBid() const {
    if (bids_.empty()) {
        return std::nullopt;
    }
    return bids_.begin()->first;
}

std::optional<Paise> OrderBook::bestAsk() const {
    if (asks_.empty()) {
        return std::nullopt;
    }
    return asks_.begin()->first;
}

Depth OrderBook::depth(std::size_t levels) const {
    Depth result;
    collectDepth(bids_, levels, result.bids);
    collectDepth(asks_, levels, result.asks);
    return result;
}

std::size_t OrderBook::levelCount(Side side) const {
    return side == Side::Buy ? bids_.size() : asks_.size();
}

std::vector<BookOrder> OrderBook::ordersOf(std::optional<UserId> userId) const {
    std::vector<BookOrder> orders;
    collectOrders(bids_, userId, orders);
    collectOrders(asks_, userId, orders);
    return orders;
}

void OrderBook::clear() {
    bids_.clear();
    asks_.clear();
    index_.clear();
}

} // namespace finshield::exchange
