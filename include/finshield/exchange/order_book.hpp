#pragma once

// Milestone 34: a limit order book with price-time priority.
//
//   bids_ : std::map price -> FIFO queue, highest price first
//   asks_ : std::map price -> FIFO queue, lowest price first
//   index_: hash map order ID -> (side, price) for O(log n) cancel
//
// std::map is a red-black tree, so the best price is always at begin()
// and a new price level is inserted in O(log L) for L levels. Within one
// price, orders are matched in arrival order (time priority).
//
// The book only matches and keeps resting orders. Funds, holdings and the
// database are handled by ExchangeService.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <unordered_map>
#include <vector>

#include "finshield/core/types.hpp"

namespace finshield::exchange {

using OrderId = std::uint64_t;
using UserId = std::uint64_t;
using Quantity = std::int64_t;

enum class Side {
    Buy,
    Sell
};

inline Side opposite(Side side) noexcept {
    return side == Side::Buy ? Side::Sell : Side::Buy;
}

// An order waiting in the book. userId is empty for the market maker.
struct BookOrder {
    OrderId id{};
    std::optional<UserId> userId;
    Side side = Side::Buy;
    Paise price = 0;
    Quantity remaining = 0;
};

// One execution against a resting (maker) order.
struct Fill {
    OrderId makerOrderId{};
    std::optional<UserId> makerUserId;
    Paise price = 0;
    Quantity quantity = 0;
    // Maker's quantity still resting after this fill (0 = fully filled).
    Quantity makerRemaining = 0;
};

struct MatchResult {
    std::vector<Fill> fills;
    // Incoming quantity not filled.
    Quantity remaining = 0;
    // Matching stopped because the best opposite order belonged to the
    // same user (self-trade prevention). The remainder must be cancelled.
    bool selfTradePrevented = false;
};

struct DepthLevel {
    Paise price = 0;
    Quantity quantity = 0;
    std::size_t orders = 0;
};

struct Depth {
    std::vector<DepthLevel> bids;
    std::vector<DepthLevel> asks;
};

class OrderBook {
public:
    // Match an incoming order against the opposite side.
    // limitPrice empty = market order (takes any price).
    // Fully filled makers are removed; partly filled ones keep their
    // place in the queue.
    MatchResult match(
        Side side,
        std::optional<UserId> userId,
        Quantity quantity,
        std::optional<Paise> limitPrice
    );

    // Would an incoming order match right now? Does not change the book.
    Quantity matchableQuantity(
        Side side,
        std::optional<UserId> userId,
        Quantity quantity,
        std::optional<Paise> limitPrice
    ) const;

    // Rest an order at the back of its price level.
    // Returns false if the ID is already in the book or the order is invalid.
    bool add(const BookOrder& order);

    // Lower a resting order's quantity in place, keeping its time priority
    // (as exchanges do when only the quantity is reduced).
    // Returns false if the order is not in the book or newRemaining is not
    // between 1 and its current remaining quantity.
    bool reduce(OrderId orderId, Quantity newRemaining);

    // Remove an order. Returns it, or empty if not in the book.
    std::optional<BookOrder> cancel(OrderId orderId);

    bool contains(OrderId orderId) const;
    std::optional<BookOrder> find(OrderId orderId) const;

    std::optional<Paise> bestBid() const;
    std::optional<Paise> bestAsk() const;

    // Top price levels on each side, best first.
    Depth depth(std::size_t levels) const;

    std::size_t levelCount(Side side) const;
    std::size_t orderCount() const noexcept { return index_.size(); }
    bool empty() const noexcept { return index_.empty(); }

    // All resting orders of one user (empty userId = market maker).
    std::vector<BookOrder> ordersOf(std::optional<UserId> userId) const;

    void clear();

private:
    using Level = std::deque<BookOrder>;

    std::map<Paise, Level, std::greater<Paise>> bids_;
    std::map<Paise, Level, std::less<Paise>> asks_;
    std::unordered_map<OrderId, std::pair<Side, Paise>> index_;
};

} // namespace finshield::exchange
