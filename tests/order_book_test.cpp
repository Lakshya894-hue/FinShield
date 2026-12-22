// Milestone 34: order book matching, exchange rules, charges and candles.

#include "finshield/exchange/market.hpp"
#include "finshield/exchange/order_book.hpp"

#include <chrono>
#include <functional>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace finshield;
using namespace finshield::exchange;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

BookOrder resting(OrderId id, std::optional<UserId> user, Side side, Paise price, Quantity quantity) {
    BookOrder order;
    order.id = id;
    order.userId = user;
    order.side = side;
    order.price = price;
    order.remaining = quantity;
    return order;
}

Timestamp at(int year, unsigned month, unsigned day, int hourUtc, int minuteUtc) {
    const auto date = std::chrono::sys_days{
        std::chrono::year{year} / std::chrono::month{month} / std::chrono::day{day}};
    return std::chrono::time_point_cast<std::chrono::milliseconds>(
        date + std::chrono::hours(hourUtc) + std::chrono::minutes(minuteUtc));
}

void testPriceTimePriority() {
    OrderBook book;
    book.add(resting(1, 10, Side::Sell, 10'100, 5));
    book.add(resting(2, 11, Side::Sell, 10'000, 5));   // best price
    book.add(resting(3, 12, Side::Sell, 10'000, 5));   // same price, later

    const auto result = book.match(Side::Buy, 99, 12, Paise{10'100});

    check(result.fills.size() == 3, "Three makers filled.");
    check(result.fills[0].makerOrderId == 2 && result.fills[0].price == 10'000,
          "Best price first.");
    check(result.fills[1].makerOrderId == 3, "Earlier order first at the same price.");
    check(result.fills[2].makerOrderId == 1 && result.fills[2].quantity == 2 &&
              result.fills[2].makerRemaining == 3,
          "Last maker partly filled.");
    check(result.remaining == 0, "Incoming fully filled.");
    check(book.find(1).has_value() && book.find(1)->remaining == 3,
          "Partly filled maker keeps its place.");
    check(!book.contains(2) && !book.contains(3), "Filled makers leave the book.");
}

void testLimitStopsAtPrice() {
    OrderBook book;
    book.add(resting(1, 10, Side::Sell, 10'000, 5));
    book.add(resting(2, 10, Side::Sell, 10'200, 5));

    const auto result = book.match(Side::Buy, 99, 10, Paise{10'100});
    check(result.fills.size() == 1 && result.remaining == 5,
          "Buy limit does not take asks above its price.");
    check(book.bestAsk() == Paise{10'200}, "Higher ask still there.");
}

void testMarketOrder() {
    OrderBook book;
    book.add(resting(1, std::nullopt, Side::Buy, 9'900, 3));
    book.add(resting(2, std::nullopt, Side::Buy, 9'800, 3));

    const auto result = book.match(Side::Sell, 7, 10, std::nullopt);
    check(result.fills.size() == 2, "Market order sweeps the book.");
    check(result.fills[0].price == 9'900 && result.fills[1].price == 9'800,
          "Highest bid first.");
    check(result.remaining == 4 && book.empty(), "Unfilled remainder reported.");
}

void testSelfTradePrevention() {
    OrderBook book;
    book.add(resting(1, 20, Side::Sell, 10'000, 5));
    book.add(resting(2, 30, Side::Sell, 10'000, 5));

    // User 30 buys: order 1 (user 20) fills, then order 2 is their own.
    const auto result = book.match(Side::Buy, 30, 10, Paise{10'000});
    check(result.fills.size() == 1 && result.fills[0].makerOrderId == 1,
          "Other user's order fills.");
    check(result.selfTradePrevented && result.remaining == 5,
          "Matching stops at the user's own order.");
    check(book.contains(2), "Own resting order is untouched.");

    // The market maker (no user) is never a self-trade.
    OrderBook makerBook;
    makerBook.add(resting(5, std::nullopt, Side::Sell, 10'000, 5));
    const auto makerResult = makerBook.match(Side::Buy, std::nullopt, 5, Paise{10'000});
    check(!makerResult.selfTradePrevented && makerResult.fills.size() == 1,
          "Market maker orders are not self-trades.");
}

void testCancelAndDepth() {
    OrderBook book;
    book.add(resting(1, 1, Side::Buy, 10'000, 5));
    book.add(resting(2, 2, Side::Buy, 10'000, 7));
    book.add(resting(3, 3, Side::Buy, 9'995, 4));
    book.add(resting(4, 4, Side::Sell, 10'010, 6));

    check(!book.add(resting(1, 1, Side::Buy, 9'000, 1)), "Duplicate ID rejected.");

    auto depth = book.depth(5);
    check(depth.bids.size() == 2 && depth.bids[0].price == 10'000 &&
              depth.bids[0].quantity == 12 && depth.bids[0].orders == 2,
          "Depth aggregates a price level.");
    check(depth.asks.size() == 1 && depth.asks[0].quantity == 6, "Ask depth.");

    const auto cancelled = book.cancel(1);
    check(cancelled.has_value() && cancelled->remaining == 5, "Cancel returns the order.");
    check(!book.cancel(1).has_value(), "Second cancel finds nothing.");

    depth = book.depth(5);
    check(depth.bids[0].quantity == 7 && depth.bids[0].orders == 1, "Level updated.");

    book.cancel(2);
    check(book.bestBid() == Paise{9'995}, "Empty level removed.");
    check(book.ordersOf(UserId{3}).size() == 1, "Orders of one user.");
}

void testReduceKeepsPriority() {
    OrderBook book;
    book.add(resting(1, 1, Side::Sell, 10'000, 10));
    book.add(resting(2, 2, Side::Sell, 10'000, 10));

    check(book.reduce(1, 4), "Reduce quantity.");
    check(!book.reduce(1, 5), "Reduce cannot raise quantity.");
    check(!book.reduce(99, 1), "Unknown order.");

    const auto result = book.match(Side::Buy, 9, 5, Paise{10'000});
    check(result.fills[0].makerOrderId == 1 && result.fills[0].quantity == 4,
          "Reduced order is still first in the queue.");
    check(result.fills[1].makerOrderId == 2 && result.fills[1].quantity == 1, "Then the next.");
}

void testMatchableQuantity() {
    OrderBook book;
    book.add(resting(1, 1, Side::Sell, 10'000, 5));
    book.add(resting(2, 2, Side::Sell, 10'050, 5));

    check(book.matchableQuantity(Side::Buy, 9, 20, Paise{10'000}) == 5, "Matchable at limit.");
    check(book.matchableQuantity(Side::Buy, 9, 20, std::nullopt) == 10, "Matchable at market.");
    check(book.matchableQuantity(Side::Buy, 1, 20, std::nullopt) == 0,
          "Own order blocks matching.");
    check(book.orderCount() == 2, "matchableQuantity changes nothing.");
}

void testRandomBookInvariants() {
    // Random orders: total quantity is conserved and the book never
    // stays crossed (best bid < best ask).
    std::mt19937 random(42);
    OrderBook book;
    Quantity submitted = 0;
    Quantity filled = 0;
    Quantity cancelled = 0;
    OrderId nextId = 1;

    for (int step = 0; step < 20'000; ++step) {
        const Side side = random() % 2 == 0 ? Side::Buy : Side::Sell;
        const Paise price = 9'000 + static_cast<Paise>(random() % 40) * tickSizePaise * 10;
        const Quantity quantity = 1 + static_cast<Quantity>(random() % 50);
        const UserId user = 1 + random() % 20;

        submitted += quantity;
        const auto result = book.match(side, user, quantity, price);
        for (const auto& fill : result.fills) {
            filled += 2 * fill.quantity;   // both sides
        }

        if (result.remaining > 0) {
            if (result.selfTradePrevented) {
                cancelled += result.remaining;
            }
            else {
                book.add(resting(nextId, user, side, price, result.remaining));
            }
        }
        ++nextId;

        if (step % 7 == 0 && nextId > 10) {
            const auto removed = book.cancel(1 + random() % (nextId - 1));
            if (removed) {
                cancelled += removed->remaining;
            }
        }

        if (book.bestBid() && book.bestAsk()) {
            check(*book.bestBid() < *book.bestAsk(), "Book is never left crossed.");
        }
    }

    Quantity resting = 0;
    const auto depth = book.depth(1'000);
    for (const auto& level : depth.bids) resting += level.quantity;
    for (const auto& level : depth.asks) resting += level.quantity;

    check(submitted == filled + cancelled + resting, "Quantity is conserved.");
}

void testPriceRules() {
    const auto band = priceBand(100'000, 10);   // Rs 1,000
    check(band.lower == 90'000 && band.upper == 110'000, "10% band.");

    const auto odd = priceBand(12'347, 10);
    check(odd.lower % tickSizePaise == 0 && odd.upper % tickSizePaise == 0, "Band on ticks.");
    check(odd.lower >= 12'347 - 1'234 && odd.upper <= 12'347 + 1'234, "Band rounded inwards.");

    check(onTick(10'005) && !onTick(10'003) && !onTick(0), "Tick check.");
}

void testCharges() {
    // A Rs 1,00,000 buy (10,000,000 paise).
    const auto buy = computeCharges(Side::Buy, 10'000'000);
    check(buy.brokerage == 0, "Zero brokerage on delivery.");
    check(buy.stt == 10'000, "STT 0.1% = Rs 100.");
    check(buy.exchange == 307, "Transaction charge Rs 3.07.");
    check(buy.sebi == 10, "SEBI fee Rs 0.10.");
    check(buy.stamp == 1'500, "Stamp duty Rs 15 on buy.");
    check(buy.gst == 57, "GST 18% of Rs 3.17 = Rs 0.57.");
    check(buy.total == 11'874, "Buy total Rs 118.74.");

    const auto sell = computeCharges(Side::Sell, 10'000'000);
    check(sell.stamp == 0 && sell.total == 10'374, "No stamp duty on sell.");

    // The cash blocked for a buy always covers value + charges.
    for (Paise price : {5, 105, 99'995, 123'455}) {
        for (Quantity quantity : {1, 3, 77, 1'000}) {
            const Paise value = quantity * price;
            check(buyReservation(quantity, price) >= value + computeCharges(Side::Buy, value).total,
                  "Reservation covers value and charges.");
        }
    }
}

void testSessionsAndSettlement() {
    // 2026-12-21 is a Monday. 04:00 UTC = 09:30 IST.
    check(sessionState(at(2026, 12, 21, 4, 0), SessionMode::Nse).open, "Open at 09:30 IST.");
    check(!sessionState(at(2026, 12, 21, 3, 35), SessionMode::Nse).open &&
              sessionState(at(2026, 12, 21, 3, 35), SessionMode::Nse).label == "Pre-open",
          "Pre-open at 09:05 IST.");
    check(!sessionState(at(2026, 12, 21, 10, 0), SessionMode::Nse).open, "Closed at 15:30 IST.");
    check(!sessionState(at(2026, 12, 19, 5, 0), SessionMode::Nse).open, "Closed on Saturday.");
    check(sessionState(at(2026, 12, 19, 5, 0), SessionMode::Always).open, "Always mode.");

    check(istDate(at(2026, 12, 21, 19, 0)) == "2026-12-22", "IST date after 18:30 UTC.");
    check(settlementDate(at(2026, 12, 21, 5, 0)) == "2026-12-22", "Monday settles Tuesday.");
    check(settlementDate(at(2026, 12, 25, 5, 0)) == "2026-12-28", "Friday settles Monday.");
}

void testCandlesAndStats() {
    MarketStats stats(100'000);
    const Timestamp start = at(2026, 12, 21, 4, 0);

    stats.recordTrade(100'000, 10, start);
    stats.recordTrade(100'500, 5, start + std::chrono::seconds(20));
    stats.recordTrade(99'500, 5, start + std::chrono::seconds(70));

    const auto candles = stats.candles(10);
    check(candles.size() == 2, "Two one-minute candles.");
    check(candles[0].open == 100'000 && candles[0].high == 100'500 &&
              candles[0].close == 100'500 && candles[0].volume == 15,
          "First candle OHLCV.");
    check(candles[1].low == 99'500, "Second candle.");

    check(stats.lastPrice() == Paise{99'500}, "Last traded price.");
    check(stats.dayHigh() == Paise{100'500} && stats.dayLow() == Paise{99'500} &&
              stats.dayVolume() == 20,
          "Day high, low and volume.");

    // VWAP = (1,000,000 + 502,500 + 497,500) / 20 = 100,000.
    check(stats.vwapLastMinutes(start + std::chrono::minutes(2), 30) == Paise{100'000},
          "VWAP of recent trades.");

    stats.recordTrade(101'000, 1, at(2026, 12, 22, 4, 0));
    check(stats.dayVolume() == 1 && stats.dayOpen() == Paise{101'000},
          "A new IST day resets the day figures.");
}

} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"Price-time priority", testPriceTimePriority},
        {"Limit price respected", testLimitStopsAtPrice},
        {"Market order", testMarketOrder},
        {"Self-trade prevention", testSelfTradePrevention},
        {"Cancel and market depth", testCancelAndDepth},
        {"Reduce keeps time priority", testReduceKeepsPriority},
        {"Matchable quantity", testMatchableQuantity},
        {"Random book invariants", testRandomBookInvariants},
        {"Tick size and price band", testPriceRules},
        {"Charges", testCharges},
        {"Market hours and T+1", testSessionsAndSettlement},
        {"Candles and day statistics", testCandlesAndStats}
    };

    int passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "[PASS] " << name << '\n';
            ++passed;
        }
        catch (const std::exception& error) {
            std::cout << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }

    std::cout << "\nResults: " << passed << '/' << tests.size() << " tests passed.\n";
    return passed == static_cast<int>(tests.size()) ? 0 : 1;
}
