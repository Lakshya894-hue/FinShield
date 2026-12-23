// Milestone 35: market surveillance detectors.

#include "finshield/surveillance/surveillance.hpp"

#include <chrono>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace finshield;
using namespace finshield::surveillance;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

const Timestamp start = Timestamp{std::chrono::milliseconds{1'766'000'000'000LL}};

Timestamp at(int seconds) {
    return start + std::chrono::seconds(seconds);
}

TradeEvent trade(const std::string& symbol, Paise price, std::int64_t quantity,
                 std::optional<UserId> buyer, std::optional<UserId> seller, int second) {
    static std::uint64_t nextId = 1;
    TradeEvent event;
    event.tradeId = nextId++;
    event.symbol = symbol;
    event.price = price;
    event.quantity = quantity;
    event.buyerUserId = buyer;
    event.sellerUserId = seller;
    event.executedAt = at(second);
    return event;
}

OrderEvent order(UserId user, const std::string& symbol, const std::string& side,
                 std::int64_t quantity, Paise price, const std::string& status,
                 std::int64_t filled, int createdSecond, int updatedSecond) {
    static std::uint64_t nextId = 1;
    OrderEvent event;
    event.orderId = nextId++;
    event.userId = user;
    event.symbol = symbol;
    event.side = side;
    event.quantity = quantity;
    event.filledQuantity = filled;
    event.limitPrice = price;
    event.status = status;
    event.statusReason = status == "cancelled" ? "Cancelled by you" : "";
    event.createdAt = at(createdSecond);
    event.updatedAt = at(updatedSecond);
    return event;
}

const LinkedUsers noLinks = [](UserId, UserId) { return false; };

void testWashTrade() {
    // Users 1 and 2 share a device; 3 is unrelated.
    const LinkedUsers linked = [](UserId a, UserId b) {
        return (a == 1 && b == 2) || (a == 2 && b == 1);
    };

    const std::vector<TradeEvent> trades = {
        trade("SBIN", 80000, 5, 1, 2, 0),
        trade("SBIN", 80005, 5, 2, 1, 10),
        trade("SBIN", 80000, 5, 3, 1, 20),
        trade("SBIN", 80000, 5, 1, std::nullopt, 30)   // market maker
    };

    const auto findings = detectWashTrades(trades, linked, "2026-12-22");
    check(findings.size() == 1, "one linked pair expected");
    check(findings[0].type == AlertType::WashTrade, "type");
    check(findings[0].userId == 1u && findings[0].relatedUsers == std::vector<UserId>{2}, "pair users");
    check(findings[0].details.find("2 time(s)") != std::string::npos, "both trades counted");
    check(findings[0].score == 70, "score grows with repeats");
    check(findings[0].dedupeKey == "wash:SBIN:1:2:2026-12-22", "dedupe key");

    check(detectWashTrades(trades, noLinks, "d").empty(), "no links, no finding");
}

void testCircularTrading() {
    // 1 -> 2 -> 3 -> 1 on SBIN is a loop; 4 -> 5 is just a trade.
    const std::vector<TradeEvent> trades = {
        trade("SBIN", 80000, 1, 2, 1, 0),
        trade("SBIN", 80000, 1, 3, 2, 5),
        trade("SBIN", 80000, 1, 1, 3, 10),
        trade("SBIN", 80000, 1, 5, 4, 15),
        // Two-user back-and-forth is wash territory, not a 3+ circle.
        trade("ITC", 40000, 1, 6, 7, 0),
        trade("ITC", 40000, 1, 7, 6, 5)
    };

    const auto findings = detectCircularTrading(trades, "2026-12-22");
    check(findings.size() == 1, "one circle expected");
    check(findings[0].symbol == "SBIN", "symbol");
    check(findings[0].userId == 1u, "lowest user first");
    check(findings[0].relatedUsers == std::vector<UserId>({2, 3}), "other members");
    check(findings[0].details.find("3 shares") != std::string::npos, "quantity inside circle");
    check(findings[0].dedupeKey == "circular:SBIN:1, 2, 3:2026-12-22", "dedupe key");
}

void testSpoofing() {
    SurveillanceConfig config;

    // User 9 places two big buys (Rs 80,000 each) and cancels them in seconds.
    std::vector<OrderEvent> orders = {
        order(9, "SBIN", "buy", 100, 80000, "cancelled", 0, 0, 5),
        order(9, "SBIN", "buy", 100, 79995, "cancelled", 0, 10, 14),
        // Small cancelled order: ignored.
        order(8, "SBIN", "buy", 1, 80000, "cancelled", 0, 0, 2),
        // Big but long-lived: ignored.
        order(8, "SBIN", "buy", 100, 80000, "cancelled", 0, 0, 600)
    };

    auto findings = detectSpoofing(orders, {}, config, "d");
    check(findings.size() == 1, "one spoofer expected");
    check(findings[0].userId == 9u, "spoofer is user 9");
    check(findings[0].score == 70, "two orders, no opposite trade");

    // One big cancelled buy plus a sell while it was up is also spoofing.
    orders = {order(7, "ITC", "buy", 200, 40000, "cancelled", 0, 0, 8)};
    const std::vector<TradeEvent> trades = {trade("ITC", 40010, 10, std::nullopt, 7, 4)};
    findings = detectSpoofing(orders, trades, config, "d");
    check(findings.size() == 1 && findings[0].userId == 7u, "opposite-side trade flagged");
    check(findings[0].details.find("other side") != std::string::npos, "detail mentions it");

    // Same single order without the opposite trade is not enough.
    check(detectSpoofing(orders, {}, config, "d").empty(), "one cancel alone is fine");

    // Cancelled by the system (e.g. end of day) is not the user's doing.
    orders = {order(6, "SBIN", "buy", 100, 80000, "cancelled", 0, 0, 5),
              order(6, "SBIN", "buy", 100, 80000, "cancelled", 0, 6, 9)};
    for (auto& item : orders) {
        item.statusReason = "Day order expired";
    }
    check(detectSpoofing(orders, {}, config, "d").empty(), "system cancels ignored");
}

void testOrderToTrade() {
    SurveillanceConfig config;
    std::vector<OrderEvent> orders;
    for (int index = 0; index < 22; ++index) {
        orders.push_back(order(5, "SBIN", "buy", 1, 80000, "cancelled", index < 2 ? 1 : 0, index, index + 1));
    }
    for (int index = 0; index < 25; ++index) {
        orders.push_back(order(4, "SBIN", "buy", 1, 80000, "filled", 1, index, index));
    }

    const auto findings = detectHighOrderToTrade(orders, config, "d");
    check(findings.size() == 1, "only user 5 flagged");
    check(findings[0].userId == 5u, "user 5");
    check(findings[0].details.find("ratio 11.0:1") != std::string::npos, "ratio text");
    check(findings[0].symbol.empty(), "account-wide finding");
}

void testPumpAndDump() {
    SurveillanceConfig config;

    // User 3 buys most of the volume while the price climbs 1000 -> 1060,
    // then sells it all at the top.
    std::vector<TradeEvent> trades = {
        trade("TINY", 100000, 10, 3, std::nullopt, 0),
        trade("TINY", 101500, 10, 3, std::nullopt, 60),
        trade("TINY", 103000, 5, 4, std::nullopt, 120),
        trade("TINY", 104500, 10, 3, std::nullopt, 180),
        trade("TINY", 106000, 10, 3, std::nullopt, 240),
        trade("TINY", 105800, 25, std::nullopt, 3, 300)
    };

    auto findings = detectPumpAndDump(trades, config, "d");
    check(findings.size() == 1, "pump and dump expected");
    check(findings[0].userId == 3u, "pumper is user 3");
    check(findings[0].details.find("rose 6.0%") != std::string::npos, "rise text");

    // Without the dump it is just buying.
    trades.pop_back();
    check(detectPumpAndDump(trades, config, "d").empty(), "no sell, no finding");

    // Small moves are normal.
    const std::vector<TradeEvent> calm = {
        trade("CALM", 100000, 10, 3, std::nullopt, 0),
        trade("CALM", 101000, 10, 3, std::nullopt, 60),
        trade("CALM", 100900, 20, std::nullopt, 3, 120)
    };
    check(detectPumpAndDump(calm, config, "d").empty(), "1% move ignored");
}

void testClientConcentration() {
    SurveillanceConfig config;

    // User 2 buys 800 of 1,000 SBIN shares traded (Rs 6.4 lakh).
    const std::vector<TradeEvent> trades = {
        trade("SBIN", 80000, 800, 2, std::nullopt, 0),
        trade("SBIN", 80000, 200, 3, std::nullopt, 10),
        // Small stock: user 4 is all of it, but only Rs 4,000.
        trade("TINY", 4000, 100, 4, std::nullopt, 0)
    };

    const auto findings = detectClientConcentration(trades, config, "d");
    check(findings.size() == 1, "one concentrated client");
    check(findings[0].userId == 2u && findings[0].symbol == "SBIN", "user 2 in SBIN");
    check(findings[0].details.find("bought 80%") != std::string::npos, "share text");
    check(findings[0].score == 80, "score");
}

void testUnusualVolume() {
    SurveillanceConfig config;
    const std::vector<VolumeHistory> volumes = {
        {"HOT", 6000, {1000, 1200, 800}},     // 6x
        {"CALM", 2000, {1000, 1200, 800}},    // 2x
        {"NEW", 9000, {100}},                 // too little history
        {"SMALL", 500, {10, 10, 10}}          // too few shares
    };

    const auto findings = detectUnusualVolume(volumes, config, "2026-12-22");
    check(findings.size() == 1, "only HOT flagged");
    check(findings[0].symbol == "HOT" && !findings[0].userId.has_value(), "stock-level alert");
    check(findings[0].details.find("6.0 times its 3-day average of 1000") != std::string::npos, "details");
    check(findings[0].dedupeKey == "volume:HOT:2026-12-22", "dedupe key");
}

void testScanCombines() {
    const LinkedUsers linked = [](UserId a, UserId b) { return a + b == 3; };   // 1 and 2
    const std::vector<TradeEvent> trades = {
        trade("SBIN", 80000, 1, 2, 1, 0),
        trade("SBIN", 80000, 1, 3, 2, 5),
        trade("SBIN", 80000, 1, 1, 3, 10)
    };

    const auto findings = scan({}, trades, linked, SurveillanceConfig{}, "d");
    bool wash = false;
    bool circle = false;
    for (const auto& finding : findings) {
        wash = wash || finding.type == AlertType::WashTrade;
        circle = circle || finding.type == AlertType::CircularTrading;
        check(!finding.dedupeKey.empty(), "every finding has a key");
    }
    check(wash && circle, "scan runs every detector");
    check(std::string(toCode(AlertType::PumpAndDump)) == "pump_and_dump", "code text");
}

} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"Wash trades between linked accounts", testWashTrade},
        {"Circular trading (SCC)", testCircularTrading},
        {"Spoofing and layering", testSpoofing},
        {"Order-to-trade ratio", testOrderToTrade},
        {"Pump and dump", testPumpAndDump},
        {"Client concentration", testClientConcentration},
        {"Unusual volume", testUnusualVolume},
        {"Full scan", testScanCombines}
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
