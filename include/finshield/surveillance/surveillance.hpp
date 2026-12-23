#pragma once

// Milestone 35: market surveillance.
//
// Pure detectors over recent orders and trades, the way an exchange or
// broker surveillance desk looks for manipulation:
//
//   Wash trade        - linked accounts (same device cluster) trading with
//                       each other, so no real change of ownership
//   Circular trading  - three or more users passing the same stock round
//                       in a loop (Tarjan SCC on the seller -> buyer graph)
//   Spoofing/layering - large orders placed and cancelled within seconds
//                       without trading, often while trading the other side
//   High order-to-trade ratio - many orders, almost none traded
//   Pump and dump     - one user's concentrated buying pushes the price up,
//                       then the same user sells into the rise
//   Client concentration - one user is most of a stock's traded volume
//   Unusual volume    - a stock trades far more than its recent average
//   (Insider trading attempts are raised by the exchange itself, when a
//    designated person orders during a closed trading window.)
//
// The market maker and simulated traders (no user) are ignored.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "finshield/core/types.hpp"

namespace finshield::surveillance {

using UserId = std::uint64_t;

struct OrderEvent {
    std::uint64_t orderId = 0;
    std::optional<UserId> userId;
    std::string symbol;
    std::string side;          // "buy" / "sell"
    std::int64_t quantity = 0;
    std::int64_t filledQuantity = 0;
    std::optional<Paise> limitPrice;
    std::string status;        // exchange order status
    std::string statusReason;
    Timestamp createdAt{};
    Timestamp updatedAt{};
};

struct TradeEvent {
    std::uint64_t tradeId = 0;
    std::string symbol;
    Paise price = 0;
    std::int64_t quantity = 0;
    std::optional<UserId> buyerUserId;
    std::optional<UserId> sellerUserId;
    Timestamp executedAt{};
};

enum class AlertType {
    WashTrade,
    CircularTrading,
    Spoofing,
    HighOrderToTrade,
    PumpAndDump,
    ClientConcentration,
    UnusualVolume,
    InsiderTrading
};

struct Finding {
    AlertType type{};
    std::string symbol;              // empty for account-wide findings
    std::optional<UserId> userId;    // main account
    std::vector<UserId> relatedUsers;
    int score = 0;                   // 0-100
    std::string details;
    // Same finding on a later scan has the same key, so it is stored once.
    std::string dedupeKey;
};

struct SurveillanceConfig {
    // Spoofing: an order this large (value), cancelled unfilled within
    // spoofMaxLifetime, counts as a possible spoof.
    Paise spoofMinimumValue = 5'000'000;                 // Rs 50,000
    std::chrono::seconds spoofMaxLifetime{30};
    std::size_t spoofMinimumOrders = 2;

    // Order-to-trade ratio.
    std::size_t otrMinimumOrders = 20;
    double otrThreshold = 10.0;

    // Pump and dump.
    double pumpMinimumRise = 0.04;                       // 4%
    std::chrono::minutes pumpWindow{30};
    double pumpBuyerShare = 0.4;                         // of buy volume in the rise
    double dumpSellShare = 0.5;                          // of that user's buying

    // Client concentration: one user's buying (or selling) is at least
    // this share of a stock's volume, and at least this value.
    double concentrationShare = 0.5;
    Paise concentrationMinimumValue = 50'000'000;        // Rs 5 lakh

    // Unusual volume: today's volume at least this many times the
    // average daily volume of the previous days, with enough history.
    double volumeMultiple = 5.0;
    std::int64_t volumeMinimumQuantity = 1'000;
    std::size_t volumeMinimumHistoryDays = 3;
};

// Traded quantity of one stock: today, and on each earlier day.
struct VolumeHistory {
    std::string symbol;
    std::int64_t today = 0;
    std::vector<std::int64_t> previousDays;
};

// Returns true if two users are linked (e.g. share a device cluster).
using LinkedUsers = std::function<bool(UserId, UserId)>;

std::vector<Finding> detectWashTrades(
    const std::vector<TradeEvent>& trades, const LinkedUsers& linked, const std::string& day);

std::vector<Finding> detectCircularTrading(
    const std::vector<TradeEvent>& trades, const std::string& day);

std::vector<Finding> detectSpoofing(
    const std::vector<OrderEvent>& orders, const std::vector<TradeEvent>& trades,
    const SurveillanceConfig& config, const std::string& day);

std::vector<Finding> detectHighOrderToTrade(
    const std::vector<OrderEvent>& orders, const SurveillanceConfig& config, const std::string& day);

std::vector<Finding> detectPumpAndDump(
    const std::vector<TradeEvent>& trades, const SurveillanceConfig& config, const std::string& day);

std::vector<Finding> detectClientConcentration(
    const std::vector<TradeEvent>& trades, const SurveillanceConfig& config, const std::string& day);

std::vector<Finding> detectUnusualVolume(
    const std::vector<VolumeHistory>& volumes, const SurveillanceConfig& config, const std::string& day);

// Run every detector over orders and trades (unusual volume, which needs
// daily history, is run separately). `day` (YYYY-MM-DD) goes into the dedupe keys, so a
// pattern is reported once per day.
std::vector<Finding> scan(
    const std::vector<OrderEvent>& orders,
    const std::vector<TradeEvent>& trades,
    const LinkedUsers& linked,
    const SurveillanceConfig& config,
    const std::string& day);

const char* toCode(AlertType type) noexcept;
const char* toName(AlertType type) noexcept;

} // namespace finshield::surveillance
