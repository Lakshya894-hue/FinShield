#include "finshield/surveillance/surveillance_service.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <utility>

#include "finshield/exchange/market.hpp"

namespace finshield::surveillance {

SurveillanceService::SurveillanceService(
    database::Database& database,
    std::mutex& databaseMutex,
    exchange::ExchangeService& exchange,
    LinkedAccounts linkedAccounts,
    SurveillanceConfig config,
    AsmConfig asmConfig,
    std::function<Timestamp()> clock
)
    : database_(database),
      databaseMutex_(databaseMutex),
      exchange_(exchange),
      linkedAccounts_(std::move(linkedAccounts)),
      config_(config),
      asmConfig_(asmConfig),
      clock_(std::move(clock)) {}

Timestamp SurveillanceService::now() const {
    if (clock_) {
        return clock_();
    }
    return std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now());
}

ScanResult SurveillanceService::scan(std::chrono::hours window) {
    std::lock_guard<std::mutex> scanLock(scanMutex_);

    const Timestamp since = now() - window;

    std::vector<database::ExchangeOrder> storedOrders;
    std::vector<database::ExchangeTrade> storedTrades;
    std::map<std::uint64_t, AccountId> paymentAccounts;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        storedOrders = database_.loadUserOrdersSince(since);
        storedTrades = database_.loadTradesSince(since);
        paymentAccounts = database_.loadUserPaymentAccounts();
    }

    std::vector<OrderEvent> orders;
    orders.reserve(storedOrders.size());
    for (const auto& stored : storedOrders) {
        OrderEvent event;
        event.orderId = stored.orderId;
        event.userId = stored.userId;
        event.symbol = stored.symbol;
        event.side = stored.side;
        event.quantity = stored.quantity;
        event.filledQuantity = stored.filledQuantity;
        event.limitPrice = stored.limitPrice;
        event.status = stored.status;
        event.statusReason = stored.statusReason;
        event.createdAt = stored.createdAt;
        event.updatedAt = stored.updatedAt;
        orders.push_back(std::move(event));
    }

    std::vector<TradeEvent> trades;
    trades.reserve(storedTrades.size());
    for (const auto& stored : storedTrades) {
        TradeEvent event;
        event.tradeId = stored.tradeId;
        event.symbol = stored.symbol;
        event.price = stored.price;
        event.quantity = stored.quantity;
        event.buyerUserId = stored.buyerUserId;
        event.sellerUserId = stored.sellerUserId;
        event.executedAt = stored.executedAt;
        trades.push_back(std::move(event));
    }

    // Users are linked when their UPI accounts are (shared device).
    // Answers are cached for the scan: the same pair trades many times.
    std::map<std::pair<UserId, UserId>, bool> cache;
    const LinkedUsers linked = [&](UserId first, UserId second) {
        const std::pair<UserId, UserId> key = std::minmax(first, second);
        if (const auto cached = cache.find(key); cached != cache.end()) {
            return cached->second;
        }
        const auto a = paymentAccounts.find(first);
        const auto b = paymentAccounts.find(second);
        const bool answer = a != paymentAccounts.end() && b != paymentAccounts.end() &&
                            linkedAccounts_ && linkedAccounts_(a->second, b->second);
        cache.emplace(key, answer);
        return answer;
    };

    const std::string day = exchange::istDate(now());
    auto findings = surveillance::scan(orders, trades, linked, config_, day);
    for (auto& finding : unusualVolume(day)) {
        findings.push_back(std::move(finding));
    }

    ScanResult result;
    result.ordersScanned = orders.size();
    result.tradesScanned = trades.size();
    result.findings = findings.size();

    for (const auto& finding : findings) {
        database::NewSurveillanceAlert alert;
        alert.dedupeKey = finding.dedupeKey.substr(0, 160);
        alert.type = toCode(finding.type);
        alert.symbol = finding.symbol;
        alert.userId = finding.userId;
        for (const auto user : finding.relatedUsers) {
            alert.relatedUsers += (alert.relatedUsers.empty() ? "" : ",") + std::to_string(user);
        }
        alert.score = finding.score;
        alert.details = finding.details;

        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        if (const auto id = database_.insertSurveillanceAlert(alert)) {
            result.newAlertIds.push_back(*id);
        }
    }

    if (asmConfig_.automatic) {
        applyAsm(result);
    }
    if (asmConfig_.circuitBreaker) {
        applyCircuitBreaker(result);
    }

    return result;
}

std::vector<Finding> SurveillanceService::unusualVolume(const std::string& day) {
    std::vector<database::DailyVolume> daily;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        daily = database_.loadDailyVolumes(now() - std::chrono::hours(24 * 8));
    }

    std::map<std::string, VolumeHistory> bySymbol;
    for (const auto& volume : daily) {
        auto& history = bySymbol[volume.symbol];
        history.symbol = volume.symbol;
        if (volume.day == day) {
            history.today = volume.quantity;
        }
        else if (volume.day < day) {
            history.previousDays.push_back(volume.quantity);
        }
    }

    std::vector<VolumeHistory> volumes;
    for (auto& [symbol, history] : bySymbol) {
        volumes.push_back(std::move(history));
    }
    return detectUnusualVolume(volumes, config_, day);
}

void SurveillanceService::applyCircuitBreaker(ScanResult& result) {
    std::optional<exchange::IndexValue> market;
    for (const auto& index : exchange_.indices()) {
        if (index.sector.empty()) {
            market = index;
        }
    }
    if (!market.has_value() || market->previousClose <= 0) {
        return;
    }

    const double move = std::fabs(market->value - market->previousClose) / market->previousClose;
    const int level = move >= 0.20 ? 20 : move >= 0.15 ? 15 : move >= 0.10 ? 10 : 0;
    if (level == 0) {
        return;
    }

    // Each level triggers once a day.
    const Timestamp current = now();
    constexpr std::int64_t istOffsetMs = 330LL * 60 * 1000;
    constexpr std::int64_t dayMs = 24LL * 60 * 60 * 1000;
    const std::int64_t istMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        current.time_since_epoch()).count() + istOffsetMs;
    const Timestamp dayStart{std::chrono::milliseconds{(istMs / dayMs) * dayMs - istOffsetMs}};
    const Timestamp dayEnd = dayStart + std::chrono::hours(24);

    int highest = 0;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        highest = database_.highestCircuitLevelSince(dayStart);
    }
    if (level <= highest) {
        return;
    }

    const Timestamp until = level == 20 ? dayEnd
                          : level == 15 ? current + std::chrono::minutes(105)
                                        : current + std::chrono::minutes(45);

    char text[96];
    std::snprintf(text, sizeof(text), "Market-wide circuit breaker: FINSHIELD index moved %.1f%%",
                  (market->value - market->previousClose) / market->previousClose * 100.0);
    exchange_.haltMarket(std::min(until, dayEnd), text, level, std::nullopt);
    result.circuitBreakerLevel = level;
}

void SurveillanceService::applyAsm(ScanResult& result) {
    std::map<std::string, std::size_t> counts;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        counts = database_.countActiveSurveillanceAlertsBySymbol(now() - std::chrono::hours(24));
    }

    for (const auto& quote : exchange_.quotes()) {
        const std::string& stage = quote.surveillanceStage;
        const auto found = counts.find(quote.symbol);
        const std::size_t alerts = found == counts.end() ? 0 : found->second;

        std::string next;
        std::string reason;

        if (stage == "asm1" && alerts >= asmConfig_.stage2Alerts) {
            next = "asm2";
            reason = std::to_string(alerts) + " open surveillance alerts in 24 hours";
        }
        else if (stage == "none" && alerts >= asmConfig_.stage1Alerts) {
            next = "asm1";
            reason = std::to_string(alerts) + " open surveillance alerts in 24 hours";
        }
        else if (stage == "none" && quote.lastPrice.has_value() && quote.previousClose > 0) {
            const double move = std::fabs(static_cast<double>(*quote.lastPrice - quote.previousClose)) /
                                static_cast<double>(quote.previousClose);
            if (move >= asmConfig_.stage1DayMove) {
                char text[64];
                std::snprintf(text, sizeof(text), "Price moved %.1f%% today", move * 100.0);
                next = "asm1";
                reason = text;
            }
        }

        if (!next.empty() && exchange_.setSurveillanceStage(quote.symbol, next, reason, std::nullopt)) {
            result.stageChanges.push_back({quote.symbol, next, reason});
        }
    }
}

} // namespace finshield::surveillance
