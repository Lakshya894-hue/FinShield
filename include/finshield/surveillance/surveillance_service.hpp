#pragma once

// Milestone 35: the market surveillance service.
//
// Reads recent customer orders and trades from the database, runs the
// detectors in surveillance.hpp, stores each new finding once as an alert
// (the dedupe key makes a repeated scan harmless), and applies the
// Additional Surveillance Measure (ASM) framework automatically:
//
//   none -> asm1  when a stock has 3 or more open alerts in 24 hours,
//                 or its price moved 8% or more today
//   asm1 -> asm2  when it reaches 6 or more open alerts
//
// Stocks only move up the stages automatically; an administrator takes a
// stock off ASM after review.
//
// It also runs the market-wide circuit breaker: when the FINSHIELD index
// moves 10%, 15% or 20% from its previous close, trading halts for
// 45 minutes, 1 hour 45 minutes, or the rest of the day.

#include <chrono>
#include <cstddef>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "finshield/core/types.hpp"
#include "finshield/database/database.hpp"
#include "finshield/exchange/exchange_service.hpp"
#include "finshield/surveillance/surveillance.hpp"

namespace finshield::surveillance {

struct AsmConfig {
    bool automatic = true;
    std::size_t stage1Alerts = 3;
    std::size_t stage2Alerts = 6;
    double stage1DayMove = 0.08;     // 8%
    // Market-wide circuit breaker on the FINSHIELD index.
    bool circuitBreaker = true;
};

struct StageChange {
    std::string symbol;
    std::string stage;
    std::string reason;
};

struct ScanResult {
    std::size_t ordersScanned = 0;
    std::size_t tradesScanned = 0;
    std::size_t findings = 0;
    std::vector<std::uint64_t> newAlertIds;
    std::vector<StageChange> stageChanges;
    // 10, 15 or 20 if this scan triggered the circuit breaker.
    int circuitBreakerLevel = 0;
};

// True if two UPI payment accounts are linked (e.g. share a device).
using LinkedAccounts = std::function<bool(AccountId, AccountId)>;

class SurveillanceService {
public:
    SurveillanceService(
        database::Database& database,
        std::mutex& databaseMutex,
        exchange::ExchangeService& exchange,
        LinkedAccounts linkedAccounts,
        SurveillanceConfig config = {},
        AsmConfig asmConfig = {},
        std::function<Timestamp()> clock = {}
    );

    SurveillanceService(const SurveillanceService&) = delete;
    SurveillanceService& operator=(const SurveillanceService&) = delete;

    // Scan the orders and trades of the last `window`.
    ScanResult scan(std::chrono::hours window = std::chrono::hours(24));

private:
    Timestamp now() const;
    void applyAsm(ScanResult& result);
    void applyCircuitBreaker(ScanResult& result);
    std::vector<Finding> unusualVolume(const std::string& day);

    database::Database& database_;
    std::mutex& databaseMutex_;
    exchange::ExchangeService& exchange_;
    LinkedAccounts linkedAccounts_;
    SurveillanceConfig config_;
    AsmConfig asmConfig_;
    std::function<Timestamp()> clock_;
    // One scan at a time.
    std::mutex scanMutex_;
};

} // namespace finshield::surveillance
