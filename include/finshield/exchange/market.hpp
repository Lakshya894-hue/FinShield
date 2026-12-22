#pragma once

// Milestone 34: exchange rules modelled on Indian cash equity (NSE):
// tick size, daily price bands, trading hours in IST, T+1 settlement,
// statutory charges, and one-minute candles for charts.

#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <vector>

#include "finshield/core/types.hpp"
#include "finshield/exchange/order_book.hpp"

namespace finshield::exchange {

// ---------------- Prices ----------------

// NSE equities trade in steps of 5 paise.
constexpr Paise tickSizePaise = 5;

// Price band: the day's allowed price range around the previous close.
struct PriceBand {
    Paise lower = 0;
    Paise upper = 0;
};

// band = previous close +/- percent, rounded inwards to the tick.
PriceBand priceBand(Paise previousClose, int percent);

bool onTick(Paise price) noexcept;

// ---------------- Charges (equity delivery) ----------------

// Rates per crore of turnover (1 crore = 10,000,000):
//   STT 0.1% on buy and sell        = 10,000 per crore of value units
//   NSE transaction charge 0.00307%  = 307
//   SEBI fee Rs 10 per crore         = 10
//   Stamp duty 0.015% on buy only    = 1,500
//   GST 18% on brokerage + transaction charge + SEBI fee
// Brokerage on delivery is Rs 0, as at most discount brokers.
struct ChargeBreakdown {
    Paise brokerage = 0;
    Paise stt = 0;
    Paise exchange = 0;
    Paise sebi = 0;
    Paise stamp = 0;
    Paise gst = 0;
    Paise total = 0;
};

ChargeBreakdown computeCharges(Side side, Paise tradeValue);

// Cash blocked for a buy order of `quantity` at `price`: the value plus
// an upper bound on the charges plus a Rs 5 cushion for rounding.
Paise buyReservation(Quantity quantity, Paise price);

// ---------------- Trading hours ----------------

enum class SessionMode {
    // Always open (default, for development and demos).
    Always,
    // NSE hours: 09:15-15:30 IST, Monday-Friday.
    Nse
};

struct SessionState {
    bool open = true;
    std::string label;   // "Open", "Closed", "Pre-open"
    std::string message;
};

SessionState sessionState(Timestamp now, SessionMode mode);

// IST calendar date as YYYY-MM-DD.
std::string istDate(Timestamp at);

// T+1 settlement: the next weekday after the trade date (IST), as
// YYYY-MM-DD. Exchange holidays are not modelled.
std::string settlementDate(Timestamp tradeTime);

// ---------------- Market data ----------------

struct Candle {
    Timestamp start{};
    Paise open = 0;
    Paise high = 0;
    Paise low = 0;
    Paise close = 0;
    Quantity volume = 0;
    // Sum of price * quantity, for VWAP.
    long double turnover = 0;
};

// Live statistics for one instrument: last traded price, today's
// open/high/low/volume, and one-minute candles for the chart.
class MarketStats {
public:
    explicit MarketStats(Paise previousClose = 0);

    void recordTrade(Paise price, Quantity quantity, Timestamp at);

    std::optional<Paise> lastPrice() const noexcept { return lastPrice_; }
    std::optional<Timestamp> lastTradeAt() const noexcept { return lastTradeAt_; }
    Paise previousClose() const noexcept { return previousClose_; }
    void setPreviousClose(Paise close) noexcept { previousClose_ = close; }

    // Today's (IST) figures; empty before the first trade of the day.
    std::optional<Paise> dayOpen() const;
    std::optional<Paise> dayHigh() const;
    std::optional<Paise> dayLow() const;
    Quantity dayVolume() const;
    Paise dayTurnover() const;
    std::string day() const { return day_; }

    // Volume-weighted average price of trades in the last `minutes`
    // minutes (NSE's closing price uses the last 30 minutes).
    std::optional<Paise> vwapLastMinutes(Timestamp now, int minutes) const;

    // Most recent candles, oldest first.
    std::vector<Candle> candles(std::size_t count) const;

    // Start a new trading day: today's figures reset.
    void startDay(const std::string& istDay);

private:
    Paise previousClose_ = 0;
    std::optional<Paise> lastPrice_;
    std::optional<Timestamp> lastTradeAt_;
    std::string day_;
    std::optional<Paise> open_;
    std::optional<Paise> high_;
    std::optional<Paise> low_;
    Quantity volume_ = 0;
    long double turnover_ = 0;
    std::deque<Candle> candles_;
};

} // namespace finshield::exchange
