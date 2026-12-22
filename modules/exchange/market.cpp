#include "finshield/exchange/market.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>

namespace finshield::exchange {

namespace {

constexpr std::int64_t perCrore = 10'000'000;

// value * rate / 1 crore, rounded half up. Values are non-negative and at
// most 10^14 paise (the service caps an order far below that), so
// value * rate stays under 10^18 and fits in 64 bits.
Paise portion(Paise value, std::int64_t ratePerCrore) {
    return (value * ratePerCrore + perCrore / 2) / perCrore;
}

Paise portionCeiling(Paise value, std::int64_t ratePerCrore) {
    return (value * ratePerCrore + perCrore - 1) / perCrore;
}

constexpr std::int64_t sttRate = 10'000;      // 0.1%
constexpr std::int64_t exchangeRate = 307;    // 0.00307%
constexpr std::int64_t sebiRate = 10;         // Rs 10 per crore
constexpr std::int64_t stampRate = 1'500;     // 0.015%, buy only
constexpr std::int64_t gstPercent = 18;

// Upper bound used when blocking cash for a buy: 0.13% covers
// 0.1% + 0.00307% + 0.0001% + 0.015% + GST on the small fees.
constexpr std::int64_t reservationRate = 13'000;
constexpr Paise reservationCushion = 500;     // Rs 5

constexpr auto istOffset = std::chrono::minutes(330);

struct CivilDay {
    int year;
    unsigned month;
    unsigned day;
    unsigned weekday;  // 0 = Sunday
    int minuteOfDay;
};

CivilDay toIst(Timestamp at) {
    const auto local = at + istOffset;
    const auto days = std::chrono::floor<std::chrono::days>(local);
    const std::chrono::year_month_day ymd{days};
    const std::chrono::weekday weekday{days};
    const auto minutes = std::chrono::duration_cast<std::chrono::minutes>(local - days).count();
    return {
        static_cast<int>(ymd.year()),
        static_cast<unsigned>(ymd.month()),
        static_cast<unsigned>(ymd.day()),
        weekday.c_encoding(),
        static_cast<int>(minutes)
    };
}

std::string formatDate(int year, unsigned month, unsigned day) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "%04d-%02u-%02u", year, month, day);
    return buffer;
}

} // namespace

PriceBand priceBand(Paise previousClose, int percent) {
    PriceBand band;
    const Paise width = previousClose * percent / 100;

    Paise lower = previousClose - width;
    Paise upper = previousClose + width;

    // Round inwards to the tick.
    lower = ((lower + tickSizePaise - 1) / tickSizePaise) * tickSizePaise;
    upper = (upper / tickSizePaise) * tickSizePaise;

    band.lower = std::max<Paise>(tickSizePaise, lower);
    band.upper = std::max(band.lower, upper);
    return band;
}

bool onTick(Paise price) noexcept {
    return price > 0 && price % tickSizePaise == 0;
}

ChargeBreakdown computeCharges(Side side, Paise tradeValue) {
    ChargeBreakdown charges;
    if (tradeValue <= 0) {
        return charges;
    }

    charges.brokerage = 0;
    charges.stt = portion(tradeValue, sttRate);
    charges.exchange = portion(tradeValue, exchangeRate);
    charges.sebi = portion(tradeValue, sebiRate);
    charges.stamp = side == Side::Buy ? portion(tradeValue, stampRate) : 0;

    const Paise gstBase = charges.brokerage + charges.exchange + charges.sebi;
    charges.gst = (gstBase * gstPercent + 50) / 100;

    charges.total = charges.brokerage + charges.stt + charges.exchange +
                    charges.sebi + charges.stamp + charges.gst;
    return charges;
}

Paise buyReservation(Quantity quantity, Paise price) {
    if (quantity <= 0) {
        return 0;
    }
    const Paise value = quantity * price;
    return value + portionCeiling(value, reservationRate) + reservationCushion;
}

SessionState sessionState(Timestamp now, SessionMode mode) {
    SessionState state;

    if (mode == SessionMode::Always) {
        state.open = true;
        state.label = "Open";
        state.message = "Simulated market: open around the clock.";
        return state;
    }

    const CivilDay ist = toIst(now);
    const bool weekday = ist.weekday >= 1 && ist.weekday <= 5;
    const int openMinute = 9 * 60 + 15;
    const int closeMinute = 15 * 60 + 30;
    const int preOpenMinute = 9 * 60;

    if (!weekday) {
        state.open = false;
        state.label = "Closed";
        state.message = "The market is closed on weekends.";
    }
    else if (ist.minuteOfDay >= openMinute && ist.minuteOfDay < closeMinute) {
        state.open = true;
        state.label = "Open";
        state.message = "Normal market: 09:15-15:30 IST.";
    }
    else if (ist.minuteOfDay >= preOpenMinute && ist.minuteOfDay < openMinute) {
        state.open = false;
        state.label = "Pre-open";
        state.message = "Pre-open session. Trading starts at 09:15 IST.";
    }
    else {
        state.open = false;
        state.label = "Closed";
        state.message = "The market is open 09:15-15:30 IST, Monday to Friday.";
    }

    return state;
}

std::string istDate(Timestamp at) {
    const CivilDay ist = toIst(at);
    return formatDate(ist.year, ist.month, ist.day);
}

std::string settlementDate(Timestamp tradeTime) {
    auto days = std::chrono::floor<std::chrono::days>(tradeTime + istOffset);
    do {
        days += std::chrono::days(1);
    } while (std::chrono::weekday{days}.c_encoding() == 0 ||
             std::chrono::weekday{days}.c_encoding() == 6);

    const std::chrono::year_month_day ymd{days};
    return formatDate(static_cast<int>(ymd.year()),
                      static_cast<unsigned>(ymd.month()),
                      static_cast<unsigned>(ymd.day()));
}

// ---------------- MarketStats ----------------

MarketStats::MarketStats(Paise previousClose) : previousClose_(previousClose) {}

void MarketStats::startDay(const std::string& istDay) {
    day_ = istDay;
    open_.reset();
    high_.reset();
    low_.reset();
    volume_ = 0;
    turnover_ = 0;
}

void MarketStats::recordTrade(Paise price, Quantity quantity, Timestamp at) {
    if (price <= 0 || quantity <= 0) {
        return;
    }

    const std::string today = istDate(at);
    if (today != day_) {
        startDay(today);
    }

    lastPrice_ = price;
    lastTradeAt_ = at;
    if (!open_) {
        open_ = price;
    }
    high_ = high_ ? std::max(*high_, price) : price;
    low_ = low_ ? std::min(*low_, price) : price;
    volume_ += quantity;
    turnover_ += static_cast<long double>(price) * quantity;

    const auto minute = std::chrono::floor<std::chrono::minutes>(at);
    const Timestamp start = std::chrono::time_point_cast<std::chrono::milliseconds>(minute);

    if (candles_.empty() || candles_.back().start < start) {
        Candle candle;
        candle.start = start;
        candle.open = candle.high = candle.low = candle.close = price;
        candles_.push_back(candle);
        // Keep about two trading days of one-minute candles.
        while (candles_.size() > 900) {
            candles_.pop_front();
        }
    }

    Candle& candle = candles_.back();
    if (candle.start == start) {
        candle.high = std::max(candle.high, price);
        candle.low = std::min(candle.low, price);
        candle.close = price;
        candle.volume += quantity;
        candle.turnover += static_cast<long double>(price) * quantity;
    }
}

std::optional<Paise> MarketStats::dayOpen() const { return open_; }
std::optional<Paise> MarketStats::dayHigh() const { return high_; }
std::optional<Paise> MarketStats::dayLow() const { return low_; }
Quantity MarketStats::dayVolume() const { return volume_; }

Paise MarketStats::dayTurnover() const {
    return static_cast<Paise>(std::llround(turnover_));
}

std::optional<Paise> MarketStats::vwapLastMinutes(Timestamp now, int minutes) const {
    const Timestamp from = now - std::chrono::minutes(minutes);
    Quantity volume = 0;
    long double turnover = 0;

    for (auto candle = candles_.rbegin(); candle != candles_.rend(); ++candle) {
        if (candle->start < from) {
            break;
        }
        volume += candle->volume;
        turnover += candle->turnover;
    }

    if (volume == 0) {
        return std::nullopt;
    }

    // Round to the tick, as an exchange closing price would be.
    const auto average = static_cast<Paise>(std::llround(turnover / volume));
    return ((average + tickSizePaise / 2) / tickSizePaise) * tickSizePaise;
}

std::vector<Candle> MarketStats::candles(std::size_t count) const {
    const std::size_t first = candles_.size() > count ? candles_.size() - count : 0;
    return std::vector<Candle>(candles_.begin() + static_cast<std::ptrdiff_t>(first), candles_.end());
}

} // namespace finshield::exchange
