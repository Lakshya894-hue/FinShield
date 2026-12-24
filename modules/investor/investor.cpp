#include "finshield/investor/investor.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <deque>
#include <map>
#include <stdexcept>

namespace finshield::investor {

namespace {

constexpr std::int64_t istOffsetMs = 330LL * 60 * 1000;
constexpr std::int64_t dayMs = 24LL * 60 * 60 * 1000;

std::int64_t epochMs(Timestamp time) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count();
}

// Howard Hinnant's civil-date algorithms (days since 1970-01-01).
std::int64_t daysFromCivil(std::int64_t year, unsigned month, unsigned day) {
    year -= month <= 2;
    const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
    const auto yoe = static_cast<unsigned>(year - era * 400);
    const unsigned doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

void civilFromDays(std::int64_t days, std::int64_t& year, unsigned& month, unsigned& day) {
    days += 719468;
    const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const auto doe = static_cast<unsigned>(days - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    day = doy - (153 * mp + 2) / 5 + 1;
    month = mp < 10 ? mp + 3 : mp - 9;
    year = static_cast<std::int64_t>(yoe) + era * 400 + (month <= 2);
}

unsigned daysInMonth(std::int64_t year, unsigned month) {
    static const unsigned lengths[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    return month == 2 && leap ? 29 : lengths[month - 1];
}

std::string two(unsigned value) {
    return (value < 10 ? "0" : "") + std::to_string(value);
}

bool parseDay(const std::string& text, std::int64_t& year, unsigned& month, unsigned& day) {
    if (text.size() != 10 || text[4] != '-' || text[7] != '-') {
        return false;
    }
    try {
        year = std::stoll(text.substr(0, 4));
        month = static_cast<unsigned>(std::stoul(text.substr(5, 2)));
        day = static_cast<unsigned>(std::stoul(text.substr(8, 2)));
    }
    catch (const std::exception&) {
        return false;
    }
    return month >= 1 && month <= 12 && day >= 1 && day <= daysInMonth(year, month);
}

Paise roundPaise(double value) {
    return static_cast<Paise>(std::llround(value));
}

struct Lot {
    std::int64_t quantity = 0;
    long double costPerShare = 0;   // paise, includes charges
    std::string buyDay;
    bool bonus = false;
};

void sortEvents(std::vector<LotEvent>& events) {
    std::stable_sort(events.begin(), events.end(), [](const LotEvent& a, const LotEvent& b) {
        if (a.at != b.at) {
            return a.at < b.at;
        }
        return a.reference < b.reference;
    });
}

// Applies one non-sale event to the lots of its symbol.
void applyToLots(std::deque<Lot>& lots, const LotEvent& event) {
    switch (event.kind) {
        case LotEventKind::Buy: {
            if (event.quantity <= 0) {
                return;
            }
            Lot lot;
            lot.quantity = event.quantity;
            lot.costPerShare = (static_cast<long double>(event.price) * event.quantity +
                                event.deductibleCharges) / event.quantity;
            lot.buyDay = istDay(event.at);
            lots.push_back(lot);
            return;
        }
        case LotEventKind::Split: {
            if (event.ratioFrom <= 0 || event.ratioTo <= 0) {
                return;
            }
            // Quantity grows, total cost and purchase date stay.
            for (auto& lot : lots) {
                const std::int64_t before = lot.quantity;
                lot.quantity = before * event.ratioTo / event.ratioFrom;
                if (lot.quantity > 0) {
                    lot.costPerShare = lot.costPerShare * before / lot.quantity;
                }
            }
            return;
        }
        case LotEventKind::Bonus: {
            if (event.quantity <= 0) {
                return;
            }
            // Bonus shares cost nothing and are held from allotment.
            Lot lot;
            lot.quantity = event.quantity;
            lot.costPerShare = 0;
            lot.buyDay = istDay(event.at);
            lot.bonus = true;
            lots.push_back(lot);
            return;
        }
        case LotEventKind::Sell:
            return;
    }
}

} // namespace

std::string istDay(Timestamp at) {
    const std::int64_t ms = epochMs(at) + istOffsetMs;
    const std::int64_t days = ms >= 0 ? ms / dayMs : (ms - dayMs + 1) / dayMs;
    std::int64_t year = 0;
    unsigned month = 0;
    unsigned day = 0;
    civilFromDays(days, year, month, day);
    return std::to_string(year) + "-" + two(month) + "-" + two(day);
}

std::optional<Timestamp> istDayStart(const std::string& text) {
    std::int64_t year = 0;
    unsigned month = 0;
    unsigned day = 0;
    if (!parseDay(text, year, month, day) || year < 1970 || year > 9999) {
        return std::nullopt;
    }
    return Timestamp{std::chrono::milliseconds{daysFromCivil(year, month, day) * dayMs - istOffsetMs}};
}

std::string financialYear(Timestamp at) {
    const std::string day = istDay(at);
    const std::int64_t year = std::stoll(day.substr(0, 4));
    const unsigned month = static_cast<unsigned>(std::stoul(day.substr(5, 2)));
    const std::int64_t start = month >= 4 ? year : year - 1;
    return std::to_string(start) + "-" + two(static_cast<unsigned>((start + 1) % 100));
}

bool validFinancialYear(const std::string& text) {
    if (text.size() != 7 || text[4] != '-') {
        return false;
    }
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (index != 4 && (text[index] < '0' || text[index] > '9')) {
            return false;
        }
    }
    const int start = std::stoi(text.substr(0, 4));
    const int end = std::stoi(text.substr(5, 2));
    return (start + 1) % 100 == end;
}

bool heldMoreThanTwelveMonths(const std::string& buyDay, const std::string& sellDay) {
    std::int64_t buyYear = 0;
    unsigned buyMonth = 0;
    unsigned buyDate = 0;
    std::int64_t sellYear = 0;
    unsigned sellMonth = 0;
    unsigned sellDate = 0;
    if (!parseDay(buyDay, buyYear, buyMonth, buyDate) || !parseDay(sellDay, sellYear, sellMonth, sellDate)) {
        return false;
    }
    // The same date a year later, the 29th of February becoming the 28th.
    const unsigned anniversaryDay = std::min(buyDate, daysInMonth(buyYear + 1, buyMonth));
    return daysFromCivil(sellYear, sellMonth, sellDate) >
           daysFromCivil(buyYear + 1, buyMonth, anniversaryDay);
}

std::vector<GainLine> matchFifo(std::vector<LotEvent> events) {
    sortEvents(events);

    std::map<std::string, std::deque<Lot>> lots;
    std::vector<GainLine> lines;

    for (const auto& event : events) {
        auto& queue = lots[event.symbol];
        if (event.kind != LotEventKind::Sell) {
            applyToLots(queue, event);
            continue;
        }
        if (event.quantity <= 0) {
            continue;
        }

        const std::string sellDay = istDay(event.at);
        // Sale proceeds per share, after deductible charges.
        const long double proceedsPerShare =
            (static_cast<long double>(event.price) * event.quantity - event.deductibleCharges) /
            event.quantity;

        std::int64_t remaining = event.quantity;
        while (remaining > 0) {
            GainLine line;
            line.symbol = event.symbol;
            line.sellDate = sellDay;
            line.financialYear = financialYear(event.at);
            line.sellReference = event.reference;

            if (queue.empty()) {
                line.quantity = remaining;
                line.unmatched = true;
                line.buyCost = 0;
            }
            else {
                Lot& lot = queue.front();
                line.quantity = std::min(remaining, lot.quantity);
                line.buyDate = lot.buyDay;
                line.bonus = lot.bonus;
                line.buyCost = static_cast<Paise>(std::llround(lot.costPerShare * line.quantity));
                line.longTerm = heldMoreThanTwelveMonths(lot.buyDay, sellDay);
                lot.quantity -= line.quantity;
                if (lot.quantity == 0) {
                    queue.pop_front();
                }
            }

            line.sellValue = static_cast<Paise>(std::llround(proceedsPerShare * line.quantity));
            line.gain = line.sellValue - line.buyCost;
            remaining -= line.quantity;
            lines.push_back(std::move(line));
        }
    }
    return lines;
}

std::vector<OpenLot> openLots(std::vector<LotEvent> events, Timestamp now) {
    sortEvents(events);

    std::map<std::string, std::deque<Lot>> lots;
    for (const auto& event : events) {
        auto& queue = lots[event.symbol];
        if (event.kind != LotEventKind::Sell) {
            applyToLots(queue, event);
            continue;
        }
        std::int64_t remaining = event.quantity;
        while (remaining > 0 && !queue.empty()) {
            const std::int64_t used = std::min(remaining, queue.front().quantity);
            queue.front().quantity -= used;
            remaining -= used;
            if (queue.front().quantity == 0) {
                queue.pop_front();
            }
        }
    }

    const std::string today = istDay(now);
    std::vector<OpenLot> open;
    for (const auto& [symbol, queue] : lots) {
        for (const auto& lot : queue) {
            OpenLot item;
            item.symbol = symbol;
            item.quantity = lot.quantity;
            item.buyDate = lot.buyDay;
            item.cost = static_cast<Paise>(std::llround(lot.costPerShare * lot.quantity));
            item.longTermNow = heldMoreThanTwelveMonths(lot.buyDay, today);
            open.push_back(std::move(item));
        }
    }
    return open;
}

GainsSummary summarise(const std::vector<GainLine>& lines, const std::string& year, const TaxRules& rules) {
    GainsSummary summary;
    summary.financialYear = year;

    Paise shortTerm = 0;
    Paise longTerm = 0;
    for (const auto& line : lines) {
        if (line.financialYear != year) {
            continue;
        }
        summary.lines.push_back(line);
        (line.longTerm ? longTerm : shortTerm) += line.gain;
    }

    summary.shortTermGain = shortTerm;
    summary.longTermGain = longTerm;

    // A short-term loss may be set off against long-term gains; a
    // long-term loss only against long-term gains (it is carried forward).
    if (shortTerm < 0 && longTerm > 0) {
        summary.shortTermLossSetOff = std::min(-shortTerm, longTerm);
        longTerm -= summary.shortTermLossSetOff;
        shortTerm += summary.shortTermLossSetOff;
    }
    if (longTerm < 0) {
        summary.longTermLossCarriedForward = -longTerm;
        longTerm = 0;
    }

    summary.taxableShortTerm = std::max<Paise>(0, shortTerm);
    summary.exemptionUsed = std::min(std::max<Paise>(0, longTerm), rules.longTermExemption);
    summary.taxableLongTerm = std::max<Paise>(0, longTerm - summary.exemptionUsed);

    summary.shortTermTax = roundPaise(static_cast<double>(summary.taxableShortTerm) * rules.shortTermRate);
    summary.longTermTax = roundPaise(static_cast<double>(summary.taxableLongTerm) * rules.longTermRate);
    summary.cess = roundPaise(static_cast<double>(summary.shortTermTax + summary.longTermTax) * rules.cess);
    summary.estimatedTax = summary.shortTermTax + summary.longTermTax + summary.cess;
    return summary;
}

GttLeg gttTriggered(Paise reference, Paise trigger, std::optional<Paise> target, Paise lastPrice) {
    if (target.has_value()) {
        // OCO: the stop-loss is below the reference, the target above.
        if (lastPrice <= trigger) {
            return GttLeg::StopLoss;
        }
        if (lastPrice >= *target) {
            return GttLeg::Target;
        }
        return GttLeg::None;
    }

    if (trigger >= reference) {
        return lastPrice >= trigger ? GttLeg::StopLoss : GttLeg::None;
    }
    return lastPrice <= trigger ? GttLeg::StopLoss : GttLeg::None;
}

Timestamp nextSipRun(Timestamp from, const std::string& frequency) {
    if (frequency == "daily") {
        return from + std::chrono::hours(24);
    }
    if (frequency == "weekly") {
        return from + std::chrono::hours(24 * 7);
    }
    if (frequency != "monthly") {
        throw std::invalid_argument("Frequency must be daily, weekly or monthly.");
    }

    // Same IST time of day, same day next month (or its last day).
    const std::int64_t ms = epochMs(from) + istOffsetMs;
    const std::int64_t days = ms >= 0 ? ms / dayMs : (ms - dayMs + 1) / dayMs;
    const std::int64_t timeOfDay = ms - days * dayMs;

    std::int64_t year = 0;
    unsigned month = 0;
    unsigned day = 0;
    civilFromDays(days, year, month, day);

    std::int64_t nextYear = month == 12 ? year + 1 : year;
    const unsigned nextMonth = month == 12 ? 1 : month + 1;
    const unsigned nextDay = std::min(day, daysInMonth(nextYear, nextMonth));

    const std::int64_t nextMs = daysFromCivil(nextYear, nextMonth, nextDay) * dayMs + timeOfDay - istOffsetMs;
    return Timestamp{std::chrono::milliseconds{nextMs}};
}

} // namespace finshield::investor
