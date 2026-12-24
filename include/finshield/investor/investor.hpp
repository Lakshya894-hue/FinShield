#pragma once

// Milestone 36: investor features that need no database.
//
//   * Capital gains: sales are matched with the earliest purchases first
//     (FIFO, as the Income Tax Act requires for shares in a demat
//     account), adjusted for stock splits and bonus shares, and split
//     into short-term and long-term gains per Indian financial year.
//   * GTT trigger rules and SIP schedule dates.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "finshield/core/types.hpp"

namespace finshield::investor {

// ---------------- Capital gains ----------------

enum class LotEventKind {
    Buy,
    Sell,
    Split,   // every ratioFrom shares become ratioTo shares
    Bonus    // `quantity` free shares received (cost zero)
};

struct LotEvent {
    LotEventKind kind = LotEventKind::Buy;
    std::string symbol;
    Timestamp at{};
    std::int64_t quantity = 0;
    Paise price = 0;
    // Charges that may be deducted for capital gains: brokerage, exchange
    // charges, SEBI fee, stamp duty and GST. STT may not be deducted.
    Paise deductibleCharges = 0;
    int ratioFrom = 1;
    int ratioTo = 1;
    std::uint64_t reference = 0;   // trade ID
};

struct GainLine {
    std::string symbol;
    std::int64_t quantity = 0;
    std::string buyDate;           // IST, YYYY-MM-DD ("" when unmatched)
    std::string sellDate;
    Paise buyCost = 0;             // purchase value + deductible charges
    Paise sellValue = 0;           // sale value - deductible charges
    Paise gain = 0;                // may be negative (a loss)
    bool longTerm = false;         // held for more than 12 months
    bool bonus = false;            // bonus shares (cost zero)
    bool unmatched = false;        // no purchase found (cost taken as zero)
    std::string financialYear;     // "2026-27"
    std::uint64_t sellReference = 0;
};

// Match every sale with earlier purchases, first in first out.
// `events` may be in any order; they are sorted by time.
std::vector<GainLine> matchFifo(std::vector<LotEvent> events);

// Still-open lots (unsold purchases) after all events, oldest first.
struct OpenLot {
    std::string symbol;
    std::int64_t quantity = 0;
    std::string buyDate;
    Paise cost = 0;
    bool longTermNow = false;
};
std::vector<OpenLot> openLots(std::vector<LotEvent> events, Timestamp now);

struct TaxRules {
    double shortTermRate = 0.20;           // STCG on listed shares, section 111A
    double longTermRate = 0.125;           // LTCG, section 112A
    Paise longTermExemption = 12'500'000;  // Rs 1.25 lakh a year
    double cess = 0.04;                    // health and education cess
};

struct GainsSummary {
    std::string financialYear;
    std::vector<GainLine> lines;
    Paise shortTermGain = 0;      // net of short-term losses
    Paise longTermGain = 0;       // net of long-term losses
    Paise shortTermLossSetOff = 0;
    Paise taxableShortTerm = 0;
    Paise taxableLongTerm = 0;    // after the exemption
    Paise exemptionUsed = 0;
    Paise shortTermTax = 0;
    Paise longTermTax = 0;
    Paise cess = 0;
    Paise estimatedTax = 0;
    Paise longTermLossCarriedForward = 0;
};

// Gains of one financial year, with loss set-off and estimated tax.
GainsSummary summarise(const std::vector<GainLine>& lines, const std::string& financialYear,
                       const TaxRules& rules = {});

// "2026-27" for 1 Apr 2026 - 31 Mar 2027 (IST).
std::string financialYear(Timestamp at);
bool validFinancialYear(const std::string& text);

// IST calendar date of a time, YYYY-MM-DD.
std::string istDay(Timestamp at);

// Midnight IST at the start of a YYYY-MM-DD date; empty if not a date.
std::optional<Timestamp> istDayStart(const std::string& day);

// True if a share bought on `buyDay` and sold on `sellDay` (YYYY-MM-DD)
// was held for more than 12 months.
bool heldMoreThanTwelveMonths(const std::string& buyDay, const std::string& sellDay);

// ---------------- GTT ----------------

enum class GttLeg {
    None,
    StopLoss,   // the single trigger, or the OCO's lower (stop-loss) trigger
    Target      // the OCO's upper (target) trigger
};

// Which trigger the last price has crossed. A trigger above the price
// at creation fires when the price rises to it; one below, when it falls.
GttLeg gttTriggered(Paise reference, Paise trigger, std::optional<Paise> target, Paise lastPrice);

// ---------------- SIP ----------------

// The next instalment after `from`: one day, one week or one calendar
// month later (the 31st becomes the month's last day).
Timestamp nextSipRun(Timestamp from, const std::string& frequency);

} // namespace finshield::investor
