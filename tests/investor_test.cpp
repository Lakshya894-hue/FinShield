// Milestone 36: capital gains (FIFO), GTT triggers and SIP dates.

#include "finshield/investor/investor.hpp"

#include <chrono>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace finshield;
using namespace finshield::investor;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

// Noon IST on a date.
Timestamp istNoon(int year, unsigned month, unsigned day) {
    // Days from civil, as in the module (kept simple: via std::chrono).
    const std::chrono::sys_days date =
        std::chrono::year_month_day{std::chrono::year{year}, std::chrono::month{month}, std::chrono::day{day}};
    return std::chrono::time_point_cast<std::chrono::milliseconds>(
        date + std::chrono::hours(12) - std::chrono::minutes(330));
}

LotEvent buy(const std::string& symbol, Timestamp at, std::int64_t quantity, Paise price,
             Paise charges = 0, std::uint64_t reference = 0) {
    LotEvent event;
    event.kind = LotEventKind::Buy;
    event.symbol = symbol;
    event.at = at;
    event.quantity = quantity;
    event.price = price;
    event.deductibleCharges = charges;
    event.reference = reference;
    return event;
}

LotEvent sell(const std::string& symbol, Timestamp at, std::int64_t quantity, Paise price,
              Paise charges = 0, std::uint64_t reference = 0) {
    LotEvent event = buy(symbol, at, quantity, price, charges, reference);
    event.kind = LotEventKind::Sell;
    return event;
}

void testDatesAndYears() {
    check(istDay(istNoon(2026, 12, 23)) == "2026-12-23", "IST day");
    // 23:00 IST on 31 March is still the old financial year.
    const Timestamp lateMarch = istNoon(2027, 3, 31) + std::chrono::hours(11);
    check(financialYear(lateMarch) == "2026-27", "31 March belongs to 2026-27");
    check(financialYear(lateMarch + std::chrono::hours(2)) == "2027-28", "1 April starts 2027-28");
    check(istDayStart("2026-12-23").has_value() && istDay(*istDayStart("2026-12-23")) == "2026-12-23" &&
          istDay(*istDayStart("2026-12-23") - std::chrono::milliseconds(1)) == "2026-12-22", "IST midnight");
    check(!istDayStart("2026-02-30").has_value() && !istDayStart("23-12-2026").has_value(), "bad dates");
    check(validFinancialYear("2026-27") && !validFinancialYear("2026-28") && !validFinancialYear("26-27"),
          "financial year format");

    check(!heldMoreThanTwelveMonths("2025-06-10", "2026-06-10"), "exactly a year is short term");
    check(heldMoreThanTwelveMonths("2025-06-10", "2026-06-11"), "a year and a day is long term");
    check(heldMoreThanTwelveMonths("2024-02-29", "2025-03-01"), "leap day bought");
}

void testFifoMatching() {
    // Two purchases, then a sale larger than the first lot.
    const std::vector<LotEvent> events = {
        sell("INFY", istNoon(2026, 7, 1), 15, 180000, 1500, 3),
        buy("INFY", istNoon(2025, 5, 1), 10, 150000, 1000, 1),
        buy("INFY", istNoon(2026, 1, 15), 10, 160000, 0, 2)
    };

    const auto lines = matchFifo(events);
    check(lines.size() == 2, "sale split across two lots");
    check(lines[0].buyDate == "2025-05-01" && lines[0].quantity == 10 && lines[0].longTerm,
          "oldest lot first, long term");
    check(lines[0].buyCost == 1'501'000, "cost includes buy charges");
    check(lines[0].sellValue == 1'799'000, "proceeds after sell charges (10 of 15 shares)");
    check(lines[0].gain == 298'000, "gain");
    check(lines[1].buyDate == "2026-01-15" && lines[1].quantity == 5 && !lines[1].longTerm,
          "rest from the second lot, short term");
    check(lines[1].financialYear == "2026-27", "financial year of the sale");
}

void testSplitAndBonus() {
    std::vector<LotEvent> events = {
        buy("TCS", istNoon(2026, 4, 10), 10, 300000, 0, 1)
    };
    LotEvent split;
    split.kind = LotEventKind::Split;
    split.symbol = "TCS";
    split.at = istNoon(2026, 5, 1);
    split.ratioFrom = 1;
    split.ratioTo = 2;
    events.push_back(split);

    LotEvent bonus;
    bonus.kind = LotEventKind::Bonus;
    bonus.symbol = "TCS";
    bonus.at = istNoon(2026, 6, 1);
    bonus.quantity = 20;
    events.push_back(bonus);

    events.push_back(sell("TCS", istNoon(2026, 8, 1), 25, 160000, 0, 9));

    const auto lines = matchFifo(events);
    check(lines.size() == 2, "split lot, then bonus lot");
    check(lines[0].quantity == 20 && lines[0].buyCost == 3'000'000 && lines[0].buyDate == "2026-04-10",
          "split keeps cost and date, doubles quantity");
    check(lines[1].quantity == 5 && lines[1].bonus && lines[1].buyCost == 0 && lines[1].buyDate == "2026-06-01",
          "bonus shares cost nothing, held from allotment");

    const auto open = openLots(events, istNoon(2026, 9, 1));
    check(open.size() == 1 && open[0].quantity == 15 && open[0].cost == 0, "15 bonus shares left");
}

void testUnmatchedSale() {
    const auto lines = matchFifo({sell("SBIN", istNoon(2026, 7, 1), 3, 80000)});
    check(lines.size() == 1 && lines[0].unmatched && lines[0].gain == 240'000, "sale without purchase");
}

void testSummaryAndTax() {
    std::vector<GainLine> lines(4);
    lines[0].financialYear = "2026-27"; lines[0].longTerm = false; lines[0].gain = -5'000'000;   // -Rs 50,000
    lines[1].financialYear = "2026-27"; lines[1].longTerm = true;  lines[1].gain = 30'000'000;   // Rs 3 lakh
    lines[2].financialYear = "2026-27"; lines[2].longTerm = false; lines[2].gain = 2'000'000;    // Rs 20,000
    lines[3].financialYear = "2025-26"; lines[3].longTerm = false; lines[3].gain = 99'999'999;   // other year

    const auto summary = summarise(lines, "2026-27");
    check(summary.lines.size() == 3, "only this year's lines");
    check(summary.shortTermGain == -3'000'000 && summary.longTermGain == 30'000'000, "net gains");
    check(summary.shortTermLossSetOff == 3'000'000, "short-term loss set off against LTCG");
    check(summary.taxableShortTerm == 0, "no STCG left");
    check(summary.exemptionUsed == 12'500'000 && summary.taxableLongTerm == 14'500'000, "Rs 1.25 lakh exempt");
    check(summary.longTermTax == 1'812'500, "12.5% LTCG");
    check(summary.cess == 72'500 && summary.estimatedTax == 1'885'000, "4% cess");

    std::vector<GainLine> loss(1);
    loss[0].financialYear = "2026-27"; loss[0].longTerm = true; loss[0].gain = -1'000'000;
    const auto carried = summarise(loss, "2026-27");
    check(carried.longTermLossCarriedForward == 1'000'000 && carried.estimatedTax == 0, "LTCL carried forward");

    std::vector<GainLine> shortOnly(1);
    shortOnly[0].financialYear = "2026-27"; shortOnly[0].gain = 1'000'000;
    check(summarise(shortOnly, "2026-27").estimatedTax == 208'000, "20% STCG plus cess");
}

void testGttTriggers() {
    // Single trigger above the price: a breakout buy.
    check(gttTriggered(100000, 105000, std::nullopt, 104995) == GttLeg::None, "not yet");
    check(gttTriggered(100000, 105000, std::nullopt, 105000) == GttLeg::StopLoss, "rose to trigger");
    // Single trigger below: buy the dip.
    check(gttTriggered(100000, 95000, std::nullopt, 95500) == GttLeg::None, "not yet down");
    check(gttTriggered(100000, 95000, std::nullopt, 94000) == GttLeg::StopLoss, "fell to trigger");
    // OCO: stop-loss 90, target 120.
    check(gttTriggered(100000, 90000, 120000, 100000) == GttLeg::None, "between legs");
    check(gttTriggered(100000, 90000, 120000, 89900) == GttLeg::StopLoss, "stop-loss leg");
    check(gttTriggered(100000, 90000, 120000, 121000) == GttLeg::Target, "target leg");
}

void testSipDates() {
    const Timestamp start = istNoon(2026, 1, 31);
    check(istDay(nextSipRun(start, "daily")) == "2026-02-01", "daily");
    check(istDay(nextSipRun(start, "weekly")) == "2026-02-07", "weekly");
    const Timestamp february = nextSipRun(start, "monthly");
    check(istDay(february) == "2026-02-28", "31 Jan -> 28 Feb");
    check(february - start == std::chrono::hours(24 * 28), "same time of day");
    check(istDay(nextSipRun(istNoon(2026, 12, 15), "monthly")) == "2027-01-15", "December -> January");
    bool threw = false;
    try {
        nextSipRun(start, "yearly");
    }
    catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "unknown frequency");
}

} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"IST dates and financial years", testDatesAndYears},
        {"FIFO matching", testFifoMatching},
        {"Split and bonus lots", testSplitAndBonus},
        {"Sale without purchase", testUnmatchedSale},
        {"Loss set-off and tax", testSummaryAndTax},
        {"GTT triggers", testGttTriggers},
        {"SIP dates", testSipDates}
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
