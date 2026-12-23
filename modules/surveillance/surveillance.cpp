#include "finshield/surveillance/surveillance.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <tuple>

#include "finshield/dsa/graph.hpp"

namespace finshield::surveillance {

namespace {

// "Rs 1234.50". Built from integers: MinGW's printf does not handle
// long double.
std::string rupees(long double paise) {
    const long long whole = std::llround(paise);
    const long long rupeesPart = whole / 100;
    const long long paisePart = whole % 100;
    return "Rs " + std::to_string(rupeesPart) + "." +
           (paisePart < 10 ? "0" : "") + std::to_string(paisePart);
}

std::string userList(const std::vector<UserId>& users) {
    std::string text;
    for (const auto user : users) {
        text += (text.empty() ? "" : ", ") + std::to_string(user);
    }
    return text;
}

} // namespace

const char* toCode(AlertType type) noexcept {
    switch (type) {
        case AlertType::WashTrade:        return "wash_trade";
        case AlertType::CircularTrading:  return "circular_trading";
        case AlertType::Spoofing:         return "spoofing";
        case AlertType::HighOrderToTrade: return "high_order_to_trade";
        case AlertType::PumpAndDump:      return "pump_and_dump";
        case AlertType::ClientConcentration: return "client_concentration";
        case AlertType::UnusualVolume:    return "unusual_volume";
        case AlertType::InsiderTrading:   return "insider_trading";
    }
    return "unknown";
}

const char* toName(AlertType type) noexcept {
    switch (type) {
        case AlertType::WashTrade:        return "Wash trade";
        case AlertType::CircularTrading:  return "Circular trading";
        case AlertType::Spoofing:         return "Spoofing / layering";
        case AlertType::HighOrderToTrade: return "High order-to-trade ratio";
        case AlertType::PumpAndDump:      return "Pump and dump";
        case AlertType::ClientConcentration: return "Client concentration";
        case AlertType::UnusualVolume:    return "Unusual volume";
        case AlertType::InsiderTrading:   return "Insider trading";
    }
    return "Unknown";
}

// ---------------- Wash trades ----------------

std::vector<Finding> detectWashTrades(
    const std::vector<TradeEvent>& trades,
    const LinkedUsers& linked,
    const std::string& day
) {
    struct Pair {
        std::size_t count = 0;
        std::int64_t quantity = 0;
        long double value = 0;
    };
    std::map<std::tuple<std::string, UserId, UserId>, Pair> pairs;

    for (const auto& trade : trades) {
        if (!trade.buyerUserId || !trade.sellerUserId) {
            continue;
        }
        const UserId buyer = *trade.buyerUserId;
        const UserId seller = *trade.sellerUserId;
        if (buyer == seller || !linked || !linked(buyer, seller)) {
            continue;
        }
        auto& pair = pairs[{trade.symbol, std::min(buyer, seller), std::max(buyer, seller)}];
        ++pair.count;
        pair.quantity += trade.quantity;
        pair.value += static_cast<long double>(trade.price) * trade.quantity;
    }

    std::vector<Finding> findings;
    for (const auto& [key, pair] : pairs) {
        const auto& [symbol, first, second] = key;
        Finding finding;
        finding.type = AlertType::WashTrade;
        finding.symbol = symbol;
        finding.userId = first;
        finding.relatedUsers = {second};
        finding.score = static_cast<int>(std::min<std::size_t>(100, 60 + 10 * (pair.count - 1)));
        finding.details = "Users " + std::to_string(first) + " and " + std::to_string(second) +
            " are linked (shared device) and traded " + symbol + " with each other " +
            std::to_string(pair.count) + " time(s): " + std::to_string(pair.quantity) +
            " shares, " + rupees(pair.value) + ". No real change of ownership.";
        finding.dedupeKey = "wash:" + symbol + ":" + std::to_string(first) + ":" +
                            std::to_string(second) + ":" + day;
        findings.push_back(std::move(finding));
    }
    return findings;
}

// ---------------- Circular trading ----------------

std::vector<Finding> detectCircularTrading(
    const std::vector<TradeEvent>& trades,
    const std::string& day
) {
    std::map<std::string, std::vector<const TradeEvent*>> bySymbol;
    for (const auto& trade : trades) {
        if (trade.buyerUserId && trade.sellerUserId && *trade.buyerUserId != *trade.sellerUserId) {
            bySymbol[trade.symbol].push_back(&trade);
        }
    }

    std::vector<Finding> findings;

    for (const auto& [symbol, list] : bySymbol) {
        // Directed graph: shares flow seller -> buyer.
        Graph<UserId, int> flow(true);
        for (const auto* trade : list) {
            flow.addVertex(*trade->sellerUserId);
            flow.addVertex(*trade->buyerUserId);
            flow.addEdge(*trade->sellerUserId, *trade->buyerUserId, 1);
        }

        for (auto component : flow.stronglyConnectedComponents()) {
            if (component.size() < 3) {
                continue;
            }
            std::sort(component.begin(), component.end());

            std::int64_t quantity = 0;
            const std::set<UserId> members(component.begin(), component.end());
            for (const auto* trade : list) {
                if (members.count(*trade->buyerUserId) && members.count(*trade->sellerUserId)) {
                    quantity += trade->quantity;
                }
            }

            Finding finding;
            finding.type = AlertType::CircularTrading;
            finding.symbol = symbol;
            finding.userId = component.front();
            finding.relatedUsers.assign(component.begin() + 1, component.end());
            finding.score = static_cast<int>(std::min<std::size_t>(95, 70 + 5 * (component.size() - 3)));
            finding.details = std::to_string(component.size()) + " users (" + userList(component) +
                ") passed " + symbol + " round in a loop: " + std::to_string(quantity) +
                " shares traded inside the group.";
            finding.dedupeKey = "circular:" + symbol + ":" + userList(component) + ":" + day;
            findings.push_back(std::move(finding));
        }
    }
    return findings;
}

// ---------------- Spoofing / layering ----------------

std::vector<Finding> detectSpoofing(
    const std::vector<OrderEvent>& orders,
    const std::vector<TradeEvent>& trades,
    const SurveillanceConfig& config,
    const std::string& day
) {
    struct Suspect {
        std::size_t count = 0;
        long double value = 0;
        std::set<Paise> prices;
        std::vector<const OrderEvent*> orders;
    };
    std::map<std::pair<UserId, std::string>, Suspect> suspects;

    for (const auto& order : orders) {
        if (!order.userId || order.status != "cancelled" || order.filledQuantity != 0 ||
            order.statusReason != "Cancelled by you" || !order.limitPrice) {
            continue;
        }
        const auto lifetime = order.updatedAt - order.createdAt;
        const Paise value = order.quantity * *order.limitPrice;
        if (lifetime > config.spoofMaxLifetime || value < config.spoofMinimumValue) {
            continue;
        }
        auto& suspect = suspects[{*order.userId, order.symbol}];
        ++suspect.count;
        suspect.value += value;
        suspect.prices.insert(*order.limitPrice);
        suspect.orders.push_back(&order);
    }

    std::vector<Finding> findings;
    for (const auto& [key, suspect] : suspects) {
        const auto& [user, symbol] = key;

        // Did the user trade the other side while the big orders were up?
        bool oppositeTrade = false;
        for (const auto* order : suspect.orders) {
            for (const auto& trade : trades) {
                if (trade.symbol != symbol) {
                    continue;
                }
                const bool userSold = trade.sellerUserId == user;
                const bool userBought = trade.buyerUserId == user;
                const bool opposite = order->side == "buy" ? userSold : userBought;
                if (opposite && trade.executedAt >= order->createdAt &&
                    trade.executedAt <= order->updatedAt + std::chrono::seconds(60)) {
                    oppositeTrade = true;
                }
            }
        }

        if (suspect.count < config.spoofMinimumOrders && !oppositeTrade) {
            continue;
        }

        Finding finding;
        finding.type = AlertType::Spoofing;
        finding.symbol = symbol;
        finding.userId = user;
        finding.score = static_cast<int>(std::min<std::size_t>(
            95, 50 + 10 * suspect.count + (oppositeTrade ? 20 : 0)));
        finding.details = std::to_string(suspect.count) + " large order(s) in " + symbol +
            " worth " + rupees(suspect.value) + " cancelled within " +
            std::to_string(config.spoofMaxLifetime.count()) + " s without trading" +
            (suspect.prices.size() >= 3 ? ", spread across " + std::to_string(suspect.prices.size()) +
                                          " price levels (layering)" : "") +
            (oppositeTrade ? ", while the user traded the other side" : "") + ".";
        finding.dedupeKey = "spoof:" + symbol + ":" + std::to_string(user) + ":" + day;
        findings.push_back(std::move(finding));
    }
    return findings;
}

// ---------------- Order-to-trade ratio ----------------

std::vector<Finding> detectHighOrderToTrade(
    const std::vector<OrderEvent>& orders,
    const SurveillanceConfig& config,
    const std::string& day
) {
    struct Count {
        std::size_t orders = 0;
        std::size_t traded = 0;
    };
    std::map<UserId, Count> counts;

    for (const auto& order : orders) {
        if (!order.userId) {
            continue;
        }
        auto& count = counts[*order.userId];
        ++count.orders;
        if (order.filledQuantity > 0) {
            ++count.traded;
        }
    }

    std::vector<Finding> findings;
    for (const auto& [user, count] : counts) {
        const double ratio = static_cast<double>(count.orders) /
                             static_cast<double>(std::max<std::size_t>(1, count.traded));
        if (count.orders < config.otrMinimumOrders || ratio < config.otrThreshold) {
            continue;
        }

        char ratioText[32];
        std::snprintf(ratioText, sizeof(ratioText), "%.1f", ratio);

        Finding finding;
        finding.type = AlertType::HighOrderToTrade;
        finding.userId = user;
        finding.score = static_cast<int>(std::min(90.0, 40.0 + ratio));
        finding.details = "User " + std::to_string(user) + " placed " + std::to_string(count.orders) +
            " orders but only " + std::to_string(count.traded) + " traded (ratio " + ratioText +
            ":1). Exchanges penalise very high order-to-trade ratios.";
        finding.dedupeKey = "otr:" + std::to_string(user) + ":" + day;
        findings.push_back(std::move(finding));
    }
    return findings;
}

// ---------------- Pump and dump ----------------

std::vector<Finding> detectPumpAndDump(
    const std::vector<TradeEvent>& trades,
    const SurveillanceConfig& config,
    const std::string& day
) {
    std::map<std::string, std::vector<const TradeEvent*>> bySymbol;
    for (const auto& trade : trades) {
        bySymbol[trade.symbol].push_back(&trade);
    }

    std::vector<Finding> findings;

    for (auto& [symbol, list] : bySymbol) {
        std::sort(list.begin(), list.end(), [](const TradeEvent* a, const TradeEvent* b) {
            return a->executedAt < b->executedAt;
        });

        // The peak, and the lowest price in the window before it.
        const auto peak = std::max_element(list.begin(), list.end(),
            [](const TradeEvent* a, const TradeEvent* b) { return a->price < b->price; });
        if (peak == list.end()) {
            continue;
        }
        const Timestamp peakAt = (*peak)->executedAt;
        const Timestamp from = peakAt - config.pumpWindow;

        const TradeEvent* low = nullptr;
        for (const auto* trade : list) {
            if (trade->executedAt >= from && trade->executedAt <= peakAt &&
                (low == nullptr || trade->price < low->price)) {
                low = trade;
            }
        }
        if (low == nullptr || low->price <= 0) {
            continue;
        }

        const double rise = static_cast<double>((*peak)->price - low->price) /
                            static_cast<double>(low->price);
        if (rise < config.pumpMinimumRise) {
            continue;
        }

        // Who bought during the rise?
        std::int64_t totalBought = 0;
        std::map<UserId, std::int64_t> bought;
        for (const auto* trade : list) {
            if (trade->executedAt < low->executedAt || trade->executedAt > peakAt) {
                continue;
            }
            totalBought += trade->quantity;
            if (trade->buyerUserId) {
                bought[*trade->buyerUserId] += trade->quantity;
            }
        }
        if (bought.empty() || totalBought == 0) {
            continue;
        }

        const auto top = std::max_element(bought.begin(), bought.end(),
            [](const auto& a, const auto& b) { return a.second < b.second; });
        const double share = static_cast<double>(top->second) / static_cast<double>(totalBought);
        if (share < config.pumpBuyerShare) {
            continue;
        }

        // Did the same user sell into the rise?
        std::int64_t sold = 0;
        for (const auto* trade : list) {
            if (trade->executedAt >= peakAt && trade->executedAt <= peakAt + config.pumpWindow &&
                trade->sellerUserId == top->first) {
                sold += trade->quantity;
            }
        }
        if (static_cast<double>(sold) < config.dumpSellShare * static_cast<double>(top->second)) {
            continue;
        }

        char text[64];
        std::snprintf(text, sizeof(text), "%.1f%%", rise * 100.0);
        char shareText[32];
        std::snprintf(shareText, sizeof(shareText), "%.0f%%", share * 100.0);

        Finding finding;
        finding.type = AlertType::PumpAndDump;
        finding.symbol = symbol;
        finding.userId = top->first;
        finding.score = static_cast<int>(std::min(95.0, 60.0 + rise * 200.0));
        finding.details = symbol + " rose " + text + " from " + rupees(low->price) + " to " +
            rupees((*peak)->price) + "; user " + std::to_string(top->first) + " bought " +
            shareText + " of the volume during the rise (" + std::to_string(top->second) +
            " shares) and then sold " + std::to_string(sold) + " shares at the top.";
        finding.dedupeKey = "pump:" + symbol + ":" + std::to_string(top->first) + ":" + day;
        findings.push_back(std::move(finding));
    }
    return findings;
}

// ---------------- Client concentration ----------------

std::vector<Finding> detectClientConcentration(
    const std::vector<TradeEvent>& trades,
    const SurveillanceConfig& config,
    const std::string& day
) {
    struct Side {
        std::int64_t quantity = 0;
        long double value = 0;
    };
    std::map<std::string, std::int64_t> totals;
    // (symbol, user, buy?) -> quantity and value
    std::map<std::tuple<std::string, UserId, bool>, Side> sides;

    for (const auto& trade : trades) {
        totals[trade.symbol] += trade.quantity;
        const long double value = static_cast<long double>(trade.price) * trade.quantity;
        if (trade.buyerUserId) {
            auto& side = sides[{trade.symbol, *trade.buyerUserId, true}];
            side.quantity += trade.quantity;
            side.value += value;
        }
        if (trade.sellerUserId) {
            auto& side = sides[{trade.symbol, *trade.sellerUserId, false}];
            side.quantity += trade.quantity;
            side.value += value;
        }
    }

    std::vector<Finding> findings;
    for (const auto& [key, side] : sides) {
        const auto& [symbol, user, buying] = key;
        const std::int64_t total = totals[symbol];
        if (total <= 0) {
            continue;
        }
        const double share = static_cast<double>(side.quantity) / static_cast<double>(total);
        if (share < config.concentrationShare ||
            side.value < static_cast<long double>(config.concentrationMinimumValue)) {
            continue;
        }

        char shareText[16];
        std::snprintf(shareText, sizeof(shareText), "%.0f%%", share * 100.0);

        Finding finding;
        finding.type = AlertType::ClientConcentration;
        finding.symbol = symbol;
        finding.userId = user;
        finding.score = static_cast<int>(std::min(90.0, 40.0 + share * 50.0));
        finding.details = "User " + std::to_string(user) + (buying ? " bought " : " sold ") + shareText +
            " of all " + symbol + " traded (" + std::to_string(side.quantity) + " of " +
            std::to_string(total) + " shares, " + rupees(side.value) + ").";
        finding.dedupeKey = "concentration:" + symbol + ":" + std::to_string(user) + ":" +
                            (buying ? "buy:" : "sell:") + day;
        findings.push_back(std::move(finding));
    }
    return findings;
}

// ---------------- Unusual volume ----------------

std::vector<Finding> detectUnusualVolume(
    const std::vector<VolumeHistory>& volumes,
    const SurveillanceConfig& config,
    const std::string& day
) {
    std::vector<Finding> findings;
    for (const auto& volume : volumes) {
        if (volume.previousDays.size() < config.volumeMinimumHistoryDays ||
            volume.today < config.volumeMinimumQuantity) {
            continue;
        }

        long double sum = 0;
        for (const auto quantity : volume.previousDays) {
            sum += static_cast<long double>(quantity);
        }
        const double average = static_cast<double>(sum / static_cast<long double>(volume.previousDays.size()));
        if (average <= 0) {
            continue;
        }

        const double multiple = static_cast<double>(volume.today) / average;
        if (multiple < config.volumeMultiple) {
            continue;
        }

        char text[32];
        std::snprintf(text, sizeof(text), "%.1f", multiple);

        Finding finding;
        finding.type = AlertType::UnusualVolume;
        finding.symbol = volume.symbol;
        finding.score = static_cast<int>(std::min(85.0, 50.0 + 5.0 * (multiple - config.volumeMultiple)));
        finding.details = volume.symbol + " traded " + std::to_string(volume.today) + " shares today, " +
            text + " times its " + std::to_string(volume.previousDays.size()) + "-day average of " +
            std::to_string(static_cast<std::int64_t>(std::llround(average))) + ".";
        finding.dedupeKey = "volume:" + volume.symbol + ":" + day;
        findings.push_back(std::move(finding));
    }
    return findings;
}

std::vector<Finding> scan(
    const std::vector<OrderEvent>& orders,
    const std::vector<TradeEvent>& trades,
    const LinkedUsers& linked,
    const SurveillanceConfig& config,
    const std::string& day
) {
    std::vector<Finding> all;
    for (auto&& part : {
             detectWashTrades(trades, linked, day),
             detectCircularTrading(trades, day),
             detectSpoofing(orders, trades, config, day),
             detectHighOrderToTrade(orders, config, day),
             detectPumpAndDump(trades, config, day),
             detectClientConcentration(trades, config, day)}) {
        all.insert(all.end(), part.begin(), part.end());
    }
    return all;
}

} // namespace finshield::surveillance
