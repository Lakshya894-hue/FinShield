#include "finshield/exchange/exchange_service.hpp"
#include "finshield/investor/investor.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>
#include <utility>

namespace finshield::exchange {

namespace {

using database::ExchangeOrder;

constexpr std::size_t marketMakerLevels = 5;

Side sideOf(const ExchangeOrder& order) {
    return order.side == "buy" ? Side::Buy : Side::Sell;
}

constexpr std::int64_t istOffsetMs = 330LL * 60 * 1000;
constexpr std::int64_t dayMs = 24LL * 60 * 60 * 1000;

std::int64_t epochMs(Timestamp time) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count();
}

// "14:05 IST".
std::string istClock(Timestamp time) {
    const std::int64_t minutes = ((epochMs(time) + istOffsetMs) % dayMs) / 60000;
    const auto two = [](std::int64_t value) {
        return (value < 10 ? "0" : "") + std::to_string(value);
    };
    return two(minutes / 60) + ":" + two(minutes % 60) + " IST";
}

// ASM (Additional Surveillance Measure) narrows a stock's price band.
int effectiveBandPercent(const database::Instrument& info) {
    if (info.surveillanceStage == "asm2") {
        return std::min(info.bandPercent, 2);
    }
    if (info.surveillanceStage == "asm1") {
        return std::min(info.bandPercent, 5);
    }
    return info.bandPercent;
}

bool isWorking(const std::string& status) {
    return status == "trigger_pending" || status == "open" || status == "partially_filled";
}

// Limit and stop-limit orders have a price; market and stop-market do not.
bool hasLimit(const ExchangeOrder& order) {
    return order.orderType == "limit" || order.orderType == "stop_limit";
}

Paise roundDownToTick(Paise price) {
    return (price / tickSizePaise) * tickSizePaise;
}

Paise roundUpToTick(Paise price) {
    return ((price + tickSizePaise - 1) / tickSizePaise) * tickSizePaise;
}

database::TradeChargeRecord chargeRecord(
    std::uint64_t tradeId, UserId userId, Side side, const ChargeBreakdown& charges
) {
    database::TradeChargeRecord record;
    record.tradeId = tradeId;
    record.userId = userId;
    record.side = toCode(side);
    record.brokerage = charges.brokerage;
    record.stt = charges.stt;
    record.exchangeCharge = charges.exchange;
    record.sebiFee = charges.sebi;
    record.stampDuty = charges.stamp;
    record.gst = charges.gst;
    record.total = charges.total;
    return record;
}

} // namespace

const char* toCode(Side side) noexcept {
    return side == Side::Buy ? "buy" : "sell";
}

const char* toCode(OrderType type) noexcept {
    switch (type) {
        case OrderType::Limit:      return "limit";
        case OrderType::Market:     return "market";
        case OrderType::StopLimit:  return "stop_limit";
        case OrderType::StopMarket: return "stop_market";
    }
    return "limit";
}

const char* toCode(Validity validity) noexcept {
    return validity == Validity::Ioc ? "ioc" : "day";
}

ExchangeService::ExchangeService(
    database::Database& database,
    std::mutex& databaseMutex,
    IdGenerator& ids,
    ExchangeConfig config
)
    : database_(database),
      databaseMutex_(databaseMutex),
      ids_(ids),
      config_(std::move(config)) {
    if (!config_.clock) {
        config_.clock = [] {
            return std::chrono::time_point_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now());
        };
    }
}

Timestamp ExchangeService::now() const {
    return config_.clock();
}

SessionState ExchangeService::session() const {
    {
        std::lock_guard<std::mutex> haltLock(haltMutex_);
        if (marketHalt_.has_value() && now() < marketHalt_->until) {
            return {false, "Halted",
                    "Trading is halted until " + istClock(marketHalt_->until) + ": " + marketHalt_->reason};
        }
    }
    return sessionState(now(), config_.session);
}

bool ExchangeService::marketHaltedNow() const {
    std::lock_guard<std::mutex> haltLock(haltMutex_);
    return marketHalt_.has_value() && now() < marketHalt_->until;
}

// =====================================================
// Recovery and end of day
// =====================================================

void ExchangeService::recover() {
    std::lock_guard<std::mutex> lock(mutex_);

    std::vector<database::Instrument> infos;
    std::vector<ExchangeOrder> working;
    std::vector<database::ExchangeTrade> trades;
    std::vector<database::PriceAlert> alerts;
    std::vector<database::GttOrder> gtts;
    std::map<std::string, Timestamp> priceCutoffs;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        infos = database_.loadInstruments();
        working = database_.loadWorkingOrders();
        alerts = database_.loadActiveAlerts();
        gtts = database_.loadActiveGtts();
        trades = database_.loadTradesSince(now() - std::chrono::hours(24 * 7));
        // Prices before a split or bonus are not comparable with later
        // ones (Milestone 36): those trades are left out of the stats.
        for (const auto& action : database_.loadCorporateActions("", "executed")) {
            if (action.type != "dividend" && action.executedAt.has_value()) {
                auto& cutoff = priceCutoffs[action.symbol];
                cutoff = std::max(cutoff, *action.executedAt);
            }
        }
        suspended_.clear();
        for (const auto& suspension : database_.loadTradingSuspensions()) {
            suspended_.insert(suspension.userId);
        }
        insiders_.clear();
        for (const auto& person : database_.loadDesignatedPersons()) {
            insiders_[person.userId].insert(person.symbol);
        }
        killSwitches_ = database_.loadActiveKillSwitches();
        const auto halt = database_.loadActiveMarketHalt();
        std::lock_guard<std::mutex> haltLock(haltMutex_);
        marketHalt_.reset();
        if (halt.has_value()) {
            marketHalt_ = MarketHaltState{halt->endsAt, halt->reason, halt->circuitLevel};
        }
    }

    instruments_.clear();
    for (const auto& info : infos) {
        Instrument instrument;
        instrument.info = info;
        instrument.band = priceBand(info.previousClose, effectiveBandPercent(info));
        instrument.stats = MarketStats(info.previousClose);
        instruments_.emplace(info.symbol, std::move(instrument));
    }

    for (const auto& trade : trades) {
        if (const auto cutoff = priceCutoffs.find(trade.symbol);
            cutoff != priceCutoffs.end() && trade.executedAt < cutoff->second) {
            continue;
        }
        const auto found = instruments_.find(trade.symbol);
        if (found != instruments_.end()) {
            found->second.stats.recordTrade(trade.price, trade.quantity, trade.executedAt);
        }
    }

    for (const auto& alert : alerts) {
        const auto found = instruments_.find(alert.symbol);
        if (found != instruments_.end()) {
            found->second.alerts.push_back(alert);
        }
    }

    for (const auto& gtt : gtts) {
        const auto found = instruments_.find(gtt.symbol);
        if (found != instruments_.end()) {
            found->second.gtts.push_back(gtt);
        }
    }
    gttPending_.clear();

    for (const auto& order : working) {
        const auto found = instruments_.find(order.symbol);
        if (found == instruments_.end()) {
            continue;
        }
        if (order.status == "trigger_pending") {
            found->second.stops.emplace(order.orderId, order);
        }
        else if (order.limitPrice.has_value()) {
            BookOrder resting;
            resting.id = order.orderId;
            resting.userId = order.userId;
            resting.side = sideOf(order);
            resting.price = *order.limitPrice;
            resting.remaining = order.quantity - order.filledQuantity;
            found->second.book.add(resting);
        }
    }

    currentDay_ = istDate(now());

    // The market maker is switched off: withdraw its orders.
    if (!config_.marketMaker) {
        for (auto& [symbol, instrument] : instruments_) {
            const auto makerOrders = instrument.book.ordersOf(std::nullopt);
            if (makerOrders.empty()) {
                continue;
            }
            const OrderBook bookBefore = instrument.book;
            const auto stopsBefore = instrument.stops;
            StepState step;
            for (const auto& resting : makerOrders) {
                ExchangeOrder& order = makerOrder(step, resting.id);
                instrument.book.cancel(resting.id);
                order.status = "cancelled";
                order.statusReason = "Market maker switched off";
            }
            commit(instrument, step, bookBefore, stopsBefore);
        }
    }

    // A new trading day began since the last end of day: run it now.
    bool stale = false;
    for (const auto& [symbol, instrument] : instruments_) {
        if (instrument.info.referenceDate != currentDay_) {
            stale = true;
        }
    }

    if (stale) {
        endOfDayLocked();
    }
    else {
        for (auto& [symbol, instrument] : instruments_) {
            replenishMarketMaker(instrument);
        }
    }
}

void ExchangeService::endOfDayIfNeeded() {
    if (istDate(now()) != currentDay_) {
        endOfDayLocked();
    }
}

std::size_t ExchangeService::runEndOfDay() {
    std::lock_guard<std::mutex> lock(mutex_);
    return endOfDayLocked();
}

std::size_t ExchangeService::endOfDayLocked() {
    const std::string today = istDate(now());

    std::vector<ExchangeOrder> working;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        working = database_.loadWorkingOrders();
    }

    StepState step;
    for (const auto& stored : working) {
        step.orders.emplace(stored.orderId, stored);
        releaseAndClose(step, step.orders.at(stored.orderId), "cancelled",
                        "Expired at end of day (DAY order)");
    }

    // Closing price: VWAP of the last 30 minutes of trading, as on NSE.
    std::map<std::string, Paise> closes;
    for (auto& [symbol, instrument] : instruments_) {
        Paise close = instrument.info.previousClose;
        if (const auto lastAt = instrument.stats.lastTradeAt()) {
            close = instrument.stats.vwapLastMinutes(*lastAt, 30)
                        .value_or(*instrument.stats.lastPrice());
        }
        closes[symbol] = close;
        step.batch.closingPrices.push_back({symbol, close, today});
    }

    for (auto& [id, order] : step.orders) {
        database::ExchangeOrderUpdate update;
        update.orderId = id;
        update.quantity = order.quantity;
        update.limitPrice = order.limitPrice;
        update.triggerPrice = order.triggerPrice;
        update.filledQuantity = order.filledQuantity;
        update.status = order.status;
        update.statusReason = order.statusReason;
        update.blocked = order.blocked;
        update.blockedQuantity = order.blockedQuantity;
        update.filledValue = order.filledValue;
        step.batch.orderUpdates.push_back(update);
    }

    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        database_.applyExchangeBatch(step.batch);
    }

    for (auto& [symbol, instrument] : instruments_) {
        instrument.book.clear();
        instrument.stops.clear();
        instrument.info.previousClose = closes[symbol];
        instrument.info.referenceDate = today;
        instrument.band = priceBand(closes[symbol], effectiveBandPercent(instrument.info));
        instrument.stats.setPreviousClose(closes[symbol]);
    }

    currentDay_ = today;

    for (auto& [symbol, instrument] : instruments_) {
        replenishMarketMaker(instrument);
    }

    return working.size();
}

// =====================================================
// Step state
// =====================================================

database::TradingAccount& ExchangeService::account(StepState& step, UserId userId) {
    auto found = step.accounts.find(userId);
    if (found != step.accounts.end()) {
        return found->second;
    }

    std::optional<database::TradingAccount> loaded;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        database_.ensureTradingAccount(userId);
        loaded = database_.loadTradingAccount(userId);
    }

    if (!loaded.has_value()) {
        throw std::runtime_error("Trading account could not be loaded.");
    }

    return step.accounts.emplace(userId, *loaded).first->second;
}

database::Holding& ExchangeService::holding(StepState& step, UserId userId, const std::string& symbol) {
    const auto key = std::make_pair(userId, symbol);
    auto found = step.holdings.find(key);
    if (found != step.holdings.end()) {
        return found->second;
    }

    std::optional<database::Holding> loaded;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        loaded = database_.loadHolding(userId, symbol);
    }

    database::Holding value = loaded.value_or(database::Holding{});
    value.symbol = symbol;
    return step.holdings.emplace(key, value).first->second;
}

ExchangeOrder& ExchangeService::makerOrder(StepState& step, std::uint64_t orderId) {
    auto found = step.orders.find(orderId);
    if (found != step.orders.end()) {
        return found->second;
    }

    std::optional<ExchangeOrder> loaded;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        loaded = database_.findExchangeOrder(orderId);
    }

    if (!loaded.has_value()) {
        throw std::runtime_error("Resting order is missing from the database.");
    }

    return step.orders.emplace(orderId, *loaded).first->second;
}

Paise ExchangeService::reservationPrice(const Instrument& instrument, const ExchangeOrder& order) const {
    if (hasLimit(order) && order.limitPrice.has_value()) {
        return *order.limitPrice;
    }
    return instrument.band.upper;
}

void ExchangeService::releaseAndClose(
    StepState& step,
    ExchangeOrder& order,
    const std::string& status,
    const std::string& reason
) {
    if (order.userId.has_value()) {
        if (order.blocked > 0) {
            account(step, *order.userId).blocked -= order.blocked;
            step.batch.blockedChanges.push_back({*order.userId, -order.blocked});
        }
        if (order.blockedQuantity > 0) {
            holding(step, *order.userId, order.symbol).blockedQuantity -= order.blockedQuantity;
            step.batch.holdingChanges.push_back(
                {*order.userId, order.symbol, 0, -order.blockedQuantity, 0, 0});
        }
    }

    order.blocked = 0;
    order.blockedQuantity = 0;
    order.status = status;
    order.statusReason = reason;
}

// =====================================================
// Matching and settlement
// =====================================================

void ExchangeService::execute(Instrument& instrument, StepState& step, std::uint64_t orderId) {
    ExchangeOrder& order = step.orders.at(orderId);
    const Side side = sideOf(order);

    // Market orders are protected: they only fill inside the price band.
    const Paise limit = hasLimit(order)
        ? *order.limitPrice
        : (side == Side::Buy ? instrument.band.upper : instrument.band.lower);

    const MatchResult result = instrument.book.match(
        side, order.userId, order.quantity - order.filledQuantity, limit);

    for (const auto& fill : result.fills) {
        settleFill(instrument, step, order, fill);
    }

    ExchangeOrder& current = step.orders.at(orderId);

    if (result.remaining == 0) {
        current.status = "filled";
        current.statusReason.clear();
        return;
    }

    if (result.selfTradePrevented) {
        releaseAndClose(step, current, "cancelled",
            "Self-trade prevented: the rest would have traded with your own order");
        return;
    }

    if (!hasLimit(current)) {
        releaseAndClose(step, current, "cancelled",
            "No more orders to trade with inside today's price band");
        return;
    }

    if (current.validity == "ioc") {
        releaseAndClose(step, current, "cancelled", "IOC: unfilled quantity cancelled");
        return;
    }

    BookOrder resting;
    resting.id = current.orderId;
    resting.userId = current.userId;
    resting.side = side;
    resting.price = *current.limitPrice;
    resting.remaining = result.remaining;
    instrument.book.add(resting);

    current.status = current.filledQuantity > 0 ? "partially_filled" : "open";
}

void ExchangeService::settleFill(
    Instrument& instrument,
    StepState& step,
    ExchangeOrder& taker,
    const Fill& fill
) {
    ExchangeOrder& maker = makerOrder(step, fill.makerOrderId);
    ExchangeOrder& buyOrder = taker.side == "buy" ? taker : maker;
    ExchangeOrder& sellOrder = taker.side == "buy" ? maker : taker;

    const Paise value = fill.price * fill.quantity;
    const Timestamp executedAt = now();

    database::ExchangeTrade trade;
    trade.tradeId = ids_.next();
    trade.symbol = instrument.info.symbol;
    trade.price = fill.price;
    trade.quantity = fill.quantity;
    trade.buyOrderId = buyOrder.orderId;
    trade.sellOrderId = sellOrder.orderId;
    trade.buyerUserId = buyOrder.userId;
    trade.sellerUserId = sellOrder.userId;
    trade.aggressor = taker.side;
    trade.executedAt = executedAt;
    trade.settlementDate = settlementDate(executedAt);
    step.batch.trades.push_back(trade);
    step.trades.push_back(trade);

    for (ExchangeOrder* order : {&buyOrder, &sellOrder}) {
        order->filledQuantity += fill.quantity;
        order->filledValue += value;
    }
    maker.status = fill.makerRemaining == 0 ? "filled" : "partially_filled";

    // ---- Buyer: pays value + charges, receives shares ----
    if (buyOrder.userId.has_value()) {
        const UserId buyer = *buyOrder.userId;
        const ChargeBreakdown charges = computeCharges(Side::Buy, value);
        step.batch.charges.push_back(chargeRecord(trade.tradeId, buyer, Side::Buy, charges));
        step.batch.cashMoves.push_back({buyer, "buy", value, false, trade.tradeId});
        step.batch.cashMoves.push_back({buyer, "charges", charges.total, false, trade.tradeId});

        database::TradingAccount& cash = account(step, buyer);

        // Keep blocked exactly what the rest of the order still needs.
        // For the resting order, the book's remaining quantity decides.
        const Quantity remaining = &buyOrder == &maker
            ? fill.makerRemaining
            : buyOrder.quantity - buyOrder.filledQuantity;
        const Paise keep = remaining > 0
            ? std::min(buyOrder.blocked,
                       buyReservation(remaining, reservationPrice(instrument, buyOrder)))
            : 0;
        Paise release = buyOrder.blocked - keep;

        const Paise cost = value + charges.total;
        const Paise free = cash.cash - cash.blocked;
        if (cost > release + free) {
            // Rounding left the release a few paise short: take it from
            // the order's remaining block (which has a Rs 5 cushion).
            release = std::min(buyOrder.blocked, cost - free);
        }

        buyOrder.blocked -= release;
        cash.blocked -= release;
        cash.cash -= cost;
        step.batch.blockedChanges.push_back({buyer, -release});

        if (cash.cash < cash.blocked || cash.cash < 0) {
            throw std::runtime_error("Trading account would be overdrawn.");
        }

        database::Holding& shares = holding(step, buyer, instrument.info.symbol);
        shares.quantity += fill.quantity;
        shares.cost += value;
        step.batch.holdingChanges.push_back(
            {buyer, instrument.info.symbol, fill.quantity, 0, value, 0});
    }

    // ---- Seller: delivers shares, receives value - charges ----
    if (sellOrder.userId.has_value()) {
        const UserId seller = *sellOrder.userId;
        const ChargeBreakdown charges = computeCharges(Side::Sell, value);
        step.batch.charges.push_back(chargeRecord(trade.tradeId, seller, Side::Sell, charges));
        step.batch.cashMoves.push_back({seller, "sell", value, true, trade.tradeId});
        step.batch.cashMoves.push_back({seller, "charges", charges.total, false, trade.tradeId});

        account(step, seller).cash += value - charges.total;

        database::Holding& shares = holding(step, seller, instrument.info.symbol);
        if (shares.quantity < fill.quantity || shares.blockedQuantity < fill.quantity) {
            throw std::runtime_error("Seller's blocked shares are missing.");
        }

        // Average cost: the sold shares take their share of the cost.
        const Paise costPortion = shares.cost * fill.quantity / shares.quantity;
        shares.quantity -= fill.quantity;
        shares.blockedQuantity -= fill.quantity;
        shares.cost -= costPortion;
        shares.realizedPnl += value - costPortion;
        sellOrder.blockedQuantity -= fill.quantity;

        step.batch.holdingChanges.push_back({
            seller, instrument.info.symbol, -fill.quantity, -fill.quantity,
            -costPortion, value - costPortion});
    }
}

void ExchangeService::commit(
    Instrument& instrument,
    StepState& step,
    const OrderBook& bookBefore,
    const std::map<std::uint64_t, ExchangeOrder>& stopsBefore
) {
    std::set<std::uint64_t> stored;
    {
        // Which orders already exist in the database?
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        for (const auto& [id, order] : step.orders) {
            if (database_.findExchangeOrder(id).has_value()) {
                stored.insert(id);
            }
        }
    }

    for (const auto& [id, order] : step.orders) {
        if (stored.count(id) == 0) {
            step.batch.newOrders.push_back(order);
        }
        else {
            database::ExchangeOrderUpdate update;
            update.orderId = id;
            update.quantity = order.quantity;
            update.limitPrice = order.limitPrice;
            update.triggerPrice = order.triggerPrice;
            update.filledQuantity = order.filledQuantity;
            update.status = order.status;
            update.statusReason = order.statusReason;
            update.blocked = order.blocked;
            update.blockedQuantity = order.blockedQuantity;
            update.filledValue = order.filledValue;
            step.batch.orderUpdates.push_back(update);
        }
    }

    try {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        database_.applyExchangeBatch(step.batch);
    }
    catch (...) {
        instrument.book = bookBefore;
        instrument.stops = stopsBefore;
        throw;
    }

    for (const auto& trade : step.trades) {
        instrument.stats.recordTrade(trade.price, trade.quantity, trade.executedAt);
    }

    if (!step.trades.empty()) {
        checkAlerts(instrument);
        if (!instrument.gtts.empty()) {
            gttPending_.insert(instrument.info.symbol);
        }
    }
}

void ExchangeService::checkAlerts(Instrument& instrument) {
    const auto last = instrument.stats.lastPrice();
    if (!last.has_value() || instrument.alerts.empty()) {
        return;
    }

    std::vector<std::uint64_t> triggered;
    std::vector<database::PriceAlert> remaining;
    for (const auto& alert : instrument.alerts) {
        const bool hit = alert.direction == "above" ? *last >= alert.price : *last <= alert.price;
        if (hit) {
            triggered.push_back(alert.alertId);
        }
        else {
            remaining.push_back(alert);
        }
    }

    if (triggered.empty()) {
        return;
    }

    // A failed alert update must not undo the trades already saved;
    // the alerts stay active and are checked again on the next trade.
    try {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        database_.markAlertsTriggered(triggered, *last);
        instrument.alerts = std::move(remaining);
    }
    catch (const std::exception&) {
    }
}

void ExchangeService::triggerStops(Instrument& instrument) {
    // Each triggered order may move the price and trigger more.
    for (int round = 0; round < 100; ++round) {
        const auto last = instrument.stats.lastPrice();
        if (!last.has_value()) {
            return;
        }

        std::optional<std::uint64_t> triggered;
        for (const auto& [id, stop] : instrument.stops) {
            const bool hit = stop.side == "buy" ? *last >= *stop.triggerPrice
                                                : *last <= *stop.triggerPrice;
            if (hit) {
                triggered = id;
                break;
            }
        }

        if (!triggered.has_value()) {
            return;
        }

        const OrderBook bookBefore = instrument.book;
        const auto stopsBefore = instrument.stops;
        instrument.stops.erase(*triggered);

        StepState step;
        ExchangeOrder& order = makerOrder(step, *triggered);
        if (order.status != "trigger_pending") {
            continue;   // already handled elsewhere
        }
        order.status = "open";
        order.statusReason = "Triggered at " + std::to_string(*last) + " paise";

        execute(instrument, step, order.orderId);
        commit(instrument, step, bookBefore, stopsBefore);
    }
}

void ExchangeService::replenishMarketMaker(Instrument& instrument) {
    if (!config_.marketMaker) {
        return;
    }

    const Paise reference = instrument.stats.lastPrice().value_or(instrument.info.previousClose);
    // Quotes 0.05% apart, at least one tick.
    const Paise step = std::max(tickSizePaise, roundDownToTick(reference / 2000));

    std::set<Paise> prices;
    const Depth current = instrument.book.depth(1000);
    for (const auto& level : current.bids) prices.insert(level.price);
    for (const auto& level : current.asks) prices.insert(level.price);

    const OrderBook bookBefore = instrument.book;
    const auto stopsBefore = instrument.stops;
    StepState state;
    const Timestamp created = now();

    for (const Side side : {Side::Buy, Side::Sell}) {
        std::size_t levels = instrument.book.levelCount(side);

        for (int k = 1; levels < marketMakerLevels && k <= 40; ++k) {
            const Paise price = side == Side::Buy
                ? roundDownToTick(reference - k * step)
                : roundUpToTick(reference + k * step);

            if (price < instrument.band.lower || price > instrument.band.upper ||
                prices.count(price) != 0) {
                continue;
            }

            const auto bestBid = instrument.book.bestBid();
            const auto bestAsk = instrument.book.bestAsk();
            if (side == Side::Buy && bestAsk.has_value() && price >= *bestAsk) {
                continue;
            }
            if (side == Side::Sell && bestBid.has_value() && price <= *bestBid) {
                continue;
            }

            ExchangeOrder order;
            order.orderId = ids_.next();
            order.symbol = instrument.info.symbol;
            order.side = toCode(side);
            order.orderType = "limit";
            order.validity = "day";
            order.quantity = 25 * (k + 1);
            order.limitPrice = price;
            order.status = "open";
            order.createdAt = created;
            order.updatedAt = created;
            state.orders.emplace(order.orderId, order);

            BookOrder resting;
            resting.id = order.orderId;
            resting.side = side;
            resting.price = price;
            resting.remaining = order.quantity;
            instrument.book.add(resting);

            prices.insert(price);
            ++levels;
        }
    }

    if (!state.orders.empty()) {
        commit(instrument, state, bookBefore, stopsBefore);
    }
}

// =====================================================
// Orders
// =====================================================

PlaceOrderResult ExchangeService::reject(const std::string& code, const std::string& message) const {
    PlaceOrderResult result;
    result.status = PlaceStatus::Rejected;
    result.code = code;
    result.message = message;
    return result;
}

PlaceOrderResult ExchangeService::placeOrder(const PlaceOrderRequest& request) {
    std::lock_guard<std::mutex> lock(mutex_);
    endOfDayIfNeeded();

    PlaceOrderResult result = placeOrderLocked(request);
    runPendingGtts();
    return result;
}

PlaceOrderResult ExchangeService::placeOrderLocked(const PlaceOrderRequest& request) {
    if (marketHaltedNow()) {
        return reject("MARKET_HALTED", session().message);
    }

    const SessionState state = session();
    if (!state.open) {
        return reject("MARKET_CLOSED", state.message);
    }

    const auto found = instruments_.find(request.symbol);
    if (found == instruments_.end()) {
        return reject("UNKNOWN_SYMBOL", "No instrument with that symbol.");
    }
    Instrument& instrument = found->second;

    if (request.userId == 0) {
        return reject("INVALID_USER", "A user is required.");
    }

    if (auto blocked = tradingBlocked(request.userId, instrument, toCode(request.side))) {
        return *blocked;
    }

    if (instrument.info.surveillanceStage == "asm2" &&
        (request.type == OrderType::Market || request.type == OrderType::StopMarket)) {
        return reject("LIMIT_ONLY",
            request.symbol + " is under ASM stage 2: only limit orders are allowed.");
    }

    if (request.quantity <= 0 || request.quantity > config_.maximumQuantity) {
        return reject("INVALID_QUANTITY",
            "Quantity must be between 1 and " + std::to_string(config_.maximumQuantity) + ".");
    }

    if (!request.clientOrderId.empty()) {
        std::optional<ExchangeOrder> existing;
        {
            std::lock_guard<std::mutex> databaseLock(databaseMutex_);
            existing = database_.findOrderByClientId(request.userId, request.clientOrderId);
        }
        if (existing.has_value()) {
            PlaceOrderResult result;
            result.status = PlaceStatus::Duplicate;
            result.message = "This order was already placed.";
            result.order = *existing;
            return result;
        }
    }

    const bool needsLimit = request.type == OrderType::Limit || request.type == OrderType::StopLimit;
    const bool needsTrigger = request.type == OrderType::StopLimit || request.type == OrderType::StopMarket;

    if (needsLimit != request.limitPrice.has_value()) {
        return reject("INVALID_PRICE", needsLimit
            ? "A limit price is required for this order type."
            : "Market orders take no limit price.");
    }

    if (needsTrigger != request.triggerPrice.has_value()) {
        return reject("INVALID_TRIGGER", needsTrigger
            ? "A trigger price is required for stop-loss orders."
            : "Only stop-loss orders take a trigger price.");
    }

    const PriceBand band = instrument.band;
    auto inBand = [&](Paise price) { return price >= band.lower && price <= band.upper; };

    for (const auto& price : {request.limitPrice, request.triggerPrice}) {
        if (!price.has_value()) {
            continue;
        }
        if (!onTick(*price)) {
            return reject("INVALID_TICK", "Prices must be in steps of Rs 0.05.");
        }
        if (!inBand(*price)) {
            return reject("PRICE_OUT_OF_BAND",
                "Price must be within today's band of " + std::to_string(band.lower) +
                "-" + std::to_string(band.upper) + " paise.");
        }
    }

    if (needsTrigger) {
        const Paise reference = instrument.stats.lastPrice().value_or(instrument.info.previousClose);
        const Paise trigger = *request.triggerPrice;
        if (request.side == Side::Buy ? trigger <= reference : trigger >= reference) {
            return reject("INVALID_TRIGGER", request.side == Side::Buy
                ? "A buy stop-loss triggers when the price rises: its trigger must be above the last price."
                : "A sell stop-loss triggers when the price falls: its trigger must be below the last price.");
        }
        if (request.type == OrderType::StopLimit &&
            (request.side == Side::Buy ? *request.limitPrice < trigger : *request.limitPrice > trigger)) {
            return reject("INVALID_PRICE", request.side == Side::Buy
                ? "For a buy stop-loss the limit price must be at or above the trigger."
                : "For a sell stop-loss the limit price must be at or below the trigger.");
        }
    }

    ExchangeOrder order;
    order.orderId = ids_.next();
    order.userId = request.userId;
    order.clientOrderId = request.clientOrderId;
    order.symbol = request.symbol;
    order.side = toCode(request.side);
    order.orderType = toCode(request.type);
    order.validity = toCode(request.validity);
    order.quantity = request.quantity;
    order.limitPrice = request.limitPrice;
    order.triggerPrice = request.triggerPrice;
    order.status = needsTrigger ? "trigger_pending" : "open";
    order.createdAt = now();
    order.updatedAt = order.createdAt;

    const Paise pricedAt = request.side == Side::Buy
        ? reservationPrice(instrument, order)
        : request.limitPrice.value_or(band.lower);

    if (request.quantity * pricedAt > config_.maximumOrderValue) {
        return reject("ORDER_TOO_LARGE", "Orders are limited to Rs 1 crore in value.");
    }

    StepState step;

    if (request.side == Side::Buy) {
        database::TradingAccount& cash = account(step, request.userId);
        const Paise required = buyReservation(request.quantity, pricedAt);
        if (cash.cash - cash.blocked < required) {
            return reject("INSUFFICIENT_FUNDS",
                "Not enough trading balance. This order needs " + std::to_string(required) +
                " paise including charges; available is " +
                std::to_string(cash.cash - cash.blocked) + " paise.");
        }
        order.blocked = required;
        cash.blocked += required;
        step.batch.blockedChanges.push_back({request.userId, required});
    }
    else {
        database::Holding& shares = holding(step, request.userId, request.symbol);
        if (shares.quantity - shares.blockedQuantity < request.quantity) {
            return reject("INSUFFICIENT_HOLDINGS",
                "You can sell only shares you hold and have not already put up for sale (" +
                std::to_string(shares.quantity - shares.blockedQuantity) + " available).");
        }
        order.blockedQuantity = request.quantity;
        shares.blockedQuantity += request.quantity;
        step.batch.holdingChanges.push_back(
            {request.userId, request.symbol, 0, request.quantity, 0, 0});
    }

    step.orders.emplace(order.orderId, order);

    const OrderBook bookBefore = instrument.book;
    const auto stopsBefore = instrument.stops;

    if (needsTrigger) {
        instrument.stops.emplace(order.orderId, order);
    }
    else {
        execute(instrument, step, order.orderId);
    }

    commit(instrument, step, bookBefore, stopsBefore);

    PlaceOrderResult result;
    result.status = PlaceStatus::Accepted;
    result.order = step.orders.at(order.orderId);
    result.trades = step.trades;

    // Later steps (stop triggers, market-maker quotes) are separate
    // transactions; a failure there does not undo this order.
    try {
        triggerStops(instrument);
        replenishMarketMaker(instrument);
    }
    catch (const std::exception&) {
    }

    return result;
}

CancelStatus ExchangeService::cancelOrder(UserId userId, std::uint64_t orderId, ExchangeOrder& cancelled) {
    std::lock_guard<std::mutex> lock(mutex_);
    endOfDayIfNeeded();
    return cancelLocked(userId, orderId, "Cancelled by you", cancelled);
}

CancelStatus ExchangeService::cancelLocked(
    UserId userId,
    std::uint64_t orderId,
    const std::string& reason,
    ExchangeOrder& cancelled
) {
    std::optional<ExchangeOrder> stored;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        stored = database_.findExchangeOrder(orderId);
    }

    if (!stored.has_value()) {
        return CancelStatus::NotFound;
    }
    if (!stored->userId.has_value() || *stored->userId != userId) {
        return CancelStatus::NotOwner;
    }
    if (!isWorking(stored->status)) {
        return CancelStatus::NotWorking;
    }

    const auto found = instruments_.find(stored->symbol);
    if (found == instruments_.end()) {
        return CancelStatus::NotFound;
    }
    Instrument& instrument = found->second;

    const OrderBook bookBefore = instrument.book;
    const auto stopsBefore = instrument.stops;

    instrument.book.cancel(orderId);
    instrument.stops.erase(orderId);

    StepState step;
    step.orders.emplace(orderId, *stored);
    releaseAndClose(step, step.orders.at(orderId), "cancelled", reason);

    commit(instrument, step, bookBefore, stopsBefore);
    cancelled = step.orders.at(orderId);

    try {
        replenishMarketMaker(instrument);
    }
    catch (const std::exception&) {
    }

    return CancelStatus::Cancelled;
}

FundsStatus ExchangeService::transferFunds(
    UserId userId,
    AccountId paymentAccountId,
    Paise amount,
    bool toTrading
) {
    // Held so trading cash cannot change in the middle of an order.
    std::lock_guard<std::mutex> lock(mutex_);
    std::lock_guard<std::mutex> databaseLock(databaseMutex_);

    database_.ensureTradingAccount(userId);
    switch (database_.transferTradingFunds(userId, paymentAccountId, amount, toTrading)) {
        case database::TradingTransferResult::Done:              return FundsStatus::Done;
        case database::TradingTransferResult::InsufficientFunds: return FundsStatus::InsufficientFunds;
        case database::TradingTransferResult::AccountFrozen:     return FundsStatus::AccountFrozen;
    }
    return FundsStatus::InsufficientFunds;
}

// =====================================================
// Order modification
// =====================================================

PlaceOrderResult ExchangeService::modifyOrder(const ModifyOrderRequest& request) {
    std::lock_guard<std::mutex> lock(mutex_);
    endOfDayIfNeeded();

    if (marketHaltedNow()) {
        return reject("MARKET_HALTED", session().message);
    }

    const SessionState state = session();
    if (!state.open) {
        return reject("MARKET_CLOSED", state.message);
    }

    std::optional<ExchangeOrder> stored;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        stored = database_.findExchangeOrder(request.orderId);
    }

    if (!stored.has_value() || !stored->userId.has_value() || *stored->userId != request.userId) {
        return reject("NOT_FOUND", "Order was not found.");
    }
    if (!isWorking(stored->status)) {
        return reject("NOT_WORKING", "This order is no longer open.");
    }
    const auto found = instruments_.find(stored->symbol);
    if (found == instruments_.end()) {
        return reject("NOT_FOUND", "Order was not found.");
    }
    Instrument& instrument = found->second;

    if (auto blocked = tradingBlocked(request.userId, instrument, stored->side)) {
        return *blocked;
    }

    const bool pending = stored->status == "trigger_pending";
    const bool limitType = hasLimit(*stored);
    const bool stopType = stored->orderType == "stop_limit" || stored->orderType == "stop_market";

    if (request.limitPrice.has_value() && !limitType) {
        return reject("INVALID_PRICE", "Market orders take no limit price.");
    }
    if (request.triggerPrice.has_value() && !(stopType && pending)) {
        return reject("INVALID_TRIGGER", "Only a stop-loss order waiting for its trigger has a trigger price.");
    }

    const Quantity quantity = request.quantity.value_or(stored->quantity);
    const std::optional<Paise> limit = request.limitPrice.has_value() ? request.limitPrice : stored->limitPrice;
    const std::optional<Paise> trigger = request.triggerPrice.has_value() ? request.triggerPrice : stored->triggerPrice;

    if (quantity <= stored->filledQuantity || quantity > config_.maximumQuantity) {
        return reject("INVALID_QUANTITY",
            "The new quantity must be more than the " + std::to_string(stored->filledQuantity) +
            " already filled and at most " + std::to_string(config_.maximumQuantity) + ".");
    }

    if (quantity == stored->quantity && limit == stored->limitPrice && trigger == stored->triggerPrice) {
        return reject("NO_CHANGE", "Nothing to change.");
    }

    const PriceBand band = instrument.band;
    for (const auto& price : {request.limitPrice, request.triggerPrice}) {
        if (!price.has_value()) {
            continue;
        }
        if (!onTick(*price)) {
            return reject("INVALID_TICK", "Prices must be in steps of Rs 0.05.");
        }
        if (*price < band.lower || *price > band.upper) {
            return reject("PRICE_OUT_OF_BAND", "Price must be within today's price band.");
        }
    }

    const Side side = sideOf(*stored);
    if (pending && trigger.has_value()) {
        const Paise reference = instrument.stats.lastPrice().value_or(instrument.info.previousClose);
        if (side == Side::Buy ? *trigger <= reference : *trigger >= reference) {
            return reject("INVALID_TRIGGER", side == Side::Buy
                ? "A buy stop-loss trigger must be above the last price."
                : "A sell stop-loss trigger must be below the last price.");
        }
        if (stored->orderType == "stop_limit" &&
            (side == Side::Buy ? *limit < *trigger : *limit > *trigger)) {
            return reject("INVALID_PRICE", side == Side::Buy
                ? "For a buy stop-loss the limit price must be at or above the trigger."
                : "For a sell stop-loss the limit price must be at or below the trigger.");
        }
    }

    StepState step;
    ExchangeOrder& order = step.orders.emplace(stored->orderId, *stored).first->second;
    const Quantity remaining = quantity - order.filledQuantity;
    const Paise oldLimit = order.limitPrice.value_or(0);

    order.quantity = quantity;
    order.limitPrice = limit;
    order.triggerPrice = trigger;

    // Re-block exactly what the changed order needs.
    if (side == Side::Buy) {
        database::TradingAccount& cash = account(step, request.userId);
        const Paise required = buyReservation(remaining, reservationPrice(instrument, order));
        const Paise delta = required - order.blocked;
        if (delta > 0 && cash.cash - cash.blocked < delta) {
            return reject("INSUFFICIENT_FUNDS",
                "Not enough trading balance for the larger order (" + std::to_string(delta) +
                " paise more needed).");
        }
        order.blocked = required;
        cash.blocked += delta;
        step.batch.blockedChanges.push_back({request.userId, delta});
    }
    else {
        database::Holding& shares = holding(step, request.userId, order.symbol);
        const Quantity delta = remaining - order.blockedQuantity;
        if (delta > 0 && shares.quantity - shares.blockedQuantity < delta) {
            return reject("INSUFFICIENT_HOLDINGS", "You do not hold enough free shares for the larger order.");
        }
        order.blockedQuantity = remaining;
        shares.blockedQuantity += delta;
        step.batch.holdingChanges.push_back({request.userId, order.symbol, 0, delta, 0, 0});
    }

    order.statusReason = "Modified";

    const OrderBook bookBefore = instrument.book;
    const auto stopsBefore = instrument.stops;

    if (pending) {
        instrument.stops[order.orderId] = order;
    }
    else if (order.limitPrice.value_or(0) == oldLimit && quantity < stored->quantity) {
        // Only the quantity went down: the order keeps its place.
        instrument.book.reduce(order.orderId, remaining);
    }
    else {
        // New price or more quantity: back of the queue, and it may now
        // cross the book and trade.
        instrument.book.cancel(order.orderId);
        execute(instrument, step, order.orderId);
    }

    commit(instrument, step, bookBefore, stopsBefore);

    PlaceOrderResult result;
    result.status = PlaceStatus::Accepted;
    result.message = "Order modified.";
    result.order = step.orders.at(order.orderId);
    result.trades = step.trades;

    try {
        triggerStops(instrument);
        replenishMarketMaker(instrument);
    }
    catch (const std::exception&) {
    }

    runPendingGtts();
    return result;
}

// =====================================================
// Price alerts
// =====================================================

AlertStatus ExchangeService::createAlert(
    UserId userId,
    const std::string& symbol,
    bool above,
    Paise price,
    std::uint64_t& alertId
) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return AlertStatus::UnknownSymbol;
    }
    Instrument& instrument = found->second;

    const Paise last = instrument.stats.lastPrice().value_or(instrument.info.previousClose);
    if (above ? price <= last : price >= last) {
        return AlertStatus::AlreadyCrossed;
    }

    database::PriceAlert alert;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        if (database_.countActiveAlerts(userId) >= 20) {
            return AlertStatus::TooMany;
        }
        alert.alertId = database_.createPriceAlert(userId, symbol, above ? "above" : "below", price);
    }

    alert.userId = userId;
    alert.symbol = symbol;
    alert.direction = above ? "above" : "below";
    alert.price = price;
    alert.status = "active";
    alert.createdAt = now();
    instrument.alerts.push_back(alert);

    alertId = alert.alertId;
    return AlertStatus::Created;
}

bool ExchangeService::cancelAlert(UserId userId, std::uint64_t alertId) {
    std::lock_guard<std::mutex> lock(mutex_);

    bool cancelled = false;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        cancelled = database_.cancelPriceAlert(userId, alertId);
    }

    if (cancelled) {
        for (auto& [symbol, instrument] : instruments_) {
            std::erase_if(instrument.alerts, [&](const database::PriceAlert& alert) {
                return alert.alertId == alertId;
            });
        }
    }

    return cancelled;
}

// =====================================================
// Simulated market activity and indices
// =====================================================

std::size_t ExchangeService::simulateActivity() {
    std::lock_guard<std::mutex> lock(mutex_);
    endOfDayIfNeeded();

    if (!config_.marketMaker || instruments_.empty() || !session().open) {
        return 0;
    }

    auto chosen = instruments_.begin();
    std::advance(chosen, static_cast<long>(random_() % instruments_.size()));
    Instrument& instrument = chosen->second;
    if (instrument.info.tradingHalted) {
        return 0;
    }

    // A random walk that leans back towards the previous close, so prices
    // wander but rarely run to the edge of the band.
    const Paise reference = instrument.stats.lastPrice().value_or(instrument.info.previousClose);
    const double gap = static_cast<double>(instrument.info.previousClose - reference) /
                       static_cast<double>(instrument.info.previousClose);
    const double buyChance = std::clamp(0.5 + gap * 8.0, 0.25, 0.75);
    const Side side = std::uniform_real_distribution<double>(0, 1)(random_) < buyChance
        ? Side::Buy : Side::Sell;

    ExchangeOrder order;
    order.orderId = ids_.next();
    order.symbol = instrument.info.symbol;
    order.side = toCode(side);
    order.orderType = "market";
    order.validity = "ioc";
    order.quantity = 1 + static_cast<Quantity>(random_() % 60);
    order.status = "open";
    order.createdAt = now();
    order.updatedAt = order.createdAt;

    const OrderBook bookBefore = instrument.book;
    const auto stopsBefore = instrument.stops;

    StepState step;
    step.orders.emplace(order.orderId, order);
    execute(instrument, step, order.orderId);
    commit(instrument, step, bookBefore, stopsBefore);

    try {
        triggerStops(instrument);
        replenishMarketMaker(instrument);
    }
    catch (const std::exception&) {
    }
    runPendingGtts();

    return step.trades.size();
}

std::vector<IndexValue> ExchangeService::indices() {
    std::lock_guard<std::mutex> lock(mutex_);

    struct Sum {
        double now = 0;
        double previous = 0;
        std::size_t count = 0;
    };

    Sum all;
    std::map<std::string, Sum> sectors;

    for (const auto& [symbol, instrument] : instruments_) {
        const Paise base = instrument.info.basePrice > 0 ? instrument.info.basePrice
                                                         : instrument.info.previousClose;
        const double last = static_cast<double>(
            instrument.stats.lastPrice().value_or(instrument.info.previousClose));
        const double ratioNow = last / static_cast<double>(base);
        const double ratioPrevious = static_cast<double>(instrument.info.previousClose) /
                                     static_cast<double>(base);

        for (Sum* sum : {&all, &sectors[instrument.info.sector]}) {
            sum->now += ratioNow;
            sum->previous += ratioPrevious;
            ++sum->count;
        }
    }

    std::vector<IndexValue> result;
    auto add = [&](const std::string& name, const std::string& sector, const Sum& sum) {
        if (sum.count == 0) {
            return;
        }
        IndexValue index;
        index.name = name;
        index.sector = sector;
        index.value = 10'000.0 * sum.now / static_cast<double>(sum.count);
        index.previousClose = 10'000.0 * sum.previous / static_cast<double>(sum.count);
        index.constituents = sum.count;
        result.push_back(index);
    };

    add("FINSHIELD", "", all);
    for (const auto& [sector, sum] : sectors) {
        std::string upper;
        for (const char character : sector) {
            upper.push_back(character == ' ' ? ' ' : static_cast<char>(std::toupper(
                static_cast<unsigned char>(character))));
        }
        add("FS " + upper, sector, sum);
    }

    return result;
}

// =====================================================
// Market data
// =====================================================

std::vector<InstrumentQuote> ExchangeService::quotes() {
    std::vector<InstrumentQuote> result;
    std::vector<std::string> symbols;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [symbol, instrument] : instruments_) {
            symbols.push_back(symbol);
        }
    }
    for (const auto& symbol : symbols) {
        if (auto item = quote(symbol)) {
            result.push_back(std::move(*item));
        }
    }
    return result;
}

std::optional<InstrumentQuote> ExchangeService::quote(const std::string& symbol) {
    std::lock_guard<std::mutex> lock(mutex_);
    endOfDayIfNeeded();

    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return std::nullopt;
    }
    const Instrument& instrument = found->second;

    InstrumentQuote quote;
    quote.symbol = symbol;
    quote.name = instrument.info.name;
    quote.sector = instrument.info.sector;
    quote.previousClose = instrument.info.previousClose;
    quote.band = instrument.band;
    quote.surveillanceStage = instrument.info.surveillanceStage;
    quote.surveillanceReason = instrument.info.surveillanceReason;
    quote.halted = instrument.info.tradingHalted;
    quote.haltReason = instrument.info.haltReason;
    quote.tradingWindowClosed = instrument.info.tradingWindowClosed;
    quote.lastPrice = instrument.stats.lastPrice();
    quote.bestBid = instrument.book.bestBid();
    quote.bestAsk = instrument.book.bestAsk();

    if (instrument.stats.day() == currentDay_) {
        quote.open = instrument.stats.dayOpen();
        quote.high = instrument.stats.dayHigh();
        quote.low = instrument.stats.dayLow();
        quote.volume = instrument.stats.dayVolume();
        quote.turnover = instrument.stats.dayTurnover();
    }

    return quote;
}

std::optional<Depth> ExchangeService::depth(const std::string& symbol, std::size_t levels) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return std::nullopt;
    }
    return found->second.book.depth(levels);
}

std::optional<std::vector<Candle>> ExchangeService::candles(const std::string& symbol, std::size_t count) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return std::nullopt;
    }
    return found->second.stats.candles(count);
}

bool ExchangeService::knows(const std::string& symbol) {
    std::lock_guard<std::mutex> lock(mutex_);
    return instruments_.count(symbol) != 0;
}

std::optional<Paise> ExchangeService::referencePrice(const std::string& symbol) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return std::nullopt;
    }
    return found->second.stats.lastPrice().value_or(found->second.info.previousClose);
}

// =====================================================
// Market surveillance hooks (Milestone 35)
// =====================================================

bool ExchangeService::setSurveillanceStage(
    const std::string& symbol,
    const std::string& stage,
    const std::string& reason,
    std::optional<UserId> actorUserId
) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return false;
    }

    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        if (!database_.setSurveillanceStage(symbol, stage, reason, actorUserId)) {
            return false;
        }
    }

    Instrument& instrument = found->second;
    instrument.info.surveillanceStage = stage;
    instrument.info.surveillanceReason = stage == "none" ? "" : reason;
    instrument.band = priceBand(instrument.info.previousClose, effectiveBandPercent(instrument.info));
    return true;
}

std::string ExchangeService::surveillanceStage(const std::string& symbol) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = instruments_.find(symbol);
    return found == instruments_.end() ? "" : found->second.info.surveillanceStage;
}

std::size_t ExchangeService::setTradingSuspended(
    UserId userId,
    bool suspended,
    const std::string& reason,
    std::optional<UserId> actorUserId,
    bool& changed
) {
    std::lock_guard<std::mutex> lock(mutex_);

    std::vector<ExchangeOrder> working;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        changed = database_.setTradingSuspension(userId, suspended, reason, actorUserId);
        if (suspended) {
            working = database_.loadUserOrders(userId, true, 500);
        }
    }

    if (suspended) {
        suspended_.insert(userId);
    }
    else {
        suspended_.erase(userId);
        return 0;
    }

    // A suspended account's open orders are cancelled, as a broker would.
    std::size_t cancelledCount = 0;
    for (const auto& order : working) {
        ExchangeOrder cancelled;
        if (cancelLocked(userId, order.orderId, "Cancelled: trading suspended by surveillance",
                         cancelled) == CancelStatus::Cancelled) {
            ++cancelledCount;
        }
    }
    return cancelledCount;
}

bool ExchangeService::isSuspended(UserId userId) {
    std::lock_guard<std::mutex> lock(mutex_);
    return suspended_.count(userId) != 0;
}

// =====================================================
// Market integrity (Milestone 35)
// =====================================================

std::optional<PlaceOrderResult> ExchangeService::tradingBlocked(
    UserId userId,
    Instrument& instrument,
    const std::string& side
) {
    if (suspended_.count(userId) != 0) {
        return reject("TRADING_SUSPENDED",
            "Your trading account is suspended by market surveillance. You can still cancel "
            "orders and withdraw funds.");
    }

    const Timestamp current = now();

    if (const auto found = killSwitches_.find(userId); found != killSwitches_.end()) {
        if (current < found->second) {
            return reject("KILL_SWITCH_ACTIVE",
                "You turned on the kill switch. Trading is blocked until " +
                istClock(found->second) + " (the next trading day).");
        }
        killSwitches_.erase(found);
    }

    if (config_.maximumOrdersPerSecond > 0) {
        auto& times = orderTimes_[userId];
        while (!times.empty() && current - times.front() >= std::chrono::seconds(1)) {
            times.pop_front();
        }
        if (times.size() >= config_.maximumOrdersPerSecond) {
            return reject("RATE_LIMITED",
                "Too many orders: at most " + std::to_string(config_.maximumOrdersPerSecond) +
                " orders per second. Try again in a moment.");
        }
        times.push_back(current);
    }

    if (instrument.info.tradingHalted) {
        return reject("TRADING_HALTED",
            "Trading in " + instrument.info.symbol + " is halted" +
            (instrument.info.haltReason.empty() ? "." : ": " + instrument.info.haltReason + "."));
    }

    if (instrument.info.tradingWindowClosed) {
        const auto found = insiders_.find(userId);
        if (found != insiders_.end() && found->second.count(instrument.info.symbol) != 0) {
            // Record the attempt for the surveillance desk.
            database::NewSurveillanceAlert alert;
            alert.dedupeKey = "insider:" + instrument.info.symbol + ":" + std::to_string(userId) + ":" +
                              istDate(current);
            alert.type = "insider_trading";
            alert.symbol = instrument.info.symbol;
            alert.userId = userId;
            alert.score = 85;
            alert.details = "Designated person (user " + std::to_string(userId) + ") tried to " + side +
                            " " + instrument.info.symbol + " while its trading window is closed" +
                            (instrument.info.tradingWindowReason.empty()
                                 ? "." : " (" + instrument.info.tradingWindowReason + ").");
            try {
                std::lock_guard<std::mutex> databaseLock(databaseMutex_);
                database_.insertSurveillanceAlert(alert);
            }
            catch (const std::exception&) {
                // The order is refused either way.
            }

            return reject("TRADING_WINDOW_CLOSED",
                "You are a designated person for " + instrument.info.symbol +
                " and its trading window is closed. Insiders may not trade until it reopens.");
        }
    }

    return std::nullopt;
}

void ExchangeService::haltMarket(
    Timestamp until,
    const std::string& reason,
    int circuitLevel,
    std::optional<UserId> actorUserId
) {
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        database_.insertMarketHalt(until, reason, circuitLevel, actorUserId);
    }
    std::lock_guard<std::mutex> haltLock(haltMutex_);
    marketHalt_ = MarketHaltState{until, reason, circuitLevel};
}

bool ExchangeService::resumeMarket(std::optional<UserId> actorUserId, const std::string& reason) {
    bool ended = false;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        ended = database_.endMarketHalt(actorUserId, reason);
    }
    std::lock_guard<std::mutex> haltLock(haltMutex_);
    const bool running = marketHalt_.has_value() && now() < marketHalt_->until;
    marketHalt_.reset();
    return ended || running;
}

std::optional<MarketHaltState> ExchangeService::marketHalt() const {
    std::lock_guard<std::mutex> haltLock(haltMutex_);
    if (marketHalt_.has_value() && now() < marketHalt_->until) {
        return marketHalt_;
    }
    return std::nullopt;
}

bool ExchangeService::setInstrumentHalt(
    const std::string& symbol,
    bool halted,
    const std::string& reason,
    std::optional<UserId> actorUserId
) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return false;
    }
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        if (!database_.setInstrumentHalt(symbol, halted, reason, actorUserId)) {
            return false;
        }
    }
    found->second.info.tradingHalted = halted;
    found->second.info.haltReason = halted ? reason : "";
    return true;
}

bool ExchangeService::setTradingWindow(
    const std::string& symbol,
    bool closed,
    const std::string& reason,
    std::optional<UserId> actorUserId
) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = instruments_.find(symbol);
    if (found == instruments_.end()) {
        return false;
    }
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        if (!database_.setTradingWindow(symbol, closed, reason, actorUserId)) {
            return false;
        }
    }
    found->second.info.tradingWindowClosed = closed;
    found->second.info.tradingWindowReason = closed ? reason : "";
    return true;
}

database::DesignatedPersonResult ExchangeService::addDesignatedPerson(
    UserId userId,
    const std::string& symbol,
    const std::string& relation,
    std::optional<UserId> actorUserId
) {
    std::lock_guard<std::mutex> lock(mutex_);
    database::DesignatedPersonResult result;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        result = database_.addDesignatedPerson(userId, symbol, relation, actorUserId);
    }
    if (result == database::DesignatedPersonResult::Added) {
        insiders_[userId].insert(symbol);
    }
    return result;
}

bool ExchangeService::removeDesignatedPerson(
    UserId userId,
    const std::string& symbol,
    std::optional<UserId> actorUserId
) {
    std::lock_guard<std::mutex> lock(mutex_);
    bool removed = false;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        removed = database_.removeDesignatedPerson(userId, symbol, actorUserId);
    }
    if (const auto found = insiders_.find(userId); found != insiders_.end()) {
        found->second.erase(symbol);
        if (found->second.empty()) {
            insiders_.erase(found);
        }
    }
    return removed;
}

std::size_t ExchangeService::activateKillSwitch(UserId userId, Timestamp& until, bool& alreadyActive) {
    std::lock_guard<std::mutex> lock(mutex_);
    const Timestamp current = now();

    if (const auto found = killSwitches_.find(userId);
        found != killSwitches_.end() && current < found->second) {
        until = found->second;
        alreadyActive = true;
        return 0;
    }
    alreadyActive = false;

    // Until the start of the next IST day.
    const std::int64_t istMs = epochMs(current) + istOffsetMs;
    const std::int64_t nextDay = (istMs / dayMs + 1) * dayMs - istOffsetMs;
    until = Timestamp{std::chrono::milliseconds{nextDay}};

    std::vector<ExchangeOrder> working;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        database_.setKillSwitch(userId, until);
        working = database_.loadUserOrders(userId, true, 500);
    }
    killSwitches_[userId] = until;

    std::size_t cancelledCount = 0;
    for (const auto& order : working) {
        ExchangeOrder cancelled;
        if (cancelLocked(userId, order.orderId, "Cancelled: kill switch", cancelled) ==
            CancelStatus::Cancelled) {
            ++cancelledCount;
        }
    }
    return cancelledCount;
}

std::optional<Timestamp> ExchangeService::killSwitchUntil(UserId userId) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = killSwitches_.find(userId);
    if (found == killSwitches_.end() || now() >= found->second) {
        return std::nullopt;
    }
    return found->second;
}

// =====================================================
// Investor features (Milestone 36)
// =====================================================

namespace {

std::string rupeesText(Paise paise) {
    const Paise whole = paise / 100;
    const Paise part = paise % 100;
    return "Rs " + std::to_string(whole) + "." + (part < 10 ? "0" : "") + std::to_string(part);
}

GttResult gttRejected(const std::string& code, const std::string& message) {
    GttResult result;
    result.code = code;
    result.message = message;
    return result;
}

} // namespace

std::vector<investor::LotEvent> buildLotEvents(
    const std::vector<database::UserTrade>& trades,
    const std::vector<database::Entitlement>& entitlements
) {
    std::vector<investor::LotEvent> events;
    for (const auto& item : trades) {
        investor::LotEvent event;
        event.kind = item.side == "buy" ? investor::LotEventKind::Buy : investor::LotEventKind::Sell;
        event.symbol = item.trade.symbol;
        event.at = item.trade.executedAt;
        event.quantity = item.trade.quantity;
        event.price = item.trade.price;
        event.deductibleCharges = item.charges.total - item.charges.stt;
        event.reference = item.trade.tradeId;
        events.push_back(event);
    }
    for (const auto& entitlement : entitlements) {
        if (entitlement.action.type == "dividend" || !entitlement.action.executedAt.has_value()) {
            continue;
        }
        investor::LotEvent event;
        event.kind = entitlement.action.type == "split" ? investor::LotEventKind::Split
                                                        : investor::LotEventKind::Bonus;
        event.symbol = entitlement.action.symbol;
        event.at = *entitlement.action.executedAt;
        event.quantity = entitlement.sharesAdded;
        event.ratioFrom = entitlement.action.ratioFrom;
        event.ratioTo = entitlement.action.ratioTo;
        events.push_back(event);
    }
    return events;
}

GttResult ExchangeService::createGtt(const GttRequest& request) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto found = instruments_.find(request.symbol);
    if (found == instruments_.end()) {
        return gttRejected("UNKNOWN_SYMBOL", "No instrument with that symbol.");
    }
    Instrument& instrument = found->second;

    if (request.userId == 0) {
        return gttRejected("INVALID_USER", "A user is required.");
    }
    if (request.quantity <= 0 || request.quantity > 100'000) {
        return gttRejected("INVALID_QUANTITY", "Quantity must be 1-100000.");
    }

    const auto onTick = [](Paise price) { return price > 0 && price % tickSizePaise == 0; };
    if (!onTick(request.trigger) || !onTick(request.limit) ||
        (request.oco && (!request.targetTrigger || !request.targetLimit ||
                         !onTick(*request.targetTrigger) || !onTick(*request.targetLimit)))) {
        return gttRejected("INVALID_PRICE",
            "Trigger and limit prices must be positive multiples of 5 paise (an OCO needs both legs).");
    }

    // The limit price may differ from its trigger by at most 10%.
    const auto limitNear = [](Paise trigger, Paise limit) {
        return std::llabs(limit - trigger) * 10 <= trigger;
    };
    if (!limitNear(request.trigger, request.limit) ||
        (request.oco && !limitNear(*request.targetTrigger, *request.targetLimit))) {
        return gttRejected("LIMIT_TOO_FAR", "Each limit price must be within 10% of its trigger price.");
    }

    const Paise last = instrument.stats.lastPrice().value_or(instrument.info.previousClose);
    if (request.oco) {
        if (request.side != Side::Sell) {
            return gttRejected("OCO_SELL_ONLY", "An OCO GTT exits a holding: it must be a sell.");
        }
        if (!(request.trigger < last && last < *request.targetTrigger)) {
            return gttRejected("TRIGGER_AT_PRICE",
                "The stop-loss trigger must be below the last price (" + rupeesText(last) +
                ") and the target trigger above it.");
        }
    }
    else if (request.trigger == last) {
        return gttRejected("TRIGGER_AT_PRICE", "The trigger must differ from the last price (" + rupeesText(last) + ").");
    }

    database::GttOrder gtt;
    gtt.userId = request.userId;
    gtt.symbol = request.symbol;
    gtt.type = request.oco ? "oco" : "single";
    gtt.side = toCode(request.side);
    gtt.quantity = request.quantity;
    gtt.trigger = request.trigger;
    gtt.limit = request.limit;
    if (request.oco) {
        gtt.targetTrigger = request.targetTrigger;
        gtt.targetLimit = request.targetLimit;
    }
    gtt.reference = last;
    gtt.status = "active";
    gtt.createdAt = now();
    gtt.updatedAt = gtt.createdAt;
    gtt.expiresAt = gtt.createdAt + std::chrono::hours(24 * 365);

    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        std::size_t active = 0;
        for (const auto& existing : database_.loadUserGtts(request.userId, 500)) {
            active += existing.status == "active" ? 1 : 0;
        }
        if (active >= 50) {
            return gttRejected("TOO_MANY_GTTS", "You can have at most 50 active GTTs.");
        }
        gtt.gttId = database_.insertGtt(gtt);
    }

    instrument.gtts.push_back(gtt);

    GttResult result;
    result.created = true;
    result.gtt = gtt;
    return result;
}

bool ExchangeService::cancelGtt(UserId userId, std::uint64_t gttId) {
    std::lock_guard<std::mutex> lock(mutex_);

    for (auto& [symbol, instrument] : instruments_) {
        for (auto it = instrument.gtts.begin(); it != instrument.gtts.end(); ++it) {
            if (it->gttId != gttId) {
                continue;
            }
            if (it->userId != userId) {
                return false;
            }
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex_);
                if (!database_.closeGtt(gttId, "cancelled", "Cancelled by you", std::nullopt, "")) {
                    return false;
                }
            }
            instrument.gtts.erase(it);
            return true;
        }
    }
    return false;
}

void ExchangeService::runPendingGtts() {
    if (runningGtts_) {
        return;   // a GTT's own order traded; the outer loop checks again
    }
    runningGtts_ = true;

    try {
        for (int round = 0; round < 200 && !gttPending_.empty(); ++round) {
            const std::string symbol = *gttPending_.begin();
            gttPending_.erase(gttPending_.begin());

            const auto found = instruments_.find(symbol);
            if (found == instruments_.end()) {
                continue;
            }
            Instrument& instrument = found->second;
            const auto last = instrument.stats.lastPrice();
            if (!last.has_value()) {
                continue;
            }

            // Take the triggered GTTs out first: placing their orders may
            // change the list.
            std::vector<std::pair<database::GttOrder, investor::GttLeg>> fired;
            for (auto it = instrument.gtts.begin(); it != instrument.gtts.end();) {
                const auto leg = investor::gttTriggered(it->reference, it->trigger, it->targetTrigger, *last);
                if (leg == investor::GttLeg::None) {
                    ++it;
                    continue;
                }
                fired.emplace_back(*it, leg);
                it = instrument.gtts.erase(it);
            }

            for (const auto& [gtt, leg] : fired) {
                const bool target = leg == investor::GttLeg::Target;

                PlaceOrderRequest request;
                request.userId = gtt.userId;
                request.symbol = gtt.symbol;
                request.side = gtt.side == "buy" ? Side::Buy : Side::Sell;
                request.type = OrderType::Limit;
                request.validity = Validity::Day;
                request.quantity = gtt.quantity;
                request.limitPrice = target ? gtt.targetLimit.value_or(gtt.limit) : gtt.limit;

                const PlaceOrderResult placed = placeOrderLocked(request);
                const bool accepted = placed.status == PlaceStatus::Accepted;
                const std::string legName = gtt.type == "oco" ? (target ? "target" : "stoploss") : "";

                std::lock_guard<std::mutex> databaseLock(databaseMutex_);
                database_.closeGtt(gtt.gttId, accepted ? "triggered" : "rejected",
                    accepted ? "Triggered at " + rupeesText(*last) + "; order placed"
                             : "Triggered at " + rupeesText(*last) + " but the order was rejected: " + placed.message,
                    accepted ? std::optional<std::uint64_t>(placed.order.orderId) : std::nullopt,
                    legName);
            }
        }
    }
    catch (const std::exception&) {
        // The orders already placed stand; anything left is checked again
        // after the next trade.
    }

    runningGtts_ = false;
}

std::uint64_t ExchangeService::createSip(
    UserId userId,
    const std::string& symbol,
    Paise amount,
    const std::string& frequency
) {
    std::lock_guard<std::mutex> lock(mutex_);

    if (instruments_.count(symbol) == 0) {
        throw std::invalid_argument("No instrument with that symbol.");
    }
    if (amount < 10'000 || amount > 100'000'000) {
        throw std::invalid_argument("The SIP amount must be Rs 100 - Rs 10,00,000.");
    }
    if (frequency != "daily" && frequency != "weekly" && frequency != "monthly") {
        throw std::invalid_argument("Frequency must be daily, weekly or monthly.");
    }

    std::lock_guard<std::mutex> databaseLock(databaseMutex_);
    std::size_t active = 0;
    for (const auto& sip : database_.loadUserSips(userId)) {
        active += sip.status != "cancelled" ? 1 : 0;
    }
    if (active >= 20) {
        throw std::invalid_argument("You can have at most 20 SIPs.");
    }
    return database_.insertSip(userId, symbol, amount, frequency, now());
}

ScheduledRun ExchangeService::runScheduledTasks() {
    std::lock_guard<std::mutex> lock(mutex_);
    endOfDayIfNeeded();

    ScheduledRun run;
    const Timestamp current = now();

    std::vector<std::uint64_t> expired;
    std::vector<database::SipPlan> due;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        expired = database_.expireGtts(current);
        due = database_.loadDueSips(current);
    }

    for (const auto id : expired) {
        for (auto& [symbol, instrument] : instruments_) {
            auto& list = instrument.gtts;
            list.erase(std::remove_if(list.begin(), list.end(),
                                      [id](const database::GttOrder& gtt) { return gtt.gttId == id; }),
                       list.end());
        }
    }
    run.gttsExpired = expired.size();

    // Instalments wait while the market is closed or halted.
    if (!session().open) {
        return run;
    }

    for (const auto& sip : due) {
        const auto found = instruments_.find(sip.symbol);
        if (found == instruments_.end()) {
            continue;
        }
        Instrument& instrument = found->second;

        // Buy as many whole shares as the amount covers at the best offer.
        const Paise price = instrument.book.bestAsk().value_or(
            instrument.stats.lastPrice().value_or(instrument.info.previousClose));
        const Quantity quantity = price > 0 ? sip.amount / price : 0;

        std::string status = "skipped";
        std::string message;
        std::optional<std::uint64_t> orderId;

        if (quantity <= 0) {
            message = rupeesText(sip.amount) + " is less than one share (" + rupeesText(price) + ")";
        }
        else {
            PlaceOrderRequest request;
            request.userId = sip.userId;
            request.symbol = sip.symbol;
            request.side = Side::Buy;
            request.type = OrderType::Market;
            request.validity = Validity::Ioc;
            request.quantity = quantity;

            const PlaceOrderResult placed = placeOrderLocked(request);
            if (placed.status == PlaceStatus::Accepted) {
                status = "placed";
                orderId = placed.order.orderId;
                message = "Bought " + std::to_string(placed.order.filledQuantity) + " of " +
                          std::to_string(quantity) + " share(s)";
            }
            else {
                message = placed.message;
            }
        }

        // The next date; instalments missed while the server was down are
        // not bought all at once.
        Timestamp next = investor::nextSipRun(sip.nextRunAt, sip.frequency);
        while (next <= current) {
            next = investor::nextSipRun(next, sip.frequency);
        }

        try {
            std::lock_guard<std::mutex> databaseLock(databaseMutex_);
            database_.recordSipRun(sip.sipId, status, orderId, status == "placed" ? quantity : 0, message, next);
        }
        catch (const std::exception&) {
            // Retried on the next run only if the date did not move; the
            // order (if any) is already placed.
        }
        (status == "placed" ? run.sipOrders : run.sipSkipped) += 1;
    }

    runPendingGtts();
    return run;
}

std::size_t ExchangeService::cancelSymbolOrdersLocked(Instrument& instrument, const std::string& reason) {
    std::vector<ExchangeOrder> working;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        for (auto& order : database_.loadWorkingOrders()) {
            if (order.symbol == instrument.info.symbol) {
                working.push_back(std::move(order));
            }
        }
    }

    StepState step;
    for (const auto& stored : working) {
        step.orders.emplace(stored.orderId, stored);
        releaseAndClose(step, step.orders.at(stored.orderId), "cancelled", reason);
    }
    for (auto& [id, order] : step.orders) {
        database::ExchangeOrderUpdate update;
        update.orderId = id;
        update.quantity = order.quantity;
        update.limitPrice = order.limitPrice;
        update.triggerPrice = order.triggerPrice;
        update.filledQuantity = order.filledQuantity;
        update.status = order.status;
        update.statusReason = order.statusReason;
        update.blocked = order.blocked;
        update.blockedQuantity = order.blockedQuantity;
        update.filledValue = order.filledValue;
        step.batch.orderUpdates.push_back(update);
    }
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        database_.applyExchangeBatch(step.batch);
    }

    instrument.book.clear();
    instrument.stops.clear();

    std::size_t customerOrders = 0;
    for (const auto& order : working) {
        customerOrders += order.userId.has_value() ? 1 : 0;
    }
    return customerOrders;
}

CorporateActionStatus ExchangeService::executeCorporateAction(
    std::uint64_t actionId,
    std::optional<UserId> actorUserId,
    database::CorporateActionOutcome& outcome,
    std::size_t& cancelledOrders
) {
    std::lock_guard<std::mutex> lock(mutex_);
    cancelledOrders = 0;

    std::optional<database::CorporateAction> action;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        action = database_.findCorporateAction(actionId);
    }
    if (!action.has_value()) {
        return CorporateActionStatus::NotFound;
    }
    if (action->status != "announced") {
        return CorporateActionStatus::NotAnnounced;
    }
    const auto found = instruments_.find(action->symbol);
    if (found == instruments_.end()) {
        return CorporateActionStatus::UnknownSymbol;
    }
    Instrument& instrument = found->second;
    const bool adjustsPrice = action->type != "dividend";

    if (adjustsPrice) {
        const std::string reason = "Cancelled: " + action->type + " of " + action->symbol + " (ex-date)";
        cancelledOrders = cancelSymbolOrdersLocked(instrument, reason);

        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        for (const auto& gtt : instrument.gtts) {
            database_.closeGtt(gtt.gttId, "cancelled", reason, std::nullopt, "");
        }
        instrument.gtts.clear();
    }

    database::CorporateActionResult result;
    {
        std::lock_guard<std::mutex> databaseLock(databaseMutex_);
        result = database_.executeCorporateAction(actionId, actorUserId, outcome);
    }
    if (result == database::CorporateActionResult::NotFound) {
        return CorporateActionStatus::NotFound;
    }
    if (result == database::CorporateActionResult::NotAnnounced) {
        return CorporateActionStatus::NotAnnounced;
    }

    if (adjustsPrice) {
        instrument.info.previousClose = outcome.newPreviousClose;
        instrument.info.basePrice = outcome.newBasePrice;
        instrument.band = priceBand(outcome.newPreviousClose, effectiveBandPercent(instrument.info));
        // Prices before the split are not comparable: the chart restarts.
        instrument.stats = MarketStats(outcome.newPreviousClose);
        try {
            replenishMarketMaker(instrument);
        }
        catch (const std::exception&) {
        }
    }

    return CorporateActionStatus::Done;
}

} // namespace finshield::exchange
