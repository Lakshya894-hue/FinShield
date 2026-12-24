#pragma once

// Milestone 34: the stock exchange service.
//
// Keeps one OrderBook and MarketStats per instrument in memory and the
// database as the record of truth. Every step (placing, triggering,
// cancelling, expiring orders) is computed in memory and saved as one
// database transaction; if saving fails, the in-memory book is restored.
//
// Real-world rules modelled on NSE cash equity:
//   - price-time priority matching; trades at the resting order's price
//   - limit, market, stop-loss limit (SL) and stop-loss market (SL-M)
//   - DAY and IOC validity; DAY orders expire at end of day
//   - 5 paise tick size and a daily price band around the previous close
//   - market orders only fill inside the band (market protection)
//   - self-trade prevention (an order never trades with the same user)
//   - funds and shares are blocked when an order is placed; no short selling
//   - statutory charges (STT, exchange, SEBI, stamp duty, GST) per trade
//   - T+1 settlement date on every trade
//   - closing price = VWAP of the last 30 minutes of trading
//   - optional NSE trading hours, and a simulated market maker for liquidity

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "finshield/core/id_generator.hpp"
#include "finshield/database/database.hpp"
#include "finshield/exchange/market.hpp"
#include "finshield/investor/investor.hpp"
#include "finshield/exchange/order_book.hpp"

namespace finshield::exchange {

enum class OrderType {
    Limit,
    Market,
    StopLimit,
    StopMarket
};

enum class Validity {
    Day,
    Ioc
};

struct ExchangeConfig {
    SessionMode session = SessionMode::Always;
    bool marketMaker = true;
    // Largest quantity in one order (exchanges call this the freeze quantity).
    Quantity maximumQuantity = 100'000;
    // Largest order value: Rs 1 crore.
    Paise maximumOrderValue = 1'000'000'000;
    // Clock, replaceable in tests.
    std::function<Timestamp()> clock;
    // Most orders (new or modified) one user may send in one second, like
    // a broker's order-rate limit. 0 means no limit.
    std::size_t maximumOrdersPerSecond = 0;
};

// A market-wide trading halt (Milestone 35).
struct MarketHaltState {
    Timestamp until{};
    std::string reason;
    int circuitLevel = 0;      // 10, 15 or 20 for a circuit breaker
};

struct PlaceOrderRequest {
    UserId userId = 0;
    std::string clientOrderId;   // optional idempotency key
    std::string symbol;
    Side side = Side::Buy;
    OrderType type = OrderType::Limit;
    Validity validity = Validity::Day;
    Quantity quantity = 0;
    std::optional<Paise> limitPrice;
    std::optional<Paise> triggerPrice;
};

enum class PlaceStatus {
    Accepted,
    // The same clientOrderId was used before; the original order is returned.
    Duplicate,
    Rejected
};

struct PlaceOrderResult {
    PlaceStatus status = PlaceStatus::Rejected;
    // Machine-readable reason when rejected, e.g. "INSUFFICIENT_FUNDS".
    std::string code;
    std::string message;
    database::ExchangeOrder order;
    std::vector<database::ExchangeTrade> trades;
};

enum class CancelStatus {
    Cancelled,
    NotFound,
    NotOwner,
    NotWorking
};

struct InstrumentQuote {
    std::string symbol;
    std::string name;
    std::string sector;
    Paise previousClose = 0;
    PriceBand band;
    std::optional<Paise> lastPrice;
    std::optional<Paise> open;
    std::optional<Paise> high;
    std::optional<Paise> low;
    Quantity volume = 0;
    Paise turnover = 0;
    std::optional<Paise> bestBid;
    std::optional<Paise> bestAsk;
    // ASM stage: "none", "asm1" or "asm2" (Milestone 35).
    std::string surveillanceStage = "none";
    std::string surveillanceReason;
    // Trading halt and insiders' trading window (Milestone 35).
    bool halted = false;
    std::string haltReason;
    bool tradingWindowClosed = false;
};

// An equal-weighted index: 10,000 x the average of price / base price over
// its stocks. "FINSHIELD" covers every stock; one index per sector.
struct IndexValue {
    std::string name;
    std::string sector;          // empty for the all-market index
    double value = 0;
    double previousClose = 0;
    std::size_t constituents = 0;
};

struct ModifyOrderRequest {
    UserId userId = 0;
    std::uint64_t orderId = 0;
    std::optional<Quantity> quantity;
    std::optional<Paise> limitPrice;
    std::optional<Paise> triggerPrice;
};

enum class AlertStatus {
    Created,
    UnknownSymbol,
    // The price is already past the level.
    AlreadyCrossed,
    TooMany
};

// ---------------- Investor features (Milestone 36) ----------------

struct GttRequest {
    UserId userId = 0;
    std::string symbol;
    bool oco = false;
    Side side = Side::Buy;
    Quantity quantity = 0;
    Paise trigger = 0;                 // single trigger, or the OCO stop-loss
    Paise limit = 0;
    std::optional<Paise> targetTrigger;
    std::optional<Paise> targetLimit;
};

struct GttResult {
    bool created = false;
    std::string code;                  // why not, e.g. "TRIGGER_AT_PRICE"
    std::string message;
    database::GttOrder gtt;
};

enum class CorporateActionStatus {
    Done,
    NotFound,
    NotAnnounced,
    UnknownSymbol
};

struct ScheduledRun {
    std::size_t sipOrders = 0;
    std::size_t sipSkipped = 0;
    std::size_t gttsExpired = 0;
};

// A user's trades and corporate-action entitlements as capital-gains
// events (Milestone 36). STT is not deductible; other charges are.
std::vector<investor::LotEvent> buildLotEvents(const std::vector<database::UserTrade>& trades,
                                               const std::vector<database::Entitlement>& entitlements);

enum class FundsStatus {
    Done,
    InsufficientFunds,
    AccountFrozen
};

class ExchangeService {
public:
    ExchangeService(
        database::Database& database,
        std::mutex& databaseMutex,
        IdGenerator& ids,
        ExchangeConfig config
    );

    ExchangeService(const ExchangeService&) = delete;
    ExchangeService& operator=(const ExchangeService&) = delete;

    // Load instruments, working orders and recent trades. Expires orders
    // left over from an earlier day, and seeds the market maker.
    void recover();

    PlaceOrderResult placeOrder(const PlaceOrderRequest& request);

    CancelStatus cancelOrder(UserId userId, std::uint64_t orderId, database::ExchangeOrder& cancelled);

    // Change a working order's quantity, limit price or trigger price.
    // Lowering only the quantity keeps the order's place in the queue;
    // changing the price or raising the quantity sends it to the back,
    // as on a real exchange. A new price that crosses the book trades.
    // result.status is Rejected with a code, or Accepted.
    PlaceOrderResult modifyOrder(const ModifyOrderRequest& request);

    // Price alerts: notify when the last price goes above / below a level.
    AlertStatus createAlert(UserId userId, const std::string& symbol, bool above,
                            Paise price, std::uint64_t& alertId);
    bool cancelAlert(UserId userId, std::uint64_t alertId);

    // Simulated market activity: one random market order from a
    // simulated trader against the market maker, so prices move.
    // Returns the number of trades it made.
    std::size_t simulateActivity();

    std::vector<IndexValue> indices();

    // Move money between the user's UPI account and trading account.
    FundsStatus transferFunds(UserId userId, AccountId paymentAccountId, Paise amount, bool toTrading);

    // End of day: expire working orders, set each closing price (VWAP of
    // the last 30 minutes of trading) as the next day's reference price.
    // Returns the number of orders expired.
    std::size_t runEndOfDay();

    // ---------------- Market data ----------------

    std::vector<InstrumentQuote> quotes();
    std::optional<InstrumentQuote> quote(const std::string& symbol);
    std::optional<Depth> depth(const std::string& symbol, std::size_t levels);
    std::optional<std::vector<Candle>> candles(const std::string& symbol, std::size_t count);
    SessionState session() const;
    bool knows(const std::string& symbol);

    // Last traded price, else the previous close.
    std::optional<Paise> referencePrice(const std::string& symbol);

    // ---------------- Market surveillance (Milestone 35) ----------------

    // Put a stock under ASM ("asm1": 5% band; "asm2": 2% band and limit
    // orders only) or take it off ("none"). Saved to the database; the new
    // band applies to new orders at once. Returns false for an unknown symbol.
    bool setSurveillanceStage(const std::string& symbol, const std::string& stage,
                              const std::string& reason, std::optional<UserId> actorUserId);

    std::string surveillanceStage(const std::string& symbol);

    // Suspend a user's trading (their open orders are cancelled) or lift
    // the suspension. `changed` is false if nothing changed. Returns the
    // number of orders cancelled.
    std::size_t setTradingSuspended(UserId userId, bool suspended, const std::string& reason,
                                    std::optional<UserId> actorUserId, bool& changed);

    bool isSuspended(UserId userId);

    // ---------------- Market integrity (Milestone 35) ----------------

    // Market-wide halt (circuit breaker or administrator). While it runs
    // no orders are accepted (MARKET_HALTED) and the session shows Halted.
    void haltMarket(Timestamp until, const std::string& reason, int circuitLevel,
                    std::optional<UserId> actorUserId);
    // Returns false if the market was not halted.
    bool resumeMarket(std::optional<UserId> actorUserId, const std::string& reason);
    std::optional<MarketHaltState> marketHalt() const;

    // Halt or resume one stock (TRADING_HALTED). False for an unknown symbol.
    bool setInstrumentHalt(const std::string& symbol, bool halted, const std::string& reason,
                           std::optional<UserId> actorUserId);

    // Insider trading controls: designated persons may not trade a stock
    // while its trading window is closed (TRADING_WINDOW_CLOSED); each
    // attempt raises an insider_trading surveillance alert.
    bool setTradingWindow(const std::string& symbol, bool closed, const std::string& reason,
                          std::optional<UserId> actorUserId);
    database::DesignatedPersonResult addDesignatedPerson(UserId userId, const std::string& symbol,
                                                         const std::string& relation,
                                                         std::optional<UserId> actorUserId);
    bool removeDesignatedPerson(UserId userId, const std::string& symbol,
                                std::optional<UserId> actorUserId);

    // Kill switch: cancel all the user's open orders and block their
    // trading until the next IST day. Returns the orders cancelled.
    std::size_t activateKillSwitch(UserId userId, Timestamp& until, bool& alreadyActive);
    std::optional<Timestamp> killSwitchUntil(UserId userId);

    // ---------------- Investor features (Milestone 36) ----------------

    // GTT: a standing order (valid one year) that places a limit order
    // when the last price crosses its trigger. An OCO (sell only) has a
    // stop-loss below the price and a target above it. No money or shares
    // are blocked until it triggers.
    GttResult createGtt(const GttRequest& request);
    bool cancelGtt(UserId userId, std::uint64_t gttId);

    // Stock SIP and GTT expiry: run every instalment that is due and
    // expire GTTs older than a year. Called by a background thread.
    ScheduledRun runScheduledTasks();
    // Validates and stores a SIP; its first instalment runs at once (on
    // the next scheduled run). Throws std::invalid_argument for bad input.
    std::uint64_t createSip(UserId userId, const std::string& symbol, Paise amount, const std::string& frequency);

    // Corporate actions. A split or bonus first cancels every open order
    // and GTT in the stock (as NSE does on the ex-date), then adjusts
    // holdings, the previous close, the band and the index base.
    CorporateActionStatus executeCorporateAction(std::uint64_t actionId, std::optional<UserId> actorUserId,
                                                 database::CorporateActionOutcome& outcome,
                                                 std::size_t& cancelledOrders);

private:
    struct Instrument {
        database::Instrument info;
        PriceBand band;
        OrderBook book;
        MarketStats stats;
        // Stop orders waiting for their trigger price.
        std::map<std::uint64_t, database::ExchangeOrder> stops;
        // Active price alerts.
        std::vector<database::PriceAlert> alerts;
        // Active GTT orders (Milestone 36).
        std::vector<database::GttOrder> gtts;
    };

    // Accounts and holdings read during one step, kept up to date as the
    // step changes them.
    struct StepState {
        std::map<UserId, database::TradingAccount> accounts;
        std::map<std::pair<UserId, std::string>, database::Holding> holdings;
        std::map<std::uint64_t, database::ExchangeOrder> orders;
        database::ExchangeBatch batch;
        std::vector<database::ExchangeTrade> trades;
    };

    Timestamp now() const;
    void endOfDayIfNeeded();
    std::size_t endOfDayLocked();

    database::TradingAccount& account(StepState& step, UserId userId);
    database::Holding& holding(StepState& step, UserId userId, const std::string& symbol);
    database::ExchangeOrder& makerOrder(StepState& step, std::uint64_t orderId);

    // Match `order` (already in step.orders) and settle every fill.
    // Rests or cancels the remainder.
    void execute(Instrument& instrument, StepState& step, std::uint64_t orderId);

    void settleFill(Instrument& instrument, StepState& step,
                    database::ExchangeOrder& taker, const Fill& fill);

    // Release whatever an order still blocks and mark it cancelled.
    void releaseAndClose(StepState& step, database::ExchangeOrder& order,
                         const std::string& status, const std::string& reason);

    // Save the step; on failure restore the instrument and rethrow.
    void commit(Instrument& instrument, StepState& step,
                const OrderBook& bookBefore,
                const std::map<std::uint64_t, database::ExchangeOrder>& stopsBefore);

    void triggerStops(Instrument& instrument);
    void checkAlerts(Instrument& instrument);
    void replenishMarketMaker(Instrument& instrument);

    PlaceOrderResult reject(const std::string& code, const std::string& message) const;

    // Checks shared by placing and modifying an order: suspension, kill
    // switch, order-rate limit, stock halt and insiders' trading window.
    std::optional<PlaceOrderResult> tradingBlocked(UserId userId, Instrument& instrument,
                                                   const std::string& side);
    bool marketHaltedNow() const;

    // placeOrder without taking the lock (also used by GTTs and SIPs).
    PlaceOrderResult placeOrderLocked(const PlaceOrderRequest& request);
    // Fires GTTs whose trigger the last price crossed in the stocks that
    // traded since the last call.
    void runPendingGtts();
    // Cancels the working orders of one stock (all users and the market
    // maker) and clears its book.
    std::size_t cancelSymbolOrdersLocked(Instrument& instrument, const std::string& reason);

    // cancelOrder without taking the lock.
    CancelStatus cancelLocked(UserId userId, std::uint64_t orderId,
                              const std::string& reason, database::ExchangeOrder& cancelled);

    Paise reservationPrice(const Instrument& instrument, const database::ExchangeOrder& order) const;

    database::Database& database_;
    std::mutex& databaseMutex_;
    IdGenerator& ids_;
    ExchangeConfig config_;

    std::mutex mutex_;
    std::mt19937 random_{std::random_device{}()};
    std::map<std::string, Instrument> instruments_;
    std::string currentDay_;
    // Users whose trading is suspended by surveillance.
    std::set<UserId> suspended_;
    // Designated persons: user -> stocks they are insiders of.
    std::map<UserId, std::set<std::string>> insiders_;
    // Kill switches: user -> blocked until.
    std::map<UserId, Timestamp> killSwitches_;
    // Recent order times per user, for the order-rate limit.
    std::map<UserId, std::deque<Timestamp>> orderTimes_;
    // Market-wide halt; read by session(), so it has its own lock.
    mutable std::mutex haltMutex_;
    std::optional<MarketHaltState> marketHalt_;
    // Stocks that traded since GTTs were last checked, and a guard so
    // orders placed by GTTs do not check them again recursively.
    std::set<std::string> gttPending_;
    bool runningGtts_ = false;
};

const char* toCode(Side side) noexcept;
const char* toCode(OrderType type) noexcept;
const char* toCode(Validity validity) noexcept;

} // namespace finshield::exchange
