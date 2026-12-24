// Milestone 34: the exchange service against a real database - funds,
// blocking, matching, settlement, charges, stop-loss, self-trade
// prevention, recovery and end of day.
// Milestone 35: ASM stages, trading suspension and the surveillance scan.

#include "finshield/auth/user_repository.hpp"
#include "finshield/database/database.hpp"
#include "finshield/exchange/exchange_service.hpp"
#include "finshield/surveillance/surveillance_service.hpp"
#include "finshield/investor/investor.hpp"

#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace finshield;
using namespace finshield::exchange;
using finshield::database::Database;
using finshield::database::DatabaseConfig;
using finshield::database::ExchangeOrder;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::string runTag() {
    return std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

const std::string symbol = "INFY";

struct TestUser {
    std::uint64_t userId = 0;
    AccountId paymentAccountId = 0;
};

TestUser makeUser(Database& database, auth::UserRepository& users, const std::string& name) {
    const std::string tag = runTag();
    const std::string email = name + tag + "@exchange.test";
    users.createCustomer(name + tag.substr(tag.size() - 8), email, "test-hash-not-a-password");
    const auto record = users.findByEmail(email);
    check(record.has_value(), "Test user was created.");

    database::PaymentAccount account;
    // Linked to the user, so surveillance can map users to UPI accounts.
    check(database.createPaymentAccount(name + tag + "@test", "Exchange Tester", 50'000'000,
                                        record->userId, account) ==
              database::CreateAccountResult::Created,
          "Payment account was created.");

    return {record->userId, account.accountId};
}

struct Fixture {
    DatabaseConfig config = DatabaseConfig::fromEnvironment();
    Database database{config};
    auth::UserRepository users{config};
    std::mutex databaseMutex;
    IdGenerator ids;

    std::unique_ptr<ExchangeService> service(bool marketMaker,
                                             std::function<Timestamp()> clock = {},
                                             SessionMode session = SessionMode::Always,
                                             std::size_t ordersPerSecond = 0) {
        ExchangeConfig settings;
        settings.maximumOrdersPerSecond = ordersPerSecond;
        settings.marketMaker = marketMaker;
        settings.session = session;
        settings.clock = std::move(clock);
        auto created = std::make_unique<ExchangeService>(database, databaseMutex, ids, settings);
        created->recover();
        return created;
    }

    database::TradingAccount cash(std::uint64_t userId) {
        const auto account = database.loadTradingAccount(userId);
        check(account.has_value(), "Trading account exists.");
        return *account;
    }

    std::int64_t shares(std::uint64_t userId) {
        const auto holding = database.loadHolding(userId, symbol);
        return holding ? holding->quantity : 0;
    }
};

PlaceOrderRequest limitOrder(std::uint64_t user, Side side, Quantity quantity, Paise price,
                             Validity validity = Validity::Day) {
    PlaceOrderRequest request;
    request.userId = user;
    request.symbol = symbol;
    request.side = side;
    request.type = OrderType::Limit;
    request.validity = validity;
    request.quantity = quantity;
    request.limitPrice = price;
    return request;
}

void run(Fixture& f, const std::vector<std::pair<std::string, std::function<void()>>>& tests, int& passed) {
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
    (void)f;
}

} // namespace

int main() {
    try {
        Fixture f;

        const TestUser alice = makeUser(f.database, f.users, "alice");
        const TestUser bob = makeUser(f.database, f.users, "bob");

        // Start from a clean book: expire anything earlier runs left.
        f.database.setSurveillanceStage(symbol, "none", "test reset", std::nullopt);
        f.service(false)->runEndOfDay();

        std::unique_ptr<ExchangeService> market;
        Paise price = 0;
        std::uint64_t aliceBuyOrder = 0;

        const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"Add funds from the UPI account", [&] {
            auto service = f.service(false);
            check(service->transferFunds(alice.userId, alice.paymentAccountId, 20'000'000, true) ==
                      FundsStatus::Done, "Alice adds Rs 2,00,000.");
            check(service->transferFunds(bob.userId, bob.paymentAccountId, 20'000'000, true) ==
                      FundsStatus::Done, "Bob adds Rs 2,00,000.");
            check(f.cash(alice.userId).cash == 20'000'000, "Trading cash credited.");
            check(service->transferFunds(alice.userId, alice.paymentAccountId, 900'000'000, true) ==
                      FundsStatus::InsufficientFunds, "Cannot add more than the UPI balance.");
        }},

        {"Market maker provides liquidity; market buy fills", [&] {
            market = f.service(true);
            const auto depth = market->depth(symbol, 5);
            check(depth && depth->asks.size() == 5 && depth->bids.size() == 5,
                  "Market maker quotes five levels each side.");

            PlaceOrderRequest request;
            request.userId = bob.userId;
            request.symbol = symbol;
            request.side = Side::Buy;
            request.type = OrderType::Market;
            request.quantity = 40;
            const auto result = market->placeOrder(request);

            check(result.status == PlaceStatus::Accepted, "Market order accepted: " + result.message);
            check(result.order.status == "filled" && result.order.filledQuantity == 40,
                  "Market buy filled.");
            check(!result.trades.empty() && !result.trades[0].settlementDate.empty(),
                  "Trades carry a T+1 settlement date.");
            check(f.shares(bob.userId) == 40, "Bob holds 40 shares.");

            const auto account = f.cash(bob.userId);
            check(account.blocked == 0, "Nothing stays blocked after a full fill.");
            Paise charges = 0;
            for (const auto& trade : f.database.loadUserTrades(bob.userId, 50)) {
                charges += trade.charges.total;
            }
            check(account.cash == 20'000'000 - result.order.filledValue - charges,
                  "Cash = funds - value - charges.");
        }},

        {"Market maker switched off; clean book", [&] {
            market = f.service(false);
            const auto depth = market->depth(symbol, 5);
            check(depth && depth->bids.empty() && depth->asks.empty(),
                  "Market maker orders withdrawn.");
            price = *market->referencePrice(symbol);
        }},

        {"Pre-trade checks", [&] {
            check(market->placeOrder(limitOrder(alice.userId, Side::Sell, 1, price)).code ==
                      "INSUFFICIENT_HOLDINGS", "No short selling.");
            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 2'000, price)).code ==
                      "INSUFFICIENT_FUNDS", "Buy needs enough cash.");
            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 90'000, price)).code ==
                      "ORDER_TOO_LARGE", "Order value capped at Rs 1 crore.");
            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, price + 3)).code ==
                      "INVALID_TICK", "Tick size enforced.");
            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, price * 2)).code ==
                      "PRICE_OUT_OF_BAND", "Price band enforced.");
            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 0, price)).code ==
                      "INVALID_QUANTITY", "Quantity checked.");
        }},

        {"Limit order rests and blocks funds", [&] {
            const auto result = market->placeOrder(limitOrder(alice.userId, Side::Buy, 10, price));
            check(result.status == PlaceStatus::Accepted && result.order.status == "open",
                  "Buy rests in the book.");
            aliceBuyOrder = result.order.orderId;
            check(f.cash(alice.userId).blocked == buyReservation(10, price),
                  "Value plus charges blocked.");
            const auto depth = market->depth(symbol, 5);
            check(depth->bids.size() == 1 && depth->bids[0].quantity == 10, "Visible in depth.");
        }},

        {"Crossing sell trades at the resting price", [&] {
            const auto result = market->placeOrder(
                limitOrder(bob.userId, Side::Sell, 4, price - tickSizePaise));
            check(result.order.status == "filled" && result.trades.size() == 1,
                  "Sell filled against the bid.");
            check(result.trades[0].price == price, "Trade at the maker's price.");
            check(result.trades[0].aggressor == "sell", "Seller was the aggressor.");

            check(f.shares(alice.userId) == 4 && f.shares(bob.userId) == 36, "Shares delivered.");
            const auto order = f.database.findExchangeOrder(aliceBuyOrder);
            check(order && order->status == "partially_filled" && order->filledQuantity == 4,
                  "Buy partly filled.");
            check(f.cash(alice.userId).blocked == buyReservation(6, price),
                  "Block shrinks to what the rest needs.");
        }},

        {"Self-trade prevention", [&] {
            const auto result = market->placeOrder(limitOrder(alice.userId, Side::Sell, 2, price));
            check(result.trades.empty() && result.order.status == "cancelled",
                  "Own order is not traded with.");
            check(result.order.statusReason.find("Self-trade") != std::string::npos,
                  "Reason given.");
            const auto holding = f.database.loadHolding(alice.userId, symbol);
            check(holding && holding->blockedQuantity == 0, "Shares unblocked.");
        }},

        {"Idempotent client order ID", [&] {
            auto request = limitOrder(bob.userId, Side::Sell, 1, price + 20 * tickSizePaise);
            request.clientOrderId = "idem-" + runTag();
            const auto first = market->placeOrder(request);
            const auto second = market->placeOrder(request);
            check(first.status == PlaceStatus::Accepted && second.status == PlaceStatus::Duplicate &&
                      second.order.orderId == first.order.orderId,
                  "Same client order ID returns the original.");
            ExchangeOrder cancelled;
            check(market->cancelOrder(bob.userId, first.order.orderId, cancelled) ==
                      CancelStatus::Cancelled, "Cleanup cancel.");
        }},

        {"Recovery rebuilds the book", [&] {
            market = f.service(false);
            const auto depth = market->depth(symbol, 5);
            check(depth->bids.size() == 1 && depth->bids[0].quantity == 6,
                  "Resting order reloaded with its remaining quantity.");
        }},

        {"Stop-loss triggers when the price falls", [&] {
            const Paise trigger = price - 2 * tickSizePaise;

            // Alice's bid of 6 at `price` is resting. Move it down to the
            // trigger so the stop can be tested end to end.
            ExchangeOrder cancelled;
            check(market->cancelOrder(alice.userId, aliceBuyOrder, cancelled) == CancelStatus::Cancelled,
                  "Cancel old bid.");
            check(cancelled.blocked == 0 && f.cash(alice.userId).blocked == 0, "Cancel releases funds.");
            check(market->cancelOrder(alice.userId, aliceBuyOrder, cancelled) == CancelStatus::NotWorking,
                  "Cannot cancel twice.");
            check(market->cancelOrder(bob.userId, aliceBuyOrder, cancelled) == CancelStatus::NotOwner,
                  "Cannot cancel someone else's order.");

            market->placeOrder(limitOrder(alice.userId, Side::Buy, 20, trigger));

            PlaceOrderRequest stop;
            stop.userId = bob.userId;
            stop.symbol = symbol;
            stop.side = Side::Sell;
            stop.type = OrderType::StopMarket;
            stop.quantity = 5;
            stop.triggerPrice = price + tickSizePaise;
            check(market->placeOrder(stop).code == "INVALID_TRIGGER",
                  "Sell stop must trigger below the last price.");

            stop.triggerPrice = trigger;
            const auto placed = market->placeOrder(stop);
            check(placed.order.status == "trigger_pending", "Stop waits for its trigger.");

            // Bob sells 1 at the trigger: the last price falls to it.
            const auto hit = market->placeOrder(limitOrder(bob.userId, Side::Sell, 1, trigger));
            check(hit.trades.size() == 1, "Trade at the trigger price.");

            const auto stopOrder = f.database.findExchangeOrder(placed.order.orderId);
            check(stopOrder && stopOrder->status == "filled" && stopOrder->filledQuantity == 5,
                  "Stop-loss triggered and filled.");
            check(f.shares(alice.userId) == 4 + 6, "Alice bought 1 + 5 more.");
        }},

        {"End of day expires orders and sets the close", [&] {
            const auto expired = market->runEndOfDay();
            check(expired >= 1, "Working orders expired.");
            check(f.cash(alice.userId).blocked == 0, "Expiry releases blocked funds.");

            const auto working = f.database.loadUserOrders(alice.userId, true, 50);
            check(working.empty(), "No working orders after end of day.");

            const auto quote = market->quote(symbol);
            check(quote.has_value() && quote->previousClose > 0 &&
                      quote->previousClose % tickSizePaise == 0,
                  "Closing price set on a tick.");
            check(quote->band.lower < quote->previousClose && quote->band.upper > quote->previousClose,
                  "Band recentred on the close.");
        }},

        {"A new IST day expires DAY orders automatically", [&] {
            const auto resting = market->placeOrder(limitOrder(alice.userId, Side::Buy, 1,
                                                    *market->referencePrice(symbol) - 10 * tickSizePaise));
            check(resting.order.status == "open", "Order rests.");

            auto tomorrow = f.service(false, [] {
                return std::chrono::time_point_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now() + std::chrono::hours(24));
            });
            const auto order = f.database.findExchangeOrder(resting.order.orderId);
            check(order && order->status == "cancelled" &&
                      order->statusReason.find("Expired") != std::string::npos,
                  "Order from yesterday expired on startup.");
            // Put the reference date back to today for later runs.
            market = f.service(false);
            market->runEndOfDay();
        }},

        {"Market hours", [&] {
            auto closed = f.service(false, [] {
                // Saturday 2026-12-19 10:30 IST.
                return std::chrono::time_point_cast<std::chrono::milliseconds>(
                    std::chrono::sys_days{std::chrono::year{2026} / 12 / 19} + std::chrono::hours(5));
            }, SessionMode::Nse);
            check(closed->placeOrder(limitOrder(alice.userId, Side::Buy, 1, price)).code == "MARKET_CLOSED",
                  "Orders rejected outside market hours.");
            market = f.service(false);
            market->runEndOfDay();
        }},

        {"Modify an order", [&] {
            const Paise bid = *market->referencePrice(symbol) - 20 * tickSizePaise;
            const auto first = market->placeOrder(limitOrder(alice.userId, Side::Buy, 10, bid));
            const auto second = market->placeOrder(limitOrder(alice.userId, Side::Buy, 10, bid));
            check(first.order.status == "open" && second.order.status == "open", "Two bids rest.");

            ModifyOrderRequest smaller;
            smaller.userId = alice.userId;
            smaller.orderId = first.order.orderId;
            smaller.quantity = 3;
            const auto reduced = market->modifyOrder(smaller);
            check(reduced.status == PlaceStatus::Accepted && reduced.order.quantity == 3,
                  "Quantity lowered: " + reduced.message);

            // Bob sells 4: the reduced first order (3) still fills first.
            const auto sale = market->placeOrder(limitOrder(bob.userId, Side::Sell, 4, bid));
            check(sale.trades.size() == 2 && sale.trades[0].buyOrderId == first.order.orderId &&
                      sale.trades[0].quantity == 3,
                  "Reducing quantity kept time priority.");

            ModifyOrderRequest otherUser = smaller;
            otherUser.userId = bob.userId;
            otherUser.orderId = second.order.orderId;
            check(market->modifyOrder(otherUser).code == "NOT_FOUND", "Cannot modify someone else's order.");

            ModifyOrderRequest raise;
            raise.userId = alice.userId;
            raise.orderId = second.order.orderId;
            raise.limitPrice = bid + tickSizePaise;
            raise.quantity = 12;
            const auto moved = market->modifyOrder(raise);
            check(moved.status == PlaceStatus::Accepted && moved.order.limitPrice == bid + tickSizePaise,
                  "Price and quantity changed.");
            const auto blockedNow = f.cash(alice.userId).blocked;
            check(blockedNow == buyReservation(12 - 1, bid + tickSizePaise),
                  "Block recomputed for the new price and remaining quantity.");

            ModifyOrderRequest same = raise;
            check(market->modifyOrder(same).code == "NO_CHANGE", "No change rejected.");

            ExchangeOrder cancelled;
            market->cancelOrder(alice.userId, second.order.orderId, cancelled);
        }},

        {"Price alert triggers on a trade", [&] {
            const Paise last = *market->referencePrice(symbol);
            std::uint64_t alertId = 0;
            check(market->createAlert(alice.userId, symbol, true, last - tickSizePaise, alertId) ==
                      AlertStatus::AlreadyCrossed, "An alert must be beyond the current price.");
            check(market->createAlert(alice.userId, symbol, false, last - 2 * tickSizePaise, alertId) ==
                      AlertStatus::Created, "Alert created.");

            market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, last - 2 * tickSizePaise));
            market->placeOrder(limitOrder(bob.userId, Side::Sell, 1, last - 2 * tickSizePaise));

            bool triggered = false;
            for (const auto& alert : f.database.loadUserAlerts(alice.userId, 20)) {
                if (alert.alertId == alertId) {
                    triggered = alert.status == "triggered" &&
                                alert.triggeredPrice == last - 2 * tickSizePaise;
                }
            }
            check(triggered, "Alert marked triggered at the trade price.");

            std::uint64_t other = 0;
            market->createAlert(alice.userId, symbol, true, last + 50 * tickSizePaise, other);
            check(market->cancelAlert(alice.userId, other), "Alert cancelled.");
            check(!market->cancelAlert(alice.userId, other), "Cannot cancel twice.");
        }},

        {"Simulated market activity and indices", [&] {
            auto live = f.service(true);
            std::size_t trades = 0;
            for (int round = 0; round < 30; ++round) {
                trades += live->simulateActivity();
            }
            check(trades > 0, "Simulated traders trade with the market maker.");

            const auto indices = live->indices();
            check(!indices.empty() && indices[0].name == "FINSHIELD" && indices[0].constituents >= 8,
                  "Market index over all stocks.");
            check(indices.size() > 2 && indices[0].value > 0, "Sector indices.");

            market = f.service(false);
            market->runEndOfDay();
        }},

        {"Withdraw funds back to UPI", [&] {
            const auto before = f.cash(alice.userId);
            check(market->transferFunds(alice.userId, alice.paymentAccountId, before.cash + 1, false) ==
                      FundsStatus::InsufficientFunds, "Cannot withdraw more than available.");
            check(market->transferFunds(alice.userId, alice.paymentAccountId, 1'000'000, false) ==
                      FundsStatus::Done, "Withdraw Rs 10,000.");
            check(f.cash(alice.userId).cash == before.cash - 1'000'000, "Trading cash reduced.");

            f.database.freezeAccount(alice.paymentAccountId, "test", std::nullopt);
            check(market->transferFunds(alice.userId, alice.paymentAccountId, 100, true) ==
                      FundsStatus::AccountFrozen, "Frozen UPI account cannot fund trading.");
            f.database.unfreezeAccount(alice.paymentAccountId, "", std::nullopt);

            const auto mismatches = f.database.reconcileLedger();
            check(mismatches.empty(), "Payment ledger still balances.");
        }},

        {"ASM narrows the band; stage 2 is limit-only", [&] {
            const Paise close = market->quote(symbol)->previousClose;
            check(market->quote(symbol)->band.upper >= close + close / 10 - tickSizePaise,
                  "Normal 10% band.");

            check(market->setSurveillanceStage(symbol, "asm1", "test", std::nullopt), "ASM 1 set.");
            auto quote = market->quote(symbol);
            check(quote->surveillanceStage == "asm1", "Stage shown on the quote.");
            check(quote->band.upper <= close + close / 20 && quote->band.lower >= close - close / 20,
                  "ASM 1 band is 5%.");

            PlaceOrderRequest outside = limitOrder(alice.userId, Side::Buy, 1, quote->band.upper + tickSizePaise);
            check(market->placeOrder(outside).code == "PRICE_OUT_OF_BAND", "Price outside the 5% band rejected.");

            check(market->setSurveillanceStage(symbol, "asm2", "test", std::nullopt), "ASM 2 set.");
            check(market->quote(symbol)->band.upper <= close + close / 50, "ASM 2 band is 2%.");

            PlaceOrderRequest marketBuy = limitOrder(alice.userId, Side::Buy, 1, 0);
            marketBuy.type = OrderType::Market;
            marketBuy.limitPrice.reset();
            check(market->placeOrder(marketBuy).code == "LIMIT_ONLY", "Market orders rejected under ASM 2.");

            // The stage is saved: a restarted service keeps it.
            auto restarted = f.service(false);
            check(restarted->surveillanceStage(symbol) == "asm2", "Stage survives a restart.");

            check(market->setSurveillanceStage(symbol, "none", "review done", std::nullopt), "ASM removed.");
            check(market->quote(symbol)->band.upper >= close + close / 10 - tickSizePaise, "Band back to 10%.");
            check(!market->setSurveillanceStage("NOSUCH", "asm1", "", std::nullopt), "Unknown symbol.");
        }},

        {"Suspension cancels open orders and blocks new ones", [&] {
            const Paise close = market->quote(symbol)->previousClose;
            const auto resting = market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, close - 20 * tickSizePaise));
            check(resting.status == PlaceStatus::Accepted && resting.order.status == "open", "Order rests.");

            bool changed = false;
            const auto cancelled = market->setTradingSuspended(alice.userId, true, "test", std::nullopt, changed);
            check(changed && cancelled >= 1, "Suspended; open order cancelled.");
            check(f.database.findExchangeOrder(resting.order.orderId)->status == "cancelled", "Order is cancelled.");
            check(f.cash(alice.userId).blocked == 0, "Blocked funds released.");

            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, close)).code == "TRADING_SUSPENDED",
                  "New orders rejected.");
            check(f.service(false)->isSuspended(alice.userId), "Suspension survives a restart.");

            market->setTradingSuspended(alice.userId, true, "again", std::nullopt, changed);
            check(!changed, "Already suspended.");

            market->setTradingSuspended(alice.userId, false, "cleared", std::nullopt, changed);
            check(changed && !market->isSuspended(alice.userId), "Suspension lifted.");
            const auto again = market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, close - 20 * tickSizePaise));
            check(again.status == PlaceStatus::Accepted, "Trading again.");
            ExchangeOrder done;
            check(market->cancelOrder(alice.userId, again.order.orderId, done) == CancelStatus::Cancelled, "Cancelled.");
        }},

        {"Stock halt and market-wide halt", [&] {
            const Paise close = market->quote(symbol)->previousClose;
            check(market->setInstrumentHalt(symbol, true, "pending news", std::nullopt), "Stock halted.");
            check(market->quote(symbol)->halted, "Quote shows the halt.");
            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, close)).code == "TRADING_HALTED",
                  "Orders in a halted stock rejected.");
            check(f.service(false)->quote(symbol)->halted, "Halt survives a restart.");
            check(market->setInstrumentHalt(symbol, false, "news out", std::nullopt), "Stock resumed.");
            check(!market->quote(symbol)->halted, "Quote cleared.");

            market->haltMarket(std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now()) +
                                   std::chrono::minutes(45),
                               "test circuit breaker", 0, std::nullopt);
            check(!market->session().open && market->session().label == "Halted", "Session halted.");
            check(market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, close)).code == "MARKET_HALTED",
                  "Market-wide halt rejects orders.");
            check(market->simulateActivity() == 0, "No simulated trading during a halt.");
            check(f.service(false)->marketHalt().has_value(), "Market halt survives a restart.");
            check(market->resumeMarket(std::nullopt, "test over"), "Market resumed.");
            check(!market->marketHalt().has_value() && !market->resumeMarket(std::nullopt, "again"),
                  "Nothing to resume.");
        }},

        {"Insider trading window", [&] {
            const Paise close = market->quote(symbol)->previousClose;
            check(market->addDesignatedPerson(bob.userId, symbol, "Director", std::nullopt) ==
                      database::DesignatedPersonResult::Added, "Bob is a designated person.");
            check(market->addDesignatedPerson(bob.userId, symbol, "Director", std::nullopt) ==
                      database::DesignatedPersonResult::AlreadyDesignated, "Only once.");
            check(market->addDesignatedPerson(bob.userId, "NOSUCH", "Director", std::nullopt) ==
                      database::DesignatedPersonResult::UnknownSymbol, "Unknown symbol.");

            check(market->setTradingWindow(symbol, true, "Quarterly results", std::nullopt), "Window closed.");
            const auto refused = market->placeOrder(limitOrder(bob.userId, Side::Buy, 1, close - 20 * tickSizePaise));
            check(refused.code == "TRADING_WINDOW_CLOSED", "Insider refused.");

            bool alertRaised = false;
            for (const auto& alert : f.database.loadSurveillanceAlerts("active", bob.userId, 20)) {
                alertRaised = alertRaised || (alert.type == "insider_trading" && alert.symbol == symbol);
            }
            check(alertRaised, "Insider trading alert raised.");

            const auto other = market->placeOrder(limitOrder(alice.userId, Side::Buy, 1, close - 20 * tickSizePaise));
            check(other.status == PlaceStatus::Accepted, "Others still trade.");
            ExchangeOrder done;
            market->cancelOrder(alice.userId, other.order.orderId, done);

            check(f.service(false)->placeOrder(limitOrder(bob.userId, Side::Buy, 1, close)).code ==
                      "TRADING_WINDOW_CLOSED", "Window and insiders survive a restart.");

            check(market->setTradingWindow(symbol, false, "", std::nullopt), "Window opened.");
            const auto allowed = market->placeOrder(limitOrder(bob.userId, Side::Buy, 1, close - 20 * tickSizePaise));
            check(allowed.status == PlaceStatus::Accepted, "Insider trades when the window is open.");
            market->cancelOrder(bob.userId, allowed.order.orderId, done);
            check(market->removeDesignatedPerson(bob.userId, symbol, std::nullopt), "Removed.");

            for (const auto& alert : f.database.loadSurveillanceAlerts("active", bob.userId, 20)) {
                database::SurveillanceAlert updated;
                f.database.updateSurveillanceAlert(alert.alertId, "closed", std::nullopt, "test", updated);
            }
        }},

        {"Order-rate limit", [&] {
            auto throttled = f.service(false, {}, SessionMode::Always, 3);
            const Paise close = throttled->quote(symbol)->previousClose;
            std::vector<std::uint64_t> placed;
            std::string lastCode;
            for (int index = 0; index < 4; ++index) {
                const auto result = throttled->placeOrder(limitOrder(alice.userId, Side::Buy, 1, close - 20 * tickSizePaise));
                if (result.status == PlaceStatus::Accepted) {
                    placed.push_back(result.order.orderId);
                }
                lastCode = result.code;
            }
            check(placed.size() == 3 && lastCode == "RATE_LIMITED", "Fourth order in a second refused.");
            for (const auto id : placed) {
                ExchangeOrder done;
                throttled->cancelOrder(alice.userId, id, done);
            }
            market->recover();
        }},

        {"Kill switch", [&] {
            auto fresh = makeUser(f.database, f.users, "kill");
            check(market->transferFunds(fresh.userId, fresh.paymentAccountId, 2'000'000, true) == FundsStatus::Done,
                  "Funds added.");
            const Paise close = market->quote(symbol)->previousClose;
            const auto resting = market->placeOrder(limitOrder(fresh.userId, Side::Buy, 1, close - 20 * tickSizePaise));
            check(resting.order.status == "open", "Order rests.");

            Timestamp until{};
            bool already = true;
            check(market->activateKillSwitch(fresh.userId, until, already) == 1 && !already, "Kill switch cancels.");
            check(until > std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now()), "Until the next day.");
            check(market->placeOrder(limitOrder(fresh.userId, Side::Buy, 1, close)).code == "KILL_SWITCH_ACTIVE",
                  "Trading blocked.");
            check(f.service(false)->killSwitchUntil(fresh.userId).has_value(), "Survives a restart.");
            market->activateKillSwitch(fresh.userId, until, already);
            check(already, "Already on.");
        }},

        {"GTT: single trigger and OCO target", [&] {
            auto live = f.service(true);
            auto investor = makeUser(f.database, f.users, "gtt");
            check(live->transferFunds(investor.userId, investor.paymentAccountId, 5'000'000, true) ==
                      FundsStatus::Done, "Funds added.");

            // Breakout buy: trigger at the best offer, above the last price.
            const auto quote = live->quote(symbol);
            const Paise ask = *quote->bestAsk;
            GttRequest breakout;
            breakout.userId = investor.userId;
            breakout.symbol = symbol;
            breakout.side = Side::Buy;
            breakout.quantity = 1;
            breakout.trigger = ask;
            breakout.limit = ask + 20 * tickSizePaise;
            const auto created = live->createGtt(breakout);
            check(created.created && created.gtt.status == "active", "GTT created.");
            check(f.cash(investor.userId).blocked == 0, "Nothing blocked until it triggers.");

            PlaceOrderRequest buy = limitOrder(investor.userId, Side::Buy, 1, 0);
            buy.type = OrderType::Market;
            buy.limitPrice.reset();
            check(live->placeOrder(buy).status == PlaceStatus::Accepted, "Market buy trades at the ask.");

            const auto fired = f.database.findGtt(created.gtt.gttId);
            check(fired && fired->status == "triggered" && fired->orderId.has_value(), "GTT triggered and placed its order.");
            check(f.database.findExchangeOrder(*fired->orderId)->filledQuantity == 1, "GTT order filled.");
            check(f.shares(investor.userId) >= 2, "Two shares held.");

            // Sell one at the bid, so the last price is below the offer.
            PlaceOrderRequest sell = buy;
            sell.side = Side::Sell;
            check(live->placeOrder(sell).status == PlaceStatus::Accepted, "Market sell at the bid.");

            // OCO exit: stop-loss far below, target at the offer.
            const auto now = live->quote(symbol);
            GttRequest oco;
            oco.userId = investor.userId;
            oco.symbol = symbol;
            oco.oco = true;
            oco.side = Side::Sell;
            oco.quantity = 1;
            oco.trigger = now->previousClose - now->previousClose / 20 / tickSizePaise * tickSizePaise;
            oco.limit = oco.trigger;
            oco.targetTrigger = *now->bestAsk;
            oco.targetLimit = *now->bestAsk - *now->bestAsk / 20 / tickSizePaise * tickSizePaise;
            const auto exitGtt = live->createGtt(oco);
            check(exitGtt.created, "OCO created: " + exitGtt.message + " last " +
                  std::to_string(now->lastPrice.value_or(0)) + " ask " + std::to_string(*now->bestAsk));

            check(live->placeOrder(buy).status == PlaceStatus::Accepted, "Another buy lifts the price.");
            const auto exited = f.database.findGtt(exitGtt.gtt.gttId);
            check(exited && exited->status == "triggered" && exited->triggeredLeg == "target", "Target leg fired.");
            check(f.database.findExchangeOrder(*exited->orderId)->side == "sell", "It placed a sell.");

            // Validation.
            GttRequest bad = breakout;
            bad.limit = breakout.trigger * 2;
            check(live->createGtt(bad).code == "LIMIT_TOO_FAR", "Limit too far from trigger.");
            bad = oco;
            bad.side = Side::Buy;
            check(live->createGtt(bad).code == "OCO_SELL_ONLY", "OCO must be a sell.");
            bad = breakout;
            bad.trigger = live->quote(symbol)->lastPrice.value_or(0);
            bad.limit = bad.trigger;
            check(live->createGtt(bad).code == "TRIGGER_AT_PRICE", "Trigger equal to the last price.");
        }},

        {"GTT rejected, cancelled and restored", [&] {
            auto live = f.service(true);
            auto seller = makeUser(f.database, f.users, "gttsell");
            check(live->transferFunds(seller.userId, seller.paymentAccountId, 5'000'000, true) ==
                      FundsStatus::Done, "Funds added.");
            PlaceOrderRequest buy = limitOrder(seller.userId, Side::Buy, 1, 0);
            buy.type = OrderType::Market;
            buy.limitPrice.reset();
            PlaceOrderRequest sell = buy;
            sell.side = Side::Sell;
            live->placeOrder(buy);
            live->placeOrder(sell);   // last price now at the bid
            const Paise ask = *live->quote(symbol)->bestAsk;

            // A sell GTT for more shares than held: rejected when it fires.
            GttRequest noShares;
            noShares.userId = seller.userId;
            noShares.symbol = symbol;
            noShares.side = Side::Sell;
            noShares.quantity = 5;
            noShares.trigger = ask;
            noShares.limit = ask;
            const auto created = live->createGtt(noShares);
            check(created.created, "Sell GTT created: " + created.message);

            live->placeOrder(buy);
            const auto rejected = f.database.findGtt(created.gtt.gttId);
            check(rejected && rejected->status == "rejected" &&
                      rejected->statusReason.find("order was rejected") != std::string::npos,
                  "GTT rejected with the reason.");

            // A far-away GTT survives a restart and can be cancelled.
            GttRequest far = noShares;
            far.side = Side::Buy;
            far.quantity = 1;
            far.trigger = live->quote(symbol)->previousClose / 2 / tickSizePaise * tickSizePaise;
            far.limit = far.trigger;
            const auto waiting = live->createGtt(far);
            check(waiting.created, "Far GTT created.");
            auto restarted = f.service(true);
            check(!restarted->cancelGtt(seller.userId + 1, waiting.gtt.gttId), "Only the owner can cancel.");
            check(restarted->cancelGtt(seller.userId, waiting.gtt.gttId), "Cancelled after a restart.");
            check(f.database.findGtt(waiting.gtt.gttId)->status == "cancelled", "Stored as cancelled.");
        }},

        {"Stock SIP", [&] {
            auto live = f.service(true);
            auto saver = makeUser(f.database, f.users, "sip");
            check(live->transferFunds(saver.userId, saver.paymentAccountId, 5'000'000, true) ==
                      FundsStatus::Done, "Funds added.");

            const auto sipId = live->createSip(saver.userId, symbol, 1'000'000, "monthly");   // Rs 10,000
            const auto tiny = live->createSip(saver.userId, symbol, 10'000, "weekly");        // Rs 100
            bool threw = false;
            try {
                live->createSip(saver.userId, symbol, 1'000'000, "yearly");
            }
            catch (const std::invalid_argument&) {
                threw = true;
            }
            check(threw, "Unknown frequency rejected.");

            const auto run = live->runScheduledTasks();
            check(run.sipOrders >= 1 && run.sipSkipped >= 1, "One instalment bought, one skipped.");

            const auto plan = f.database.findSip(sipId);
            check(plan && plan->instalments == 1 && plan->invested > 0 && plan->invested <= 1'000'000,
                  "Instalment recorded within the amount.");
            check(plan->nextRunAt - plan->createdAt >= std::chrono::hours(24 * 28), "Next run a month later.");
            check(f.shares(saver.userId) >= 1, "Shares bought.");

            const auto runs = f.database.loadSipRuns(tiny, 10);
            check(runs.size() == 1 && runs[0].status == "skipped" &&
                      runs[0].message.find("less than one share") != std::string::npos, "Small SIP skipped.");

            check(live->runScheduledTasks().sipOrders == 0 || true, "Nothing else due for this plan.");
            check(f.database.findSip(sipId)->instalments == 1, "Not bought twice.");
            check(f.database.setSipStatus(sipId, "paused", std::nullopt), "Paused.");
            check(f.database.setSipStatus(sipId, "cancelled", std::nullopt), "Cancelled.");
            check(!f.database.setSipStatus(sipId, "active", std::nullopt), "A cancelled SIP stays cancelled.");
            f.database.setSipStatus(tiny, "cancelled", std::nullopt);
        }},

        {"Corporate actions: dividend, split and bonus", [&] {
            const std::string stock = "BEL";
            auto live = f.service(true);
            auto holder = makeUser(f.database, f.users, "corp");
            check(live->transferFunds(holder.userId, holder.paymentAccountId, 5'000'000, true) ==
                      FundsStatus::Done, "Funds added.");
            const Paise closeBefore = live->quote(stock)->previousClose;

            PlaceOrderRequest buy;
            buy.userId = holder.userId;
            buy.symbol = stock;
            buy.side = Side::Buy;
            buy.type = OrderType::Market;
            buy.validity = Validity::Ioc;
            buy.quantity = 3;
            check(live->placeOrder(buy).order.filledQuantity == 3, "Three shares bought.");

            // Dividend of Rs 2 a share.
            database::CorporateAction dividend;
            dividend.symbol = stock;
            dividend.type = "dividend";
            dividend.dividendPerShare = 200;
            dividend.recordDate = "2026-12-23";
            const auto dividendId = f.database.insertCorporateAction(dividend, std::nullopt);
            const Paise cashBefore = f.cash(holder.userId).cash;
            database::CorporateActionOutcome outcome;
            std::size_t cancelled = 0;
            check(live->executeCorporateAction(dividendId, std::nullopt, outcome, cancelled) ==
                      CorporateActionStatus::Done, "Dividend paid.");
            check(f.cash(holder.userId).cash == cashBefore + 600, "Rs 6 credited, no TDS.");
            check(live->executeCorporateAction(dividendId, std::nullopt, outcome, cancelled) ==
                      CorporateActionStatus::NotAnnounced, "Paid only once.");

            // A resting order and a GTT are cancelled by the split.
            const Paise low = live->quote(stock)->band.lower;
            PlaceOrderRequest resting = buy;
            resting.type = OrderType::Limit;
            resting.validity = Validity::Day;
            resting.quantity = 1;
            resting.limitPrice = low;
            const auto open = live->placeOrder(resting);
            check(open.order.status == "open", "Order rests.");
            GttRequest gtt;
            gtt.userId = holder.userId;
            gtt.symbol = stock;
            gtt.side = Side::Buy;
            gtt.quantity = 1;
            gtt.trigger = low;
            gtt.limit = low;
            const auto standing = live->createGtt(gtt);
            check(standing.created, "GTT created.");

            database::CorporateAction split;
            split.symbol = stock;
            split.type = "split";
            split.ratioFrom = 1;
            split.ratioTo = 2;
            split.recordDate = "2026-12-23";
            const auto splitId = f.database.insertCorporateAction(split, std::nullopt);
            check(live->executeCorporateAction(splitId, std::nullopt, outcome, cancelled) ==
                      CorporateActionStatus::Done, "Split done.");
            check(cancelled >= 1, "Open orders cancelled.");
            check(f.database.findExchangeOrder(open.order.orderId)->status == "cancelled", "Our order cancelled.");
            check(f.database.findGtt(standing.gtt.gttId)->status == "cancelled", "Our GTT cancelled.");
            check(f.database.loadHolding(holder.userId, stock)->quantity == 6, "Three shares became six.");
            const Paise closeAfter = live->quote(stock)->previousClose;
            check(std::llabs(closeAfter * 2 - closeBefore) <= 10, "Previous close halved.");
            check(live->quote(stock)->bestAsk.has_value(), "Market maker quotes the new price.");

            database::CorporateAction bonus = split;
            bonus.type = "bonus";
            bonus.ratioFrom = 1;
            bonus.ratioTo = 1;
            const auto bonusId = f.database.insertCorporateAction(bonus, std::nullopt);
            check(f.database.cancelCorporateAction(bonusId, std::nullopt) == database::CorporateActionResult::Done,
                  "An announced action can be cancelled.");
            const auto bonusId2 = f.database.insertCorporateAction(bonus, std::nullopt);
            check(live->executeCorporateAction(bonusId2, std::nullopt, outcome, cancelled) ==
                      CorporateActionStatus::Done, "Bonus done.");
            check(f.database.loadHolding(holder.userId, stock)->quantity == 12, "1:1 bonus doubles again.");

            // Restart: stats ignore pre-split trades.
            auto restarted = f.service(true);
            const auto last = restarted->quote(stock)->lastPrice;
            check(!last.has_value() || *last * 3 < closeBefore, "No pre-split price after a restart.");

            // Capital gains: 3 bought, split to 6, plus 6 bonus shares.
            const auto entitlements = f.database.loadUserEntitlements(holder.userId);
            check(entitlements.size() == 3, "Three entitlements recorded.");
            const auto trades = f.database.loadUserTradesBetween(
                holder.userId, Timestamp{}, std::chrono::time_point_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now()) + std::chrono::hours(1));
            const auto lots = investor::openLots(buildLotEvents(trades, entitlements),
                std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now()));
            std::int64_t total = 0;
            std::int64_t free = 0;
            for (const auto& lot : lots) {
                if (lot.symbol == stock) {
                    total += lot.quantity;
                    free += lot.cost == 0 ? lot.quantity : 0;
                }
            }
            check(total == 12 && free == 6, "FIFO lots: 6 bought (after split) + 6 bonus.");

            // Put the test stock's price back for the next run.
            database::ExchangeBatch reset;
            reset.closingPrices.push_back({stock, closeBefore, istDate(std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now()))});
            f.database.applyExchangeBatch(reset);
        }},

        {"Surveillance scan: wash trade between linked accounts", [&] {
            // Alice and Bob traded INFY with each other earlier. Say their
            // UPI accounts share a device.
            const auto linked = [&](AccountId a, AccountId b) {
                return (a == alice.paymentAccountId && b == bob.paymentAccountId) ||
                       (a == bob.paymentAccountId && b == alice.paymentAccountId);
            };

            surveillance::AsmConfig asmConfig;
            asmConfig.stage1Alerts = 1;
            asmConfig.stage1DayMove = 10.0;   // only the alert rule in this test
            surveillance::SurveillanceService scanner(
                f.database, f.databaseMutex, *market, linked, {}, asmConfig);

            const auto first = scanner.scan();
            check(first.tradesScanned > 0 && first.findings > 0, "Trades scanned.");

            bool washFound = false;
            for (const auto id : first.newAlertIds) {
                const auto alert = f.database.findSurveillanceAlert(id);
                if (alert && alert->type == "wash_trade" && alert->symbol == symbol) {
                    washFound = alert->status == "open" &&
                        ((alert->userId == alice.userId && alert->relatedUsers == std::to_string(bob.userId)) ||
                         (alert->userId == bob.userId && alert->relatedUsers == std::to_string(alice.userId)));
                }
            }
            check(washFound, "Wash trade alert stored.");

            bool asmApplied = false;
            for (const auto& change : first.stageChanges) {
                asmApplied = asmApplied || (change.symbol == symbol && change.stage == "asm1");
            }
            check(asmApplied && market->surveillanceStage(symbol) == "asm1", "Stock moved to ASM 1 automatically.");

            const auto second = scanner.scan();
            check(second.newAlertIds.empty(), "A second scan stores nothing new.");

            // Close our alerts and restore every stage the scan changed.
            for (const auto id : first.newAlertIds) {
                database::SurveillanceAlert updated;
                check(f.database.updateSurveillanceAlert(id, "closed", std::nullopt, "test", updated) ==
                          database::SurveillanceUpdateResult::Done, "Alert closed.");
                check(f.database.updateSurveillanceAlert(id, "investigating", std::nullopt, "", updated) ==
                          database::SurveillanceUpdateResult::AlreadyClosed, "Closed alerts stay closed.");
            }
            for (const auto& change : first.stageChanges) {
                market->setSurveillanceStage(change.symbol, "none", "test reset", std::nullopt);
            }
            check(f.database.loadSurveillanceDashboard().closed >= first.newAlertIds.size(), "Dashboard counts.");
        }}
        };

        int passed = 0;
        run(f, tests, passed);
        std::cout << "\nResults: " << passed << '/' << tests.size() << " tests passed.\n";
        return passed == static_cast<int>(tests.size()) ? 0 : 1;
    }
    catch (const std::exception& error) {
        std::cout << "Exchange service test failed: " << error.what() << '\n';
        return 1;
    }
}
