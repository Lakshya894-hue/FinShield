# Market Surveillance (Milestone 35)

FinShield watches its simulated stock exchange for market manipulation, as an exchange or broker surveillance team does. A scanner looks at the last 24 hours of **customer** orders and trades (the simulated market maker and simulated traders are ignored), raises alerts, and applies the Additional Surveillance Measure (ASM) framework to stocks that need closer watching. Administrators work the alerts in the web app's **Market Surveillance** section.

## What is detected

| Pattern | Real-world meaning | How FinShield finds it | Score |
|---|---|---|---|
| Wash trade | Trading with yourself through another account: volume with no real change of ownership | Buyer and seller are *linked*: their UPI accounts share a device (the Milestone 32 device clusters, a disjoint-set union) | 60, +10 per repeat |
| Circular trading | A group passing a stock round in a loop to fake activity or move the price | Per stock, a directed graph of seller → buyer; Tarjan's strongly connected components (`Graph::stronglyConnectedComponents`). A component of 3 or more traders is a circle | 70, +5 per extra member |
| Spoofing / layering | Large orders placed to mislead others about demand, cancelled before they can trade | Orders of ₹50,000 or more cancelled by the user, unfilled, within 30 s. Flagged for 2 such orders, or 1 while the user traded the other side. Orders at 3 or more prices are reported as layering | 50 + 10 per order, +20 with an opposite trade |
| High order-to-trade ratio | Flooding the exchange with orders that never trade; exchanges charge for this | 20 or more orders with at least 10 orders per order that traded | 40 + ratio |
| Pump and dump | Pushing a price up with concentrated buying, then selling to those who follow | A rise of 4% or more to the day's peak within 30 min, one trader bought 40% or more of the volume during the rise, and that trader sold at least half of it after the peak | 60 + 2 × rise % |
| Client concentration | One client is a large part of a stock's market, which exchanges watch for | A user bought (or sold) 50% or more of all the shares of a stock traded in 24 hours, worth ₹5 lakh or more | 40 + 50 × share |
| Unusual volume | A stock trades far more than usual, often before news | Today's volume is 5 times or more the average daily volume of the previous days (at least 3 days of history, at least 1,000 shares today). A stock-level alert with no user | 50, +5 per extra multiple |
| Insider trading | A designated person (director, key employee) trades while the company's trading window is closed | Raised by the exchange when such an order is refused (see below) | 85 |

Scores are capped at 100. Each finding has a **dedupe key** (pattern, stock, traders and IST date), so a pattern is stored once per day however often the scanner runs. All thresholds are in `SurveillanceConfig` (`include/finshield/surveillance/surveillance.hpp`).

## ASM: Additional Surveillance Measure

| Stage | Effect |
|---|---|
| `none` | Normal trading, usual band (10%, or 20% for a few stocks) |
| `asm1` | Price band narrowed to 5% |
| `asm2` | Price band narrowed to 2%, and only limit orders (market and SL-M orders get `LIMIT_ONLY`) |

After every scan, a stock moves **up** automatically:

- `none` → `asm1` when it has 3 or more alerts that are not closed in the last 24 hours, or its price has moved 8% or more from the previous close;
- `asm1` → `asm2` when it reaches 6 or more such alerts.

Only an administrator takes a stock off ASM (as an exchange reviews the stock first). The new band applies to new orders at once; orders already in the book stay. The stage is stored in `instruments.surveillance_stage` and survives restarts.

## Market-wide circuit breaker and trading halts

As on NSE, a big move in the market index halts all trading. After every scan the FINSHIELD index (all stocks, equal-weighted) is compared with its previous close; a move either way of

| Move | Halt |
|---|---|
| 10% | 45 minutes |
| 15% | 1 hour 45 minutes |
| 20% | the rest of the IST day |

Each level triggers once a day. (NSE's halt lengths also depend on the time of day; FINSHIELD keeps the simple version.) While the market is halted, orders and order changes get **409 `MARKET_HALTED`**, `GET /api/market/status` shows `"halted": true`, `"session": "Halted"`, `haltReason`, `haltUntilEpochMs` and `circuitLevel`, and simulated trading stops. Administrators can also halt the whole market for 1–375 minutes, and resume it early.

An administrator can halt a **single stock** (for example while price-sensitive news is pending): its orders get **409 `TRADING_HALTED`**, and its quote shows `"halted": true` and `haltReason`. Halts and resumes are saved and survive restarts.

## Insider trading controls

Under SEBI's Prohibition of Insider Trading rules, a listed company's **designated persons** may not trade its shares while its **trading window** is closed (usually from the end of a quarter until results are out). FINSHIELD models this:

- an administrator records a user as a designated person of a stock, with their relation (Director, Employee, Relative of KMP, ...);
- an administrator closes or opens a stock's trading window; the quote shows `tradingWindowClosed`;
- while it is closed, a designated person's order in that stock gets **403 `TRADING_WINDOW_CLOSED`**, and an `insider_trading` alert is raised (once a day per person and stock). Everyone else trades normally.

## Kill switch and order-rate limit

- **Kill switch** (a SEBI requirement for brokers): a customer can press one button to cancel all their open orders and block their own trading until the start of the next IST day. Orders then get **403 `KILL_SWITCH_ACTIVE`**; the trading account shows `killSwitchUntilEpochMs`. It cannot be undone the same day.
- **Order-rate limit**: at most 10 orders (new or modified) per user per second, like brokers' order-per-second limits. More get **429 `RATE_LIMITED`**. Set with `FINSHIELD_ORDER_RATE_LIMIT`.

## Suspending a trader

An administrator can suspend a customer's trading. Their working orders are cancelled at once (and their blocked money and shares released); new orders and order changes get **403 `TRADING_SUSPENDED`**. A suspended customer can still cancel orders and withdraw money to their UPI account. The web app shows the customer a notice.

## Endpoints (administrators)

| Method and path | What it does |
|---|---|
| `GET /api/admin/surveillance/dashboard` | Alert counts by status, alerts in the last 24 hours, active alerts by pattern, ASM stocks (stage, reason, band) and suspended traders |
| `GET /api/admin/surveillance/alerts?status=&userId=&limit=` | Alerts, newest first. `status`: `active` (default: not closed), `all`, `open`, `investigating`, `escalated`, `closed`. `limit` 1–500 (default 100) |
| `POST /api/admin/surveillance/alerts/{alertId}/investigate` | Mark an alert as under investigation (`{"note": "..."}` optional) |
| `POST /api/admin/surveillance/alerts/{alertId}/escalate` | Escalate to the exchange / regulator. `{"note": "..."}` required |
| `POST /api/admin/surveillance/alerts/{alertId}/close` | Close the alert. `{"note": "..."}` required. A closed alert cannot change (409 `ALREADY_CLOSED`) |
| `POST /api/admin/surveillance/scan` | Run a scan now. Returns `ordersScanned`, `tradesScanned`, `findings`, the `newAlerts` stored and any automatic `stageChanges` |
| `POST /api/admin/surveillance/asm` | `{"symbol": "SBIN", "stage": "asm1" \| "asm2" \| "none", "reason": "..."}` (reason required unless removing). Returns the updated quote |
| `POST /api/admin/surveillance/users/{userId}/suspend` | `{"reason": "..."}` required. Returns `cancelledOrders`. 409 `ALREADY_SUSPENDED` |
| `POST /api/admin/surveillance/users/{userId}/reinstate` | `{"reason": "..."}` required. 409 `NOT_SUSPENDED` |
| `POST /api/admin/surveillance/halt` | `{"symbol": "ITC", "reason": "..."}` halts one stock; `{"minutes": "45", "reason": "..."}` (no symbol) halts the whole market |
| `POST /api/admin/surveillance/resume` | `{"symbol": "ITC"}` resumes one stock; `{}` resumes the market. 409 `NOT_HALTED` |
| `POST /api/admin/surveillance/trading-window` | `{"symbol": "INFY", "closed": true, "reason": "Quarterly results"}`, or `"closed": false` to open it |
| `GET /api/admin/surveillance/insiders` | Designated persons: user, username, symbol, relation |
| `POST /api/admin/surveillance/insiders` | `{"userId": "42", "symbol": "INFY", "relation": "Director"}` (201; 409 `ALREADY_DESIGNATED`) |
| `POST /api/admin/surveillance/insiders/remove` | `{"userId": "42", "symbol": "INFY"}` |

Customer endpoint: `POST /api/trading/kill-switch` with `{"confirm": true}` returns `cancelledOrders` and `untilEpochMs` (409 `KILL_SWITCH_ACTIVE` if already on).

The dashboard also returns `haltedStocks`, `closedTradingWindows` and, during a market-wide halt, `marketHalt` (`reason`, `untilEpochMs`, `circuitLevel`). A scan also returns `circuitBreakerLevel` (0 if it did not trigger).

An alert looks like:

```json
{
  "alertId": "12",
  "type": "wash_trade",
  "symbol": "SBIN",
  "userId": "41",
  "username": "ravi",
  "relatedUsers": ["42"],
  "score": 70,
  "details": "Users 41 and 42 are linked (shared device) and traded SBIN with each other 2 time(s): 2 share(s), Rs 1702.00. No real change of ownership.",
  "status": "open",
  "createdAtEpochMs": "1766400000000",
  "updatedAtEpochMs": "1766400000000"
}
```

`type` is `wash_trade`, `circular_trading`, `spoofing`, `high_order_to_trade`, `pump_and_dump`, `client_concentration`, `unusual_volume` or `insider_trading`. `symbol` is missing for the order-to-trade ratio, which covers the whole account; `userId` is missing for unusual volume, which is about the stock.

Every action is written to the audit log (`GET /api/admin/audit`): `surveillance.alert_raised`, `surveillance.alert_investigating`, `surveillance.alert_escalated`, `surveillance.alert_closed`, `surveillance.stage_asm1` / `_asm2` / `_none`, `trading.suspended`, `trading.reinstated`, `market.stock_halted`, `market.stock_resumed`, `market.halted`, `market.resumed`, `insider.designated`, `insider.removed`, `insider.window_closed`, `insider.window_opened`, `trading.kill_switch`.

Customers see `surveillanceStage` and `surveillanceReason` on every quote (`/api/market/instruments...`) and `suspended` on `GET /api/trading/account`.

## Settings

| Environment variable | Effect |
|---|---|
| `FINSHIELD_SURVEILLANCE_SCAN=off` or `10`–`3600` | Turn the background scanner off, or set its interval in seconds (default 60). Scans can always be run with `POST /api/admin/surveillance/scan`. The integration test turns it off. |
| `FINSHIELD_ORDER_RATE_LIMIT=off` or `1`–`1000` | Orders per user per second (default 10). The integration test turns it off for the earlier sections and on (10) after its restart. |

## Database migration

`database/migrations/009_market_surveillance.sql` adds:

- `surveillance_alerts` (unique `dedupe_key`, type, symbol, user, related users, score, details, status, resolver and note);
- `instruments.surveillance_stage`, `surveillance_reason`, `surveillance_since`;
- `trading_accounts.suspended_at`, `suspension_reason`;
- an index on `exchange_orders.created_at`;
- 48 more stocks (87 in all).

`database/migrations/010_market_integrity.sql` adds:

- `instruments.trading_halted`, `halt_reason`, `trading_window_closed`, `trading_window_reason`;
- `trading_accounts.kill_switch_until`;
- the three new alert types;
- `designated_persons` and `market_halts`.

Run both once on every database the project uses, 009 then 010:

```powershell
foreach ($db in "finshield_db", "finshield_api_test_db", "finshield_auth_test_db", "finshield_payment_test_db") {
    cmd /c "`"$mysql`" -u root -p $db < database/migrations/009_market_surveillance.sql"
    cmd /c "`"$mysql`" -u root -p $db < database/migrations/010_market_integrity.sql"
}
```

`database/schema.sql` already includes everything for a new database.

## Design

- `include/finshield/surveillance/surveillance.hpp` / `modules/surveillance/surveillance.cpp`: the detectors. They are pure functions over order and trade events, with a `linked(userA, userB)` callback, so they are unit-tested without a database (`tests/surveillance_test.cpp`).
- `include/finshield/surveillance/surveillance_service.hpp` / `modules/surveillance/surveillance_service.cpp`: loads the last 24 hours from the database, maps users to their UPI accounts, asks the fraud engine whether two accounts share a device (cached per scan), stores new alerts and applies ASM.
- `ExchangeService` gained `setSurveillanceStage`, `setTradingSuspended`, `isSuspended`, `haltMarket`, `resumeMarket`, `setInstrumentHalt`, `setTradingWindow`, `addDesignatedPerson`, `removeDesignatedPerson` and `activateKillSwitch`. One check (`tradingBlocked`) runs when an order is placed or modified: suspension, kill switch, order-rate limit (a per-user sliding one-second window in a `std::deque`), stock halt and insider window; then the ASM band and limit-only rule.

## Tests

- `SurveillanceTests` (new CTest): each detector, including negative cases (system cancellations, small moves, two-person back-and-forth is not a circle, small stocks, short history).
- `ExchangeServiceTests`: ASM bands and limit-only, restart keeps the stage, suspension cancels orders and survives a restart, stock and market-wide halts, the insider trading window, the order-rate limit, the kill switch, and a scan against the database finds a wash trade, applies ASM and does not duplicate alerts.
- API integration test: the three Milestone 32 ring accounts (one shared device) trade SBIN in a circle, ring three floods and cancels orders; one scan finds 3 wash trades, 1 circle and the order-to-trade ratio, and moves SBIN to ASM 1; then alert workflow, ASM 2 limit-only, suspension and reinstatement, stock and market-wide halts, the insider trading window, the order-rate limit (HTTP 429), the kill switch, dashboard and audit log.

Simplifications: the circuit breaker is checked when the scanner runs (every minute), not on every trade; there is no GSM (Graded Surveillance Measure) for long-term price moves, ASM stocks are not moved to trade-for-trade settlement, and margins are not raised (the exchange is cash delivery only).
