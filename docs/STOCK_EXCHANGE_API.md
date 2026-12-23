# Stock Exchange (Milestone 34)

FinShield now runs a simulated stock exchange for equity delivery, modelled on NSE's cash market. Users move money from their UPI account into a trading account, buy and sell 87 stocks through an order book, and see holdings, P&L and contract-note charges, indices, movers, a personal watchlist and price alerts. **Prices are simulated, not live market data.**

## What is modelled on the real market

| Feature | How FinShield does it |
|---|---|
| Order matching | Price-time priority: best price first, then earliest order. A trade happens at the resting order's price. |
| Order types | Limit, Market, Stop-loss limit (SL), Stop-loss market (SL-M) |
| Validity | DAY (expires at end of day) and IOC (immediate or cancel) |
| Tick size | ₹0.05 |
| Price band | ±10% of the previous close each day; orders outside it are rejected |
| Market protection | Market orders only fill inside the band; any unfilled part is cancelled |
| Self-trade prevention | An order never trades with another order of the same user; the rest is cancelled |
| Funds and shares blocked | A buy blocks value + charges; a sell blocks the shares. No short selling. |
| Charges (delivery) | STT 0.1% on buy and sell, NSE transaction charge 0.00307%, SEBI fee ₹10 per crore, stamp duty 0.015% on buy, GST 18% on (brokerage + transaction + SEBI), brokerage ₹0 |
| Settlement | Every trade carries a T+1 settlement date (next weekday; exchange holidays are not modelled) |
| Closing price | VWAP of the last 30 minutes of trading, used as the next day's reference price and band |
| End of day | DAY orders expire, blocked money and shares are released, closing prices set |
| Trading hours | Optional NSE hours: 09:15–15:30 IST, Monday–Friday, with a pre-open label from 09:00 |
| Order size limits | Up to 1,00,000 shares and ₹1 crore per order |
| Market depth | Top 5 price levels on each side, with quantity and number of orders |
| Liquidity | A simulated market maker quotes 5 levels on each side, 0.05% apart, around the last price |
| Live market | Simulated traders send a small market order every 3 seconds, so prices, charts, stop-losses and alerts move (a random walk that leans back towards the previous close) |
| 87 stocks in 11 sectors (39 from migration 008, 48 more from 009) | Banking, IT, Energy, FMCG, Automobile, Pharma, Metals & Mining, Infrastructure, Consumer, Financial Services, Telecom |
| Indices | FINSHIELD (all stocks) and one index per sector, equal-weighted, base 10,000 |
| Order modification | Change quantity, price or trigger. Lowering only the quantity keeps time priority; a new price or a larger quantity goes to the back of the queue, and a price that crosses the book trades at once |
| Circuit flag | A stock whose last price is at its band limit is marked upper (UC) or lower (LC) circuit |
| Market watch | Personal watchlist (up to 50 stocks), top gainers, top losers, most active by turnover, sector filter and search |
| Price alerts | Up to 20 active alerts, "above" or "below" a price, triggered by the next trade that crosses it |
| Portfolio | Today's P&L, total buy and sell quantity in the book, allocation by sector |

Simplifications: shares are credited at once (T+1 is shown, not enforced), there is no pre-open auction, circuit breakers do not halt trading, there are no DP charges, and P&L is gross (charges are shown separately).

## Data structures

- **Order book** (`include/finshield/exchange/order_book.hpp`): two `std::map`s (red-black trees) from price to a FIFO queue, bids highest first and asks lowest first, plus a hash map from order ID to (side, price) for cancels. Matching walks the best levels; a fully filled order leaves its queue in O(1).
- **Stop orders**: kept per instrument until the last price crosses the trigger, then run as limit (SL) or market (SL-M) orders. One trade can trigger several stops in turn.
- **Candles** (`MarketStats`): one-minute open/high/low/close/volume in a deque, plus the day's open, high, low, volume and turnover; VWAP comes from the candles.

## How an order is processed

1. Validate: market open, known symbol, quantity, tick size, band, trigger direction, order value.
2. Block funds (buy: `value + 0.13% + ₹5` at the limit price, or at the upper band for market orders) or shares (sell).
3. Match in memory. Each fill writes a trade, the charges for each side, the trading-ledger entries, the holdings change (average cost), and releases the matching part of the block.
4. Rest the remainder (limit DAY), or cancel it (market, IOC, self-trade).
5. Save everything in **one database transaction**. If saving fails, the in-memory book is restored, so memory and database always agree.
6. Run any stop orders the new price triggered, and refresh the market maker's quotes.

At startup the service rebuilds every book from the working orders in the database and the day's figures and candles from recent trades. If the IST date changed since the last end of day, it runs end of day first.

## Endpoints

All need a signed-in user. Money is in paise, as strings.

| Method and path | What it does |
|---|---|
| `GET /api/market/status` | `open`, `session` (Open / Closed / Pre-open), `message`, `hours`, `marketMaker`, `tickSizePaise` |
| `GET /api/market/instruments` | Every instrument: last price, previous close, band, open/high/low, volume, turnover, best bid and ask |
| `GET /api/market/instruments/{symbol}` | One instrument plus `bids` and `asks`: top 5 levels |
| `GET /api/market/instruments/{symbol}/candles?count=` | One-minute candles, oldest first (1–900, default 120) |
| `GET /api/market/instruments/{symbol}/trades?limit=` | Recent trades ("time and sales"): price, quantity, aggressor side, time |
| `GET /api/trading/account` | Cash, blocked, available, invested, current value, unrealised and realised P&L |
| `POST /api/trading/funds` | `{"direction": "add" \| "withdraw", "amountPaise": "...", "upiPin": "..."}` moves money between the UPI account and the trading account (up to ₹1 lakh at a time) |
| `POST /api/trading/orders` | Place an order (below) |
| `GET /api/trading/orders?status=open\|all` | Your orders, newest first |
| `POST /api/trading/orders/{orderId}/cancel` | Cancel a working order; releases what it blocked |
| `GET /api/trading/holdings` | Quantity, shares in sell orders, average price, last price, value, P&L |
| `GET /api/trading/trades?limit=` | Your trades with the full charge breakdown and net amount (contract-note lines) |
| `POST /api/trading/orders/{orderId}/modify` | `{"quantity": "...", "limitPricePaise": "...", "triggerPricePaise": "..."}` (any of them). Errors: `NO_CHANGE`, `NOT_WORKING` (409), plus the placing errors |
| `GET /api/market/indices` | `FINSHIELD` and sector indices: value, previous close, change %, number of stocks |
| `GET /api/market/movers` | Top 5 `gainers`, `losers` and `mostActive` (by turnover) |
| `GET /api/trading/watchlist` / `POST` `{"symbol": "..."}` | Your watchlist with quotes / add a stock (201, or 200 if already there; `WATCHLIST_FULL` at 50) |
| `POST /api/trading/watchlist/{symbol}/remove` | Remove a stock |
| `GET /api/trading/alerts` / `POST` `{"symbol", "direction": "above" \| "below", "pricePaise"}` | Your alerts (active and triggered, with the trigger price and time) / set one (`ALREADY_CROSSED`, `TOO_MANY_ALERTS`) |
| `POST /api/trading/alerts/{alertId}/cancel` | Cancel an active alert |
| `POST /api/admin/exchange/end-of-day` | Administrator: run end of day now (also recorded in the audit log) |

### Placing an order

```json
{
  "symbol": "SBIN",
  "side": "buy",
  "orderType": "limit",
  "quantity": "10",
  "limitPricePaise": "85000",
  "validity": "day",
  "clientOrderId": "3f6c1e0a-9a43-4a59-9d55-4d1a0b0d3a11"
}
```

`orderType` is `limit`, `market`, `stop_limit` or `stop_market`. Limit types need `limitPricePaise`; stop types need `triggerPricePaise`. A buy stop's trigger must be above the last price and a sell stop's below it. `clientOrderId` (8–64 letters, digits, `-`, `_`) makes the request safe to retry: the same ID returns the original order with HTTP 200.

Responses: **201** with `order` and the `trades` it made; **200** for a duplicate; **422** with a `code` (`INSUFFICIENT_FUNDS`, `INSUFFICIENT_HOLDINGS`, `INVALID_TICK`, `PRICE_OUT_OF_BAND`, `INVALID_PRICE`, `INVALID_TRIGGER`, `INVALID_QUANTITY`, `ORDER_TOO_LARGE`, and from Milestone 35 `LIMIT_ONLY` for a market order on an ASM stage 2 stock); **409** `MARKET_CLOSED`; **404** `UNKNOWN_SYMBOL`; **403** `TRADING_SUSPENDED`, `KILL_SWITCH_ACTIVE` or `TRADING_WINDOW_CLOSED`, **409** `MARKET_HALTED` or `TRADING_HALTED`, and **429** `RATE_LIMITED` (all Milestone 35).

Order statuses: `trigger_pending`, `open`, `partially_filled`, `filled`, `cancelled` (with `statusReason`, e.g. self-trade prevented, IOC, expired at end of day).

## Settings

| Environment variable | Effect |
|---|---|
| `FINSHIELD_MARKET_HOURS=nse` | Accept orders only 09:15–15:30 IST, Monday–Friday. By default the simulated market is open around the clock. |
| `FINSHIELD_MARKET_MAKER=off` | No simulated market maker; its resting orders are withdrawn at startup. |
| `FINSHIELD_MARKET_SIMULATION=off` or `1`–`60` | Turn simulated trading off, or set its interval in seconds (default 3). Off when the market maker is off. The integration test turns it off. |

Instrument quotes also carry `sector` and, when the band limit is hit, `circuit` (`upper` / `lower`). The instrument detail adds `totalBidQuantity` and `totalAskQuantity`. Holdings add `sector` and `dayPnlPaise`; the trading account adds `dayPnlPaise`. From Milestone 35, quotes carry `surveillanceStage` (`none`, `asm1`, `asm2`) and `surveillanceReason`, and the trading account carries `suspended`. See `MARKET_SURVEILLANCE_API.md`.

Simulated orders and trades are stored like any others (with no user), so the database grows by roughly one order and a few trades every interval while the API runs.

## Database migration

Apply once to every existing database:

```powershell
$mysql = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe"
foreach ($db in "finshield_db", "finshield_api_test_db", "finshield_auth_test_db") {
    cmd /c "`"$mysql`" -u root -p $db < database\migrations\007_stock_exchange.sql"
    cmd /c "`"$mysql`" -u root -p $db < database\migrations\008_market_features.sql"
}
```

Migration 008 adds `sector` and `base_price_paise` to `instruments`, 31 more stocks, and the `user_watchlist` and `price_alerts` tables.

It adds `instruments` (8 simulated NSE stocks), `trading_accounts`, `holdings`, `exchange_orders`, `exchange_trades`, `trade_charges` and `trading_ledger`, and a `trading_transfer` entry type in the payment ledger so transfers keep the UPI ledger balanced. Check constraints keep blocked cash within cash, blocked shares within holdings, and filled quantity within order quantity.

## Tests

- `tests/order_book_test.cpp` (`OrderBookTests`, 12 tests, including reducing an order's quantity while keeping its place): price-time priority, limit and market matching, self-trade prevention, cancel and depth, a 20,000-order random test that checks quantity is conserved and the book is never left crossed, tick and band, charges against hand-worked numbers, the reservation always covering value and charges, market hours, T+1, candles, VWAP and the day reset.
- `tests/exchange_service_test.cpp` (`ExchangeServiceTests`, 17 tests, real database): funding from UPI, market maker liquidity, pre-trade checks, blocking, partial fills, self-trade prevention, idempotency, recovery, stop-loss triggering, end of day, automatic expiry on a new day, market hours, order modification (time priority and re-blocking), price alerts, simulated activity and indices, withdrawal, and the payment ledger still balancing.
- `tests/api_integration_test.ps1`: about 60 new checks over every endpoint, including an open order surviving an API restart and expiring at end of day.
