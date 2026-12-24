# Investor Features (Milestone 36)

Milestone 36 adds the tools a long-term investor uses at an Indian broker: GTT orders, stock SIPs, corporate actions (dividends, splits, bonus issues), a capital-gains tax P&L worked out first-in-first-out, and a daily contract note. In the web app they are under **Stock Market → Investor tools**; administrators manage corporate actions in **Market Surveillance**.

## GTT (Good Till Triggered) orders

A GTT is a standing instruction kept for up to **one year**. When the last traded price crosses its trigger, FinShield places a **limit order** for the user. No money or shares are blocked while it waits (as at Zerodha or Groww), so the order can still be rejected when it fires, for example for lack of funds; the GTT then shows `rejected` with the reason.

| Type | Use | Rule |
|---|---|---|
| `single` | Buy on a dip, buy on a breakout, or sell at a level | A trigger above the price when created fires when the price rises to it; one below, when it falls to it. The trigger may not equal the last price. |
| `oco` (one cancels the other) | Exit a holding at a stop-loss **or** a target | Sell only. The stop-loss trigger must be below the last price and the target trigger above it; whichever is reached first places its order and the GTT ends. |

Each limit price must be within 10% of its trigger, and a user may have 50 active GTTs. A split or bonus cancels active GTTs in that stock (brokers do the same). GTTs are checked after every trade, are restored when the API restarts, and expire after a year.

| Method and path | What it does |
|---|---|
| `GET /api/trading/gtt` | The user's GTTs, active first: trigger and limit (and the OCO target), status (`active`, `triggered`, `cancelled`, `expired`, `rejected`), `statusReason`, `orderId` and `triggeredLeg` once fired, `expiresAtEpochMs` |
| `POST /api/trading/gtt` | `{"symbol": "ITC", "type": "single", "side": "buy", "quantity": "10", "triggerPricePaise": "40000", "limitPricePaise": "40100"}`; an OCO adds `"targetTriggerPaise"` and `"targetLimitPaise"`. 201, or 422 with `code`: `INVALID_PRICE`, `LIMIT_TOO_FAR`, `TRIGGER_AT_PRICE`, `OCO_SELL_ONLY`, `TOO_MANY_GTTS`, `INVALID_QUANTITY` |
| `POST /api/trading/gtt/{gttId}/cancel` | Cancel an active GTT (404 if not active or not yours) |

## Stock SIP

A systematic investment plan in a stock: every day, week or month FinShield buys **as many whole shares as the amount covers** at the best offer, with a market order. Amount: ₹100 – ₹10,00,000; at most 20 SIPs per user. The first instalment is bought on the next scheduled run; the next one is due a day, a week or a calendar month later (the 31st becomes the month's last day). An instalment is skipped (and recorded) when the amount is below one share's price or the order is rejected, for example for lack of funds. While the market is closed or halted, instalments wait. Instalments missed while the server was off are not all bought at once.

| Method and path | What it does |
|---|---|
| `GET /api/trading/sips` | The user's SIPs: amount, frequency, status (`active`, `paused`, `cancelled`), `nextRunAtEpochMs`, `instalments` placed and `investedPaise` |
| `POST /api/trading/sips` | `{"symbol": "ITC", "amountPaise": "100000", "frequency": "monthly"}` (201; 422 with the reason) |
| `POST /api/trading/sips/{sipId}/pause`, `/resume`, `/cancel` | Change its status. Resuming skips the paused instalments: the next is one period from now. 409 `SIP_STATE` if already in that state |
| `GET /api/trading/sips/{sipId}/runs` | Each instalment: time, `placed` or `skipped`, order, quantity, message |

The scheduler runs every 60 seconds (`FINSHIELD_INVESTOR_SCHEDULER=off` or `10`–`3600`); administrators can run it now with `POST /api/admin/investor/run-scheduled`, which returns `sipOrders`, `sipSkipped` and `gttsExpired`.

## Corporate actions

An administrator **announces** an action with its record date and **runs** it then; it applies to everyone holding the stock at that moment. Each holder's share is recorded.

| Action | Example | Effect |
|---|---|---|
| Dividend | ₹5 a share | Gross = shares × dividend. **TDS of 10%** is deducted when one holder's payout is over ₹5,000 (Income Tax Act section 194). The net is credited to trading cash (ledger entry `dividend`). |
| Split | `ratioFrom` 1, `ratioTo` 5 | Every share becomes 5. Holdings ×5, total cost unchanged (average price ÷5). Only whole-number splits (1:2, 1:5, 2:10...). |
| Bonus | `ratioFrom` 1, `ratioTo` 1 | `ratioTo` free shares for every `ratioFrom` held (whole shares; fractions are dropped). |

A split or bonus works like an ex-date at NSE: every open order and GTT in the stock is cancelled (money and shares released), the previous close is divided by the factor (so the price band and the market maker follow), the index base is adjusted so the FINSHIELD index does not jump, and the price chart starts again. Trades from before the split are not used for prices after a restart.

| Method and path | What it does |
|---|---|
| `GET /api/market/corporate-actions?symbol=ITC` | Announced and executed actions (any signed-in user) |
| `GET /api/trading/corporate-actions` | What this user received: shares held, shares added, gross, TDS and net, plus totals |
| `GET /api/admin/corporate-actions?status=` | All actions (admin) |
| `POST /api/admin/corporate-actions` | `{"symbol": "ITC", "type": "dividend", "dividendPerSharePaise": "500", "recordDate": "2026-12-23", "notes": "..."}`, or `"type": "split"` / `"bonus"` with `"ratioFrom"` and `"ratioTo"` (admin; 201) |
| `POST /api/admin/corporate-actions/{id}/execute` | Run it: returns holders, shares added, gross, TDS, net, orders cancelled and the new previous close. 409 `NOT_ANNOUNCED` if already run or cancelled |
| `POST /api/admin/corporate-actions/{id}/cancel` | Cancel an announced action |

## Capital gains (tax P&L)

`GET /api/trading/capital-gains?fy=2026-27` (default: the current financial year) matches every sale with the **earliest purchases first (FIFO)**, as the Income Tax Act requires for shares held in a demat account. Splits multiply earlier lots (same total cost and purchase date); bonus shares are new lots costing nothing, held from the allotment date.

- **Cost** = purchase value + deductible charges; **sale value** = sale value − deductible charges. All charges are deductible except **STT**.
- **Short term**: held 12 months or less; **long term**: more than 12 months.
- **Set-off**: a short-term loss is set off against long-term gains; a long-term loss can only be carried forward.
- **Estimated tax** (Budget 2024 rates for listed shares): STCG 20% (section 111A), LTCG 12.5% above ₹1.25 lakh a year (section 112A), plus 4% health and education cess. Surcharge and other income are not included. **This is an estimate, not tax advice.**

The response has each matched line (`symbol`, `quantity`, `buyDate`, `sellDate`, `term`, `bonus`, `buyCostPaise`, `saleValuePaise`, `gainPaise`), the shares still held as `openLots`, and the totals (`shortTermGainPaise`, `longTermGainPaise`, `shortTermLossSetOffPaise`, `taxableShortTermPaise`, `longTermExemptionUsedPaise`, `taxableLongTermPaise`, `shortTermTaxPaise`, `longTermTaxPaise`, `cessPaise`, `estimatedTaxPaise`, `longTermLossCarriedForwardPaise`). Add `&format=csv` to download it as a spreadsheet.

## Contract note

`GET /api/trading/contract-note?date=2026-12-23` (default today, IST) lists the day's trades with quantity, price, value, charges and settlement date, the total bought and sold, every charge (brokerage, STT, exchange transaction charge, SEBI fee, stamp duty, GST) and `netPayablePaise` (positive: the customer pays; negative: receives), like the note a broker must send within 24 hours of trading.

## Database migration

`database/migrations/011_investor_features.sql` adds `gtt_orders`, `sip_plans`, `sip_runs`, `corporate_actions`, `corporate_action_entitlements` and the `dividend` trading-ledger entry. Run it once on every database, after 010:

```powershell
foreach ($db in "finshield_db", "finshield_api_test_db", "finshield_auth_test_db", "finshield_payment_test_db") {
    cmd /c "`"$mysql`" -u root -p $db < database/migrations/011_investor_features.sql"
}
```

## Design

- `include/finshield/investor/investor.hpp` / `modules/investor/investor.cpp` (new library `finshield_investor`, no database): FIFO matching with a `std::deque` of lots per stock, split and bonus adjustments, open lots, financial years and IST dates (civil-date arithmetic), the 12-month test, loss set-off and tax, GTT trigger rules and SIP dates.
- `ExchangeService`: GTTs are kept per instrument in memory and checked after every trade; a triggered GTT places its order through the same path as a customer's order (all checks apply: funds, holdings, band, ASM, halts, kill switch, rate limit). `runScheduledTasks` runs SIPs and GTT expiry. `executeCorporateAction` cancels orders and GTTs, calls the database (one transaction) and resets the instrument.
- `buildLotEvents` turns a user's trades (with charges) and entitlements into the events the FIFO engine needs.

## Tests

- `InvestorTests` (new CTest): IST dates and financial years, FIFO across lots, splits and bonus lots, unmatched sales, loss set-off and tax with cess, GTT trigger directions and OCO legs, SIP dates (31 January → 28 February).
- `ExchangeServiceTests`: a breakout GTT and an OCO target fire and place orders; a GTT rejected for missing shares; GTT cancel after a restart; SIP instalments and skips; dividend, split and bonus with order and GTT cancellation, restart and FIFO lots.
- API integration test: GTT validation, a GTT and an OCO firing, cancel; SIP create, scheduled run, history, pause, resume, cancel; announce, cancel and run corporate actions and the dividend reaching cash; capital gains JSON and CSV; contract note.

Not included: after-market orders (FinShield's simulated market is open around the clock by default), fractional bonus entitlements paid in cash, and corporate-action price adjustment of old candles.
