# FinShield

**Bank, invest and stay protected. A UPI payments, fraud-shield and stock-market platform in C++20.**

FinShield is a full-stack simulation of a modern Indian fintech app. Customers open a UPI account, send money with a PIN, trade 87 NSE-style stocks on a real order book, run SIPs and GTT orders, and get a tax P&L. Behind the scenes, 11 fraud rules check every payment and a market-surveillance desk watches every trade. Staff work from a separate operations console.

The backend is a C++20 REST API (Crow) on MySQL/MariaDB. Its fraud and market engines are built on hand-written data structures: hash maps, tries, AVL and B+ trees, Bloom filters, HyperLogLog, Aho-Corasick and graph algorithms. The frontend is plain HTML, CSS and JavaScript.

> FinShield is an educational simulation. It is not a bank, a payment system or a SEBI-registered broker. No real money moves, and market prices are simulated.

---

## The three web pages

| Page | Who it is for | What it has |
|---|---|---|
| `web/index.html` | Everyone | A landing page with a live ticker and top movers (from a public, read-only market endpoint), features, screenshots, security, how-it-works and FAQ. |
| `web/app.html` | Customers | **Home** (wealth, balances, activity, movers, security centre), **Payments** (UPI account, PIN, pay by UPI ID, history, report fraud), **Markets** (trading terminal), **Investments** (GTT, SIP, dividends, tax P&L, contract note) and **Safety** (scam-message checker). Sign-up is here. |
| `web/admin.html` | FinShield staff | A separate **operations console**: overview and analytics lab, market watch, fraud monitoring, surveillance, market controls (halts, insider windows, trader suspension) and corporate actions. There is no sign-up. |

The two portals are separate:
- They keep separate sessions (`finshield.sessionToken` and `finshield.staffSession`), so a customer and a staff member can be signed in in the same browser.
- A customer account cannot enter the console. A staff account signing in to the customer portal is signed out and sent to the console.
- The API enforces every permission on the server. Hiding controls in the browser is not treated as security.

The design is "private bank meets trading desk": ink-navy and champagne gold, a teal accent for staff, Fraunces and Manrope type, glass panels, an animated silk-thread wallpaper (paused in background tabs and still for reduced-motion users), and a mobile layout with an off-canvas menu. Every image in `web/assets` was made for this project.

---

## Quick start

### 1. Database

Create the database, then apply `database/schema.sql` (a fresh install). For an existing database, apply the migrations in `database/migrations` in order (`001` … `011`):

```powershell
$mysql = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe"
cmd /c "`"$mysql`" -u root -p finshield_db < database\schema.sql"
```

### 2. Build

```powershell
$env:PATH = "C:\Users\HP\Downloads\ucrt64\bin;$env:PATH"
cmake -S . -B build-ucrt64 -DFINSHIELD_MARIADB_ROOT="C:/Users/HP/Downloads/ucrt64"
cmake --build build-ucrt64 --parallel
```

On Linux: `cmake -S . -B build && cmake --build build -j`.

### 3. Run the API

```powershell
$env:FINSHIELD_DB_NAME = "finshield_db"
$env:FINSHIELD_DB_PASSWORD = "<your password>"
.\build-ucrt64\finshield_api.exe
```

The API listens on `http://127.0.0.1:8080`.

### 4. Open the website

Serve the `web` folder on port 5500, the origin the API allows. Use VS Code Live Server, or:

```powershell
cd web
python -m http.server 5500
```

Then open `http://127.0.0.1:5500/`. Opening the files directly (`file://`) will not work, because the browser blocks the API calls.

### 5. Create a staff account

There is deliberately no HTTP endpoint that makes someone staff. Register normally on `app.html`, then promote the account locally:

```powershell
.\build-ucrt64\finshield_admin_bootstrap.exe promote staff@example.com --confirm
```

Sign in on `admin.html`. See `AUTHORIZATION_SETUP.md` for details.

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `FINSHIELD_DB_HOST`, `_PORT`, `_USER`, `_NAME`, `_PASSWORD` | 127.0.0.1, 3306, root, finshield_db, (none) | Database connection |
| `FINSHIELD_MARKET_SIMULATION` | 3 | Seconds between simulated trading rounds (1–60), or `off` |
| `FINSHIELD_MARKET_MAKER` | on | A market maker quotes every stock; `off` disables it |
| `FINSHIELD_MARKET_HOURS` | (open all day) | `nse` enforces NSE trading hours |
| `FINSHIELD_SURVEILLANCE_SCAN` | 60 | Surveillance scan interval in seconds (10–3600), or `off` |
| `FINSHIELD_ORDER_RATE_LIMIT` | 10 | Orders per second per user (1–1000), or `off` |
| `FINSHIELD_INVESTOR_SCHEDULER` | 60 | GTT/SIP job interval in seconds (10–3600), or `off` |
| `FINSHIELD_REVIEW_EXPIRY_HOURS` | 24 | Held payments nobody reviews are declined after this |

---

## Architecture

```
web/  index.html · app.html · admin.html      (HTML, CSS, JS — no framework)
         │  fetch, Bearer session token
         ▼
api/main.cpp   Crow REST API · roles · rate limits · background jobs
         │
         ├── modules/auth          Argon2id passwords, server-side sessions
         ├── modules/fraud         11 payment rules, fraud network graph
         ├── modules/scam          Aho-Corasick scam-message detector
         ├── modules/analytics     sliding windows, running median, HyperLogLog
         ├── modules/exchange      order book, matching, charges, market data
         ├── modules/surveillance  8 market-abuse detectors, ASM
         ├── modules/investor      FIFO capital gains, GTT and SIP rules
         └── modules/database      MySQL/MariaDB, double-entry ledger, audit log
                    │
                    ▼
             MySQL / MariaDB   (database/schema.sql, migrations 001–011)
```

### Data structures and where they are used

| Structure (`include/finshield/dsa`) | Used for |
|---|---|
| `HashMap`, `HashSet` | Sessions, blacklist, per-account state |
| `SlidingWindow`, `RunningMedian` | Velocity and unusual-spending rules |
| `BloomFilter` (+ `HashSet`) | Blacklisted-account check |
| `HyperLogLog`, `CountMinSketch` | Receiver fan-out, unique-recipient estimates |
| `Graph` (Tarjan SCC, cycles) | Fraud rings, circular trading |
| `DisjointSetUnion` | Accounts sharing a device, linked traders |
| `BKTree` | Lookalike UPI IDs (`paytrn@ybl` vs `paytm@ybl`) |
| `AhoCorasick`, `Trie` | Scam phrases in one pass, instrument search |
| `PriorityQueue` | Review queue, highest risk first |
| `LRUCache`, `AVLTree`, `BPlusTree`, `SegmentTree`, `FenwickTree`, `MonotonicStack` | Caching, ordered indexes, range queries, market statistics |
| `std::map` price levels + FIFO queues | The limit order book (price-time priority) |

---

## Features by milestone

**UPI payments (M31)**
- Each customer gets one UPI account (`name@finbank`) with a 4- or 6-digit UPI PIN. Weak PINs are refused; 3 wrong PINs lock it for 24 hours.
- Every payment is a double-entry ledger transaction with row locks, so balances never go negative. Idempotency keys make retries safe.
- UPI limits: ₹1,00,000 per payment, ₹1,00,000 and 20 payments per 24 hours, ₹5,000 in an account's first day.
- `upi://pay` links are supported, with a warning when the payee name doesn't match. See `docs/PAYMENTS_API.md`.

**Fraud engine (M28–M32)**
- 11 rules: high value, velocity, repeated payment, unusual spending, suspicious recipient, blacklist, receiver fan-out, fraud ring, pass-through (mule) account, shared device and lookalike payee.
- High-risk payments are held and move no money.
- There is a scam-message checker, a list of verified merchants and mule-chain tracing. See `docs/FRAUD_DETECTION_API.md` and `docs/FRAUD_NETWORK_AND_SCAM_API.md`.

**Fraud monitoring (M33)**
- A review queue for analysts.
- Customers can cancel a held payment, or report fraud: the remaining money is put under a lien at the receiver and refunded after review.
- Staff can freeze accounts.
- Every action goes to an audit log in the same database transaction. See `docs/FRAUD_MONITORING_API.md`.

**Stock exchange (M34)**
- 87 stocks in 11 sectors.
- Order types: limit, market, SL and SL-M, with DAY or IOC validity.
- Trading rules: tick size, ±10% price bands, market protection, self-trade prevention, no short selling.
- Every trade carries the full statutory charges and a T+1 settlement date.
- Market data: indices, movers, watchlist, price alerts, candles and depth.
- A market maker and simulated traders keep the market moving. See `docs/STOCK_EXCHANGE_API.md`.

**Market surveillance (M35)**
- Detectors: wash trades, circular trading, spoofing and layering, order-to-trade ratio, pump-and-dump, client concentration, unusual volume and insider trading.
- Stocks can go under ASM stage 1 or 2, and trading can stop through single-stock halts or a market-wide circuit breaker.
- Insider trading windows, trader suspension, a customer kill switch and an order rate limit. See `docs/MARKET_SURVEILLANCE_API.md`.

**Investor features (M36)**
- GTT orders, single or OCO, valid for a year.
- Daily, weekly or monthly SIPs.
- Corporate actions: dividends with TDS, splits and bonus issues.
- A FIFO capital-gains tax P&L by financial year (STCG 20%; LTCG 12.5% above ₹1.25 lakh; 4% cess), with a CSV export.
- Daily contract notes. See `docs/INVESTOR_FEATURES_API.md`.

**Product and portals (M37)**
- A landing page, plus separate customer and staff portals with separate sessions.
- A new visual design, animated wallpaper and the project's own artwork.
- A customer Home dashboard and a staff market-watch table.
- A public read-only `GET /api/public/market` endpoint for the landing page. It returns prices and indices only, with no user data, and is cached for 5 seconds.
- Final end-to-end testing. See `docs/TESTING.md`.

---

## Tests

```powershell
$env:FINSHIELD_DB_PASSWORD = "<your password>"
ctest --test-dir build-ucrt64 --output-on-failure
powershell -File tests\api_integration_test.ps1 `
    -ServerPath .\build-ucrt64\finshield_api.exe `
    -AdminBootstrapPath .\build-ucrt64\finshield_admin_bootstrap.exe
```

- **36 CTest suites.** These cover every data structure, auth, the fraud engine, the scam detector, analytics, the order book, the exchange service, surveillance, investor maths and the payment database.
- **516 API integration checks.** These run against a live server.

Results are in `docs/TESTING.md`.

---

## Project structure

- `api/`: the REST API (`main.cpp`).
- `include/finshield/`: headers, including `dsa/` with the hand-written data structures.
- `modules/`: auth, analytics, fraud, scam, exchange, surveillance, investor and database.
- `database/`: `schema.sql` and migrations `001`–`011`.
- `web/`: `index.html`, `app.html`, `admin.html`, `css/`, `js/` (`common.js`, `app.js`, `admin.js`, `landing.js`, `wallpaper.js`) and `assets/`.
- `tests/`: unit tests and `api_integration_test.ps1`.
- `tools/`: `finshield_admin_bootstrap` and the database check.
- `docs/`: the API reference for each area, plus `TESTING.md`.

The fraud rules, thresholds and market parameters are configurable simulation defaults for learning. They are not a production-trained fraud model or a connection to a real payment network or exchange.
