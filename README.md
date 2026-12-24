<div align="center">

<img src="web/assets/logo.svg" alt="FinShield logo" width="96">

# FinShield

### Bank, invest and stay protected

A UPI payments, fraud-detection and stock-market platform, written from the ground up in **C++20**.

![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)
![CMake](https://img.shields.io/badge/CMake-build-064F8C?style=for-the-badge&logo=cmake&logoColor=white)
![MySQL](https://img.shields.io/badge/MySQL%20%2F%20MariaDB-database-4479A1?style=for-the-badge&logo=mysql&logoColor=white)
![Crow](https://img.shields.io/badge/Crow-REST%20API-d6b46c?style=for-the-badge)
![JavaScript](https://img.shields.io/badge/HTML%20·%20CSS%20·%20JS-frontend-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)

![Unit tests](https://img.shields.io/badge/unit%20test%20suites-36%2F36%20passing-3fcf9e?style=flat-square)
![API checks](https://img.shields.io/badge/API%20integration%20checks-516%2F516%20passing-3fcf9e?style=flat-square)
![Browser tests](https://img.shields.io/badge/browser%20E2E%20checks-40%2F40%20passing-3fcf9e?style=flat-square)
![ASan](https://img.shields.io/badge/AddressSanitizer-clean-3fcf9e?style=flat-square)

<br>

<img src="web/assets/shots/home.webp" alt="FinShield customer home" width="100%">

</div>

---

## What is FinShield?

FinShield is a full-stack simulation of a modern Indian fintech app. It combines a UPI bank account, a stock broker and a fraud-prevention team in one product.

- **Customers** open a UPI account and send money with a PIN. They can trade **87 NSE-style stocks** on a real order book, run **SIPs** and **GTT orders**, and download a **capital-gains tax report**.
- **Every payment** passes through **11 fraud rules** before any money moves. Risky payments are held for review.
- **Every trade** is watched by **8 market-abuse detectors**.
- **Staff** work in a separate **operations console**. There they review held payments, freeze accounts, halt stocks and run corporate actions.

The fraud and market engines run on **23 data structures I implemented myself**, from AVL and B+ trees to HyperLogLog, Bloom filters, Aho-Corasick and Tarjan's SCC. That is where the DSA work of this project lives.

> [!NOTE]
> FinShield is an educational simulation. It is not a bank, a payment system or a SEBI-registered broker. No real money moves, and market prices are simulated.

<div align="center">

| ~30,000 lines of C++ | 75 REST routes | 23 data structures | 11 fraud rules | 8 surveillance detectors | 87 stocks |
|:---:|:---:|:---:|:---:|:---:|:---:|

</div>

---

## Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Architecture](#architecture)
- [Data structures](#data-structures-and-where-they-are-used)
- [Quick start](#quick-start)
- [Testing](#testing)
- [Project structure](#project-structure)
- [Milestones](#milestones)
- [Author](#author)

---

## Screenshots

<table>
<tr>
<td width="50%"><b>Trading terminal:</b> order book, charts, holdings and positions<br><img src="web/assets/shots/markets.webp" alt="Markets"></td>
<td width="50%"><b>Investments:</b> GTT orders, SIPs, dividends and tax P&amp;L<br><img src="web/assets/shots/investments.webp" alt="Investments"></td>
</tr>
<tr>
<td width="50%"><b>Operations console:</b> market surveillance for staff<br><img src="web/assets/shots/console.webp" alt="Surveillance console"></td>
<td width="50%" align="center"><b>UPI payments, checked by the fraud shield</b><br><img src="web/assets/phone-upi.svg" alt="UPI payment" width="45%"> <img src="web/assets/card.svg" alt="FinShield card" width="45%"></td>
</tr>
</table>

---

## Features

### 💸 UPI payments
- One UPI account per customer (`name@finbank`) with a 4- or 6-digit UPI PIN. Weak PINs are refused, and 3 wrong PINs lock it for 24 hours.
- Every payment is a **double-entry ledger** transaction with row locks, so balances can never go negative. **Idempotency keys** make retries safe.
- Real UPI-style limits: ₹1,00,000 per payment, ₹1,00,000 and 20 payments per 24 hours, and ₹5,000 in a new account's first day.
- The payee's name is verified before paying. `upi://pay` links are supported, with a warning when the name doesn't match.

### 🛡️ Fraud detection
- **11 rules** on every payment: high value, velocity, repeated payment, unusual spending, suspicious recipient, blacklist, receiver fan-out, **fraud rings**, **mule (pass-through) accounts**, **shared devices** and **lookalike UPI IDs** (`paytrn@ybl` vs `paytm@ybl`).
- High-risk payments are **held** and move no money until an analyst decides.
- A **scam-message checker** scans SMS/WhatsApp text for KYC, lottery and "account blocked" scams in one pass.
- Customers can **report fraud**. The remaining money is put under a **lien** at the receiver and refunded after review.
- Every staff action is written to an **audit log** in the same database transaction.

### 📈 Stock exchange
- **87 stocks** in 11 sectors, with indices, top movers, a watchlist, price alerts, candles and market depth.
- A real **limit order book** with price-time priority, supporting **limit, market, SL and SL-M** orders with DAY or IOC validity.
- Exchange rules: tick size, **±10% price bands**, market protection, self-trade prevention and no short selling.
- Every trade carries the full statutory charges (STT, exchange fee, SEBI fee, stamp duty, GST) and a **T+1** settlement date.
- A market maker and simulated traders keep the market alive.

### 🔍 Market surveillance
- **8 detectors**: wash trades, circular trading, spoofing/layering, order-to-trade ratio, pump-and-dump, client concentration, unusual volume and **insider trading**.
- **ASM** (additional surveillance measure) stages 1 and 2, single-stock **halts** and a market-wide **circuit breaker**.
- Insider trading windows, trader suspension, a customer **kill switch** and per-user order rate limits.

### 💼 Investor tools
- **GTT orders**, single or OCO (stop-loss + target), valid for a year.
- **SIPs**: daily, weekly or monthly.
- **Corporate actions**: dividends with TDS, stock splits and bonus issues.
- A **capital-gains tax P&L** using FIFO lot matching, by financial year (STCG 20%, LTCG 12.5% above ₹1.25 lakh, 4% cess, with loss set-off). It exports to CSV.
- A daily **contract note** with every charge.

### 🖥️ Product and design
- A **landing page** with a live ticker from a public, read-only market endpoint.
- **Separate customer and staff portals** with separate sessions. Customers can't enter the console, and the API enforces every role on the server.
- An ink-navy and champagne-gold design with glass panels and an **animated canvas wallpaper**. It respects reduced-motion settings and pauses in background tabs.
- **Argon2id** password hashing and server-side sessions.

---

## Architecture

```mermaid
flowchart TB
    subgraph Web["Frontend (HTML · CSS · JavaScript)"]
        L["index.html<br/>Landing page"]
        C["app.html<br/>Customer portal"]
        A["admin.html<br/>Operations console"]
    end

    API["api/main.cpp<br/>Crow REST API · roles · rate limits · background jobs"]

    L -- "public market data" --> API
    C -- "Bearer session" --> API
    A -- "Bearer session (staff)" --> API

    subgraph Modules["C++20 modules"]
        AU["auth<br/>Argon2id, sessions"]
        FR["fraud<br/>11 rules, fraud graph"]
        SC["scam<br/>Aho-Corasick"]
        AN["analytics<br/>sliding windows, HyperLogLog"]
        EX["exchange<br/>order book, matching, charges"]
        SV["surveillance<br/>8 detectors, ASM"]
        IN["investor<br/>FIFO gains, GTT, SIP"]
        DB["database<br/>double-entry ledger, audit log"]
    end

    DSA["include/finshield/dsa<br/>23 hand-written data structures"]

    API --> AU & FR & SC & AN & EX & SV & IN
    AU & FR & EX & SV & IN --> DB
    FR & SC & AN & EX & SV -. built on .-> DSA
    DB --> MySQL[("MySQL / MariaDB")]
```

## Data structures and where they are used

Every structure below lives in `include/finshield/dsa` and has its own unit-test suite. None of them comes from a library.

| Data structure | Used for |
|---|---|
| **Hash map / hash set** | Sessions, blacklist, per-account state |
| **Sliding window, running median** (two heaps) | Velocity and unusual-spending rules |
| **Bloom filter** | Fast blacklist check before the exact lookup |
| **HyperLogLog, Count-Min Sketch** | Receiver fan-out and unique-recipient estimates in tiny memory |
| **Graph** with Tarjan's SCC and cycle detection | Fraud rings, mule chains, circular trading |
| **Disjoint Set Union** (union-find) | Accounts sharing a device, linked traders |
| **BK-tree** (edit distance) | Lookalike UPI IDs |
| **Aho-Corasick, Trie** | Scam phrases in a single pass, instrument search |
| **Priority queue** | Review queue, highest risk first |
| **LRU cache, AVL tree, B+ tree, BST** | Caching and ordered indexes |
| **Segment tree, Fenwick tree, monotonic stack** | Range queries and market statistics |
| **Stack, queue, doubly linked list** | Building blocks for the structures above |
| **Price-level map + FIFO queues** | The limit order book (price-time priority) |

---

## Quick start

**You need:** a C++20 compiler (GCC/MinGW or MSVC), CMake 3.20+, MySQL 8 or MariaDB 10.6+, and Python (only to serve the web pages).

**1. Create the database**
```powershell
$mysql = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe"
cmd /c "`"$mysql`" -u root -p -e `"CREATE DATABASE finshield_db`""
cmd /c "`"$mysql`" -u root -p finshield_db < database\schema.sql"
```
For an existing database, apply `database/migrations/001` to `011` in order instead.

**2. Build**
```powershell
cmake -S . -B build -DFINSHIELD_MARIADB_ROOT="<path to MariaDB Connector/C>"
cmake --build build --parallel
```

**3. Start the API** (it listens on `http://127.0.0.1:8080`)
```powershell
$env:FINSHIELD_DB_PASSWORD = "<your password>"
.\build\finshield_api.exe
```

**4. Open the website**: serve `web/` on port 5500 (VS Code Live Server works too), then open `http://127.0.0.1:5500/`.
```powershell
cd web
python -m http.server 5500
```

**5. Make a staff account.** There is deliberately no HTTP endpoint for this. Register on the customer portal, then promote the account from the command line:
```powershell
.\build\finshield_admin_bootstrap.exe promote staff@example.com --confirm
```

<details>
<summary><b>Configuration (environment variables)</b></summary>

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

</details>

More detail is in [`AUTHORIZATION_SETUP.md`](AUTHORIZATION_SETUP.md) and the API references in [`docs/`](docs/).

---

## Testing

| Layer | What it covers | Result |
|---|---|---|
| **Unit tests** (CTest) | All 23 data structures, auth, fraud engine, scam detector, analytics, order book, exchange, surveillance, investor maths, payment database | **36 / 36 suites** |
| **API integration** (PowerShell) | Every endpoint over HTTP against a live server and database, milestone by milestone | **516 / 516 checks** |
| **Browser end-to-end** (Playwright) | Landing page, both portals, payments, trading, GTT/SIP, staff controls, phone layout, no JavaScript errors | **40 / 40 checks** |

All three layers also pass in an **AddressSanitizer + UndefinedBehaviorSanitizer** build.

```powershell
ctest --test-dir build --output-on-failure
powershell -File tests\api_integration_test.ps1 -ServerPath .\build\finshield_api.exe -AdminBootstrapPath .\build\finshield_admin_bootstrap.exe
python tests\ui_e2e_test.py --server .\build\finshield_api.exe --bootstrap .\build\finshield_admin_bootstrap.exe
```

The full report is in [`docs/TESTING.md`](docs/TESTING.md).

---

## Project structure

```
FinShield/
├── api/                  REST API (Crow): routes, roles, background jobs
├── include/finshield/
│   ├── dsa/              23 hand-written data structures
│   ├── auth/  fraud/  scam/  analytics/
│   ├── exchange/  surveillance/  investor/
│   └── database/
├── modules/              implementations of the modules above
├── database/
│   ├── schema.sql        full schema for a fresh install
│   └── migrations/       001 – 011
├── web/
│   ├── index.html        landing page
│   ├── app.html          customer portal
│   ├── admin.html        operations console
│   ├── css/  js/  assets/
├── tests/                unit tests, API integration test, browser E2E test
├── tools/                admin bootstrap, database check
└── docs/                 API references and the testing report
```

---

## Milestones

FinShield was built step by step, with each milestone committed to `main`:

| Milestone | What it added |
|---|---|
| **Data structures** | 23 data structures built from scratch with tests: hash map and set, linked list, LRU cache, stack, queue, heap, BST, AVL tree, trie, graph (BFS, DFS, Dijkstra), union-find, segment and Fenwick trees, Bloom filter, sliding window, monotonic stack, B+ tree, BK-tree, Count-Min Sketch, HyperLogLog, Aho-Corasick, running median |
| **Analytics and API** | Transaction analytics engine on those structures, Crow REST API, interactive dashboard, MySQL persistence and recovery |
| **Auth** | Argon2id passwords, sessions, frontend sign-in, role-based authorization |
| **M30** | Fraud detection rules and the blacklist |
| **M31** | UPI accounts, PINs, double-entry ledger, payments and limits |
| **M32** | Fraud networks (Tarjan SCC, union-find, BK-tree) and the scam-message detector |
| **M33** | Fraud monitoring: review queue, liens, refunds, account freezes, audit log |
| **M34** | Stock exchange: order book, matching, charges, 87 stocks, indices, watchlist, alerts |
| **M35** | Market surveillance and market integrity: 8 detectors, ASM, halts, circuit breaker |
| **M36** | Investor features: GTT, SIP, corporate actions, capital-gains tax P&L |
| **M37** | Landing page, separate customer and staff portals, new design, final testing |

---

## Author

**Lakshya Sharma**, Graphic Era. Designed, built and tested as a solo project.

GitHub: [@Lakshya894-hue](https://github.com/Lakshya894-hue)

<div align="center">
<sub>Built in C++ with a lot of data structures and a lot of tests.</sub>
</div>
