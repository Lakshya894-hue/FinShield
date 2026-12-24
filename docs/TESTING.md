# FinShield testing (Milestone 37 final run)

The final check for the project, run on 24 December 2026. It covered every layer: unit tests, a live API integration suite, and end-to-end browser tests of the three web pages. Each layer ran in a normal Debug build and again in a build with AddressSanitizer and UndefinedBehaviorSanitizer.

| Layer | Debug | ASan + UBSan |
|---|---|---|
| CTest unit and database suites | 36 / 36 passed | 36 / 36 passed |
| API integration checks (`tests/api_integration_test.ps1`) | 516 / 516 passed | 516 / 516 passed |
| Browser end-to-end checks (`tests/ui_e2e_test.py`) | 40 / 40 passed | 40 / 40 passed, no sanitizer reports |

Environment: GCC 13.3, CMake 3.28, MariaDB 10.11, Chrome 153 (headless, through Playwright). The ASan build uses `-fsanitize=address,undefined -fno-sanitize=bool`; the last flag works around a false report in Crow's headers.

## 1. Unit and database tests (CTest)

There are 36 suites:
- the 23 hand-written data structures;
- auth, sessions and Argon2id hashing;
- transaction analytics;
- the fraud engine and fraud network;
- the scam detector;
- the order book;
- the exchange service (28 cases);
- surveillance;
- investor maths (FIFO gains, tax, GTT and SIP rules);
- the payment database (ledger, limits, PIN lockout, concurrency).

```powershell
$env:FINSHIELD_DB_PASSWORD = "<password>"
ctest --test-dir build-ucrt64 --output-on-failure
```

The database suites need `FINSHIELD_DB_PASSWORD` and their test databases (`finshield_auth_test_db`, `finshield_payment_test_db`).

## 2. API integration (516 checks)

The suite starts the real server and works through every milestone over HTTP:
- **Auth and roles:** sign-up, login, rate limiting, sessions, customer and staff permissions.
- **Payments:** UPI accounts, PINs, limits, idempotency.
- **Fraud:** the 11 rules, rings, mules, lookalike payees, the review queue, liens, refunds, freezes, the audit log.
- **Exchange:** all order types, charges, the market maker.
- **Surveillance:** ASM, halts, the circuit breaker, insider windows.
- **Investor features:** GTT, SIP, corporate actions, tax P&L, contract notes.

New in M37:
- `GET /api/public/market` works without signing in.
- It lists every stock (87 or more) and the indices.
- It contains no user data.
- Private market endpoints still return 401 without a session.

```powershell
powershell -File tests\api_integration_test.ps1 `
    -ServerPath .\build-ucrt64\finshield_api.exe `
    -AdminBootstrapPath .\build-ucrt64\finshield_admin_bootstrap.exe
```

## 3. Browser end-to-end (40 checks)

`tests/ui_e2e_test.py` drives Chrome against a live server, with `web/` served on port 5500:

**Landing page**
- The live ticker shows every stock.
- The top-movers board, the hero stock count and the "LIVE" status come from the public API.
- The security counters animate to 11, 8, 3 and 100%.
- The showcase tabs swap screenshots, and the navigation turns solid on scroll.
- There are no broken images.
- "Open an account" opens the sign-up form.

**Separate portals**
- A customer cannot enter the operations console, and a rejected staff sign-in leaves no session behind.
- A staff account is turned away from the customer portal.
- A customer and a staff member stay signed in at the same time in one browser.
- Signing out of one portal leaves the other signed in.

**Customer portal**
- Home greets the customer by first name and shows balances and movers.
- Views route by URL hash and survive a reload.
- Payee names are verified before paying, and a UI payment shows up in the history.
- The scam check gives a verdict.
- Markets lists the instruments.
- GTTs and SIPs can be created, and the tax P&L loads.

**Operations console**
- The staff badge shows.
- Market watch lists every stock.
- Fraud monitoring opens and the surveillance scan runs.
- A stock can be halted and resumed.
- A dividend can be announced.

**Mobile (390 × 844)**
- The landing menu opens.
- The portal sidebar is off-canvas, and it navigates and closes.
- No page scrolls sideways.

**Everywhere**
- No JavaScript errors on any page.

```powershell
pip install playwright
python -m playwright install chromium
cd web; python -m http.server 5500     # in a second terminal
python tests\ui_e2e_test.py --server .\build-ucrt64\finshield_api.exe --bootstrap .\build-ucrt64\finshield_admin_bootstrap.exe
```

## Bugs found and fixed during the final run

- On phones, the old `style.css` rules turned the sidebar into a strip across the page. It is now an off-canvas menu that closes when you tap outside it.
- The Home "Indices & movers" panel called a helper that returns an object as if it returned a string. The error stopped the rest of Home from loading, so recent activity was never drawn. It is fixed, and the empty state is now readable.
