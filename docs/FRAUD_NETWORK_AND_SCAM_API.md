# Mule Accounts, Fraud Rings and Scam Detection (Milestone 32)

Milestone 30 judged each payment on its own. Milestone 32 looks at **how accounts are connected**: who pays whom, which accounts share a phone, and which payees imitate real merchants. It also adds a **scam message checker** for the SMS and WhatsApp messages that start most UPI frauds.

## New fraud rules

These run inside the same fraud engine as the Milestone 30 rules, so they apply to every payment from `POST /api/payments` and add to the same 0–100 risk score.

| Rule | Points | Triggers when | Data structure |
|---|---:|---|---|
| Fraud Ring | 35 | the sender or receiver is in a group of ≥ 3 accounts that pass money round in a circle, or this payment would close such a circle | transfer `Graph`; **Tarjan's strongly connected components** (iterative, so large graphs cannot overflow the stack); BFS (depth ≤ 10) to see whether a payment closes a loop |
| Pass-Through Account | 30 | in the last 30 min the sender received ≥ ₹1,000 and is now forwarding ≥ 80 % of it (this payment included) | per-account deques of recent inflows and outflows |
| Shared Device | 20 | the sender's device has been used by ≥ 3 accounts | `DisjointSetUnion` (union-find): every account seen on a device joins one set |
| Lookalike Payee | 30 | the payee's UPI ID looks like a verified merchant's but is a different account | `BKTree` of merchant "skeletons" (see below) |

Only **completed** payments become edges in the transfer graph. A payment held for review has not moved money, so it cannot form a ring; it still counts as an outflow for the pass-through rule, so a mule cannot dodge it by being held.

Example: a new ring member paying a lookalike payee scores 35 + 30 = 65 (High), so the payment is held and no money moves.

### Lookalike UPI IDs

A UPI ID is compared as a *skeleton*: lower-cased, with characters that look alike folded together (`rn` → `m`, `vv` → `w`, `0` → `o`, `1` and `i` → `l`, `5` → `s`) and `.`, `_`, `-` removed. So `paytrn@ybl`, `pay.tm@ybl` and `paytm@yb1` all have the skeleton of `paytm@ybl`. On top of that, 1 typing difference is allowed for handles under 8 characters and 2 for longer ones. A verified merchant never matches itself.

### Mule chains

For investigators, the engine also finds **time-ordered chains** of 3–5 hops starting at an account, where each hop happens within 30 minutes after the previous one (A → B → C → D). This is a depth-first search that only follows later payments.

## Device IDs

The web app creates a random ID the first time it runs (`crypto.randomUUID()`, kept in `localStorage`) and sends it with every request as:

```
X-Device-Id: 1ba5c2c0-3110-4717-85ca-dfeb56106a69
```

It identifies the browser only; it is not a hardware ID or fingerprint. The header is optional. If present it must be 8–64 letters, digits, `-` or `_`, otherwise the request gets HTTP 400. The API links the device to the account when the account is created and on every payment (before the fraud check, so the rule sees it). Links are saved in `account_devices` and reloaded at startup.

## Endpoints

| Method and path | Who | What it does |
|---|---|---|
| `POST /api/admin/accounts/{accountId}/verify-merchant` | administrator | Mark an account as a verified merchant. 201 the first time, 200 if already verified, 404 if no such account. |
| `GET /api/admin/fraud/rings` | administrator | Every current fraud ring: `count`, `rings[]` with `size` and `accountIds`. |
| `GET /api/admin/fraud/accounts/{accountId}/network` | administrator | `inFraudRing`, `ring`, `deviceCluster` (accounts sharing a device with it) and `muleChains` (each a list of hops with `transactionId`, `fromAccountId`, `toAccountId`, `amountPaise`, `atEpochMs`). |
| `POST /api/scam/check-message` | signed-in user | Check a message for scam signs. |

`GET /api/accounts/lookup` now also returns `verifiedMerchant` (true/false) and, when the UPI ID imitates a verified merchant, `lookalikeOf`.

## Scam message checker

```json
POST /api/scam/check-message
{ "message": "Your SBI account will be blocked. KYC expired. Update immediately at http://sbi-kyc-update.xyz/login" }
```

The message must be 1–2000 bytes. The response:

```json
{
  "riskScore": 95,
  "verdict": "likely_scam",
  "verdictName": "Likely scam",
  "phrases": [
    { "phrase": "account will be blocked", "category": "account_threat",
      "categoryName": "KYC or account-block threat", "start": 9, "length": 23 }
  ],
  "links": [
    { "url": "http://sbi-kyc-update.xyz/login", "host": "sbi-kyc-update.xyz",
      "start": 69, "length": 31, "riskPoints": 50,
      "reasons": ["Ends in .xyz, ...", "Uses the name \"sbi\" but is not ...", "The link is not encrypted ..."] }
  ],
  "upiIds": [],
  "advice": ["Banks do not block accounts over SMS. ...", "..."]
}
```

`start` and `length` count UTF-16 code units, the same way JavaScript strings do, so the web app can highlight the exact words even when the message contains ₹ or emoji.

### How it decides

1. **Phrases.** About 100 phrases in 11 categories are loaded into an **Aho-Corasick** automaton, which finds every one of them in a single pass over the message. Matches must be whole words (`otp` does not match inside `hotpot`). A request for an OTP, PIN or remote-access app directly after "not", "never" or "do not" is skipped, so "Do not share your OTP" stays safe.

   | Category | Points | Examples |
   |---|---:|---|
   | Asks for OTP / PIN / password | 40 | share your OTP, enter your UPI PIN, CVV |
   | Fake "receive money" request | 35 | to receive money, scan this QR to receive |
   | Remote-access app | 40 | AnyDesk, TeamViewer, screen sharing |
   | Fake police / "digital arrest" | 40 | digital arrest, CBI officer, parcel seized |
   | KYC or account-block threat | 25 | KYC expired, account will be blocked |
   | Fake electricity disconnection | 30 | electricity will be disconnected |
   | Prize or lottery | 25 | you have won, lucky draw, KBC |
   | Refund or cashback bait | 20 | refund pending, claim cashback |
   | Investment or stock-tip scam | 30 | guaranteed returns, multibagger, stock tips |
   | Task-based job scam | 25 | part time job, like YouTube videos, earn daily |
   | Pressure to act fast | 10 | urgent, immediately, within 24 hours |

   Each category counts once, plus 10 for each further distinct phrase of that category (at most +20).

2. **Links.** Anything that looks like a web address is checked. Official domains of banks, UPI apps and government sites (and their subdomains, such as `netbanking.hdfcbank.com`) score 0. Otherwise:

   | Sign | Points |
   |---|---:|
   | Brand name (sbi, hdfc, paytm, npci, aadhaar, …) in a non-official domain | 35 |
   | Domain one or two letters away from an official one (`icicbank.com`), checked with a **BK-tree** | 35 |
   | Raw IP address | 30 |
   | Punycode (`xn--`), which can hide look-alike letters | 30 |
   | Link shortener (bit.ly, tinyurl.com, …) | 20 |
   | Throwaway domain ending (.xyz, .top, .click, …) | 10 |
   | `http://` instead of `https://` | 5 |

   One link scores at most 60.

3. **UPI IDs.** IDs such as `refund.desk@ybl` in the message are listed, and each is checked against the verified merchants. One that imitates a merchant adds 30 points.

The total is capped at 100. **0–19 is Safe, 20–49 Suspicious, 50 or more Likely scam.** Every category found adds one plain-language tip to `advice`.

## Database migration

Apply once to every existing database:

```powershell
$mysql = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe"
foreach ($db in "finshield_db", "finshield_api_test_db", "finshield_auth_test_db") {
    cmd /c "`"$mysql`" -u root -p $db < database\migrations\005_fraud_network.sql"
}
```

It adds `accounts.is_verified_merchant` and the `account_devices` table. Running it a second time fails harmlessly with "Duplicate column".

## Tests

- `tests/graph_test.cpp`: strongly connected components, cycle detection, and a 200,000-node cycle (no stack overflow).
- `tests/fraud_network_test.cpp` (CTest `FraudNetworkTests`, 11 tests): rings, ring-closing payments, held payments not forming rings, pass-through, mule chains, device clusters, lookalike skeletons, each new engine rule, and no false alarms on ordinary payments.
- `tests/scam_detector_test.cpp` (CTest `ScamDetectorTests`, 9 tests): KYC, collect-request, digital-arrest, investment and job scams; six genuine messages that must stay safe; whole-word matching; every link check; UPI IDs vs e-mail addresses; empty and very long messages.
- `tests/payment_database_test.cpp`: device links and verified merchants in the database.
- `tests/api_integration_test.ps1`: about 50 new checks: a three-account ring found by the API, the shared-device payment held, the lookalike warning at lookup and payment, admin-only access, the scam checker, and devices, merchants and rings surviving an API restart.

## Limits of the simulation

The rule thresholds are sensible defaults for a demo, not tuned on real fraud data. The phrase list covers common English and Hinglish scams; scams in other languages, or written to avoid these phrases, will not be caught. A safe verdict is not a guarantee: never share an OTP or UPI PIN, whatever a checker says. Real reports go to the national cyber-crime helpline **1930** or cybercrime.gov.in.
