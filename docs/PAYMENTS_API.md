# FinShield UPI Payments API (Milestone 31)

Payments move real (simulated) money between accounts. Every completed payment debits the sender, credits the receiver and writes two ledger rows in one database transaction.

## Endpoints

| Method and path | Who | What it does |
|---|---|---|
| `POST /api/accounts` | signed-in user with no account | Create your UPI account and link it to your profile. Opening balance: ₹10,000 (simulated). |
| `GET /api/accounts/me` | signed-in user | Your account number, UPI ID, name, balance, PIN status and 24-hour usage. 404 if you have no account yet. |
| `POST /api/accounts/me/pin` | signed-in user with an account | Set your UPI PIN, or change it (needs the current PIN). |
| `GET /api/accounts/lookup?upiId=` | signed-in user | The registered name for a UPI ID, shown before paying (like a UPI app). Also `verifiedMerchant` and, for a payee imitating a verified merchant, `lookalikeOf` (Milestone 32). |
| `POST /api/payments` | signed-in user with an account | Send money from your own account. |
| `GET /api/accounts/me/transactions?limit=` | signed-in user | Your last 1–100 payments, sent and received. Default 20. |
| `POST /api/admin/accounts` | administrator | Create an account (optional `openingBalancePaise`, up to ₹10 crore) without linking it. Link it with `/api/admin/users/{id}/link-account`. |
| `GET /api/admin/ledger/reconcile` | administrator | Check that every balance equals its ledger credits minus debits. |

Money is always in paise, sent and returned as strings so JavaScript never loses precision.

Milestone 33: a frozen account gets HTTP 423 (`ACCOUNT_FROZEN` when sending, `PAYEE_FROZEN` when paying a frozen account), money under a fraud-complaint lien cannot be spent, and held payments can be approved, rejected, cancelled or expire. See `docs/FRAUD_MONITORING_API.md`.

Account creation and payments accept an optional `X-Device-Id` header (8–64 letters, digits, `-` or `_`; anything else gets HTTP 400). It feeds the shared-device fraud rule; see `docs/FRAUD_NETWORK_AND_SCAM_API.md`.

## Create an account

```json
POST /api/accounts
{ "upiId": "ravi@finbank", "fullName": "Ravi Kumar" }
```

UPI IDs are stored in lower case. The part before `@` is 3–50 letters, digits, `.`, `_` or `-` and starts with a letter or digit; the bank part is 2–30 letters. Account numbers are random 12-digit numbers chosen by the server.

| Response | Meaning |
|---:|---|
| 201 | Created and linked |
| 409 | UPI ID taken, or you already have an account |
| 422 | Invalid UPI ID or name |

## Send money

```json
POST /api/payments
{
  "receiverUpiId": "priya@finbank",
  "amountPaise": "25050",
  "idempotencyKey": "3f1c2a4e-8d7b-4c55-9a10-2b6f0e9d1c33",
  "upiPin": "482916"
}
```

The server chooses the transaction ID, the sender (your linked account) and the status. Requests that include `transactionId`, `senderId` or `status` are rejected with 400.

Order of checks:

1. Signed in, with a linked account (else 401 / 403).
2. Valid input: UPI ID format, amount above zero and at most ₹1,00,000 (the UPI per-transaction limit), idempotency key of 8–128 letters, digits, `-` or `_` (else 400 / 422).
3. The receiver exists (else 404) and is not you (else 422).
4. The idempotency key has not been used. If it has, by you, the original result is returned with 200 and `result: "duplicate"` and nothing is charged again (no PIN needed for a retry). If another account used it: 409.
5. The UPI PIN is set, not locked, and correct (see below).
6. Fraud assessment (all seven rules in `FRAUD_DETECTION_API.md`).
7. In one database transaction: both account rows are locked (`SELECT … FOR UPDATE`, in account-number order so A→B and B→A cannot deadlock), funds are checked, the 24-hour limits are checked, the transaction and its fraud assessment are saved, and for an allowed payment the balances change and two ledger rows are written.

| Response | `result` | Money moved? |
|---:|---|---|
| 201 | `completed` | Yes. `balancePaise` is your new balance. |
| 202 | `review` | No. Saved as `pending` for fraud review (High or Critical risk). |
| 200 | `duplicate` | No. Same idempotency key as an earlier payment. |
| 403 / 423 | — | No. PIN not set, wrong, or locked. |
| 422 | — | No. Insufficient balance, a limit reached, or invalid input. |

Error responses for PIN and limit failures include a `code`:

| `code` | HTTP | Meaning |
|---|---:|---|
| `PIN_NOT_SET` | 403 | Set a UPI PIN first |
| `PIN_FORMAT` | 422 | PIN is not 4 or 6 digits (not counted as a wrong attempt) |
| `PIN_WEAK` | 422 | New PIN is one repeated digit or a straight sequence |
| `PIN_UNCHANGED` | 422 | New PIN equals the current one |
| `PIN_INCORRECT` | 403 | Wrong PIN; `attemptsRemaining` says how many are left |
| `PIN_LOCKED` | 423 | Three wrong PINs; `lockedUntilEpochMs` says when it unlocks |
| `INSUFFICIENT_FUNDS` | 422 | Balance is lower than the amount |
| `DAILY_LIMIT` | 422 | Over ₹1,00,000 sent in the last 24 hours |
| `DAILY_COUNT_LIMIT` | 422 | 20 payments already sent in the last 24 hours |
| `NEW_ACCOUNT_LIMIT` | 422 | Account under 24 hours old would pass ₹5,000 |

Funds are checked even for payments that will be held, so a held payment can still be paid if it is approved later.

### Idempotency keys

Generate a new key (a UUID) for each new payment. If the request fails with no response (for example, a network error), send it again with the same key: the server either completes it once or returns the earlier result. The web app does this automatically.

## UPI PIN

- A PIN is 4 or 6 digits. `000000`, `1111` and straight runs such as `123456` or `654321` are refused.
- PINs are stored as Argon2id hashes, like passwords, and hashing shares the same CPU and memory guard as logins.
- Three wrong PINs in a row lock the PIN for 24 hours, the same treatment most banks apply. A correct PIN resets the count. Setting a new PIN clears a lock only if the user can prove the current PIN, so a locked user has to wait.
- Changing a PIN needs the current PIN, and counts as an attempt.

```json
POST /api/accounts/me/pin
{ "newPin": "482916" }                         // first time
{ "currentPin": "482916", "newPin": "305172" } // change
```

## Sending limits

Checked inside the payment's database transaction, after the sender's row is locked, so two payments sent at the same moment cannot both slip under a limit:

| Limit | Value | Source of the rule |
|---|---|---|
| Per payment | ₹1,00,000 | NPCI standard per-transaction limit |
| Rolling 24 hours, amount | ₹1,00,000 | Standard UPI daily limit used by UPI apps and banks |
| Rolling 24 hours, count | 20 payments | Typical bank and UPI-app count limit |
| New account, first 24 hours | ₹5,000 | Cooling-off rule some UPI apps apply to new users; slows down mule accounts |

Completed payments and payments held for review both count, because a held payment can still be approved later. `GET /api/accounts/me` returns the current usage under `limits`.

## Payment links and QR codes

`upi://pay?pa=<UPI ID>&pn=<name>&am=<amount>&cu=INR` is the link format that UPI QR codes contain. The web app:

- shows your own link under **Receive money**, ready to copy or turn into a QR code;
- accepts a pasted link in the payee field, and fills in the UPI ID and amount;
- compares the name in the link (`pn`, chosen by whoever made the QR code) with the name registered to the UPI ID. If they differ, it warns that the QR code may have been swapped, a common scam at shops.

Note: NPCI stopped person-to-person "collect" (request money) payments from 1 October 2025 because of fraud, so FinShield does not offer them.

## Ledger

`ledger_entries` is a double-entry ledger:

| Column | Meaning |
|---|---|
| `account_id` | Account the entry belongs to |
| `transaction_id` | Payment that caused it (`NULL` for an opening balance) |
| `entry_type` | `opening_balance` or `payment` |
| `direction` | `debit` or `credit` |
| `amount_paise` | Always positive |
| `balance_after_paise` | Account balance right after this entry |

A payment writes exactly one debit and one credit of the same amount, and `(transaction_id, account_id)` is unique so a payment can never be posted twice. `accounts.balance_paise` has a `CHECK (balance_paise >= 0)` constraint as a final guard against overdrafts.

`GET /api/admin/ledger/reconcile` returns `{"balanced": true, "mismatches": []}` when every balance matches its ledger.

## Database migration

Apply each once, in order, to every existing database (development and both test databases):

```powershell
foreach ($db in "finshield_db", "finshield_api_test_db", "finshield_auth_test_db") {
    Get-Content database/migrations/003_payment_ledger.sql | mysql -u root -p $db
    Get-Content database/migrations/004_upi_pin.sql | mysql -u root -p $db
    Get-Content database/migrations/005_fraud_network.sql | mysql -u root -p $db
    Get-Content database/migrations/006_fraud_operations.sql | mysql -u root -p $db
}
```

`finshield_auth_test_db` is used by `PaymentDatabaseTests`. Running 003's final `ALTER` or 004 a second time fails harmlessly ("Duplicate").

## Tests

- `tests/payment_database_test.cpp` (CTest `PaymentDatabaseTests`, 13 tests): completed and held payments, insufficient funds, duplicate keys, duplicate UPI IDs, ledger reconciliation, daily amount and count limits, the new-account cap, PIN lockout, and two races of 20 connections: spending the same ₹10 in ₹1 payments (exactly 10 succeed, the balance never goes negative) and sending 20 × ₹1 under a ₹10 daily limit (exactly 10 succeed).
- `tests/api_integration_test.ps1`: about 75 payment checks, including PIN rules and lockout, idempotent retry, ownership, limits, held payments moving no money, and balances, ledger and idempotency surviving an API restart.

## Relationship to the analytics endpoint

`POST /api/analytics/transactions` is unchanged. It records analytics and fraud history but does not move money, and it still accepts client-chosen IDs. Use `/api/payments` for real payments.

## Simulation boundary

Balances, account numbers and the opening ₹10,000 are simulated. Nothing connects to a bank, NPCI or a real UPI app. Real UPI PINs are verified by the customer's bank inside hardware security modules, never by the app's own server; FinShield checks them itself only because it plays the bank's role in the simulation.
