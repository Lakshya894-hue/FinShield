# FinShield Fraud Detection API

## Transaction submission

`POST /api/analytics/transactions` remains authenticated. The client sends:

```json
{
  "transactionId": "123456789",
  "senderId": "501",
  "receiverId": "9001",
  "amountPaise": "50000",
  "idempotencyKey": "optional-client-generated-key"
}
```

Do not send `status`. The server rejects requests containing that field so a browser cannot declare a payment successful, failed, pending or reversed.

### Fraud decision mapping

| Risk classification | Recommended action | Stored transaction status | HTTP response | API result |
|---|---|---|---:|---|
| Low | Allow | `success` | 201 | `recorded` |
| Medium | Monitor | `success` | 201 | `recorded` |
| High | Manual Review | `pending` | 202 | `review` |
| Critical | Hold for Review | `pending` | 202 | `review` |

All assessments include `riskScore`, `riskLevel`, `recommendedAction`, `transactionStatus` and `triggeredRules`. Every triggered rule contains a human-readable rule name, risk points and a description. A duplicate transaction returns HTTP 200 with `result: "duplicate"`.

Only successful transactions enter the analytics engine. Pending transactions held for review are still included in fraud activity history, which means they can contribute to future velocity, repetition and suspicious-recipient checks. Only successful transactions contribute to the historical spending median.

A payment where `senderId` equals `receiverId` is rejected with HTTP 422.

### Fraud rules (Milestone 30)

| Rule | Points | Triggers when | Data structure |
|---|---:|---|---|
| High Value Transaction | 25 | amount ≥ ₹50,000 | comparison |
| Transaction Velocity | 25 | sender already made 5 payments in the last 60 s | `SlidingWindow` of the sender's last 5 timestamps; oldest/newest from its monotonic deques in O(1) |
| Repeated Payment | 30 | same sender, receiver and amount within 2 min | bounded recent-transaction deque |
| Unusual Spending | 20 | amount > 5 × median of the sender's last 500 successful payments (needs ≥ 5) | `SlidingWindow` of amounts + `RunningMedian` (two heaps), median refreshed on each record so `assess` reads it in O(1) |
| Suspicious Recipient | 25 | 5 distinct senders pay the same receiver within 10 min | hash set over the recent window |
| Blacklisted Account | 70 | sender or receiver is blacklisted | `BloomFilter` rules out clean accounts, `HashSet` confirms a "maybe", so there are no false positives |
| Receiver Fan-Out | 25 | sender pays ≥ 20 distinct receivers in one UTC day | `HyperLogLog` per sender per day (1,024 registers) |

Duplicate transaction IDs are tracked with the custom `HashSet`.

The fan-out count is an estimate. In a 20,000-trial check at the default precision: 19 receivers never triggered the rule, exactly 20 triggered it 83% of the time, and 21 triggered it 98% of the time.

Scores add up and are capped at 100. A blacklisted account alone scores 70, which is Critical, so the payment is held.

### Network rules (Milestone 32)

Four more rules look at how accounts are connected: Fraud Ring (35), Pass-Through Account (30), Shared Device (20) and Lookalike Payee (30). They are described in `docs/FRAUD_NETWORK_AND_SCAM_API.md`.

## Fraud blacklist (administrators only)

`POST /api/admin/blacklist` adds an account:

```json
{ "accountId": "9001", "reason": "Reported mule account" }
```

| Response | Meaning |
|---:|---|
| 201 | Added; applies to the next payment immediately |
| 400 | Missing/invalid `accountId` or `reason` (1–255 bytes) |
| 401 / 403 | Not signed in / not an administrator |
| 409 | Already blacklisted |

`GET /api/admin/blacklist` returns `count` and `accounts` (each with `accountId`, `reason`, `addedByUserId`, `addedAtEpochMs`).

An account does not need to exist in `accounts` to be blacklisted, so a number reported from outside FinShield can be blocked before it ever transacts. Entries are saved to `blacklisted_accounts` first and then applied in memory; the API reloads them at startup.

## Persistence and recovery

The API writes the transaction, its fraud assessment and all triggered rule rows atomically via the database transaction. At startup, it loads the most recent 10,000 transactions in chronological order into the fraud engine. This includes pending, failed and reversed transaction records, not only successful payments.

`database/schema.sql` contains the fraud tables. Existing databases should apply `database/migrations/001_fraud_detection.sql` and then `database/migrations/002_fraud_blacklist.sql` once before running the updated API. Both migrations use `CREATE TABLE IF NOT EXISTS`, so running them again is safe.

## Build and test on Windows

From the project root in PowerShell, ensure the UCRT64 toolchain is on PATH and that the existing CMake cache points to the MariaDB Connector/C installation. Then run:

```powershell
cmake --build build-ucrt64 --parallel
ctest --test-dir build-ucrt64 --output-on-failure
```

The API integration test uses `finshield_api_test_db`, not the development database. Ensure both fraud migrations have been applied to that test database too. Stop any manually running API process first because the integration test starts its own API on port 8080.

## Important limitation

FinShield simulates UPI-style transactions. An API response with `transactionStatus: "success"` means the simulation accepted the transaction after its configured rules; it does not represent settlement or confirmation by a bank, NPCI or a payment provider. The rules are for demonstrating data structures and fraud-scoring logic, not for production financial decisions.
