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

## Persistence and recovery

The API writes the transaction, its fraud assessment and all triggered rule rows atomically via the database transaction. At startup, it loads the most recent 10,000 transactions in chronological order into the fraud engine. This includes pending, failed and reversed transaction records, not only successful payments.

`database/schema.sql` contains the two fraud tables. Existing databases should apply `database/migrations/001_fraud_detection.sql` once before running the updated API. The migration uses `CREATE TABLE IF NOT EXISTS`.

## Build and test on Windows

From the project root in PowerShell, ensure the UCRT64 toolchain is on PATH and that the existing CMake cache points to the MariaDB Connector/C installation. Then run:

```powershell
cmake --build build-ucrt64 --parallel
ctest --test-dir build-ucrt64 --output-on-failure
```

The API integration test uses `finshield_api_test_db`, not the development database. Ensure the fraud migration has been applied to that test database too. Stop any manually running API process first because the integration test starts its own API on port 8080.

## Important limitation

FinShield simulates UPI-style transactions. An API response with `transactionStatus: "success"` means the simulation accepted the transaction after its configured rules; it does not represent settlement or confirmation by a bank, NPCI or a payment provider. The rules are for demonstrating data structures and fraud-scoring logic, not for production financial decisions.
