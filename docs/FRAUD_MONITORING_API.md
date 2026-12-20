# Fraud Monitoring and Operations (Milestone 33)

Milestones 30 and 32 decide when a payment looks risky. Milestone 33 adds what a bank's fraud operations team does next: review the held payments, act on customer complaints, freeze mule accounts, and keep a record of every decision.

## How it maps to real-world practice

| FinShield feature | Real-world counterpart |
|---|---|
| Review queue, highest risk first | Fraud analysts work a case queue sorted by risk score and age |
| Approve / reject with a note | Analyst decision with a reason, which the customer and auditors can see |
| Held payments expire after 24 hours | Holds are time-limited; a payment nobody reviews is declined and no money is stuck |
| Customer can cancel a held payment | "Was this you?" step: a customer who did not mean to pay stops it themselves |
| Report a payment as fraud | Reporting to the bank or the 1930 cyber-crime helpline |
| Lien on the receiver's money as soon as a complaint is filed | Banks mark a lien on the amount in the receiving (mule) account so it cannot be moved on |
| Refund from the lien after review | Money held under the lien is returned to the victim |
| Account freeze (no sending or receiving) | Banks freeze accounts identified as mule accounts |
| Audit log of every action | Maker/auditor trail required for regulated operations |

Simplifications: one administrator decides alone (real teams often need a second approver for large amounts), and refunds happen in FinShield after review rather than through a court or police order.

## Endpoints

| Method and path | Who | What it does |
|---|---|---|
| `GET /api/admin/fraud/dashboard` | administrator | Numbers for the dashboard (below). |
| `GET /api/admin/reviews?limit=` | administrator | Held payments, highest risk first, then oldest. Default 50, at most 200. |
| `POST /api/admin/reviews/{transactionId}/approve` | administrator | Approve: the money moves and the ledger is written. Optional `{"note": "..."}`. |
| `POST /api/admin/reviews/{transactionId}/reject` | administrator | Reject: the payment fails and no money moves. `{"note": "..."}` is required. |
| `POST /api/payments/{transactionId}/cancel` | the sender | Cancel your own payment while it is held. |
| `POST /api/complaints` | the sender | Report a completed payment as fraud: `{"transactionId": "...", "description": "..."}`. |
| `GET /api/complaints/mine` | signed-in user | Your complaints and their status. |
| `GET /api/admin/complaints?status=open\|all` | administrator | Complaints, newest first. Default `open`. |
| `POST /api/admin/complaints/{complaintId}/refund` | administrator | Return the money under lien to the victim. `{"note": "..."}` required. |
| `POST /api/admin/complaints/{complaintId}/reject` | administrator | Release the lien. `{"note": "..."}` required. |
| `POST /api/admin/accounts/{accountId}/freeze` | administrator | Freeze an account. `{"reason": "..."}` required. |
| `POST /api/admin/accounts/{accountId}/unfreeze` | administrator | Unfreeze it. Optional `{"reason": "..."}`. |
| `GET /api/admin/audit?limit=` | administrator | Latest audit entries. Default 50, at most 200. |

Notes are at most 500 bytes, freeze reasons at most 255, complaint descriptions 1–1,000.

### Review decisions

| Response | Meaning |
|---:|---|
| 200 | Decided. `transactionStatus` is `success` (approved) or `failed` |
| 400 | Rejection without a note |
| 404 | No such payment, or an action other than `approve` / `reject` |
| 409 `ALREADY_DECIDED` | The payment was already approved, rejected, cancelled or expired |
| 422 `INSUFFICIENT_FUNDS` | Approval only: the sender has spent the money while the payment waited |
| 423 `ACCOUNT_FROZEN` / `PAYEE_FROZEN` | Approval only: the sender's or receiver's account is frozen |

A customer cancelling someone else's payment gets 403.

The approval locks the payment row and both account rows (in account-number order, like payments), so two analysts approving at once, or an approval racing a cancellation, cannot both succeed.

### Expiry

A held payment that nobody decides within **24 hours** is declined automatically (`FINSHIELD_REVIEW_EXPIRY_HOURS`, 1–720, changes this). The check runs when the API starts and whenever the review queue, the dashboard or a customer's payment history is read. Expired payments are recorded with decision `expired` and an audit entry by `system`.

### Complaints, liens and refunds

A customer can report a **completed** payment they **sent**, within **30 days**, once. When the complaint is filed, a **lien** is placed on the receiver's account in the same database transaction: as much of the payment as the receiver still has available. Money under a lien cannot be spent, so a mule cannot move it on after the report.

- If the receiver already forwarded everything, the lien is ₹0 and the response says so.
- **Refund** moves the lien amount from the receiver to the victim. Two ledger rows of type `refund` are written against the complaint. If the whole payment is returned, the original payment's status becomes `reversed`.
- **Reject** releases the lien and moves no money.

| Response to `POST /api/complaints` | Meaning |
|---:|---|
| 201 | Filed; `complaint.lienPaise` is the amount put on hold |
| 403 | You did not send this payment |
| 404 | No such payment |
| 409 `ALREADY_REPORTED` | Already reported |
| 422 `NOT_COMPLETED` | The payment did not complete (a held one can be cancelled instead) |
| 422 `TOO_OLD` | Over 30 days old |

### Freezes

A frozen account can neither send nor receive. Payments get HTTP 423 with code `ACCOUNT_FROZEN` (you are frozen) or `PAYEE_FROZEN` (the payee is frozen). `GET /api/accounts/me` now returns `frozen`, `freezeReason`, `lienPaise` and `availablePaise` (balance minus lien).

### Dashboard

`GET /api/admin/fraud/dashboard` returns:

- `pendingReviews`, `pendingAmountPaise`
- `paymentsLast24Hours`, `heldLast24Hours`
- `riskLevelsLast24Hours`, `decisionsLast24Hours` (lists of label and count)
- `topRulesLast7Days` (up to 11 rules with counts)
- `hourly`: 24 buckets, oldest first, each with `hourStartEpochMs`, `payments` and `held`
- `openComplaints`, `totalLienPaise`, `refundedLast30DaysPaise`
- `frozenAccounts` (up to 50), `fraudRings`, `reviewExpiryHours`

### Audit log

Every decision is written in the same database transaction as the change it records, so the log can never disagree with the data. Actions: `payment.approved`, `payment.rejected`, `payment.cancelled`, `payment.expired`, `complaint.filed`, `complaint.refunded`, `complaint.rejected`, `account.frozen`, `account.unfrozen`, `account.blacklisted`, `account.linked`, `merchant.verified`. Each entry has the actor (or `system`), the target, details and time.

## The web app

- **Administrators** see a *Fraud Monitoring* section with KPI cards, an hourly chart of payments and holds, the most-triggered rules, the review queue (rules shown as chips, time until auto-decline, approve/reject with a note), open complaints (refund/reject), the freeze form with the list of frozen accounts, and the audit trail.
- **Customers** see in their payment history what happened to each held payment, a **Cancel payment** button on held payments, and a **Report fraud** button on completed ones. The account card warns when the account is frozen or money is on hold, and the balance shown is the available balance.

## Database migration

Apply once to every existing database:

```powershell
$mysql = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe"
foreach ($db in "finshield_db", "finshield_api_test_db", "finshield_auth_test_db") {
    cmd /c "`"$mysql`" -u root -p $db < database\migrations\006_fraud_operations.sql"
}
```

It adds `frozen_at`, `freeze_reason` and `lien_paise` to `accounts` (with a check that the lien never exceeds the balance), the `payment_reviews`, `fraud_complaints` and `admin_audit_log` tables, and a `refund` entry type and `complaint_id` column to `ledger_entries`. Running it a second time fails harmlessly with "Duplicate column".

## Tests

- `tests/payment_database_test.cpp` adds 8 tests: approval moves money and cannot happen twice; approval is refused when the sender has spent the money; rejection and cancellation (only by the sender) free the sending limits; expiry after 24 hours; freeze blocks sending, receiving and approval; complaint with full lien and refund (payment reversed, ledger balanced); partial lien when the mule already forwarded money, then rejection; audit log and dashboard.
- `tests/api_integration_test.ps1` adds about 55 checks covering every endpoint above, admin-only access, routing next to `verify-merchant`, and the audit entries.
