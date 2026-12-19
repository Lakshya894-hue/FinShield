# FinShield Milestone 29 — Backend Authorization

## API access rules

- `GET /api/health`: public health check.
- `POST /api/auth/register` and `POST /api/auth/login`: public; registration always creates a customer.
- `GET /api/auth/me` and `POST /api/auth/logout`: require a valid Bearer session token.
- `POST /api/analytics/transactions`: requires authentication. Customers must have a linked payment account and the request's `senderId` must match it. Administrators may submit simulated transactions for any account.
- `GET /api/analytics/summary`: requires authentication. It returns only aggregate dashboard metrics and is available to both roles.
- `GET /api/analytics/recipients/{id}`: requires authentication. Customers may query only their own linked account; administrators may query any account.
- `POST /api/admin/users/{userId}/link-account`: administrator only. It links an existing row in `accounts` to an existing authentication user. A payment account already linked to another user cannot be reused.
- `GET /api/admin/blacklist` and `POST /api/admin/blacklist`: administrator only. They list the fraud blacklist and add an account to it.
- `POST /api/accounts`, `GET /api/accounts/me`, `GET /api/accounts/me/transactions` and `GET /api/accounts/lookup`: any signed-in user. A user can create one account, and only ever sees their own balance and history.
- `POST /api/accounts/me/pin`: any signed-in user with a linked account, for their own account only.
- `POST /api/payments`: any signed-in user with a linked account, authorised with their UPI PIN. The sender is always the caller's own account; a request naming `senderId` is rejected.
- `POST /api/admin/accounts` and `GET /api/admin/ledger/reconcile`: administrator only.

All authorization is enforced by the C++ API. Hiding controls in the browser is not treated as security.

## Create an administrator locally

There is deliberately no public HTTP endpoint for creating or promoting administrators.

1. Register the account normally through the FinShield sign-up page.
2. In PowerShell, set the database environment variables for the development database. In particular, set `FINSHIELD_DB_NAME=finshield_db` and `FINSHIELD_DB_PASSWORD` using the secure prompt flow you already use.
3. Build the project, then run:

```powershell
.\build-ucrt64\finshield_admin_bootstrap.exe promote admin@example.com --confirm
```

This local utility uses the database credentials directly. It must not be exposed as an HTTP service. Sign in again after promotion so the login response reflects the administrator role.

## Link a customer's payment account

The payment account must already exist in the `accounts` table. For example, an administrator can link account `501` to user `2`:

```powershell
$headers = @{ Authorization = "Bearer $adminToken" }
$body = @{ accountId = "501" } | ConvertTo-Json

Invoke-RestMethod `
    -Uri "http://127.0.0.1:8080/api/admin/users/2/link-account" `
    -Method Post `
    -Headers $headers `
    -ContentType "application/json" `
    -Body $body
```

After linking, the customer should refresh or sign in again. `/api/auth/me` returns the linked `accountId`; the frontend uses that value to prefill and lock the customer's sender-account field.

## Build and test

```powershell
$env:PATH = "C:\Users\HP\Downloads\ucrt64\bin;$env:PATH"

cmake -S . -B build-ucrt64 `
    -DFINSHIELD_MARIADB_ROOT="C:/Users/HP/Downloads/ucrt64"

cmake --build build-ucrt64 --parallel
ctest --test-dir build-ucrt64 --output-on-failure
```

The API integration test now creates a temporary administrator in `finshield_api_test_db` using the local bootstrap utility, checks that unauthenticated calls are rejected, exercises customer ownership and admin account linking, and verifies that analytics and sessions survive an API restart.

## Development boundary

The current API binds to localhost and is intended for the local educational simulation. The Bearer token is still held in browser `sessionStorage`, so this is not a production deployment design. Before public deployment, use HTTPS, HttpOnly/Secure/SameSite cookies or another reviewed session transport, production-grade rate limiting, and deployment secrets management.
