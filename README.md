
# FinShield

**A UPI Fraud Shield and Stock Market Surveillance Platform**

FinShield is a C++20-based fintech simulation platform that combines UPI-style payment processing, real-time fraud detection and stock market manipulation surveillance using Data Structures and Algorithms.

## Core Modules

1. Payments Core
2. UPI Fraud Detection
3. Search and Scam Detection
4. Stock Exchange
5. Market Surveillance

## Technology Stack

- C++20
- Data Structures and Algorithms
- CMake
- Crow REST API
- HTML, CSS and JavaScript
- GoogleTest

## Key Objectives

- Prevent duplicate payment processing.
- Detect suspicious UPI transactions.
- Identify fraudulent account networks.
- Simulate stock exchange order matching.
- Detect stock market manipulation.

## Key Features

- UPI-style payment simulation.
- Fraud risk scoring and detection.
- Mule account and fraud ring detection.
- Scam message analysis.
- Stock order matching and analytics.
- Market manipulation surveillance.

## Project Structure

- `include/` - Core headers and data structures.
- `modules/` - Independent application modules.
- `api/` - Backend REST API.
- `web/` - Frontend application.
- `tests/` - Unit tests.
- `data/` - Simulation data.
- `app/` - Application entry point.

## Project Status

Under active development.

## Fraud Detection Flow

The authenticated transaction API applies seven rule-based checks before a transaction is stored:

- High-value transaction detection.
- Sender transaction-velocity detection (custom `SlidingWindow`).
- Repeated-payment detection.
- Unusual-spending detection using the median of the sender's recent successful payments (`SlidingWindow` + `RunningMedian`).
- Suspicious-recipient detection using distinct senders.
- Blacklisted-account detection (`BloomFilter` confirmed by `HashSet`).
- Receiver fan-out detection: distinct receivers per sender per day (`HyperLogLog`).

Administrators manage the blacklist through `POST` and `GET /api/admin/blacklist`. See `docs/FRAUD_DETECTION_API.md` for each rule's threshold and points.

The server calculates the risk score and recommended action. Clients must not submit a transaction `status`. Low-risk payments are recorded; medium-risk payments are recorded with monitoring; high- and critical-risk payments are saved as pending for manual review. The transaction, assessment and triggered rule records are persisted in one database transaction. Recent transaction history is restored at API startup so fraud checks continue across restarts.

The rules and thresholds are configurable simulation defaults for this educational project. They are not a production-trained fraud model or a connection to a real payment network.
