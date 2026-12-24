
CREATE DATABASE IF NOT EXISTS finshield_db
CHARACTER SET utf8mb4
COLLATE utf8mb4_0900_ai_ci;

USE finshield_db;

CREATE TABLE IF NOT EXISTS accounts (
    account_id BIGINT UNSIGNED NOT NULL,
    upi_id VARCHAR(100) NULL,
    full_name VARCHAR(120) NULL,
    phone VARCHAR(20) NULL,
    device_id VARCHAR(128) NULL,
    balance_paise BIGINT NOT NULL DEFAULT 0,

    -- UPI PIN (Argon2id hash) and wrong-PIN lockout (Milestone 31).
    upi_pin_hash VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
    pin_failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    pin_locked_until DATETIME(3) NULL,

    -- Verified merchant: payees that imitate it are flagged (Milestone 32).
    is_verified_merchant TINYINT(1) NOT NULL DEFAULT 0,

    -- Fraud operations (Milestone 33). A frozen account can neither send
    -- nor receive. A lien is money on hold while a fraud complaint is
    -- open; it cannot be spent, so the balance always covers it.
    frozen_at DATETIME(3) NULL,
    freeze_reason VARCHAR(255) NULL,
    lien_paise BIGINT NOT NULL DEFAULT 0,

    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
        ON UPDATE CURRENT_TIMESTAMP(3),

    PRIMARY KEY (account_id),
    UNIQUE KEY uq_accounts_upi_id (upi_id),

    CONSTRAINT chk_account_balance CHECK (balance_paise >= 0),
    CONSTRAINT chk_account_lien CHECK (lien_paise >= 0 AND lien_paise <= balance_paise)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS transactions (
    transaction_id BIGINT UNSIGNED NOT NULL,
    idempotency_key VARCHAR(128) NULL,
    sender_id BIGINT UNSIGNED NOT NULL,
    receiver_id BIGINT UNSIGNED NOT NULL,
    amount_paise BIGINT NOT NULL,
    status ENUM('pending', 'success', 'failed', 'reversed')
        NOT NULL DEFAULT 'pending',

    occurred_at DATETIME(3) NOT NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    PRIMARY KEY (transaction_id),
    UNIQUE KEY uq_transactions_idempotency (idempotency_key),
    KEY idx_transactions_sender (sender_id, occurred_at),
    KEY idx_transactions_receiver (receiver_id, occurred_at),
    KEY idx_transactions_status (status, occurred_at),

    CONSTRAINT fk_transactions_sender
        FOREIGN KEY (sender_id) REFERENCES accounts(account_id),

    CONSTRAINT fk_transactions_receiver
        FOREIGN KEY (receiver_id) REFERENCES accounts(account_id),

    CONSTRAINT chk_transaction_amount CHECK (amount_paise > 0)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS fraud_assessments (
    transaction_id BIGINT UNSIGNED NOT NULL,

    risk_score TINYINT UNSIGNED NOT NULL,

    risk_level ENUM(
        'low',
        'medium',
        'high',
        'critical'
    ) NOT NULL,

    recommended_action ENUM(
        'allow',
        'monitor',
        'manual_review',
        'hold_for_review'
    ) NOT NULL,

    assessed_at DATETIME(3) NOT NULL,

    PRIMARY KEY (transaction_id),

    CONSTRAINT fk_fraud_assessment_transaction
        FOREIGN KEY (transaction_id)
        REFERENCES transactions(transaction_id)
        ON DELETE CASCADE,

    CONSTRAINT chk_fraud_risk_score
        CHECK (risk_score <= 100)

) ENGINE=InnoDB;


CREATE TABLE IF NOT EXISTS fraud_rule_hits (
    transaction_id BIGINT UNSIGNED NOT NULL,

    rule_code VARCHAR(64) NOT NULL,

    risk_points TINYINT UNSIGNED NOT NULL,

    description VARCHAR(500) NOT NULL,

    PRIMARY KEY (transaction_id, rule_code),

    CONSTRAINT fk_fraud_rule_assessment
        FOREIGN KEY (transaction_id)
        REFERENCES fraud_assessments(transaction_id)
        ON DELETE CASCADE,

    CONSTRAINT chk_fraud_rule_points
        CHECK (risk_points <= 100)

) ENGINE=InnoDB;


-- =========================================
-- USER AUTHENTICATION
-- =========================================

CREATE TABLE IF NOT EXISTS users (
    user_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    username VARCHAR(50) NOT NULL,
    email VARCHAR(254) NOT NULL,

    password_hash VARCHAR(255)
        CHARACTER SET ascii COLLATE ascii_bin NOT NULL,

    role ENUM('customer', 'admin')
        NOT NULL DEFAULT 'customer',

    account_id BIGINT UNSIGNED NULL,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMP(3)
        NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    updated_at TIMESTAMP(3)
        NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
        ON UPDATE CURRENT_TIMESTAMP(3),

    PRIMARY KEY (user_id),

    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    UNIQUE KEY uq_users_account (account_id),

    CONSTRAINT fk_users_account
        FOREIGN KEY (account_id)
        REFERENCES accounts(account_id)
        ON DELETE SET NULL

) ENGINE=InnoDB;

-- =========================================
-- USER SESSIONS
-- =========================================

CREATE TABLE IF NOT EXISTS sessions (
    session_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    user_id BIGINT UNSIGNED NOT NULL,

    token_hash BINARY(32) NOT NULL,

    created_at TIMESTAMP(3)
        NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    expires_at DATETIME(3) NOT NULL,

    revoked_at DATETIME(3) NULL,

    PRIMARY KEY (session_id),

    UNIQUE KEY uq_sessions_token_hash (token_hash),

    KEY idx_sessions_user_expiry (user_id, expires_at),

    KEY idx_sessions_expiry (expires_at),

    CONSTRAINT fk_sessions_user
        FOREIGN KEY (user_id)
        REFERENCES users(user_id)
        ON DELETE CASCADE

) ENGINE=InnoDB;


-- =========================================
-- FRAUD BLACKLIST
-- =========================================

-- Accounts confirmed as fraudulent. No foreign key to accounts:
-- an account can be blacklisted from an external report before
-- it ever transacts on FinShield.
CREATE TABLE IF NOT EXISTS blacklisted_accounts (
    account_id BIGINT UNSIGNED NOT NULL,

    reason VARCHAR(255) NOT NULL,

    added_by_user_id BIGINT UNSIGNED NULL,

    added_at DATETIME(3) NOT NULL,

    PRIMARY KEY (account_id),

    KEY idx_blacklist_added_at (added_at),

    CONSTRAINT fk_blacklist_added_by
        FOREIGN KEY (added_by_user_id)
        REFERENCES users(user_id)
        ON DELETE SET NULL

) ENGINE=InnoDB;


-- =========================================
-- FRAUD OPERATIONS (Milestone 33)
-- =========================================

-- Decision on a payment that the fraud engine held.
CREATE TABLE IF NOT EXISTS payment_reviews (
    transaction_id BIGINT UNSIGNED NOT NULL,

    decision ENUM('approved', 'rejected', 'expired', 'cancelled') NOT NULL,

    -- NULL for automatic decisions (expired) and customer cancellations.
    decided_by_user_id BIGINT UNSIGNED NULL,

    note VARCHAR(500) NULL,

    decided_at DATETIME(3) NOT NULL,

    PRIMARY KEY (transaction_id),

    KEY idx_payment_reviews_time (decided_at),

    CONSTRAINT fk_review_transaction
        FOREIGN KEY (transaction_id)
        REFERENCES transactions(transaction_id),

    CONSTRAINT fk_review_user
        FOREIGN KEY (decided_by_user_id)
        REFERENCES users(user_id)
        ON DELETE SET NULL
) ENGINE=InnoDB;

-- A customer's report that a completed payment was fraud.
CREATE TABLE IF NOT EXISTS fraud_complaints (
    complaint_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    transaction_id BIGINT UNSIGNED NOT NULL,

    reporter_user_id BIGINT UNSIGNED NULL,

    description VARCHAR(1000) NOT NULL,

    status ENUM('open', 'refunded', 'rejected') NOT NULL DEFAULT 'open',

    -- Amount put on hold in the receiver's account when the complaint
    -- was filed (at most the payment amount and the receiver's balance).
    lien_paise BIGINT NOT NULL,

    refunded_paise BIGINT NOT NULL DEFAULT 0,

    created_at DATETIME(3) NOT NULL,
    resolved_at DATETIME(3) NULL,
    resolved_by_user_id BIGINT UNSIGNED NULL,
    resolution_note VARCHAR(500) NULL,

    PRIMARY KEY (complaint_id),

    UNIQUE KEY uq_complaint_transaction (transaction_id),

    KEY idx_complaints_status (status, created_at),

    CONSTRAINT fk_complaint_transaction
        FOREIGN KEY (transaction_id)
        REFERENCES transactions(transaction_id),

    CONSTRAINT fk_complaint_reporter
        FOREIGN KEY (reporter_user_id)
        REFERENCES users(user_id)
        ON DELETE SET NULL,

    CONSTRAINT fk_complaint_resolver
        FOREIGN KEY (resolved_by_user_id)
        REFERENCES users(user_id)
        ON DELETE SET NULL,

    CONSTRAINT chk_complaint_amounts
        CHECK (lien_paise >= 0 AND refunded_paise >= 0 AND refunded_paise <= lien_paise)
) ENGINE=InnoDB;


-- =========================================
-- PAYMENT LEDGER (Milestone 31)
-- =========================================

-- Double-entry ledger: every completed payment writes one debit row for
-- the sender and one credit row for the receiver. An account's balance
-- always equals its credits minus its debits.
CREATE TABLE IF NOT EXISTS ledger_entries (
    entry_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    account_id BIGINT UNSIGNED NOT NULL,

    -- NULL for entries not caused by a payment (opening balance).
    transaction_id BIGINT UNSIGNED NULL,

    entry_type ENUM('opening_balance', 'payment', 'refund', 'trading_transfer') NOT NULL,

    direction ENUM('debit', 'credit') NOT NULL,

    amount_paise BIGINT NOT NULL,

    balance_after_paise BIGINT NOT NULL,

    created_at DATETIME(3) NOT NULL,

    -- Set for refunds (Milestone 33).
    complaint_id BIGINT UNSIGNED NULL,

    PRIMARY KEY (entry_id),

    UNIQUE KEY uq_ledger_complaint_account (complaint_id, account_id),

    -- A payment is posted at most once per account.
    UNIQUE KEY uq_ledger_transaction_account (transaction_id, account_id),

    KEY idx_ledger_account_time (account_id, created_at),

    CONSTRAINT fk_ledger_account
        FOREIGN KEY (account_id)
        REFERENCES accounts(account_id),

    CONSTRAINT fk_ledger_transaction
        FOREIGN KEY (transaction_id)
        REFERENCES transactions(transaction_id),

    CONSTRAINT fk_ledger_complaint
        FOREIGN KEY (complaint_id)
        REFERENCES fraud_complaints(complaint_id),

    CONSTRAINT chk_ledger_amount CHECK (amount_paise > 0),

    CONSTRAINT chk_ledger_balance CHECK (balance_after_paise >= 0)

) ENGINE=InnoDB;


-- =========================================
-- ACCOUNT DEVICES (Milestone 32)
-- =========================================

-- Devices each account has used. Accounts sharing a device are grouped
-- by the fraud engine (union-find) to spot mule-account farms.
CREATE TABLE IF NOT EXISTS account_devices (
    account_id BIGINT UNSIGNED NOT NULL,

    -- Random ID the app stores on the device (not a hardware identifier).
    device_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,

    first_seen DATETIME(3) NOT NULL,
    last_seen DATETIME(3) NOT NULL,

    PRIMARY KEY (account_id, device_id),

    KEY idx_account_devices_device (device_id),

    CONSTRAINT fk_account_devices_account
        FOREIGN KEY (account_id)
        REFERENCES accounts(account_id)
        ON DELETE CASCADE
) ENGINE=InnoDB;


-- =========================================
-- ADMIN AUDIT LOG (Milestone 33)
-- =========================================

-- Every administrator action, and automatic expiries.
CREATE TABLE IF NOT EXISTS admin_audit_log (
    audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    -- NULL for automatic actions.
    actor_user_id BIGINT UNSIGNED NULL,

    action VARCHAR(64) NOT NULL,

    target_type VARCHAR(32) NOT NULL,

    target_id VARCHAR(64) NOT NULL,

    details VARCHAR(500) NULL,

    created_at DATETIME(3) NOT NULL,

    PRIMARY KEY (audit_id),

    KEY idx_audit_time (created_at),

    CONSTRAINT fk_audit_actor
        FOREIGN KEY (actor_user_id)
        REFERENCES users(user_id)
        ON DELETE SET NULL
) ENGINE=InnoDB;


-- =========================================
-- STOCK EXCHANGE (Milestone 34)
-- =========================================

-- Listed instruments. Prices are simulated; previous_close_paise is the
-- reference for the day's price band and is updated at end of day.
CREATE TABLE IF NOT EXISTS instruments (
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    name VARCHAR(100) NOT NULL,
    previous_close_paise BIGINT NOT NULL,
    band_percent INT NOT NULL DEFAULT 10,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    -- IST trading day that previous_close_paise is the reference for.
    -- End of day sets it; NULL until the first end of day.
    reference_date DATE NULL,
    -- Sector, for sector indices and portfolio allocation.
    sector VARCHAR(40) NOT NULL DEFAULT 'Other',
    -- Index base: the price at which the stock counts as 100.
    base_price_paise BIGINT NULL,
    -- Additional Surveillance Measure stage (Milestone 35):
    -- asm1 = 5% band, asm2 = 2% band and limit orders only.
    surveillance_stage ENUM('none', 'asm1', 'asm2') NOT NULL DEFAULT 'none',
    surveillance_reason VARCHAR(200) NULL,
    surveillance_since DATETIME(3) NULL,
    -- Trading halt and insiders' trading window (Milestone 35).
    trading_halted TINYINT(1) NOT NULL DEFAULT 0,
    halt_reason VARCHAR(200) NULL,
    trading_window_closed TINYINT(1) NOT NULL DEFAULT 0,
    trading_window_reason VARCHAR(200) NULL,

    PRIMARY KEY (symbol),

    CONSTRAINT chk_instrument_price CHECK (previous_close_paise > 0),
    CONSTRAINT chk_instrument_band CHECK (band_percent BETWEEN 2 AND 20)
) ENGINE=InnoDB;

-- Cash a user keeps with the broker for trading. blocked_paise is held
-- for open buy orders.
CREATE TABLE IF NOT EXISTS trading_accounts (
    user_id BIGINT UNSIGNED NOT NULL,
    cash_paise BIGINT NOT NULL DEFAULT 0,
    blocked_paise BIGINT NOT NULL DEFAULT 0,
    created_at DATETIME(3) NOT NULL,
    -- Set when surveillance suspends trading (Milestone 35).
    suspended_at DATETIME(3) NULL,
    suspension_reason VARCHAR(200) NULL,
    -- Kill switch: trading blocked by the customer until this time.
    kill_switch_until DATETIME(3) NULL,

    PRIMARY KEY (user_id),

    CONSTRAINT fk_trading_account_user
        FOREIGN KEY (user_id) REFERENCES users(user_id),

    CONSTRAINT chk_trading_cash
        CHECK (cash_paise >= 0 AND blocked_paise >= 0 AND blocked_paise <= cash_paise)
) ENGINE=InnoDB;

-- Shares a user owns. blocked_quantity is held for open sell orders.
-- cost_paise is the purchase cost of the shares still held (average cost).
CREATE TABLE IF NOT EXISTS holdings (
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    quantity BIGINT NOT NULL DEFAULT 0,
    blocked_quantity BIGINT NOT NULL DEFAULT 0,
    cost_paise BIGINT NOT NULL DEFAULT 0,
    realized_pnl_paise BIGINT NOT NULL DEFAULT 0,
    updated_at DATETIME(3) NOT NULL,

    PRIMARY KEY (user_id, symbol),

    CONSTRAINT fk_holding_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_holding_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),

    CONSTRAINT chk_holding_quantity
        CHECK (quantity >= 0 AND blocked_quantity >= 0
               AND blocked_quantity <= quantity AND cost_paise >= 0)
) ENGINE=InnoDB;

-- Orders. user_id is NULL for the simulated market maker.
CREATE TABLE IF NOT EXISTS exchange_orders (
    order_id BIGINT UNSIGNED NOT NULL,
    user_id BIGINT UNSIGNED NULL,
    client_order_id VARCHAR(64) CHARACTER SET ascii NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    side ENUM('buy', 'sell') NOT NULL,
    order_type ENUM('limit', 'market', 'stop_limit', 'stop_market') NOT NULL,
    validity ENUM('day', 'ioc') NOT NULL,
    quantity BIGINT NOT NULL,
    filled_quantity BIGINT NOT NULL DEFAULT 0,
    limit_price_paise BIGINT NULL,
    trigger_price_paise BIGINT NULL,
    status ENUM('trigger_pending', 'open', 'partially_filled', 'filled',
                'cancelled', 'rejected') NOT NULL,
    status_reason VARCHAR(255) NULL,
    -- Cash still blocked for this buy order / shares still blocked for
    -- this sell order.
    blocked_paise BIGINT NOT NULL DEFAULT 0,
    blocked_quantity BIGINT NOT NULL DEFAULT 0,
    filled_value_paise BIGINT NOT NULL DEFAULT 0,
    created_at DATETIME(3) NOT NULL,
    updated_at DATETIME(3) NOT NULL,

    PRIMARY KEY (order_id),

    UNIQUE KEY uq_order_client (user_id, client_order_id),
    KEY idx_orders_status (status, symbol),
    KEY idx_orders_user (user_id, created_at),
    KEY idx_exchange_orders_created (created_at),

    CONSTRAINT fk_order_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_order_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),

    CONSTRAINT chk_order_quantity
        CHECK (quantity > 0 AND filled_quantity >= 0 AND filled_quantity <= quantity
               AND blocked_paise >= 0 AND blocked_quantity >= 0)
) ENGINE=InnoDB;

-- Executed trades. Settlement is T+1 (the next weekday).
CREATE TABLE IF NOT EXISTS exchange_trades (
    trade_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    price_paise BIGINT NOT NULL,
    quantity BIGINT NOT NULL,
    buy_order_id BIGINT UNSIGNED NOT NULL,
    sell_order_id BIGINT UNSIGNED NOT NULL,
    buyer_user_id BIGINT UNSIGNED NULL,
    seller_user_id BIGINT UNSIGNED NULL,
    aggressor ENUM('buy', 'sell') NOT NULL,
    executed_at DATETIME(3) NOT NULL,
    settlement_date DATE NOT NULL,

    PRIMARY KEY (trade_id),

    KEY idx_trades_symbol (symbol, executed_at),
    KEY idx_trades_buyer (buyer_user_id, executed_at),
    KEY idx_trades_seller (seller_user_id, executed_at),

    CONSTRAINT fk_trade_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),
    CONSTRAINT fk_trade_buy_order FOREIGN KEY (buy_order_id) REFERENCES exchange_orders(order_id),
    CONSTRAINT fk_trade_sell_order FOREIGN KEY (sell_order_id) REFERENCES exchange_orders(order_id),

    CONSTRAINT chk_trade CHECK (price_paise > 0 AND quantity > 0)
) ENGINE=InnoDB;

-- Contract-note charges per trade and user.
CREATE TABLE IF NOT EXISTS trade_charges (
    trade_id BIGINT UNSIGNED NOT NULL,
    user_id BIGINT UNSIGNED NOT NULL,
    side ENUM('buy', 'sell') NOT NULL,
    brokerage_paise BIGINT NOT NULL,
    stt_paise BIGINT NOT NULL,
    exchange_charge_paise BIGINT NOT NULL,
    sebi_fee_paise BIGINT NOT NULL,
    stamp_duty_paise BIGINT NOT NULL,
    gst_paise BIGINT NOT NULL,
    total_paise BIGINT NOT NULL,

    PRIMARY KEY (trade_id, user_id),

    CONSTRAINT fk_charges_trade FOREIGN KEY (trade_id) REFERENCES exchange_trades(trade_id),
    CONSTRAINT fk_charges_user FOREIGN KEY (user_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

-- Every change to a trading account's cash.
CREATE TABLE IF NOT EXISTS trading_ledger (
    entry_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    entry_type ENUM('funds_in', 'funds_out', 'buy', 'sell', 'charges', 'dividend') NOT NULL,
    direction ENUM('credit', 'debit') NOT NULL,
    amount_paise BIGINT NOT NULL,
    balance_after_paise BIGINT NOT NULL,
    trade_id BIGINT UNSIGNED NULL,
    created_at DATETIME(3) NOT NULL,

    PRIMARY KEY (entry_id),

    KEY idx_trading_ledger_user (user_id, entry_id),

    CONSTRAINT fk_trading_ledger_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_trading_ledger_trade FOREIGN KEY (trade_id) REFERENCES exchange_trades(trade_id),

    CONSTRAINT chk_trading_ledger CHECK (amount_paise > 0)
) ENGINE=InnoDB;

-- Simulated instruments. Names are real NSE companies; prices are
-- simulated starting points, not market data.
INSERT IGNORE INTO instruments (symbol, name, previous_close_paise, band_percent, sector) VALUES
    ('RELIANCE',   'Reliance Industries Ltd',        140000, 10, 'Energy'),
    ('TCS',        'Tata Consultancy Services',      320000, 10, 'IT'),
    ('HDFCBANK',   'HDFC Bank Ltd',                   98000, 10, 'Banking'),
    ('INFY',       'Infosys Ltd',                    160000, 10, 'IT'),
    ('ICICIBANK',  'ICICI Bank Ltd',                 140000, 10, 'Banking'),
    ('SBIN',       'State Bank of India',             85000, 10, 'Banking'),
    ('ITC',        'ITC Ltd',                         42000, 10, 'FMCG'),
    ('BHARTIARTL', 'Bharti Airtel Ltd',              200000, 10, 'Telecom'),    ('KOTAKBANK',  'Kotak Mahindra Bank Ltd',        200000, 10, 'Banking'),
    ('AXISBANK',   'Axis Bank Ltd',                  115000, 10, 'Banking'),
    ('BAJFINANCE', 'Bajaj Finance Ltd',               95000, 10, 'Financial Services'),
    ('HDFCLIFE',   'HDFC Life Insurance Co Ltd',      75000, 10, 'Financial Services'),
    ('SBILIFE',    'SBI Life Insurance Co Ltd',      180000, 10, 'Financial Services'),
    ('WIPRO',      'Wipro Ltd',                       26000, 10, 'IT'),
    ('HCLTECH',    'HCL Technologies Ltd',           160000, 10, 'IT'),
    ('TECHM',      'Tech Mahindra Ltd',              155000, 10, 'IT'),
    ('LT',         'Larsen & Toubro Ltd',            360000, 10, 'Infrastructure'),
    ('ADANIPORTS', 'Adani Ports and SEZ Ltd',        140000, 10, 'Infrastructure'),
    ('ULTRACEMCO', 'UltraTech Cement Ltd',          1200000, 10, 'Infrastructure'),
    ('HINDUNILVR', 'Hindustan Unilever Ltd',         240000, 10, 'FMCG'),
    ('NESTLEIND',  'Nestle India Ltd',               120000, 10, 'FMCG'),
    ('BRITANNIA',  'Britannia Industries Ltd',       580000, 10, 'FMCG'),
    ('TITAN',      'Titan Company Ltd',              350000, 10, 'Consumer'),
    ('ASIANPAINT', 'Asian Paints Ltd',               240000, 10, 'Consumer'),
    ('TRENT',      'Trent Ltd',                      500000, 10, 'Consumer'),
    ('MARUTI',     'Maruti Suzuki India Ltd',       1250000, 10, 'Automobile'),
    ('BAJAJ-AUTO', 'Bajaj Auto Ltd',                 880000, 10, 'Automobile'),
    ('EICHERMOT',  'Eicher Motors Ltd',              650000, 10, 'Automobile'),
    ('SUNPHARMA',  'Sun Pharmaceutical Industries',  170000, 10, 'Pharma'),
    ('DRREDDY',    'Dr Reddy''s Laboratories Ltd',   125000, 10, 'Pharma'),
    ('CIPLA',      'Cipla Ltd',                      150000, 10, 'Pharma'),
    ('APOLLOHOSP', 'Apollo Hospitals Enterprise',    730000, 10, 'Pharma'),
    ('ONGC',       'Oil and Natural Gas Corp Ltd',    24500, 10, 'Energy'),
    ('NTPC',       'NTPC Ltd',                        34000, 10, 'Energy'),
    ('POWERGRID',  'Power Grid Corp of India',        30000, 10, 'Energy'),
    ('COALINDIA',  'Coal India Ltd',                  39000, 10, 'Metals & Mining'),
    ('TATASTEEL',  'Tata Steel Ltd',                  16000, 10, 'Metals & Mining'),
    ('JSWSTEEL',   'JSW Steel Ltd',                  105000, 10, 'Metals & Mining'),
    ('HINDALCO',   'Hindalco Industries Ltd',         70000, 10, 'Metals & Mining');

UPDATE instruments SET base_price_paise = previous_close_paise WHERE base_price_paise IS NULL;

-- A user's personal watchlist.
CREATE TABLE IF NOT EXISTS user_watchlist (
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    added_at DATETIME(3) NOT NULL,

    PRIMARY KEY (user_id, symbol),

    CONSTRAINT fk_watchlist_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_watchlist_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol)
) ENGINE=InnoDB;

-- Price alerts: notify the user when the last traded price crosses a level.
CREATE TABLE IF NOT EXISTS price_alerts (
    alert_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    direction ENUM('above', 'below') NOT NULL,
    price_paise BIGINT NOT NULL,
    status ENUM('active', 'triggered', 'cancelled') NOT NULL DEFAULT 'active',
    created_at DATETIME(3) NOT NULL,
    triggered_at DATETIME(3) NULL,
    triggered_price_paise BIGINT NULL,

    PRIMARY KEY (alert_id),

    KEY idx_alerts_status (status, symbol),
    KEY idx_alerts_user (user_id, created_at),

    CONSTRAINT fk_alert_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_alert_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),

    CONSTRAINT chk_alert_price CHECK (price_paise > 0)
) ENGINE=InnoDB;

-- =====================================================
-- Market surveillance (Milestone 35)
-- =====================================================

-- Alerts raised by the surveillance scanner.
CREATE TABLE IF NOT EXISTS surveillance_alerts (
    alert_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    -- The same pattern found by a later scan has the same key, so it is
    -- stored once.
    dedupe_key VARCHAR(160) CHARACTER SET ascii NOT NULL,

    alert_type ENUM('wash_trade', 'circular_trading', 'spoofing',
                    'high_order_to_trade', 'pump_and_dump',
                    'client_concentration', 'unusual_volume',
                    'insider_trading') NOT NULL,

    -- NULL for account-wide alerts (order-to-trade ratio).
    symbol VARCHAR(16) CHARACTER SET ascii NULL,

    user_id BIGINT UNSIGNED NULL,

    -- Other users involved, comma separated.
    related_users VARCHAR(255) NOT NULL DEFAULT '',

    score INT NOT NULL,
    details VARCHAR(500) NOT NULL,

    status ENUM('open', 'investigating', 'escalated', 'closed') NOT NULL DEFAULT 'open',

    created_at DATETIME(3) NOT NULL,
    updated_at DATETIME(3) NOT NULL,

    resolved_by_user_id BIGINT UNSIGNED NULL,
    resolution_note VARCHAR(500) NULL,

    PRIMARY KEY (alert_id),
    UNIQUE KEY uq_surveillance_dedupe (dedupe_key),
    KEY idx_surveillance_status (status, created_at),
    KEY idx_surveillance_symbol (symbol, created_at),
    KEY idx_surveillance_user (user_id, created_at),

    CONSTRAINT fk_surveillance_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_surveillance_resolver FOREIGN KEY (resolved_by_user_id) REFERENCES users(user_id),

    CONSTRAINT chk_surveillance_score CHECK (score BETWEEN 0 AND 100)
) ENGINE=InnoDB;

-- More simulated instruments (Milestone 35, 87 in all). Names are real NSE companies;
-- prices are simulated starting points, not market data.
INSERT IGNORE INTO instruments (symbol, name, previous_close_paise, band_percent, sector) VALUES
    ('INDUSINDBK', 'IndusInd Bank Ltd',                98000, 10, 'Banking'),
    ('BANKBARODA', 'Bank of Baroda',                   24000, 10, 'Banking'),
    ('PNB',        'Punjab National Bank',             10500, 10, 'Banking'),
    ('CANBK',      'Canara Bank',                      10000, 10, 'Banking'),
    ('IDFCFIRSTB', 'IDFC First Bank Ltd',               6800, 20, 'Banking'),
    ('FEDERALBNK', 'The Federal Bank Ltd',             19500, 10, 'Banking'),
    ('BAJAJFINSV', 'Bajaj Finserv Ltd',               195000, 10, 'Financial Services'),
    ('SHRIRAMFIN', 'Shriram Finance Ltd',              62000, 10, 'Financial Services'),
    ('JIOFIN',     'Jio Financial Services Ltd',       30000, 10, 'Financial Services'),
    ('LICI',       'Life Insurance Corp of India',     90000, 10, 'Financial Services'),
    ('CHOLAFIN',   'Cholamandalam Investment',        150000, 10, 'Financial Services'),
    ('ICICIGI',    'ICICI Lombard General Insurance', 190000, 10, 'Financial Services'),
    ('HDFCAMC',    'HDFC Asset Management Co',        480000, 10, 'Financial Services'),
    ('LTIM',       'LTIMindtree Ltd',                 520000, 10, 'IT'),
    ('PERSISTENT', 'Persistent Systems Ltd',          560000, 10, 'IT'),
    ('COFORGE',    'Coforge Ltd',                     170000, 10, 'IT'),
    ('MPHASIS',    'Mphasis Ltd',                     270000, 10, 'IT'),
    ('HEROMOTOCO', 'Hero MotoCorp Ltd',               430000, 10, 'Automobile'),
    ('TVSMOTOR',   'TVS Motor Company Ltd',           280000, 10, 'Automobile'),
    ('MOTHERSON',  'Samvardhana Motherson Intl',       10500, 10, 'Automobile'),
    ('ASHOKLEY',   'Ashok Leyland Ltd',                22000, 10, 'Automobile'),
    ('BPCL',       'Bharat Petroleum Corp Ltd',        31000, 10, 'Energy'),
    ('IOC',        'Indian Oil Corp Ltd',              14000, 10, 'Energy'),
    ('GAIL',       'GAIL (India) Ltd',                 18500, 10, 'Energy'),
    ('TATAPOWER',  'Tata Power Company Ltd',           39500, 10, 'Energy'),
    ('ADANIGREEN', 'Adani Green Energy Ltd',          100000, 10, 'Energy'),
    ('TATACONSUM', 'Tata Consumer Products Ltd',      110000, 10, 'FMCG'),
    ('DABUR',      'Dabur India Ltd',                  51000, 10, 'FMCG'),
    ('GODREJCP',   'Godrej Consumer Products Ltd',    120000, 10, 'FMCG'),
    ('MARICO',     'Marico Ltd',                       70000, 10, 'FMCG'),
    ('DIVISLAB',   'Divi''s Laboratories Ltd',        620000, 10, 'Pharma'),
    ('LUPIN',      'Lupin Ltd',                       200000, 10, 'Pharma'),
    ('ZYDUSLIFE',  'Zydus Lifesciences Ltd',           98000, 10, 'Pharma'),
    ('VEDL',       'Vedanta Ltd',                      45000, 10, 'Metals & Mining'),
    ('NMDC',       'NMDC Ltd',                          7200, 20, 'Metals & Mining'),
    ('SAIL',       'Steel Authority of India',         12500, 10, 'Metals & Mining'),
    ('ADANIENT',   'Adani Enterprises Ltd',           240000, 10, 'Infrastructure'),
    ('GRASIM',     'Grasim Industries Ltd',           270000, 10, 'Infrastructure'),
    ('SIEMENS',    'Siemens Ltd',                     320000, 10, 'Infrastructure'),
    ('HAL',        'Hindustan Aeronautics Ltd',       440000, 10, 'Infrastructure'),
    ('BEL',        'Bharat Electronics Ltd',           40000, 10, 'Infrastructure'),
    ('DLF',        'DLF Ltd',                          78000, 10, 'Infrastructure'),
    ('DMART',      'Avenue Supermarts Ltd',           400000, 10, 'Consumer'),
    ('PIDILITIND', 'Pidilite Industries Ltd',         300000, 10, 'Consumer'),
    ('HAVELLS',    'Havells India Ltd',               160000, 10, 'Consumer'),
    ('ETERNAL',    'Eternal Ltd',                      28000, 10, 'Consumer'),
    ('IRCTC',      'Indian Railway Catering',          78000, 10, 'Consumer'),
    ('INDIGO',     'InterGlobe Aviation Ltd',         560000, 10, 'Consumer');

UPDATE instruments SET base_price_paise = previous_close_paise WHERE base_price_paise IS NULL;

-- Designated persons (insiders) of a listed company: directors, employees
-- with access to price-sensitive information, and their relatives.
CREATE TABLE IF NOT EXISTS designated_persons (
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    relation VARCHAR(100) NOT NULL,
    added_by_user_id BIGINT UNSIGNED NULL,
    created_at DATETIME(3) NOT NULL,

    PRIMARY KEY (user_id, symbol),
    KEY idx_designated_symbol (symbol),

    CONSTRAINT fk_designated_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_designated_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),
    CONSTRAINT fk_designated_added_by FOREIGN KEY (added_by_user_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

-- Market-wide trading halts (circuit breaker or administrator).
CREATE TABLE IF NOT EXISTS market_halts (
    halt_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    reason VARCHAR(200) NOT NULL,
    -- 10, 15 or 20 for an automatic circuit breaker; 0 when an
    -- administrator halted the market.
    circuit_level INT NOT NULL DEFAULT 0,
    starts_at DATETIME(3) NOT NULL,
    ends_at DATETIME(3) NOT NULL,
    created_by_user_id BIGINT UNSIGNED NULL,
    ended_early_by_user_id BIGINT UNSIGNED NULL,

    PRIMARY KEY (halt_id),
    KEY idx_market_halts_ends (ends_at),

    CONSTRAINT fk_market_halt_creator FOREIGN KEY (created_by_user_id) REFERENCES users(user_id),
    CONSTRAINT fk_market_halt_ender FOREIGN KEY (ended_early_by_user_id) REFERENCES users(user_id),
    CONSTRAINT chk_market_halt_period CHECK (ends_at >= starts_at)
) ENGINE=InnoDB;

-- =====================================================
-- Investor features (Milestone 36)
-- =====================================================

-- GTT (Good Till Triggered) orders: standing orders, valid up to a year,
-- that place a limit order when the price crosses a trigger. A single
-- GTT has one trigger; an OCO (one cancels the other) has a stop-loss and
-- a target, and whichever is hit first places its order.
CREATE TABLE IF NOT EXISTS gtt_orders (
    gtt_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    gtt_type ENUM('single', 'oco') NOT NULL,
    side ENUM('buy', 'sell') NOT NULL,
    quantity BIGINT NOT NULL,

    -- Single GTT, or the stop-loss leg of an OCO.
    trigger_paise BIGINT NOT NULL,
    limit_paise BIGINT NOT NULL,
    -- The target leg of an OCO.
    target_trigger_paise BIGINT NULL,
    target_limit_paise BIGINT NULL,

    -- The last price when the GTT was created: a trigger above it fires
    -- when the price rises to it, one below when it falls to it.
    reference_paise BIGINT NOT NULL,

    status ENUM('active', 'triggered', 'cancelled', 'expired', 'rejected') NOT NULL DEFAULT 'active',
    status_reason VARCHAR(200) NULL,
    order_id BIGINT UNSIGNED NULL,
    triggered_leg ENUM('stoploss', 'target') NULL,

    created_at DATETIME(3) NOT NULL,
    expires_at DATETIME(3) NOT NULL,
    updated_at DATETIME(3) NOT NULL,

    PRIMARY KEY (gtt_id),
    KEY idx_gtt_status (status, symbol),
    KEY idx_gtt_user (user_id, created_at),

    CONSTRAINT fk_gtt_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_gtt_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),
    CONSTRAINT fk_gtt_order FOREIGN KEY (order_id) REFERENCES exchange_orders(order_id),

    CONSTRAINT chk_gtt_values CHECK (quantity > 0 AND trigger_paise > 0 AND limit_paise > 0
                                     AND reference_paise > 0)
) ENGINE=InnoDB;

-- Stock SIP: buy a stock for a fixed amount every day, week or month.
CREATE TABLE IF NOT EXISTS sip_plans (
    sip_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    amount_paise BIGINT NOT NULL,
    frequency ENUM('daily', 'weekly', 'monthly') NOT NULL,
    status ENUM('active', 'paused', 'cancelled') NOT NULL DEFAULT 'active',
    next_run_at DATETIME(3) NOT NULL,
    created_at DATETIME(3) NOT NULL,
    updated_at DATETIME(3) NOT NULL,

    PRIMARY KEY (sip_id),
    KEY idx_sip_due (status, next_run_at),
    KEY idx_sip_user (user_id, created_at),

    CONSTRAINT fk_sip_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_sip_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),

    CONSTRAINT chk_sip_amount CHECK (amount_paise >= 10000)
) ENGINE=InnoDB;

-- Each SIP instalment: the order placed, or why it was skipped.
CREATE TABLE IF NOT EXISTS sip_runs (
    run_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    sip_id BIGINT UNSIGNED NOT NULL,
    run_at DATETIME(3) NOT NULL,
    status ENUM('placed', 'skipped') NOT NULL,
    order_id BIGINT UNSIGNED NULL,
    quantity BIGINT NOT NULL DEFAULT 0,
    message VARCHAR(200) NOT NULL,

    PRIMARY KEY (run_id),
    KEY idx_sip_runs (sip_id, run_at),

    CONSTRAINT fk_sip_run_plan FOREIGN KEY (sip_id) REFERENCES sip_plans(sip_id),
    CONSTRAINT fk_sip_run_order FOREIGN KEY (order_id) REFERENCES exchange_orders(order_id)
) ENGINE=InnoDB;

-- Corporate actions: dividends, stock splits and bonus issues. An
-- administrator announces one, then runs it on the record date.
CREATE TABLE IF NOT EXISTS corporate_actions (
    action_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    action_type ENUM('dividend', 'split', 'bonus') NOT NULL,
    -- Dividend per share.
    dividend_paise BIGINT NULL,
    -- Split: every ratio_from shares become ratio_to shares (1:5).
    -- Bonus: ratio_to new shares for every ratio_from held (1:1).
    ratio_from INT NULL,
    ratio_to INT NULL,
    record_date DATE NOT NULL,
    notes VARCHAR(200) NULL,
    status ENUM('announced', 'executed', 'cancelled') NOT NULL DEFAULT 'announced',
    announced_at DATETIME(3) NOT NULL,
    executed_at DATETIME(3) NULL,
    created_by_user_id BIGINT UNSIGNED NULL,

    PRIMARY KEY (action_id),
    KEY idx_corporate_symbol (symbol, status),

    CONSTRAINT fk_corporate_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),
    CONSTRAINT fk_corporate_creator FOREIGN KEY (created_by_user_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

-- What each holder received from an executed corporate action.
CREATE TABLE IF NOT EXISTS corporate_action_entitlements (
    action_id BIGINT UNSIGNED NOT NULL,
    user_id BIGINT UNSIGNED NOT NULL,
    -- Shares held on the record date.
    quantity_held BIGINT NOT NULL,
    -- Split or bonus: shares added.
    shares_added BIGINT NOT NULL DEFAULT 0,
    -- Dividend: gross, tax deducted at source, and net credited.
    gross_paise BIGINT NOT NULL DEFAULT 0,
    tds_paise BIGINT NOT NULL DEFAULT 0,
    net_paise BIGINT NOT NULL DEFAULT 0,
    created_at DATETIME(3) NOT NULL,

    PRIMARY KEY (action_id, user_id),
    KEY idx_entitlement_user (user_id, created_at),

    CONSTRAINT fk_entitlement_action FOREIGN KEY (action_id) REFERENCES corporate_actions(action_id),
    CONSTRAINT fk_entitlement_user FOREIGN KEY (user_id) REFERENCES users(user_id)
) ENGINE=InnoDB;
