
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

    entry_type ENUM('opening_balance', 'payment', 'refund') NOT NULL,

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
