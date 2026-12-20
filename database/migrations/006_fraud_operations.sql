-- Milestone 33: fraud operations - review decisions on held payments,
-- account freezes, liens, fraud complaints with refunds, and an audit log.
-- Run ONCE against each existing database, for example:
--   mysql -u root -p finshield_db < database/migrations/006_fraud_operations.sql
-- Running it a second time fails with "Duplicate column"; that is harmless.

-- Freeze: a frozen account can neither send nor receive money.
-- Lien: money on hold in an account while a fraud complaint is open.
-- It cannot be spent, so the balance always covers it.
ALTER TABLE accounts
    ADD COLUMN frozen_at DATETIME(3) NULL,
    ADD COLUMN freeze_reason VARCHAR(255) NULL,
    ADD COLUMN lien_paise BIGINT NOT NULL DEFAULT 0,
    ADD CONSTRAINT chk_account_lien CHECK (lien_paise >= 0 AND lien_paise <= balance_paise);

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

-- Refunds are posted to the ledger against the complaint.
ALTER TABLE ledger_entries
    MODIFY COLUMN entry_type ENUM('opening_balance', 'payment', 'refund') NOT NULL,
    ADD COLUMN complaint_id BIGINT UNSIGNED NULL,
    ADD UNIQUE KEY uq_ledger_complaint_account (complaint_id, account_id),
    ADD CONSTRAINT fk_ledger_complaint
        FOREIGN KEY (complaint_id)
        REFERENCES fraud_complaints(complaint_id);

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
