-- Milestone 31: payment ledger and non-negative balances.
-- Run ONCE against an existing database, for example:
--   mysql -u root -p finshield_db < database/migrations/003_payment_ledger.sql
-- (The ALTER TABLE line fails if it is run a second time; that is harmless.)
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

    entry_type ENUM('opening_balance', 'payment') NOT NULL,

    direction ENUM('debit', 'credit') NOT NULL,

    amount_paise BIGINT NOT NULL,

    balance_after_paise BIGINT NOT NULL,

    created_at DATETIME(3) NOT NULL,

    PRIMARY KEY (entry_id),

    -- A payment is posted at most once per account.
    UNIQUE KEY uq_ledger_transaction_account (transaction_id, account_id),

    KEY idx_ledger_account_time (account_id, created_at),

    CONSTRAINT fk_ledger_account
        FOREIGN KEY (account_id)
        REFERENCES accounts(account_id),

    CONSTRAINT fk_ledger_transaction
        FOREIGN KEY (transaction_id)
        REFERENCES transactions(transaction_id),

    CONSTRAINT chk_ledger_amount CHECK (amount_paise > 0),

    CONSTRAINT chk_ledger_balance CHECK (balance_after_paise >= 0)

) ENGINE=InnoDB;


ALTER TABLE accounts
    ADD CONSTRAINT chk_account_balance CHECK (balance_paise >= 0);
