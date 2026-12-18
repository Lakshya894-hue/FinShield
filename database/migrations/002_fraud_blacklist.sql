-- Milestone 30: fraud blacklist.
-- Run once against an existing database, for example:
--   mysql -u root -p finshield_db < database/migrations/002_fraud_blacklist.sql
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
