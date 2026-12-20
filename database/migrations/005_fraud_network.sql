-- Milestone 32: devices seen per account (shared-device detection) and
-- verified merchants (lookalike-payee detection).
-- Run ONCE against each existing database, for example:
--   mysql -u root -p finshield_db < database/migrations/005_fraud_network.sql
-- Running it a second time fails with "Duplicate column"; that is harmless.

ALTER TABLE accounts
    ADD COLUMN is_verified_merchant TINYINT(1) NOT NULL DEFAULT 0;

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
