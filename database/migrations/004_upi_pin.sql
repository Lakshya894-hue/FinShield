-- Milestone 31 (part 2): UPI PIN and wrong-PIN lockout.
-- Run ONCE against an existing database, for example:
--   mysql -u root -p finshield_db < database/migrations/004_upi_pin.sql
-- Running it a second time fails with "Duplicate column"; that is harmless.

ALTER TABLE accounts
    ADD COLUMN upi_pin_hash VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD COLUMN pin_failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN pin_locked_until DATETIME(3) NULL;
