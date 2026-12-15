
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

    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
        ON UPDATE CURRENT_TIMESTAMP(3),

    PRIMARY KEY (account_id),
    UNIQUE KEY uq_accounts_upi_id (upi_id)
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
