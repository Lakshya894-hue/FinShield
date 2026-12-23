-- Milestone 35 (part 2): market integrity controls.
-- Run ONCE against each existing database, after 009, for example:
--   mysql -u root -p finshield_db < database/migrations/010_market_integrity.sql

-- A stock can be halted by surveillance, and its trading window closed for
-- designated persons (insiders), as under SEBI's insider trading rules.
ALTER TABLE instruments
    ADD COLUMN trading_halted TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN halt_reason VARCHAR(200) NULL,
    ADD COLUMN trading_window_closed TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN trading_window_reason VARCHAR(200) NULL;

-- Kill switch: the customer blocked their own trading until this time.
ALTER TABLE trading_accounts
    ADD COLUMN kill_switch_until DATETIME(3) NULL;

-- New alert types.
ALTER TABLE surveillance_alerts
    MODIFY COLUMN alert_type ENUM('wash_trade', 'circular_trading', 'spoofing',
                                  'high_order_to_trade', 'pump_and_dump',
                                  'client_concentration', 'unusual_volume',
                                  'insider_trading') NOT NULL;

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
