-- Milestone 36: investor features.
-- Run ONCE against each existing database, after 010, for example:
--   mysql -u root -p finshield_db < database/migrations/011_investor_features.sql

-- Dividends are credited to trading cash.
ALTER TABLE trading_ledger
    MODIFY COLUMN entry_type ENUM('funds_in', 'funds_out', 'buy', 'sell', 'charges', 'dividend') NOT NULL;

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
