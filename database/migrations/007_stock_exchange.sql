-- Milestone 34: stock exchange - instruments, trading accounts, holdings,
-- orders, trades, charges and the trading-account ledger.
-- Run ONCE against each existing database, for example:
--   mysql -u root -p finshield_db < database/migrations/007_stock_exchange.sql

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
    entry_type ENUM('funds_in', 'funds_out', 'buy', 'sell', 'charges') NOT NULL,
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

-- Money moved between a UPI payment account and a trading account is
-- posted to the payment ledger too.
ALTER TABLE ledger_entries
    MODIFY COLUMN entry_type
        ENUM('opening_balance', 'payment', 'refund', 'trading_transfer') NOT NULL;

-- Simulated instruments. Names are real NSE companies; prices are
-- simulated starting points, not market data.
INSERT IGNORE INTO instruments (symbol, name, previous_close_paise, band_percent) VALUES
    ('RELIANCE',   'Reliance Industries Ltd',     140000, 10),
    ('TCS',        'Tata Consultancy Services',   320000, 10),
    ('HDFCBANK',   'HDFC Bank Ltd',                98000, 10),
    ('INFY',       'Infosys Ltd',                 160000, 10),
    ('ICICIBANK',  'ICICI Bank Ltd',              140000, 10),
    ('SBIN',       'State Bank of India',          85000, 10),
    ('ITC',        'ITC Ltd',                      42000, 10),
    ('BHARTIARTL', 'Bharti Airtel Ltd',           200000, 10);
