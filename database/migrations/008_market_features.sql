-- Milestone 34 (extended): sectors, more instruments, index base prices,
-- personal watchlists and price alerts.
-- Run ONCE against each existing database, after 007, for example:
--   mysql -u root -p finshield_db < database/migrations/008_market_features.sql
-- Running it a second time fails with "Duplicate column"; that is harmless.

-- sector groups instruments for sector indices and portfolio allocation.
-- base_price_paise is the index base: the price at which each stock
-- counts as 100 in the FinShield indices.
ALTER TABLE instruments
    ADD COLUMN sector VARCHAR(40) NOT NULL DEFAULT 'Other',
    ADD COLUMN base_price_paise BIGINT NULL;

UPDATE instruments SET sector = 'Energy'         WHERE symbol = 'RELIANCE';
UPDATE instruments SET sector = 'IT'             WHERE symbol IN ('TCS', 'INFY');
UPDATE instruments SET sector = 'Banking'        WHERE symbol IN ('HDFCBANK', 'ICICIBANK', 'SBIN');
UPDATE instruments SET sector = 'FMCG'           WHERE symbol = 'ITC';
UPDATE instruments SET sector = 'Telecom'        WHERE symbol = 'BHARTIARTL';

-- More simulated instruments. Names are real NSE companies; prices are
-- simulated starting points, not market data.
INSERT IGNORE INTO instruments (symbol, name, previous_close_paise, band_percent, sector) VALUES
    ('KOTAKBANK',  'Kotak Mahindra Bank Ltd',        200000, 10, 'Banking'),
    ('AXISBANK',   'Axis Bank Ltd',                  115000, 10, 'Banking'),
    ('BAJFINANCE', 'Bajaj Finance Ltd',               95000, 10, 'Financial Services'),
    ('HDFCLIFE',   'HDFC Life Insurance Co Ltd',      75000, 10, 'Financial Services'),
    ('SBILIFE',    'SBI Life Insurance Co Ltd',      180000, 10, 'Financial Services'),
    ('WIPRO',      'Wipro Ltd',                       26000, 10, 'IT'),
    ('HCLTECH',    'HCL Technologies Ltd',           160000, 10, 'IT'),
    ('TECHM',      'Tech Mahindra Ltd',              155000, 10, 'IT'),
    ('LT',         'Larsen & Toubro Ltd',            360000, 10, 'Infrastructure'),
    ('ADANIPORTS', 'Adani Ports and SEZ Ltd',        140000, 10, 'Infrastructure'),
    ('ULTRACEMCO', 'UltraTech Cement Ltd',          1200000, 10, 'Infrastructure'),
    ('HINDUNILVR', 'Hindustan Unilever Ltd',         240000, 10, 'FMCG'),
    ('NESTLEIND',  'Nestle India Ltd',               120000, 10, 'FMCG'),
    ('BRITANNIA',  'Britannia Industries Ltd',       580000, 10, 'FMCG'),
    ('TITAN',      'Titan Company Ltd',              350000, 10, 'Consumer'),
    ('ASIANPAINT', 'Asian Paints Ltd',               240000, 10, 'Consumer'),
    ('TRENT',      'Trent Ltd',                      500000, 10, 'Consumer'),
    ('MARUTI',     'Maruti Suzuki India Ltd',       1250000, 10, 'Automobile'),
    ('BAJAJ-AUTO', 'Bajaj Auto Ltd',                 880000, 10, 'Automobile'),
    ('EICHERMOT',  'Eicher Motors Ltd',              650000, 10, 'Automobile'),
    ('SUNPHARMA',  'Sun Pharmaceutical Industries',  170000, 10, 'Pharma'),
    ('DRREDDY',    'Dr Reddy''s Laboratories Ltd',   125000, 10, 'Pharma'),
    ('CIPLA',      'Cipla Ltd',                      150000, 10, 'Pharma'),
    ('APOLLOHOSP', 'Apollo Hospitals Enterprise',    730000, 10, 'Pharma'),
    ('ONGC',       'Oil and Natural Gas Corp Ltd',    24500, 10, 'Energy'),
    ('NTPC',       'NTPC Ltd',                        34000, 10, 'Energy'),
    ('POWERGRID',  'Power Grid Corp of India',        30000, 10, 'Energy'),
    ('COALINDIA',  'Coal India Ltd',                  39000, 10, 'Metals & Mining'),
    ('TATASTEEL',  'Tata Steel Ltd',                  16000, 10, 'Metals & Mining'),
    ('JSWSTEEL',   'JSW Steel Ltd',                  105000, 10, 'Metals & Mining'),
    ('HINDALCO',   'Hindalco Industries Ltd',         70000, 10, 'Metals & Mining');

-- The index base is each stock's reference price when it was listed.
UPDATE instruments SET base_price_paise = previous_close_paise WHERE base_price_paise IS NULL;

-- A user's personal watchlist.
CREATE TABLE IF NOT EXISTS user_watchlist (
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    added_at DATETIME(3) NOT NULL,

    PRIMARY KEY (user_id, symbol),

    CONSTRAINT fk_watchlist_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_watchlist_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol)
) ENGINE=InnoDB;

-- Price alerts: notify the user when the last traded price crosses a level.
CREATE TABLE IF NOT EXISTS price_alerts (
    alert_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    symbol VARCHAR(16) CHARACTER SET ascii NOT NULL,
    direction ENUM('above', 'below') NOT NULL,
    price_paise BIGINT NOT NULL,
    status ENUM('active', 'triggered', 'cancelled') NOT NULL DEFAULT 'active',
    created_at DATETIME(3) NOT NULL,
    triggered_at DATETIME(3) NULL,
    triggered_price_paise BIGINT NULL,

    PRIMARY KEY (alert_id),

    KEY idx_alerts_status (status, symbol),
    KEY idx_alerts_user (user_id, created_at),

    CONSTRAINT fk_alert_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_alert_symbol FOREIGN KEY (symbol) REFERENCES instruments(symbol),

    CONSTRAINT chk_alert_price CHECK (price_paise > 0)
) ENGINE=InnoDB;
