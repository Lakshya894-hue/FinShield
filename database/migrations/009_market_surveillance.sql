-- Milestone 35: market surveillance.
-- Run ONCE against each existing database, after 008, for example:
--   mysql -u root -p finshield_db < database/migrations/009_market_surveillance.sql
-- Running it a second time fails with "Duplicate column"; that is harmless.

-- Additional Surveillance Measure (ASM) stage of a stock, as on NSE:
--   none - normal trading
--   asm1 - price band narrowed to 5%
--   asm2 - price band narrowed to 2%, limit orders only
ALTER TABLE instruments
    ADD COLUMN surveillance_stage ENUM('none', 'asm1', 'asm2') NOT NULL DEFAULT 'none',
    ADD COLUMN surveillance_reason VARCHAR(200) NULL,
    ADD COLUMN surveillance_since DATETIME(3) NULL;

-- A trading account suspended by surveillance cannot place or modify
-- orders (it can still cancel them and withdraw funds).
ALTER TABLE trading_accounts
    ADD COLUMN suspended_at DATETIME(3) NULL,
    ADD COLUMN suspension_reason VARCHAR(200) NULL;

-- Alerts raised by the surveillance scanner.
CREATE TABLE IF NOT EXISTS surveillance_alerts (
    alert_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    -- The same pattern found by a later scan has the same key, so it is
    -- stored once.
    dedupe_key VARCHAR(160) CHARACTER SET ascii NOT NULL,

    alert_type ENUM('wash_trade', 'circular_trading', 'spoofing',
                    'high_order_to_trade', 'pump_and_dump') NOT NULL,

    -- NULL for account-wide alerts (order-to-trade ratio).
    symbol VARCHAR(16) CHARACTER SET ascii NULL,

    user_id BIGINT UNSIGNED NULL,

    -- Other users involved, comma separated.
    related_users VARCHAR(255) NOT NULL DEFAULT '',

    score INT NOT NULL,
    details VARCHAR(500) NOT NULL,

    status ENUM('open', 'investigating', 'escalated', 'closed') NOT NULL DEFAULT 'open',

    created_at DATETIME(3) NOT NULL,
    updated_at DATETIME(3) NOT NULL,

    resolved_by_user_id BIGINT UNSIGNED NULL,
    resolution_note VARCHAR(500) NULL,

    PRIMARY KEY (alert_id),
    UNIQUE KEY uq_surveillance_dedupe (dedupe_key),
    KEY idx_surveillance_status (status, created_at),
    KEY idx_surveillance_symbol (symbol, created_at),
    KEY idx_surveillance_user (user_id, created_at),

    CONSTRAINT fk_surveillance_user FOREIGN KEY (user_id) REFERENCES users(user_id),
    CONSTRAINT fk_surveillance_resolver FOREIGN KEY (resolved_by_user_id) REFERENCES users(user_id),

    CONSTRAINT chk_surveillance_score CHECK (score BETWEEN 0 AND 100)
) ENGINE=InnoDB;

-- Surveillance scans orders by time.
CREATE INDEX idx_exchange_orders_created ON exchange_orders (created_at);

-- More simulated instruments (87 in all). Names are real NSE companies;
-- prices are simulated starting points, not market data.
INSERT IGNORE INTO instruments (symbol, name, previous_close_paise, band_percent, sector) VALUES
    ('INDUSINDBK', 'IndusInd Bank Ltd',                98000, 10, 'Banking'),
    ('BANKBARODA', 'Bank of Baroda',                   24000, 10, 'Banking'),
    ('PNB',        'Punjab National Bank',             10500, 10, 'Banking'),
    ('CANBK',      'Canara Bank',                      10000, 10, 'Banking'),
    ('IDFCFIRSTB', 'IDFC First Bank Ltd',               6800, 20, 'Banking'),
    ('FEDERALBNK', 'The Federal Bank Ltd',             19500, 10, 'Banking'),
    ('BAJAJFINSV', 'Bajaj Finserv Ltd',               195000, 10, 'Financial Services'),
    ('SHRIRAMFIN', 'Shriram Finance Ltd',              62000, 10, 'Financial Services'),
    ('JIOFIN',     'Jio Financial Services Ltd',       30000, 10, 'Financial Services'),
    ('LICI',       'Life Insurance Corp of India',     90000, 10, 'Financial Services'),
    ('CHOLAFIN',   'Cholamandalam Investment',        150000, 10, 'Financial Services'),
    ('ICICIGI',    'ICICI Lombard General Insurance', 190000, 10, 'Financial Services'),
    ('HDFCAMC',    'HDFC Asset Management Co',        480000, 10, 'Financial Services'),
    ('LTIM',       'LTIMindtree Ltd',                 520000, 10, 'IT'),
    ('PERSISTENT', 'Persistent Systems Ltd',          560000, 10, 'IT'),
    ('COFORGE',    'Coforge Ltd',                     170000, 10, 'IT'),
    ('MPHASIS',    'Mphasis Ltd',                     270000, 10, 'IT'),
    ('HEROMOTOCO', 'Hero MotoCorp Ltd',               430000, 10, 'Automobile'),
    ('TVSMOTOR',   'TVS Motor Company Ltd',           280000, 10, 'Automobile'),
    ('MOTHERSON',  'Samvardhana Motherson Intl',       10500, 10, 'Automobile'),
    ('ASHOKLEY',   'Ashok Leyland Ltd',                22000, 10, 'Automobile'),
    ('BPCL',       'Bharat Petroleum Corp Ltd',        31000, 10, 'Energy'),
    ('IOC',        'Indian Oil Corp Ltd',              14000, 10, 'Energy'),
    ('GAIL',       'GAIL (India) Ltd',                 18500, 10, 'Energy'),
    ('TATAPOWER',  'Tata Power Company Ltd',           39500, 10, 'Energy'),
    ('ADANIGREEN', 'Adani Green Energy Ltd',          100000, 10, 'Energy'),
    ('TATACONSUM', 'Tata Consumer Products Ltd',      110000, 10, 'FMCG'),
    ('DABUR',      'Dabur India Ltd',                  51000, 10, 'FMCG'),
    ('GODREJCP',   'Godrej Consumer Products Ltd',    120000, 10, 'FMCG'),
    ('MARICO',     'Marico Ltd',                       70000, 10, 'FMCG'),
    ('DIVISLAB',   'Divi''s Laboratories Ltd',        620000, 10, 'Pharma'),
    ('LUPIN',      'Lupin Ltd',                       200000, 10, 'Pharma'),
    ('ZYDUSLIFE',  'Zydus Lifesciences Ltd',           98000, 10, 'Pharma'),
    ('VEDL',       'Vedanta Ltd',                      45000, 10, 'Metals & Mining'),
    ('NMDC',       'NMDC Ltd',                          7200, 20, 'Metals & Mining'),
    ('SAIL',       'Steel Authority of India',         12500, 10, 'Metals & Mining'),
    ('ADANIENT',   'Adani Enterprises Ltd',           240000, 10, 'Infrastructure'),
    ('GRASIM',     'Grasim Industries Ltd',           270000, 10, 'Infrastructure'),
    ('SIEMENS',    'Siemens Ltd',                     320000, 10, 'Infrastructure'),
    ('HAL',        'Hindustan Aeronautics Ltd',       440000, 10, 'Infrastructure'),
    ('BEL',        'Bharat Electronics Ltd',           40000, 10, 'Infrastructure'),
    ('DLF',        'DLF Ltd',                          78000, 10, 'Infrastructure'),
    ('DMART',      'Avenue Supermarts Ltd',           400000, 10, 'Consumer'),
    ('PIDILITIND', 'Pidilite Industries Ltd',         300000, 10, 'Consumer'),
    ('HAVELLS',    'Havells India Ltd',               160000, 10, 'Consumer'),
    ('ETERNAL',    'Eternal Ltd',                      28000, 10, 'Consumer'),
    ('IRCTC',      'Indian Railway Catering',          78000, 10, 'Consumer'),
    ('INDIGO',     'InterGlobe Aviation Ltd',         560000, 10, 'Consumer');

UPDATE instruments SET base_price_paise = previous_close_paise WHERE base_price_paise IS NULL;
