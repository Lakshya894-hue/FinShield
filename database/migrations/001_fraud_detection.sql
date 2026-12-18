
CREATE TABLE IF NOT EXISTS fraud_assessments (
    transaction_id BIGINT UNSIGNED NOT NULL,

    risk_score TINYINT UNSIGNED NOT NULL,

    risk_level ENUM(
        'low',
        'medium',
        'high',
        'critical'
    ) NOT NULL,

    recommended_action ENUM(
        'allow',
        'monitor',
        'manual_review',
        'hold_for_review'
    ) NOT NULL,

    assessed_at DATETIME(3) NOT NULL,

    PRIMARY KEY (transaction_id),

    CONSTRAINT fk_fraud_assessment_transaction
        FOREIGN KEY (transaction_id)
        REFERENCES transactions(transaction_id)
        ON DELETE CASCADE,

    CONSTRAINT chk_fraud_risk_score
        CHECK (risk_score <= 100)

) ENGINE=InnoDB;


CREATE TABLE IF NOT EXISTS fraud_rule_hits (
    transaction_id BIGINT UNSIGNED NOT NULL,

    rule_code VARCHAR(64) NOT NULL,

    risk_points TINYINT UNSIGNED NOT NULL,

    description VARCHAR(500) NOT NULL,

    PRIMARY KEY (transaction_id, rule_code),

    CONSTRAINT fk_fraud_rule_assessment
        FOREIGN KEY (transaction_id)
        REFERENCES fraud_assessments(transaction_id)
        ON DELETE CASCADE,

    CONSTRAINT chk_fraud_rule_points
        CHECK (risk_points <= 100)

) ENGINE=InnoDB;
