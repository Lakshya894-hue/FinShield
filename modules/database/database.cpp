
#include "finshield/database/database.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include <string>

namespace finshield::database {

namespace {

// =====================================================
// 1. Environment Configuration Helpers
// =====================================================

std::string readEnvironmentVariable(
    const char* name,
    const std::string& defaultValue
) {
    const char* value = std::getenv(name);

    return value != nullptr ? value : defaultValue;
}

unsigned int readPort() {
    const std::string value =
        readEnvironmentVariable("FINSHIELD_DB_PORT", "3306");

    std::size_t processed = 0;
    unsigned long port = 0;

    try {
        port = std::stoul(value, &processed);
    }
    catch (...) {
        throw std::invalid_argument(
            "FINSHIELD_DB_PORT must be a valid port number."
        );
    }

    if (processed != value.size() || port == 0 || port > 65535) {
        throw std::invalid_argument(
            "FINSHIELD_DB_PORT must be between 1 and 65535."
        );
    }

    return static_cast<unsigned int>(port);
}

// =====================================================
// 2. Prepared Statement RAII Helper
// =====================================================

class StatementGuard {
public:
    explicit StatementGuard(MYSQL* connection)
        : statement_(mysql_stmt_init(connection)) {

        if (statement_ == nullptr) {
            throw std::runtime_error(
                "Unable to initialize MySQL prepared statement."
            );
        }
    }

    ~StatementGuard() {
        if (statement_ != nullptr) {
            mysql_stmt_close(statement_);
        }
    }

    StatementGuard(const StatementGuard&) = delete;
    StatementGuard& operator=(const StatementGuard&) = delete;

    MYSQL_STMT* get() const {
        return statement_;
    }

private:
    MYSQL_STMT* statement_;
};

// =====================================================
// 3. Prepared Statement Error Helper
// =====================================================

void checkStatement(
    MYSQL_STMT* statement,
    const std::string& operation
) {
    if (mysql_stmt_errno(statement) != 0) {
        throw std::runtime_error(
            operation + ": " + mysql_stmt_error(statement)
        );
    }
}

// =====================================================
// 4. Ensure Account Exists
// =====================================================

void ensureAccountExists(
    MYSQL* connection,
    std::uint64_t accountId
) {
    StatementGuard statement(connection);

    const char* sql =
        "INSERT IGNORE INTO accounts (account_id) VALUES (?)";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing account statement failed"
        );
    }

    unsigned long long id = accountId;

    MYSQL_BIND parameter{};

    parameter.buffer_type = MYSQL_TYPE_LONGLONG;
    parameter.buffer = &id;
    parameter.is_unsigned = 1;

    if (mysql_stmt_bind_param(
            statement.get(), &parameter
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding account parameter failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Creating account failed"
        );
    }
}

// =====================================================
// 5. Transaction Status Conversion
// =====================================================

std::string statusToString(TxnStatus status) {
    switch (status) {
        case TxnStatus::Pending:
            return "pending";

        case TxnStatus::Success:
            return "success";

        case TxnStatus::Failed:
            return "failed";

        case TxnStatus::Reversed:
            return "reversed";
    }

    throw std::invalid_argument(
        "Invalid transaction status."
    );
}


TxnStatus statusFromString(const std::string& status) {

    if (status == "pending") {
        return TxnStatus::Pending;
    }

    if (status == "success") {
        return TxnStatus::Success;
    }

    if (status == "failed") {
        return TxnStatus::Failed;
    }

    if (status == "reversed") {
        return TxnStatus::Reversed;
    }

    throw std::runtime_error(
        "Unknown transaction status found during recovery."
    );
}




std::string riskLevelToString(
    finshield::fraud::RiskLevel level
) {
    using finshield::fraud::RiskLevel;

    switch (level) {
        case RiskLevel::Low:      return "low";
        case RiskLevel::Medium:   return "medium";
        case RiskLevel::High:     return "high";
        case RiskLevel::Critical: return "critical";
    }

    throw std::invalid_argument("Invalid fraud risk level.");
}

std::string actionToString(
    finshield::fraud::RecommendedAction action
) {
    using finshield::fraud::RecommendedAction;

    switch (action) {
        case RecommendedAction::Allow:
            return "allow";

        case RecommendedAction::Monitor:
            return "monitor";

        case RecommendedAction::ManualReview:
            return "manual_review";

        case RecommendedAction::HoldForReview:
            return "hold_for_review";
    }

    throw std::invalid_argument("Invalid fraud action.");
}

std::string ruleCodeToString(
    finshield::fraud::FraudRule rule
) {
    using finshield::fraud::FraudRule;

    switch (rule) {
        case FraudRule::HighValueTransaction:
            return "high_value_transaction";

        case FraudRule::TransactionVelocity:
            return "transaction_velocity";

        case FraudRule::RepeatedPayment:
            return "repeated_payment";

        case FraudRule::UnusualSpending:
            return "unusual_spending";

        case FraudRule::SuspiciousRecipient:
            return "suspicious_recipient";

        case FraudRule::BlacklistedAccount:
            return "blacklisted_account";

        case FraudRule::ReceiverFanOut:
            return "receiver_fan_out";
    }

    throw std::invalid_argument("Invalid fraud rule.");
}


// =====================================================
// 6. Convert C++ Timestamp to MySQL DATETIME(3)
// =====================================================

// Convert UTC MySQL DATETIME(3) into the C++ timestamp type.
MYSQL_TIME toMysqlDateTime(Timestamp timestamp) {
    const auto wholeSeconds =
        std::chrono::floor<std::chrono::seconds>(timestamp);

    const auto systemTime =
        std::chrono::system_clock::time_point{
            std::chrono::duration_cast<
                std::chrono::system_clock::duration
            >(wholeSeconds.time_since_epoch())
        };

    const std::time_t rawTime =
        std::chrono::system_clock::to_time_t(systemTime);

    std::tm calendarTime{};

#ifdef _WIN32
    if (gmtime_s(&calendarTime, &rawTime) != 0) {
        throw std::runtime_error(
            "Failed to convert transaction timestamp."
        );
    }
#else
    if (gmtime_r(&rawTime, &calendarTime) == nullptr) {
        throw std::runtime_error(
            "Failed to convert transaction timestamp."
        );
    }
#endif

    const auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            timestamp - wholeSeconds
        ).count();

    MYSQL_TIME result{};

    result.year =
        static_cast<unsigned int>(calendarTime.tm_year + 1900);

    result.month =
        static_cast<unsigned int>(calendarTime.tm_mon + 1);

    result.day =
        static_cast<unsigned int>(calendarTime.tm_mday);

    result.hour =
        static_cast<unsigned int>(calendarTime.tm_hour);

    result.minute =
        static_cast<unsigned int>(calendarTime.tm_min);

    result.second =
        static_cast<unsigned int>(calendarTime.tm_sec);

    result.second_part =
        static_cast<unsigned long>(milliseconds * 1000);

    result.time_type = MYSQL_TIMESTAMP_DATETIME;

    return result;
}
// Convert UTC MySQL DATETIME(3) into the C++ timestamp type.
Timestamp fromMysqlDateTime(const MYSQL_TIME& value) {

    std::tm calendarTime{};

    calendarTime.tm_year =
        static_cast<int>(value.year) - 1900;

    calendarTime.tm_mon =
        static_cast<int>(value.month) - 1;

    calendarTime.tm_mday =
        static_cast<int>(value.day);

    calendarTime.tm_hour =
        static_cast<int>(value.hour);

    calendarTime.tm_min =
        static_cast<int>(value.minute);

    calendarTime.tm_sec =
        static_cast<int>(value.second);

    std::time_t utcSeconds{};

#ifdef _WIN32
    utcSeconds = _mkgmtime(&calendarTime);
#else
    utcSeconds = timegm(&calendarTime);
#endif

    if (utcSeconds == static_cast<std::time_t>(-1)) {
        throw std::runtime_error(
            "Failed to convert MySQL timestamp."
        );
    }

    const auto baseTime =
        std::chrono::system_clock::from_time_t(utcSeconds);

    auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            baseTime.time_since_epoch()
        );

    milliseconds += std::chrono::milliseconds{
        static_cast<std::chrono::milliseconds::rep>(
            value.second_part / 1000UL
        )
    };

    return Timestamp{milliseconds};
}
} // END ANONYMOUS NAMESPACE

// =====================================================
// 7. Database Configuration
// =====================================================

DatabaseConfig DatabaseConfig::fromEnvironment() {
    DatabaseConfig config;

    config.host =
        readEnvironmentVariable("FINSHIELD_DB_HOST", "127.0.0.1");

    config.port = readPort();

    config.username =
        readEnvironmentVariable("FINSHIELD_DB_USER", "root");

    config.password =
        readEnvironmentVariable("FINSHIELD_DB_PASSWORD", "");

    config.database =
        readEnvironmentVariable("FINSHIELD_DB_NAME", "finshield_db");

    if (config.password.empty()) {
        throw std::runtime_error(
            "FINSHIELD_DB_PASSWORD environment variable is not set."
        );
    }

    return config;
}

// =====================================================
// 8. Database Constructor
// =====================================================

Database::Database(const DatabaseConfig& config) {
    connection_ = mysql_init(nullptr);

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Failed to initialize MySQL connection."
        );
    }

    unsigned int timeout = 5;

    if (mysql_options(
            connection_,
            MYSQL_OPT_CONNECT_TIMEOUT,
            &timeout
        ) != 0) {

        const std::string error = mysql_error(connection_);

        mysql_close(connection_);
        connection_ = nullptr;

        throw std::runtime_error(
            "Failed to configure connection: " + error
        );
    }

    const char* charset = "utf8mb4";

    if (mysql_options(
            connection_,
            MYSQL_SET_CHARSET_NAME,
            charset
        ) != 0) {

        const std::string error = mysql_error(connection_);

        mysql_close(connection_);
        connection_ = nullptr;

        throw std::runtime_error(
            "Failed to configure character set: " + error
        );
    }

    if (mysql_real_connect(
            connection_,
            config.host.c_str(),
            config.username.c_str(),
            config.password.c_str(),
            config.database.c_str(),
            config.port,
            nullptr,
            0
        ) == nullptr) {

        const std::string error = mysql_error(connection_);

        mysql_close(connection_);
        connection_ = nullptr;

        throw std::runtime_error(
            "MySQL connection failed: " + error
        );
    }
}

// =====================================================
// 9. Database Destructor
// =====================================================

Database::~Database() {
    if (connection_ != nullptr) {
        mysql_close(connection_);
        connection_ = nullptr;
    }
}

// =====================================================
// 10. Connection Health Check
// =====================================================

bool Database::ping() const {
    return connection_ != nullptr &&
           mysql_ping(connection_) == 0;
}

// =====================================================
// 11. Server Version
// =====================================================

std::string Database::serverVersion() const {
    if (connection_ == nullptr) {
        throw std::runtime_error(
            "MySQL connection is not initialized."
        );
    }

    const char* version =
        mysql_get_server_info(connection_);

    return version != nullptr ? version : "Unknown";
}

// =====================================================
// 12. Save Transaction to MySQL
// =====================================================


PersistResult Database::saveTransaction(
    const Transaction& transaction
) {
    return saveTransactionInternal(transaction, nullptr);
}

PersistResult Database::saveTransaction(
    const Transaction& transaction,
    const finshield::fraud::FraudAssessment& assessment
) {
    return saveTransactionInternal(transaction, &assessment);
}

PersistResult Database::saveTransactionInternal(
    const Transaction& transaction,
    const finshield::fraud::FraudAssessment* assessment
) 
{

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Database is not connected."
        );
    }

    if (transaction.amount <= 0) {
        throw std::invalid_argument(
            "Transaction amount must be positive."
        );
    }

    if (transaction.id == 0 ||
        transaction.senderId == 0 ||
        transaction.receiverId == 0) {

        throw std::invalid_argument(
            "Transaction and account IDs must be positive."
        );
    }

    if (mysql_query(connection_, "START TRANSACTION") != 0) {
        throw std::runtime_error(
            std::string("Could not start database transaction: ") +
            mysql_error(connection_)
        );
    }

    try {

        // Create missing sender and receiver accounts.
        ensureAccountExists(connection_, transaction.senderId);

        ensureAccountExists(connection_, transaction.receiverId);

        bool duplicate = false;

        {
            StatementGuard statement(connection_);

            const char* sql =
                "INSERT INTO transactions "
                "(transaction_id, idempotency_key, sender_id, "
                "receiver_id, amount_paise, status, occurred_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)";

            if (mysql_stmt_prepare(
                    statement.get(),
                    sql,
                    static_cast<unsigned long>(std::strlen(sql))
                ) != 0) {

                checkStatement(
                    statement.get(),
                    "Preparing transaction statement failed"
                );
            }

            unsigned long long transactionId =
                transaction.id;

            unsigned long long senderId =
                transaction.senderId;

            unsigned long long receiverId =
                transaction.receiverId;

            long long amount = transaction.amount;

            unsigned long keyLength =
                static_cast<unsigned long>(
                    transaction.idempotencyKey.size()
                );

            my_bool keyIsNull =
                transaction.idempotencyKey.empty() ? 1 : 0;

            const std::string status =
                statusToString(transaction.status);

            unsigned long statusLength =
                static_cast<unsigned long>(status.size());

            MYSQL_TIME occurredAt =
                toMysqlDateTime(transaction.timestamp);

            MYSQL_BIND parameters[7]{};

            // Transaction ID
            parameters[0].buffer_type = MYSQL_TYPE_LONGLONG;
            parameters[0].buffer = &transactionId;
            parameters[0].is_unsigned = 1;

            // Idempotency key
            parameters[1].buffer_type = MYSQL_TYPE_STRING;
            parameters[1].buffer =
                const_cast<char*>(transaction.idempotencyKey.data());
            parameters[1].buffer_length = keyLength;
            parameters[1].length = &keyLength;
            parameters[1].is_null = &keyIsNull;

            // Sender ID
            parameters[2].buffer_type = MYSQL_TYPE_LONGLONG;
            parameters[2].buffer = &senderId;
            parameters[2].is_unsigned = 1;

            // Receiver ID
            parameters[3].buffer_type = MYSQL_TYPE_LONGLONG;
            parameters[3].buffer = &receiverId;
            parameters[3].is_unsigned = 1;

            // Amount in paise
            parameters[4].buffer_type = MYSQL_TYPE_LONGLONG;
            parameters[4].buffer = &amount;

            // Transaction status
            parameters[5].buffer_type = MYSQL_TYPE_STRING;
            parameters[5].buffer =
                const_cast<char*>(status.data());
            parameters[5].buffer_length = statusLength;
            parameters[5].length = &statusLength;

            // Transaction timestamp
            parameters[6].buffer_type = MYSQL_TYPE_DATETIME;
            parameters[6].buffer = &occurredAt;
            parameters[6].buffer_length = sizeof(MYSQL_TIME);

            if (mysql_stmt_bind_param(
                    statement.get(), parameters
                ) != 0) {

                checkStatement(
                    statement.get(),
                    "Binding transaction parameters failed"
                );
            }

            if (mysql_stmt_execute(statement.get()) != 0) {

                if (mysql_stmt_errno(statement.get()) == 1062) {
                    duplicate = true;
                }
                else {
                    checkStatement(
                        statement.get(),
                        "Saving transaction failed"
                    );
                }
            }
        }

        if (duplicate) {
            mysql_rollback(connection_);
            return PersistResult::Duplicate;
        }


        // ==========================================
        // Save fraud assessment and triggered rules
        // ==========================================

        if (assessment != nullptr) {

            if (assessment->riskScore < 0 ||
                assessment->riskScore > 100) {
                throw std::invalid_argument(
                    "Fraud risk score must be between 0 and 100."
                );
            }

            const std::string riskLevel =
                riskLevelToString(assessment->riskLevel);

            const std::string action =
                actionToString(assessment->recommendedAction);

            unsigned long long assessmentTransactionId =
                transaction.id;

            unsigned char riskScore =
                static_cast<unsigned char>(assessment->riskScore);

            unsigned long riskLevelLength =
                static_cast<unsigned long>(riskLevel.size());

            unsigned long actionLength =
                static_cast<unsigned long>(action.size());

            MYSQL_TIME assessedAt =
                toMysqlDateTime(transaction.timestamp);

            // Insert the main fraud assessment.
            {
                StatementGuard statement(connection_);

                const char* sql =
                    "INSERT INTO fraud_assessments "
                    "(transaction_id, risk_score, risk_level, "
                    "recommended_action, assessed_at) "
                    "VALUES (?, ?, ?, ?, ?)";

                if (mysql_stmt_prepare(
                        statement.get(),
                        sql,
                        static_cast<unsigned long>(std::strlen(sql))
                    ) != 0) {

                    checkStatement(
                        statement.get(),
                        "Preparing fraud assessment failed"
                    );
                }

                MYSQL_BIND parameters[5]{};

                parameters[0].buffer_type = MYSQL_TYPE_LONGLONG;
                parameters[0].buffer = &assessmentTransactionId;
                parameters[0].is_unsigned = 1;

                parameters[1].buffer_type = MYSQL_TYPE_TINY;
                parameters[1].buffer = &riskScore;
                parameters[1].buffer_length = sizeof(riskScore);
                parameters[1].is_unsigned = 1;

                parameters[2].buffer_type = MYSQL_TYPE_STRING;
                parameters[2].buffer =
                    const_cast<char*>(riskLevel.data());
                parameters[2].buffer_length = riskLevelLength;
                parameters[2].length = &riskLevelLength;

                parameters[3].buffer_type = MYSQL_TYPE_STRING;
                parameters[3].buffer =
                    const_cast<char*>(action.data());
                parameters[3].buffer_length = actionLength;
                parameters[3].length = &actionLength;

                parameters[4].buffer_type = MYSQL_TYPE_DATETIME;
                parameters[4].buffer = &assessedAt;
                parameters[4].buffer_length = sizeof(MYSQL_TIME);

                if (mysql_stmt_bind_param(
                        statement.get(), parameters
                    ) != 0) {

                    checkStatement(
                        statement.get(),
                        "Binding fraud assessment failed"
                    );
                }

                if (mysql_stmt_execute(statement.get()) != 0) {
                    checkStatement(
                        statement.get(),
                        "Saving fraud assessment failed"
                    );
                }
            }

            // Insert every individual triggered rule.
            for (const auto& hit : assessment->triggeredRules) {

                if (hit.riskPoints < 0 ||
                    hit.riskPoints > 100 ||
                    hit.description.size() > 500) {

                    throw std::invalid_argument(
                        "Invalid fraud rule assessment."
                    );
                }

                const std::string ruleCode =
                    ruleCodeToString(hit.rule);

                unsigned long ruleCodeLength =
                    static_cast<unsigned long>(ruleCode.size());

                unsigned long descriptionLength =
                    static_cast<unsigned long>(
                        hit.description.size()
                    );

                unsigned char rulePoints =
                    static_cast<unsigned char>(hit.riskPoints);

                StatementGuard statement(connection_);

                const char* sql =
                    "INSERT INTO fraud_rule_hits "
                    "(transaction_id, rule_code, risk_points, description) "
                    "VALUES (?, ?, ?, ?)";

                if (mysql_stmt_prepare(
                        statement.get(),
                        sql,
                        static_cast<unsigned long>(std::strlen(sql))
                    ) != 0) {

                    checkStatement(
                        statement.get(),
                        "Preparing fraud rule statement failed"
                    );
                }

                MYSQL_BIND parameters[4]{};

                parameters[0].buffer_type = MYSQL_TYPE_LONGLONG;
                parameters[0].buffer = &assessmentTransactionId;
                parameters[0].is_unsigned = 1;

                parameters[1].buffer_type = MYSQL_TYPE_STRING;
                parameters[1].buffer =
                    const_cast<char*>(ruleCode.data());
                parameters[1].buffer_length = ruleCodeLength;
                parameters[1].length = &ruleCodeLength;

                parameters[2].buffer_type = MYSQL_TYPE_TINY;
                parameters[2].buffer = &rulePoints;
                parameters[2].buffer_length = sizeof(rulePoints);
                parameters[2].is_unsigned = 1;

                parameters[3].buffer_type = MYSQL_TYPE_STRING;
                parameters[3].buffer =
                    const_cast<char*>(hit.description.data());
                parameters[3].buffer_length = descriptionLength;
                parameters[3].length = &descriptionLength;

                if (mysql_stmt_bind_param(
                        statement.get(), parameters
                    ) != 0) {

                    checkStatement(
                        statement.get(),
                        "Binding fraud rule parameters failed"
                    );
                }

                if (mysql_stmt_execute(statement.get()) != 0) {
                    checkStatement(
                        statement.get(),
                        "Saving fraud rule failed"
                    );
                }
            }
        }


        if (mysql_commit(connection_) != 0) {
            throw std::runtime_error(
                std::string("Database commit failed: ") +
                mysql_error(connection_)
            );
        }

        return PersistResult::Inserted;
    }
    catch (...) {
        mysql_rollback(connection_);
        throw;
    }
}

// =====================================================
// 13. Load Successful Transactions for Analytics Recovery
// =====================================================

std::vector<Transaction> Database::loadSuccessfulTransactions() const {

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Database is not connected."
        );
    }

    StatementGuard statement(connection_);

    const char* sql =
        "SELECT transaction_id, sender_id, receiver_id, "
        "amount_paise, occurred_at "
        "FROM transactions "
        "WHERE status = 'success' "
        "ORDER BY occurred_at ASC, transaction_id ASC";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing analytics recovery query failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Executing analytics recovery query failed"
        );
    }

    // Result buffers.
    unsigned long long transactionId = 0;
    unsigned long long senderId = 0;
    unsigned long long receiverId = 0;

    long long amount = 0;

    MYSQL_TIME occurredAt{};

    my_bool isNull[5]{};

    MYSQL_BIND results[5]{};

    // Transaction ID.
    results[0].buffer_type = MYSQL_TYPE_LONGLONG;
    results[0].buffer = &transactionId;
    results[0].is_unsigned = 1;
    results[0].is_null = &isNull[0];

    // Sender ID.
    results[1].buffer_type = MYSQL_TYPE_LONGLONG;
    results[1].buffer = &senderId;
    results[1].is_unsigned = 1;
    results[1].is_null = &isNull[1];

    // Receiver ID.
    results[2].buffer_type = MYSQL_TYPE_LONGLONG;
    results[2].buffer = &receiverId;
    results[2].is_unsigned = 1;
    results[2].is_null = &isNull[2];

    // Amount in paise.
    results[3].buffer_type = MYSQL_TYPE_LONGLONG;
    results[3].buffer = &amount;
    results[3].is_null = &isNull[3];

    // Transaction timestamp.
    results[4].buffer_type = MYSQL_TYPE_DATETIME;
    results[4].buffer = &occurredAt;
    results[4].buffer_length = sizeof(MYSQL_TIME);
    results[4].is_null = &isNull[4];

    if (mysql_stmt_bind_result(
            statement.get(), results
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding analytics recovery results failed"
        );
    }

    if (mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Storing analytics recovery results failed"
        );
    }

    std::vector<Transaction> transactions;

    while (true) {

        const int fetchResult =
            mysql_stmt_fetch(statement.get());

        if (fetchResult == MYSQL_NO_DATA) {
            break;
        }

        if (fetchResult != 0) {
            checkStatement(
                statement.get(),
                "Fetching analytics recovery record failed"
            );

            throw std::runtime_error(
                "Unexpected MySQL result while recovering transactions."
            );
        }

        for (int i = 0; i < 5; ++i) {
            if (isNull[i]) {
                throw std::runtime_error(
                    "Unexpected NULL in a transaction recovery record."
                );
            }
        }

        if (amount <= 0) {
            throw std::runtime_error(
                "Invalid transaction amount found during recovery."
            );
        }

        Transaction transaction;

        transaction.id =
            static_cast<TxnId>(transactionId);

        transaction.senderId =
            static_cast<AccountId>(senderId);

        transaction.receiverId =
            static_cast<AccountId>(receiverId);

        transaction.amount =
            static_cast<Paise>(amount);

        transaction.timestamp =
            fromMysqlDateTime(occurredAt);

        transaction.status = TxnStatus::Success;

        transactions.push_back(transaction);
    }

    return transactions;
}


std::vector<Transaction> Database::loadRecentTransactions(
    std::size_t limit
) const {

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Database is not connected."
        );
    }

    if (limit == 0) {
        throw std::invalid_argument(
            "Recovery limit must be positive."
        );
    }

    StatementGuard statement(connection_);

    const char* sql =
        "SELECT transaction_id, sender_id, receiver_id, "
        "amount_paise, status, occurred_at "
        "FROM transactions "
        "ORDER BY occurred_at DESC, transaction_id DESC "
        "LIMIT ?";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing fraud history recovery failed"
        );
    }

    unsigned long long rowLimit =
        static_cast<unsigned long long>(limit);

    MYSQL_BIND parameter{};

    parameter.buffer_type = MYSQL_TYPE_LONGLONG;
    parameter.buffer = &rowLimit;
    parameter.is_unsigned = 1;

    if (mysql_stmt_bind_param(
            statement.get(), &parameter
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding fraud recovery limit failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Executing fraud history recovery failed"
        );
    }

    // Result buffers.
    unsigned long long transactionId = 0;
    unsigned long long senderId = 0;
    unsigned long long receiverId = 0;

    long long amount = 0;

    char statusBuffer[16]{};
    unsigned long statusLength = 0;

    MYSQL_TIME occurredAt{};

    my_bool isNull[6]{};

    MYSQL_BIND results[6]{};

    // Transaction ID.
    results[0].buffer_type = MYSQL_TYPE_LONGLONG;
    results[0].buffer = &transactionId;
    results[0].is_unsigned = 1;
    results[0].is_null = &isNull[0];

    // Sender ID.
    results[1].buffer_type = MYSQL_TYPE_LONGLONG;
    results[1].buffer = &senderId;
    results[1].is_unsigned = 1;
    results[1].is_null = &isNull[1];

    // Receiver ID.
    results[2].buffer_type = MYSQL_TYPE_LONGLONG;
    results[2].buffer = &receiverId;
    results[2].is_unsigned = 1;
    results[2].is_null = &isNull[2];

    // Amount.
    results[3].buffer_type = MYSQL_TYPE_LONGLONG;
    results[3].buffer = &amount;
    results[3].is_null = &isNull[3];

    // Transaction status.
    results[4].buffer_type = MYSQL_TYPE_STRING;
    results[4].buffer = statusBuffer;
    results[4].buffer_length = sizeof(statusBuffer);
    results[4].length = &statusLength;
    results[4].is_null = &isNull[4];

    // Timestamp.
    results[5].buffer_type = MYSQL_TYPE_DATETIME;
    results[5].buffer = &occurredAt;
    results[5].buffer_length = sizeof(MYSQL_TIME);
    results[5].is_null = &isNull[5];

    if (mysql_stmt_bind_result(
            statement.get(), results
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding fraud history results failed"
        );
    }

    if (mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Storing fraud history results failed"
        );
    }

    std::vector<Transaction> transactions;

    while (true) {

        const int fetchResult =
            mysql_stmt_fetch(statement.get());

        if (fetchResult == MYSQL_NO_DATA) {
            break;
        }

        if (fetchResult != 0) {
            throw std::runtime_error(
                "Failed to fetch a fraud history record."
            );
        }

        for (int i = 0; i < 6; ++i) {
            if (isNull[i]) {
                throw std::runtime_error(
                    "Unexpected NULL in fraud recovery record."
                );
            }
        }

        if (transactionId == 0 ||
            senderId == 0 ||
            receiverId == 0 ||
            amount <= 0 ||
            statusLength >= sizeof(statusBuffer)) {

            throw std::runtime_error(
                "Invalid transaction found during fraud recovery."
            );
        }

        const std::string status(
            statusBuffer,
            statusLength
        );

        Transaction transaction;

        transaction.id =
            static_cast<TxnId>(transactionId);

        transaction.senderId =
            static_cast<AccountId>(senderId);

        transaction.receiverId =
            static_cast<AccountId>(receiverId);

        transaction.amount =
            static_cast<Paise>(amount);

        transaction.status =
            statusFromString(status);

        transaction.timestamp =
            fromMysqlDateTime(occurredAt);

        transactions.push_back(transaction);
    }

    // SQL loads newest first. The fraud engine needs
    // chronological order so its bounded history is correct.
    std::reverse(
        transactions.begin(),
        transactions.end()
    );

    return transactions;
}

// =====================================================
// 15. Fraud Blacklist
// =====================================================

PersistResult Database::addBlacklistedAccount(
    AccountId accountId,
    const std::string& reason,
    std::uint64_t addedByUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Database is not connected."
        );
    }

    if (accountId == 0 || addedByUserId == 0) {
        throw std::invalid_argument(
            "Account ID and user ID must be positive."
        );
    }

    if (reason.empty() || reason.size() > 255) {
        throw std::invalid_argument(
            "Blacklist reason must be 1-255 characters."
        );
    }

    StatementGuard statement(connection_);

    const char* sql =
        "INSERT INTO blacklisted_accounts "
        "(account_id, reason, added_by_user_id, added_at) "
        "VALUES (?, ?, ?, UTC_TIMESTAMP(3))";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing blacklist insert failed"
        );
    }

    unsigned long long databaseAccountId = accountId;
    unsigned long long databaseUserId = addedByUserId;

    unsigned long reasonLength =
        static_cast<unsigned long>(reason.size());

    MYSQL_BIND parameters[3]{};

    parameters[0].buffer_type = MYSQL_TYPE_LONGLONG;
    parameters[0].buffer = &databaseAccountId;
    parameters[0].is_unsigned = 1;

    parameters[1].buffer_type = MYSQL_TYPE_STRING;
    parameters[1].buffer = const_cast<char*>(reason.data());
    parameters[1].buffer_length = reasonLength;
    parameters[1].length = &reasonLength;

    parameters[2].buffer_type = MYSQL_TYPE_LONGLONG;
    parameters[2].buffer = &databaseUserId;
    parameters[2].is_unsigned = 1;

    if (mysql_stmt_bind_param(
            statement.get(), parameters
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding blacklist parameters failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {

        if (mysql_stmt_errno(statement.get()) == 1062) {
            return PersistResult::Duplicate;
        }

        checkStatement(
            statement.get(),
            "Saving blacklist entry failed"
        );
    }

    return PersistResult::Inserted;
}

std::vector<BlacklistEntry> Database::loadBlacklistedAccounts() const {

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Database is not connected."
        );
    }

    StatementGuard statement(connection_);

    const char* sql =
        "SELECT account_id, reason, added_by_user_id, added_at "
        "FROM blacklisted_accounts "
        "ORDER BY added_at ASC, account_id ASC";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing blacklist recovery failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Executing blacklist recovery failed"
        );
    }

    unsigned long long accountId = 0;
    unsigned long long addedBy = 0;

    char reasonBuffer[1024]{};
    unsigned long reasonLength = 0;

    MYSQL_TIME addedAt{};

    my_bool isNull[4]{};

    MYSQL_BIND results[4]{};

    results[0].buffer_type = MYSQL_TYPE_LONGLONG;
    results[0].buffer = &accountId;
    results[0].is_unsigned = 1;
    results[0].is_null = &isNull[0];

    results[1].buffer_type = MYSQL_TYPE_STRING;
    results[1].buffer = reasonBuffer;
    results[1].buffer_length = sizeof(reasonBuffer);
    results[1].length = &reasonLength;
    results[1].is_null = &isNull[1];

    results[2].buffer_type = MYSQL_TYPE_LONGLONG;
    results[2].buffer = &addedBy;
    results[2].is_unsigned = 1;
    results[2].is_null = &isNull[2];

    results[3].buffer_type = MYSQL_TYPE_DATETIME;
    results[3].buffer = &addedAt;
    results[3].buffer_length = sizeof(MYSQL_TIME);
    results[3].is_null = &isNull[3];

    if (mysql_stmt_bind_result(
            statement.get(), results
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding blacklist results failed"
        );
    }

    if (mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Storing blacklist results failed"
        );
    }

    std::vector<BlacklistEntry> entries;

    while (true) {

        const int fetchResult =
            mysql_stmt_fetch(statement.get());

        if (fetchResult == MYSQL_NO_DATA) {
            break;
        }

        if (fetchResult != 0) {
            throw std::runtime_error(
                "Failed to fetch a blacklist record."
            );
        }

        if (isNull[0] || isNull[1] || isNull[3] ||
            accountId == 0 ||
            reasonLength > sizeof(reasonBuffer)) {

            throw std::runtime_error(
                "Invalid blacklist record found during recovery."
            );
        }

        BlacklistEntry entry;

        entry.accountId = static_cast<AccountId>(accountId);
        entry.reason = std::string(reasonBuffer, reasonLength);

        if (!isNull[2]) {
            entry.addedByUserId = static_cast<std::uint64_t>(addedBy);
        }

        entry.addedAt = fromMysqlDateTime(addedAt);

        entries.push_back(std::move(entry));
    }

    return entries;
}


} // END finshield::database
