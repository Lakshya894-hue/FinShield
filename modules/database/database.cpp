
#include "finshield/database/database.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cctype>
#include <map>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <mutex>
#include <random>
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

        case FraudRule::FraudRing:
            return "fraud_ring";

        case FraudRule::PassThrough:
            return "pass_through";

        case FraudRule::SharedDevice:
            return "shared_device";

        case FraudRule::LookalikePayee:
            return "lookalike_payee";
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
// Shared Transaction Insert
// =====================================================

namespace {

// Insert a transaction row plus its fraud assessment and rule hits.
// The caller owns the database transaction (START/COMMIT/ROLLBACK).
// Returns false if the transaction ID or idempotency key already exists.
bool insertTransactionRecord(
    MYSQL* connection,
    const Transaction& transaction,
    const finshield::fraud::FraudAssessment* assessment
) {
    bool duplicate = false;

    {
        StatementGuard statement(connection);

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
        return false;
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
            StatementGuard statement(connection);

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

            StatementGuard statement(connection);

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

    return true;
}

} // namespace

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

        if (!insertTransactionRecord(connection_, transaction, assessment)) {
            mysql_rollback(connection_);
            return PersistResult::Duplicate;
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



// =====================================================
// 16. Payments (Milestone 31)
// =====================================================

namespace {

// Small helpers that keep the payment code readable.

void prepareStatement(
    MYSQL_STMT* statement,
    const char* sql,
    const char* what
) {
    if (mysql_stmt_prepare(
            statement,
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {
        checkStatement(statement, std::string("Preparing ") + what + " failed");
    }
}

void bindUnsigned(MYSQL_BIND& bind, unsigned long long& value) {
    bind.buffer_type = MYSQL_TYPE_LONGLONG;
    bind.buffer = &value;
    bind.is_unsigned = 1;
}

void bindSigned(MYSQL_BIND& bind, long long& value) {
    bind.buffer_type = MYSQL_TYPE_LONGLONG;
    bind.buffer = &value;
}

void bindString(
    MYSQL_BIND& bind,
    const std::string& value,
    unsigned long& length
) {
    length = static_cast<unsigned long>(value.size());
    bind.buffer_type = MYSQL_TYPE_STRING;
    bind.buffer = const_cast<char*>(value.data());
    bind.buffer_length = length;
    bind.length = &length;
}

void runSimpleQuery(MYSQL* connection, const char* sql) {
    if (mysql_query(connection, sql) != 0) {
        throw std::runtime_error(
            std::string("Query failed: ") + mysql_error(connection)
        );
    }
}

void commitOrThrow(MYSQL* connection) {
    if (mysql_commit(connection) != 0) {
        throw std::runtime_error(
            std::string("Database commit failed: ") + mysql_error(connection)
        );
    }
}

// Random 12-digit account number, like a bank account number.
unsigned long long randomAccountNumber() {
    static std::mutex generatorMutex;
    static std::mt19937_64 generator{std::random_device{}()};
    static std::uniform_int_distribution<unsigned long long> digits(
        100'000'000'000ULL,
        999'999'999'999ULL
    );

    std::lock_guard<std::mutex> lock(generatorMutex);
    return digits(generator);
}

// Run a prepared statement that returns at most one account row:
// account_id, upi_id, full_name, balance_paise.
std::optional<PaymentAccount> fetchOneAccount(
    MYSQL_STMT* statement
) {
    unsigned long long accountId = 0;
    char upiBuffer[401]{};
    char nameBuffer[481]{};
    unsigned long upiLength = 0;
    unsigned long nameLength = 0;
    long long balance = 0;
    my_bool isNull[4]{};

    MYSQL_BIND results[4]{};

    bindUnsigned(results[0], accountId);
    results[0].is_null = &isNull[0];

    results[1].buffer_type = MYSQL_TYPE_STRING;
    results[1].buffer = upiBuffer;
    results[1].buffer_length = sizeof(upiBuffer);
    results[1].length = &upiLength;
    results[1].is_null = &isNull[1];

    results[2].buffer_type = MYSQL_TYPE_STRING;
    results[2].buffer = nameBuffer;
    results[2].buffer_length = sizeof(nameBuffer);
    results[2].length = &nameLength;
    results[2].is_null = &isNull[2];

    bindSigned(results[3], balance);
    results[3].is_null = &isNull[3];

    if (mysql_stmt_bind_result(statement, results) != 0) {
        checkStatement(statement, "Binding account result failed");
    }

    if (mysql_stmt_store_result(statement) != 0) {
        checkStatement(statement, "Storing account result failed");
    }

    const int fetchResult = mysql_stmt_fetch(statement);

    if (fetchResult == MYSQL_NO_DATA) {
        return std::nullopt;
    }

    if (fetchResult != 0 || isNull[0] || isNull[3] ||
        upiLength > sizeof(upiBuffer) ||
        nameLength > sizeof(nameBuffer)) {
        throw std::runtime_error("Invalid account record.");
    }

    PaymentAccount account;
    account.accountId = static_cast<AccountId>(accountId);
    account.upiId = isNull[1] ? "" : std::string(upiBuffer, upiLength);
    account.fullName = isNull[2] ? "" : std::string(nameBuffer, nameLength);
    account.balance = static_cast<Paise>(balance);

    return account;
}

// Write one ledger entry. transactionId == 0 means "no transaction"
// (used for the opening balance).
void insertLedgerEntry(
    MYSQL* connection,
    AccountId accountId,
    TxnId transactionId,
    const std::string& entryType,
    const std::string& direction,
    Paise amount,
    Paise balanceAfter,
    Timestamp at
) {
    StatementGuard statement(connection);

    prepareStatement(
        statement.get(),
        "INSERT INTO ledger_entries "
        "(account_id, transaction_id, entry_type, direction, "
        "amount_paise, balance_after_paise, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        "ledger entry"
    );

    unsigned long long account = accountId;
    unsigned long long transaction = transactionId;
    my_bool transactionIsNull = transactionId == 0 ? 1 : 0;
    unsigned long typeLength = 0;
    unsigned long directionLength = 0;
    long long amountValue = amount;
    long long balanceValue = balanceAfter;
    MYSQL_TIME createdAt = toMysqlDateTime(at);

    MYSQL_BIND parameters[7]{};

    bindUnsigned(parameters[0], account);
    bindUnsigned(parameters[1], transaction);
    parameters[1].is_null = &transactionIsNull;
    bindString(parameters[2], entryType, typeLength);
    bindString(parameters[3], direction, directionLength);
    bindSigned(parameters[4], amountValue);
    bindSigned(parameters[5], balanceValue);
    parameters[6].buffer_type = MYSQL_TYPE_DATETIME;
    parameters[6].buffer = &createdAt;
    parameters[6].buffer_length = sizeof(MYSQL_TIME);

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding ledger entry failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Saving ledger entry failed");
    }
}

// Add delta (may be negative) to an account balance.
void adjustBalance(MYSQL* connection, AccountId accountId, Paise delta) {
    StatementGuard statement(connection);

    prepareStatement(
        statement.get(),
        "UPDATE accounts SET balance_paise = balance_paise + ? "
        "WHERE account_id = ?",
        "balance update"
    );

    long long deltaValue = delta;
    unsigned long long account = accountId;

    MYSQL_BIND parameters[2]{};
    bindSigned(parameters[0], deltaValue);
    bindUnsigned(parameters[1], account);

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding balance update failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Updating balance failed");
    }

    if (mysql_stmt_affected_rows(statement.get()) != 1) {
        throw std::runtime_error("Balance update did not change exactly one account.");
    }
}

bool upiIdExists(MYSQL* connection, const std::string& upiId) {
    StatementGuard statement(connection);

    prepareStatement(
        statement.get(),
        "SELECT account_id, upi_id, full_name, balance_paise "
        "FROM accounts WHERE upi_id = ? LIMIT 1",
        "UPI ID check"
    );

    unsigned long length = 0;
    MYSQL_BIND parameter{};
    bindString(parameter, upiId, length);

    if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
        checkStatement(statement.get(), "Binding UPI ID check failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Checking UPI ID failed");
    }

    return fetchOneAccount(statement.get()).has_value();
}


// What an account sent in the 24 hours before `now`, and whether the
// account itself is under 24 hours old.
PaymentUsage queryPaymentUsage(
    MYSQL* connection,
    AccountId accountId,
    Timestamp now
) {
    PaymentUsage usage;

    {
        StatementGuard statement(connection);

        prepareStatement(
            statement.get(),
            "SELECT CAST(COALESCE(SUM(amount_paise), 0) AS SIGNED), COUNT(*) "
            "FROM transactions "
            "WHERE sender_id = ? "
            "AND status IN ('success', 'pending') "
            "AND occurred_at >= ?",
            "payment usage"
        );

        unsigned long long account = accountId;
        MYSQL_TIME since = toMysqlDateTime(now - std::chrono::hours(24));

        MYSQL_BIND parameters[2]{};
        bindUnsigned(parameters[0], account);
        parameters[1].buffer_type = MYSQL_TYPE_DATETIME;
        parameters[1].buffer = &since;
        parameters[1].buffer_length = sizeof(MYSQL_TIME);

        if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
            checkStatement(statement.get(), "Binding payment usage failed");
        }

        if (mysql_stmt_execute(statement.get()) != 0) {
            checkStatement(statement.get(), "Loading payment usage failed");
        }

        long long amount = 0;
        long long count = 0;
        MYSQL_BIND results[2]{};
        bindSigned(results[0], amount);
        bindSigned(results[1], count);

        if (mysql_stmt_bind_result(statement.get(), results) != 0 ||
            mysql_stmt_store_result(statement.get()) != 0 ||
            mysql_stmt_fetch(statement.get()) != 0) {
            checkStatement(statement.get(), "Reading payment usage failed");
            throw std::runtime_error("Payment usage returned no row.");
        }

        usage.amountLast24Hours = static_cast<Paise>(amount);
        usage.countLast24Hours = static_cast<unsigned int>(count);
    }

    {
        StatementGuard statement(connection);

        // created_at and NOW() are both in the session time zone.
        prepareStatement(
            statement.get(),
            "SELECT IF(created_at > NOW(3) - INTERVAL 24 HOUR, 1, 0) "
            "FROM accounts WHERE account_id = ?",
            "account age"
        );

        unsigned long long account = accountId;
        MYSQL_BIND parameter{};
        bindUnsigned(parameter, account);

        if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
            checkStatement(statement.get(), "Binding account age failed");
        }

        if (mysql_stmt_execute(statement.get()) != 0) {
            checkStatement(statement.get(), "Loading account age failed");
        }

        long long isNew = 0;
        MYSQL_BIND result{};
        bindSigned(result, isNew);

        if (mysql_stmt_bind_result(statement.get(), &result) != 0 ||
            mysql_stmt_store_result(statement.get()) != 0) {
            checkStatement(statement.get(), "Reading account age failed");
        }

        const int fetchResult = mysql_stmt_fetch(statement.get());
        if (fetchResult == MYSQL_NO_DATA) {
            throw std::invalid_argument("Payment account was not found.");
        }
        if (fetchResult != 0) {
            throw std::runtime_error("Unexpected account age result.");
        }

        usage.isNewAccount = isNew != 0;
    }

    return usage;
}

} // namespace

CreateAccountResult Database::createPaymentAccount(
    const std::string& upiId,
    const std::string& fullName,
    Paise openingBalance,
    std::optional<std::uint64_t> linkUserId,
    PaymentAccount& created
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (upiId.empty() || upiId.size() > 100 ||
        fullName.empty() || fullName.size() > 120) {
        throw std::invalid_argument("Invalid UPI ID or account holder name.");
    }

    if (openingBalance < 0) {
        throw std::invalid_argument("Opening balance cannot be negative.");
    }

    if (linkUserId.has_value() && *linkUserId == 0) {
        throw std::invalid_argument("User ID must be positive.");
    }

    runSimpleQuery(connection_, "START TRANSACTION");

    try {
        // Lock the user row so two requests cannot both link an account.
        if (linkUserId.has_value()) {
            StatementGuard statement(connection_);

            prepareStatement(
                statement.get(),
                "SELECT account_id FROM users WHERE user_id = ? FOR UPDATE",
                "user lock"
            );

            unsigned long long userId = *linkUserId;
            MYSQL_BIND parameter{};
            bindUnsigned(parameter, userId);

            if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
                checkStatement(statement.get(), "Binding user lock failed");
            }

            if (mysql_stmt_execute(statement.get()) != 0) {
                checkStatement(statement.get(), "Locking user failed");
            }

            unsigned long long linkedAccount = 0;
            my_bool linkedIsNull = 0;
            MYSQL_BIND result{};
            bindUnsigned(result, linkedAccount);
            result.is_null = &linkedIsNull;

            if (mysql_stmt_bind_result(statement.get(), &result) != 0 ||
                mysql_stmt_store_result(statement.get()) != 0) {
                checkStatement(statement.get(), "Reading user lock failed");
            }

            const int fetchResult = mysql_stmt_fetch(statement.get());

            if (fetchResult == MYSQL_NO_DATA) {
                throw std::invalid_argument("User was not found.");
            }

            if (fetchResult != 0) {
                throw std::runtime_error("Unexpected user lock result.");
            }

            if (!linkedIsNull) {
                mysql_rollback(connection_);
                return CreateAccountResult::UserAlreadyLinked;
            }
        }

        if (upiIdExists(connection_, upiId)) {
            mysql_rollback(connection_);
            return CreateAccountResult::UpiIdTaken;
        }

        // Insert with a random account number; retry on the rare collision.
        unsigned long long accountId = 0;
        bool inserted = false;

        for (int attempt = 0; attempt < 5 && !inserted; ++attempt) {
            accountId = randomAccountNumber();

            StatementGuard statement(connection_);

            prepareStatement(
                statement.get(),
                "INSERT INTO accounts "
                "(account_id, upi_id, full_name, balance_paise) "
                "VALUES (?, ?, ?, ?)",
                "account insert"
            );

            unsigned long upiLength = 0;
            unsigned long nameLength = 0;
            long long balance = openingBalance;

            MYSQL_BIND parameters[4]{};
            bindUnsigned(parameters[0], accountId);
            bindString(parameters[1], upiId, upiLength);
            bindString(parameters[2], fullName, nameLength);
            bindSigned(parameters[3], balance);

            if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
                checkStatement(statement.get(), "Binding account insert failed");
            }

            if (mysql_stmt_execute(statement.get()) == 0) {
                inserted = true;
            }
            else if (mysql_stmt_errno(statement.get()) == 1062) {
                // A concurrent request took this UPI ID.
                if (upiIdExists(connection_, upiId)) {
                    mysql_rollback(connection_);
                    return CreateAccountResult::UpiIdTaken;
                }
                // Otherwise the account number collided: try another.
            }
            else {
                checkStatement(statement.get(), "Creating account failed");
            }
        }

        if (!inserted) {
            throw std::runtime_error("Could not allocate an account number.");
        }

        const Timestamp now =
            std::chrono::time_point_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now()
            );

        if (openingBalance > 0) {
            insertLedgerEntry(
                connection_,
                static_cast<AccountId>(accountId),
                0,
                "opening_balance",
                "credit",
                openingBalance,
                openingBalance,
                now
            );
        }

        if (linkUserId.has_value()) {
            StatementGuard statement(connection_);

            prepareStatement(
                statement.get(),
                "UPDATE users SET account_id = ? WHERE user_id = ?",
                "account link"
            );

            unsigned long long userId = *linkUserId;
            MYSQL_BIND parameters[2]{};
            bindUnsigned(parameters[0], accountId);
            bindUnsigned(parameters[1], userId);

            if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
                checkStatement(statement.get(), "Binding account link failed");
            }

            if (mysql_stmt_execute(statement.get()) != 0) {
                checkStatement(statement.get(), "Linking account failed");
            }
        }

        commitOrThrow(connection_);

        created.accountId = static_cast<AccountId>(accountId);
        created.upiId = upiId;
        created.fullName = fullName;
        created.balance = openingBalance;

        return CreateAccountResult::Created;
    }
    catch (...) {
        mysql_rollback(connection_);
        throw;
    }
}

std::optional<PaymentAccount> Database::findAccountById(
    AccountId accountId
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "SELECT account_id, upi_id, full_name, balance_paise "
        "FROM accounts WHERE account_id = ?",
        "account lookup"
    );

    unsigned long long id = accountId;
    MYSQL_BIND parameter{};
    bindUnsigned(parameter, id);

    if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
        checkStatement(statement.get(), "Binding account lookup failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Looking up account failed");
    }

    return fetchOneAccount(statement.get());
}

std::optional<PaymentAccount> Database::findAccountByUpiId(
    const std::string& upiId
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "SELECT account_id, upi_id, full_name, balance_paise "
        "FROM accounts WHERE upi_id = ? LIMIT 1",
        "UPI lookup"
    );

    unsigned long length = 0;
    MYSQL_BIND parameter{};
    bindString(parameter, upiId, length);

    if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
        checkStatement(statement.get(), "Binding UPI lookup failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Looking up UPI ID failed");
    }

    return fetchOneAccount(statement.get());
}

std::optional<Transaction> Database::findTransactionByIdempotencyKey(
    const std::string& idempotencyKey
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (idempotencyKey.empty()) {
        return std::nullopt;
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "SELECT transaction_id, sender_id, receiver_id, "
        "amount_paise, status, occurred_at "
        "FROM transactions WHERE idempotency_key = ?",
        "idempotency lookup"
    );

    unsigned long keyLength = 0;
    MYSQL_BIND parameter{};
    bindString(parameter, idempotencyKey, keyLength);

    if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
        checkStatement(statement.get(), "Binding idempotency lookup failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Idempotency lookup failed");
    }

    unsigned long long transactionId = 0;
    unsigned long long senderId = 0;
    unsigned long long receiverId = 0;
    long long amount = 0;
    char statusBuffer[16]{};
    unsigned long statusLength = 0;
    MYSQL_TIME occurredAt{};

    MYSQL_BIND results[6]{};
    bindUnsigned(results[0], transactionId);
    bindUnsigned(results[1], senderId);
    bindUnsigned(results[2], receiverId);
    bindSigned(results[3], amount);
    results[4].buffer_type = MYSQL_TYPE_STRING;
    results[4].buffer = statusBuffer;
    results[4].buffer_length = sizeof(statusBuffer);
    results[4].length = &statusLength;
    results[5].buffer_type = MYSQL_TYPE_DATETIME;
    results[5].buffer = &occurredAt;
    results[5].buffer_length = sizeof(MYSQL_TIME);

    if (mysql_stmt_bind_result(statement.get(), results) != 0 ||
        mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(statement.get(), "Reading idempotency lookup failed");
    }

    const int fetchResult = mysql_stmt_fetch(statement.get());

    if (fetchResult == MYSQL_NO_DATA) {
        return std::nullopt;
    }

    if (fetchResult != 0 || statusLength >= sizeof(statusBuffer)) {
        throw std::runtime_error("Invalid transaction record.");
    }

    Transaction transaction;
    transaction.id = static_cast<TxnId>(transactionId);
    transaction.idempotencyKey = idempotencyKey;
    transaction.senderId = static_cast<AccountId>(senderId);
    transaction.receiverId = static_cast<AccountId>(receiverId);
    transaction.amount = static_cast<Paise>(amount);
    transaction.status = statusFromString(std::string(statusBuffer, statusLength));
    transaction.timestamp = fromMysqlDateTime(occurredAt);

    return transaction;
}

PaymentStatus Database::executePayment(
    const Transaction& transaction,
    const finshield::fraud::FraudAssessment& assessment,
    const PaymentLimits& limits
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (transaction.id == 0 ||
        transaction.senderId == 0 ||
        transaction.receiverId == 0 ||
        transaction.amount <= 0) {
        throw std::invalid_argument("Invalid payment.");
    }

    if (transaction.senderId == transaction.receiverId) {
        throw std::invalid_argument("Sender and receiver accounts must be different.");
    }

    if (transaction.status != TxnStatus::Success &&
        transaction.status != TxnStatus::Pending) {
        throw std::invalid_argument("A payment must be saved as success or pending.");
    }

    runSimpleQuery(connection_, "START TRANSACTION");

    try {
        // Lock both rows in account-number order so two opposite payments
        // (A->B and B->A) cannot deadlock.
        Paise senderBalance = 0;
        Paise receiverBalance = 0;
        Paise senderLien = 0;
        bool senderFrozen = false;
        bool receiverFrozen = false;
        int lockedRows = 0;

        {
            StatementGuard statement(connection_);

            prepareStatement(
                statement.get(),
                "SELECT account_id, upi_id, full_name, balance_paise, "
                "lien_paise, frozen_at IS NOT NULL "
                "FROM accounts WHERE account_id IN (?, ?) "
                "ORDER BY account_id FOR UPDATE",
                "account lock"
            );

            unsigned long long sender = transaction.senderId;
            unsigned long long receiver = transaction.receiverId;

            MYSQL_BIND parameters[2]{};
            bindUnsigned(parameters[0], sender);
            bindUnsigned(parameters[1], receiver);

            if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
                checkStatement(statement.get(), "Binding account lock failed");
            }

            if (mysql_stmt_execute(statement.get()) != 0) {
                checkStatement(statement.get(), "Locking accounts failed");
            }

            unsigned long long accountId = 0;
            char upiBuffer[401]{};
            char nameBuffer[481]{};
            unsigned long upiLength = 0;
            unsigned long nameLength = 0;
            long long balance = 0;
            long long lien = 0;
            long long frozen = 0;
            my_bool isNull[6]{};

            MYSQL_BIND results[6]{};
            bindUnsigned(results[0], accountId);
            results[0].is_null = &isNull[0];
            results[1].buffer_type = MYSQL_TYPE_STRING;
            results[1].buffer = upiBuffer;
            results[1].buffer_length = sizeof(upiBuffer);
            results[1].length = &upiLength;
            results[1].is_null = &isNull[1];
            results[2].buffer_type = MYSQL_TYPE_STRING;
            results[2].buffer = nameBuffer;
            results[2].buffer_length = sizeof(nameBuffer);
            results[2].length = &nameLength;
            results[2].is_null = &isNull[2];
            bindSigned(results[3], balance);
            results[3].is_null = &isNull[3];
            bindSigned(results[4], lien);
            results[4].is_null = &isNull[4];
            bindSigned(results[5], frozen);
            results[5].is_null = &isNull[5];

            if (mysql_stmt_bind_result(statement.get(), results) != 0 ||
                mysql_stmt_store_result(statement.get()) != 0) {
                checkStatement(statement.get(), "Reading locked accounts failed");
            }

            while (true) {
                const int fetchResult = mysql_stmt_fetch(statement.get());

                if (fetchResult == MYSQL_NO_DATA) {
                    break;
                }

                if (fetchResult != 0) {
                    throw std::runtime_error("Failed to read a locked account.");
                }

                if (accountId == transaction.senderId) {
                    senderBalance = static_cast<Paise>(balance);
                    senderLien = static_cast<Paise>(lien);
                    senderFrozen = frozen != 0;
                }
                else if (accountId == transaction.receiverId) {
                    receiverBalance = static_cast<Paise>(balance);
                    receiverFrozen = frozen != 0;
                }

                ++lockedRows;
            }
        }

        if (lockedRows != 2) {
            throw std::invalid_argument("Payment account was not found.");
        }

        // Frozen accounts can neither send nor receive (Milestone 33).
        if (senderFrozen) {
            mysql_rollback(connection_);
            return PaymentStatus::SenderFrozen;
        }

        if (receiverFrozen) {
            mysql_rollback(connection_);
            return PaymentStatus::ReceiverFrozen;
        }

        // Funds are checked for every payment, including ones that will be
        // held: a held payment must still be payable when it is approved.
        // Money under a lien cannot be spent.
        if (senderBalance - senderLien < transaction.amount) {
            mysql_rollback(connection_);
            return PaymentStatus::InsufficientFunds;
        }

        // Sending limits. The sender row is locked above, so a second
        // payment from the same account waits here until this one commits.
        if (limits.dailyAmountLimit > 0 ||
            limits.dailyCountLimit > 0 ||
            limits.newAccountDailyLimit > 0) {

            const PaymentUsage usage = queryPaymentUsage(
                connection_,
                transaction.senderId,
                transaction.timestamp
            );

            if (limits.dailyCountLimit > 0 &&
                usage.countLast24Hours >= limits.dailyCountLimit) {
                mysql_rollback(connection_);
                return PaymentStatus::DailyCountLimitExceeded;
            }

            if (limits.newAccountDailyLimit > 0 &&
                usage.isNewAccount &&
                usage.amountLast24Hours + transaction.amount >
                    limits.newAccountDailyLimit) {
                mysql_rollback(connection_);
                return PaymentStatus::NewAccountLimitExceeded;
            }

            if (limits.dailyAmountLimit > 0 &&
                usage.amountLast24Hours + transaction.amount >
                    limits.dailyAmountLimit) {
                mysql_rollback(connection_);
                return PaymentStatus::DailyAmountLimitExceeded;
            }
        }

        if (!insertTransactionRecord(connection_, transaction, &assessment)) {
            mysql_rollback(connection_);
            return PaymentStatus::Duplicate;
        }

        if (transaction.status == TxnStatus::Success) {

            if (receiverBalance >
                std::numeric_limits<Paise>::max() - transaction.amount) {
                throw std::overflow_error("Receiver balance would overflow.");
            }

            const Paise senderAfter = senderBalance - transaction.amount;
            const Paise receiverAfter = receiverBalance + transaction.amount;

            adjustBalance(connection_, transaction.senderId, -transaction.amount);
            adjustBalance(connection_, transaction.receiverId, transaction.amount);

            // Double entry: every payment writes one debit and one credit
            // of the same amount, so the ledger always sums to the balances.
            insertLedgerEntry(
                connection_, transaction.senderId, transaction.id,
                "payment", "debit", transaction.amount, senderAfter,
                transaction.timestamp
            );

            insertLedgerEntry(
                connection_, transaction.receiverId, transaction.id,
                "payment", "credit", transaction.amount, receiverAfter,
                transaction.timestamp
            );
        }

        commitOrThrow(connection_);

        return transaction.status == TxnStatus::Success
            ? PaymentStatus::Completed
            : PaymentStatus::HeldForReview;
    }
    catch (...) {
        mysql_rollback(connection_);
        throw;
    }
}

std::vector<AccountTransaction> Database::loadAccountTransactions(
    AccountId accountId,
    std::size_t limit
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (accountId == 0 || limit == 0) {
        throw std::invalid_argument("Account ID and limit must be positive.");
    }

    StatementGuard statement(connection_);

    // UNION ALL lets each half use its own index (sender / receiver).
    prepareStatement(
        statement.get(),
        "SELECT h.transaction_id, h.outgoing, h.counterparty, h.amount_paise, "
        "       h.status, h.occurred_at, r.decision, c.status FROM ("
        " SELECT * FROM ("
        "  SELECT t.transaction_id, 1 AS outgoing, t.receiver_id AS counterparty, "
        "         t.amount_paise, t.status, t.occurred_at "
        "  FROM transactions t WHERE t.sender_id = ? "
        "  UNION ALL "
        "  SELECT t.transaction_id, 0 AS outgoing, t.sender_id AS counterparty, "
        "         t.amount_paise, t.status, t.occurred_at "
        "  FROM transactions t WHERE t.receiver_id = ? "
        " ) history "
        " ORDER BY occurred_at DESC, transaction_id DESC LIMIT ?"
        ") h "
        "LEFT JOIN payment_reviews r ON r.transaction_id = h.transaction_id "
        "LEFT JOIN fraud_complaints c ON c.transaction_id = h.transaction_id "
        "ORDER BY h.occurred_at DESC, h.transaction_id DESC",
        "account history"
    );

    unsigned long long sender = accountId;
    unsigned long long receiver = accountId;
    unsigned long long rowLimit = limit;

    MYSQL_BIND parameters[3]{};
    bindUnsigned(parameters[0], sender);
    bindUnsigned(parameters[1], receiver);
    bindUnsigned(parameters[2], rowLimit);

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding account history failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Loading account history failed");
    }

    unsigned long long transactionId = 0;
    long long outgoing = 0;
    unsigned long long counterparty = 0;
    long long amount = 0;
    char statusBuffer[16]{};
    unsigned long statusLength = 0;
    MYSQL_TIME occurredAt{};
    char decisionBuffer[16]{};
    unsigned long decisionLength = 0;
    char complaintBuffer[16]{};
    unsigned long complaintLength = 0;
    my_bool extraNull[2]{};

    MYSQL_BIND results[8]{};
    bindUnsigned(results[0], transactionId);
    bindSigned(results[1], outgoing);
    bindUnsigned(results[2], counterparty);
    bindSigned(results[3], amount);
    results[4].buffer_type = MYSQL_TYPE_STRING;
    results[4].buffer = statusBuffer;
    results[4].buffer_length = sizeof(statusBuffer);
    results[4].length = &statusLength;
    results[5].buffer_type = MYSQL_TYPE_DATETIME;
    results[5].buffer = &occurredAt;
    results[5].buffer_length = sizeof(MYSQL_TIME);
    results[6].buffer_type = MYSQL_TYPE_STRING;
    results[6].buffer = decisionBuffer;
    results[6].buffer_length = sizeof(decisionBuffer);
    results[6].length = &decisionLength;
    results[6].is_null = &extraNull[0];
    results[7].buffer_type = MYSQL_TYPE_STRING;
    results[7].buffer = complaintBuffer;
    results[7].buffer_length = sizeof(complaintBuffer);
    results[7].length = &complaintLength;
    results[7].is_null = &extraNull[1];

    if (mysql_stmt_bind_result(statement.get(), results) != 0 ||
        mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(statement.get(), "Reading account history failed");
    }

    std::vector<AccountTransaction> history;

    while (true) {
        const int fetchResult = mysql_stmt_fetch(statement.get());

        if (fetchResult == MYSQL_NO_DATA) {
            break;
        }

        if (fetchResult != 0 || statusLength >= sizeof(statusBuffer)) {
            throw std::runtime_error("Failed to read a history record.");
        }

        AccountTransaction item;
        item.transactionId = static_cast<TxnId>(transactionId);
        item.outgoing = outgoing != 0;
        item.counterpartyId = static_cast<AccountId>(counterparty);
        item.amount = static_cast<Paise>(amount);
        item.status = statusFromString(std::string(statusBuffer, statusLength));
        item.occurredAt = fromMysqlDateTime(occurredAt);

        if (!extraNull[0] && decisionLength < sizeof(decisionBuffer)) {
            item.reviewDecision = std::string(decisionBuffer, decisionLength);
        }
        if (!extraNull[1] && complaintLength < sizeof(complaintBuffer)) {
            item.complaintStatus = std::string(complaintBuffer, complaintLength);
        }

        history.push_back(std::move(item));
    }

    // Fill in counterparty names (at most `limit` small lookups).
    for (auto& item : history) {
        const auto counterpartyAccount = findAccountById(item.counterpartyId);

        if (counterpartyAccount.has_value()) {
            item.counterpartyUpiId = counterpartyAccount->upiId;
            item.counterpartyName = counterpartyAccount->fullName;
        }
    }

    return history;
}

std::vector<LedgerMismatch> Database::reconcileLedger() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "SELECT a.account_id, a.balance_paise, "
        "CAST(COALESCE(SUM(CASE WHEN l.direction = 'credit' "
        "THEN l.amount_paise ELSE -l.amount_paise END), 0) AS SIGNED) "
        "AS ledger_balance "
        "FROM accounts a "
        "LEFT JOIN ledger_entries l ON l.account_id = a.account_id "
        "GROUP BY a.account_id, a.balance_paise "
        "HAVING a.balance_paise <> ledger_balance "
        "ORDER BY a.account_id",
        "ledger reconciliation"
    );

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Reconciling ledger failed");
    }

    unsigned long long accountId = 0;
    long long balance = 0;
    long long ledgerBalance = 0;

    MYSQL_BIND results[3]{};
    bindUnsigned(results[0], accountId);
    bindSigned(results[1], balance);
    bindSigned(results[2], ledgerBalance);

    if (mysql_stmt_bind_result(statement.get(), results) != 0 ||
        mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(statement.get(), "Reading reconciliation failed");
    }

    std::vector<LedgerMismatch> mismatches;

    while (true) {
        const int fetchResult = mysql_stmt_fetch(statement.get());

        if (fetchResult == MYSQL_NO_DATA) {
            break;
        }

        if (fetchResult != 0) {
            throw std::runtime_error("Failed to read a reconciliation row.");
        }

        mismatches.push_back({
            static_cast<AccountId>(accountId),
            static_cast<Paise>(balance),
            static_cast<Paise>(ledgerBalance)
        });
    }

    return mismatches;
}


// =====================================================
// 17. UPI PIN and Usage (Milestone 31, part 2)
// =====================================================

PaymentUsage Database::loadPaymentUsage(AccountId accountId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    return queryPaymentUsage(
        connection_,
        accountId,
        std::chrono::time_point_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now()
        )
    );
}

PinState Database::loadPinState(AccountId accountId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    StatementGuard statement(connection_);

    // Only report a lock that is still in force.
    prepareStatement(
        statement.get(),
        "SELECT upi_pin_hash, pin_failed_attempts, "
        "IF(pin_locked_until > UTC_TIMESTAMP(3), pin_locked_until, NULL) "
        "FROM accounts WHERE account_id = ?",
        "PIN state"
    );

    unsigned long long account = accountId;
    MYSQL_BIND parameter{};
    bindUnsigned(parameter, account);

    if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
        checkStatement(statement.get(), "Binding PIN state failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Loading PIN state failed");
    }

    char hashBuffer[256]{};
    unsigned long hashLength = 0;
    long long attempts = 0;
    MYSQL_TIME lockedUntil{};
    my_bool isNull[3]{};

    MYSQL_BIND results[3]{};
    results[0].buffer_type = MYSQL_TYPE_STRING;
    results[0].buffer = hashBuffer;
    results[0].buffer_length = sizeof(hashBuffer);
    results[0].length = &hashLength;
    results[0].is_null = &isNull[0];
    bindSigned(results[1], attempts);
    results[1].is_null = &isNull[1];
    results[2].buffer_type = MYSQL_TYPE_DATETIME;
    results[2].buffer = &lockedUntil;
    results[2].buffer_length = sizeof(MYSQL_TIME);
    results[2].is_null = &isNull[2];

    if (mysql_stmt_bind_result(statement.get(), results) != 0 ||
        mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(statement.get(), "Reading PIN state failed");
    }

    const int fetchResult = mysql_stmt_fetch(statement.get());

    if (fetchResult == MYSQL_NO_DATA) {
        throw std::invalid_argument("Payment account was not found.");
    }

    if (fetchResult != 0 || hashLength > sizeof(hashBuffer)) {
        throw std::runtime_error("Invalid PIN state record.");
    }

    PinState state;

    if (!isNull[0] && hashLength > 0) {
        state.pinHash = std::string(hashBuffer, hashLength);
    }

    state.failedAttempts =
        isNull[1] ? 0U : static_cast<unsigned int>(attempts);

    if (!isNull[2]) {
        state.lockedUntil = fromMysqlDateTime(lockedUntil);
    }

    return state;
}

void Database::setPinHash(AccountId accountId, const std::string& pinHash) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (pinHash.empty() || pinHash.size() > 255) {
        throw std::invalid_argument("Invalid PIN hash.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "UPDATE accounts SET upi_pin_hash = ?, pin_failed_attempts = 0, "
        "pin_locked_until = NULL WHERE account_id = ?",
        "PIN update"
    );

    unsigned long hashLength = 0;
    unsigned long long account = accountId;

    MYSQL_BIND parameters[2]{};
    bindString(parameters[0], pinHash, hashLength);
    bindUnsigned(parameters[1], account);

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding PIN update failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Saving PIN failed");
    }

    if (mysql_stmt_affected_rows(statement.get()) == 0) {
        throw std::invalid_argument("Payment account was not found.");
    }
}

PinState Database::recordPinFailure(
    AccountId accountId,
    unsigned int maxAttempts,
    unsigned int lockHours
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (maxAttempts == 0 || lockHours == 0) {
        throw std::invalid_argument("PIN lock settings must be positive.");
    }

    StatementGuard statement(connection_);

    // pin_locked_until is assigned first, while pin_failed_attempts still
    // holds its old value, so this reads the same on MySQL and MariaDB.
    prepareStatement(
        statement.get(),
        "UPDATE accounts SET "
        "pin_locked_until = IF(pin_failed_attempts + 1 >= ?, "
        "  UTC_TIMESTAMP(3) + INTERVAL ? HOUR, pin_locked_until), "
        "pin_failed_attempts = IF(pin_failed_attempts + 1 >= ?, 0, "
        "  pin_failed_attempts + 1) "
        "WHERE account_id = ?",
        "PIN failure"
    );

    unsigned long long attemptsLimit = maxAttempts;
    unsigned long long hours = lockHours;
    unsigned long long attemptsLimitAgain = maxAttempts;
    unsigned long long account = accountId;

    MYSQL_BIND parameters[4]{};
    bindUnsigned(parameters[0], attemptsLimit);
    bindUnsigned(parameters[1], hours);
    bindUnsigned(parameters[2], attemptsLimitAgain);
    bindUnsigned(parameters[3], account);

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding PIN failure failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Recording PIN failure failed");
    }

    return loadPinState(accountId);
}

void Database::clearPinFailures(AccountId accountId) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "UPDATE accounts SET pin_failed_attempts = 0 "
        "WHERE account_id = ? AND pin_failed_attempts <> 0",
        "PIN reset"
    );

    unsigned long long account = accountId;
    MYSQL_BIND parameter{};
    bindUnsigned(parameter, account);

    if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
        checkStatement(statement.get(), "Binding PIN reset failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Clearing PIN failures failed");
    }
}

// =====================================================
// Fraud network (Milestone 32)
// =====================================================

PersistResult Database::recordAccountDevice(
    AccountId accountId,
    const std::string& deviceId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (accountId == 0 || deviceId.empty() || deviceId.size() > 64) {
        throw std::invalid_argument("Account ID and a 1-64 character device ID are required.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "INSERT INTO account_devices "
        "(account_id, device_id, first_seen, last_seen) "
        "VALUES (?, ?, UTC_TIMESTAMP(3), UTC_TIMESTAMP(3)) "
        "ON DUPLICATE KEY UPDATE last_seen = UTC_TIMESTAMP(3)",
        "device insert"
    );

    unsigned long long account = accountId;
    unsigned long deviceLength = 0;

    MYSQL_BIND parameters[2]{};
    bindUnsigned(parameters[0], account);
    bindString(parameters[1], deviceId, deviceLength);

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding device insert failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Saving account device failed");
    }

    // 1 = new row, 2 = existing row updated, 0 = existing row unchanged.
    return mysql_stmt_affected_rows(statement.get()) == 1
        ? PersistResult::Inserted
        : PersistResult::Duplicate;
}

std::vector<AccountDevice> Database::loadAccountDevices() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "SELECT account_id, device_id FROM account_devices "
        "ORDER BY first_seen ASC, account_id ASC",
        "device recovery"
    );

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Loading account devices failed");
    }

    unsigned long long account = 0;
    char deviceBuffer[65]{};
    unsigned long deviceLength = 0;

    MYSQL_BIND results[2]{};
    bindUnsigned(results[0], account);
    results[1].buffer_type = MYSQL_TYPE_STRING;
    results[1].buffer = deviceBuffer;
    results[1].buffer_length = sizeof(deviceBuffer);
    results[1].length = &deviceLength;

    if (mysql_stmt_bind_result(statement.get(), results) != 0 ||
        mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(statement.get(), "Reading account devices failed");
    }

    std::vector<AccountDevice> devices;

    while (true) {
        const int fetchResult = mysql_stmt_fetch(statement.get());

        if (fetchResult == MYSQL_NO_DATA) {
            break;
        }

        if (fetchResult != 0 || account == 0 ||
            deviceLength == 0 || deviceLength > 64) {
            throw std::runtime_error("Invalid account device record.");
        }

        AccountDevice device;
        device.accountId = static_cast<AccountId>(account);
        device.deviceId = std::string(deviceBuffer, deviceLength);
        devices.push_back(std::move(device));
    }

    return devices;
}

bool Database::setVerifiedMerchant(AccountId accountId, bool verified) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (accountId == 0) {
        throw std::invalid_argument("Account ID must be positive.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "UPDATE accounts SET is_verified_merchant = ? WHERE account_id = ?",
        "merchant update"
    );

    long long flag = verified ? 1 : 0;
    unsigned long long account = accountId;

    MYSQL_BIND parameters[2]{};
    bindSigned(parameters[0], flag);
    bindUnsigned(parameters[1], account);

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding merchant update failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Saving merchant flag failed");
    }

    // 0 rows changed also happens when the flag already had this value.
    if (mysql_stmt_affected_rows(statement.get()) == 0) {
        return findAccountById(accountId).has_value();
    }

    return true;
}

std::vector<std::string> Database::loadVerifiedMerchantUpiIds() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    StatementGuard statement(connection_);

    prepareStatement(
        statement.get(),
        "SELECT upi_id FROM accounts "
        "WHERE is_verified_merchant = 1 AND upi_id IS NOT NULL "
        "ORDER BY account_id ASC",
        "merchant recovery"
    );

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Loading verified merchants failed");
    }

    char upiBuffer[101]{};
    unsigned long upiLength = 0;

    MYSQL_BIND result{};
    result.buffer_type = MYSQL_TYPE_STRING;
    result.buffer = upiBuffer;
    result.buffer_length = sizeof(upiBuffer);
    result.length = &upiLength;

    if (mysql_stmt_bind_result(statement.get(), &result) != 0 ||
        mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(statement.get(), "Reading verified merchants failed");
    }

    std::vector<std::string> merchants;

    while (true) {
        const int fetchResult = mysql_stmt_fetch(statement.get());

        if (fetchResult == MYSQL_NO_DATA) {
            break;
        }

        if (fetchResult != 0 || upiLength == 0 || upiLength > 100) {
            throw std::runtime_error("Invalid verified merchant record.");
        }

        merchants.emplace_back(upiBuffer, upiLength);
    }

    return merchants;
}

// =====================================================
// Fraud operations (Milestone 33)
// =====================================================

namespace {

// Text-protocol helpers. SQL passed to queryRows contains only numbers the
// code formats itself (IDs, limits, hours) and fixed enum words, never
// user text; user text always goes through executeWrite's prepared
// statements.

using Row = std::vector<std::optional<std::string>>;

std::vector<Row> queryRows(MYSQL* connection, const std::string& sql) {
    if (mysql_real_query(connection, sql.data(),
            static_cast<unsigned long>(sql.size())) != 0) {
        throw std::runtime_error(
            std::string("Query failed: ") + mysql_error(connection)
        );
    }

    MYSQL_RES* result = mysql_store_result(connection);
    if (result == nullptr) {
        if (mysql_field_count(connection) == 0) {
            return {};
        }
        throw std::runtime_error(
            std::string("Reading query result failed: ") + mysql_error(connection)
        );
    }

    const unsigned int columns = mysql_num_fields(result);
    std::vector<Row> rows;

    while (MYSQL_ROW values = mysql_fetch_row(result)) {
        const unsigned long* lengths = mysql_fetch_lengths(result);
        Row row;
        row.reserve(columns);
        for (unsigned int column = 0; column < columns; ++column) {
            if (values[column] == nullptr) {
                row.emplace_back(std::nullopt);
            }
            else {
                row.emplace_back(std::string(values[column], lengths[column]));
            }
        }
        rows.push_back(std::move(row));
    }

    mysql_free_result(result);
    return rows;
}

std::uint64_t asUnsigned(const std::optional<std::string>& value) {
    if (!value.has_value() || value->empty()) {
        return 0;
    }
    return std::stoull(*value);
}

long long asSigned(const std::optional<std::string>& value) {
    if (!value.has_value() || value->empty()) {
        return 0;
    }
    return std::stoll(*value);
}

std::string asText(const std::optional<std::string>& value) {
    return value.value_or("");
}

// "YYYY-MM-DD HH:MM:SS[.fff]" (UTC) to a Timestamp.
Timestamp asTime(const std::optional<std::string>& value) {
    if (!value.has_value()) {
        throw std::runtime_error("Unexpected NULL time.");
    }

    MYSQL_TIME parsed{};
    unsigned int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    unsigned long fraction = 0;
    char fractionText[8]{};

    const int fields = std::sscanf(
        value->c_str(), "%u-%u-%u %u:%u:%u.%6[0-9]",
        &year, &month, &day, &hour, &minute, &second, fractionText
    );

    if (fields < 6) {
        throw std::runtime_error("Invalid time value: " + *value);
    }

    if (fields == 7) {
        std::string digits(fractionText);
        digits.resize(6, '0');
        fraction = std::stoul(digits);
    }

    parsed.year = year;
    parsed.month = month;
    parsed.day = day;
    parsed.hour = hour;
    parsed.minute = minute;
    parsed.second = second;
    parsed.second_part = fraction;
    parsed.time_type = MYSQL_TIMESTAMP_DATETIME;

    return fromMysqlDateTime(parsed);
}

std::optional<Timestamp> asOptionalTime(const std::optional<std::string>& value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return asTime(value);
}

struct Param {
    enum class Kind { Unsigned, Signed, Text, Null };

    Kind kind = Kind::Null;
    unsigned long long unsignedValue = 0;
    long long signedValue = 0;
    std::string text;

    static Param of(unsigned long long value) {
        Param param;
        param.kind = Kind::Unsigned;
        param.unsignedValue = value;
        return param;
    }

    static Param ofSigned(long long value) {
        Param param;
        param.kind = Kind::Signed;
        param.signedValue = value;
        return param;
    }

    static Param of(const std::string& value) {
        Param param;
        param.kind = Kind::Text;
        param.text = value;
        return param;
    }

    // Empty text and missing IDs become SQL NULL.
    static Param textOrNull(const std::string& value) {
        return value.empty() ? Param{} : of(value);
    }

    static Param of(std::optional<std::uint64_t> value) {
        return value.has_value() ? of(static_cast<unsigned long long>(*value)) : Param{};
    }
};

struct WriteResult {
    unsigned long long affectedRows = 0;
    unsigned long long insertId = 0;
};

WriteResult executeWrite(
    MYSQL* connection,
    const char* sql,
    std::vector<Param> params,
    const char* what
) {
    StatementGuard statement(connection);
    prepareStatement(statement.get(), sql, what);

    std::vector<MYSQL_BIND> binds(params.size());
    std::vector<unsigned long> lengths(params.size());

    for (std::size_t index = 0; index < params.size(); ++index) {
        Param& param = params[index];
        switch (param.kind) {
            case Param::Kind::Unsigned:
                bindUnsigned(binds[index], param.unsignedValue);
                break;
            case Param::Kind::Signed:
                bindSigned(binds[index], param.signedValue);
                break;
            case Param::Kind::Text:
                bindString(binds[index], param.text, lengths[index]);
                break;
            case Param::Kind::Null:
                binds[index].buffer_type = MYSQL_TYPE_NULL;
                break;
        }
    }

    if (!binds.empty() &&
        mysql_stmt_bind_param(statement.get(), binds.data()) != 0) {
        checkStatement(statement.get(), std::string("Binding ") + what + " failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), std::string("Executing ") + what + " failed");
    }

    WriteResult result;
    result.affectedRows = mysql_stmt_affected_rows(statement.get());
    result.insertId = mysql_stmt_insert_id(statement.get());
    return result;
}

void insertAudit(
    MYSQL* connection,
    std::optional<std::uint64_t> actorUserId,
    const std::string& action,
    const std::string& targetType,
    const std::string& targetId,
    const std::string& details
) {
    executeWrite(
        connection,
        "INSERT INTO admin_audit_log "
        "(actor_user_id, action, target_type, target_id, details, created_at) "
        "VALUES (?, ?, ?, ?, ?, UTC_TIMESTAMP(3))",
        {
            Param::of(actorUserId),
            Param::of(action),
            Param::of(targetType),
            Param::of(targetId),
            Param::textOrNull(details.substr(0, 500))
        },
        "audit entry"
    );
}

Timestamp nowMilliseconds() {
    return std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now()
    );
}

// Lock two accounts in account-number order (same order as payments, so
// they cannot deadlock). Returns balance, lien and frozen per account.
struct LockedAccount {
    Paise balance = 0;
    Paise lien = 0;
    bool frozen = false;
};

std::pair<LockedAccount, LockedAccount> lockAccountPair(
    MYSQL* connection,
    AccountId first,
    AccountId second
) {
    const auto rows = queryRows(
        connection,
        "SELECT account_id, balance_paise, lien_paise, frozen_at IS NOT NULL "
        "FROM accounts WHERE account_id IN (" + std::to_string(first) + ", " +
        std::to_string(second) + ") ORDER BY account_id FOR UPDATE"
    );

    std::optional<LockedAccount> firstAccount;
    std::optional<LockedAccount> secondAccount;

    for (const auto& row : rows) {
        LockedAccount account;
        account.balance = static_cast<Paise>(asSigned(row[1]));
        account.lien = static_cast<Paise>(asSigned(row[2]));
        account.frozen = asSigned(row[3]) != 0;

        const auto id = static_cast<AccountId>(asUnsigned(row[0]));
        if (id == first) {
            firstAccount = account;
        }
        if (id == second) {
            secondAccount = account;
        }
    }

    if (!firstAccount || !secondAccount) {
        throw std::runtime_error("Payment account was not found.");
    }

    return {*firstAccount, *secondAccount};
}

const char* decisionCode(ReviewDecision decision) {
    switch (decision) {
        case ReviewDecision::Approved:  return "approved";
        case ReviewDecision::Rejected:  return "rejected";
        case ReviewDecision::Expired:   return "expired";
        case ReviewDecision::Cancelled: return "cancelled";
    }
    return "rejected";
}

// Rolls back unless commit() was called.
class TransactionScope {
public:
    explicit TransactionScope(MYSQL* connection) : connection_(connection) {
        runSimpleQuery(connection_, "START TRANSACTION");
    }

    ~TransactionScope() {
        if (!committed_) {
            mysql_rollback(connection_);
        }
    }

    TransactionScope(const TransactionScope&) = delete;
    TransactionScope& operator=(const TransactionScope&) = delete;

    void commit() {
        commitOrThrow(connection_);
        committed_ = true;
    }

private:
    MYSQL* connection_;
    bool committed_ = false;
};

const char* complaintColumns =
    "SELECT c.complaint_id, c.transaction_id, t.sender_id, t.receiver_id, "
    "s.upi_id, r.upi_id, r.full_name, t.amount_paise, c.description, c.status, "
    "c.lien_paise, c.refunded_paise, c.created_at, c.resolved_at, c.resolution_note "
    "FROM fraud_complaints c "
    "JOIN transactions t ON t.transaction_id = c.transaction_id "
    "JOIN accounts s ON s.account_id = t.sender_id "
    "JOIN accounts r ON r.account_id = t.receiver_id ";

FraudComplaint complaintFromRow(const Row& row) {
    FraudComplaint complaint;
    complaint.complaintId = asUnsigned(row[0]);
    complaint.transactionId = static_cast<TxnId>(asUnsigned(row[1]));
    complaint.senderAccountId = static_cast<AccountId>(asUnsigned(row[2]));
    complaint.receiverAccountId = static_cast<AccountId>(asUnsigned(row[3]));
    complaint.senderUpiId = asText(row[4]);
    complaint.receiverUpiId = asText(row[5]);
    complaint.receiverName = asText(row[6]);
    complaint.amount = static_cast<Paise>(asSigned(row[7]));
    complaint.description = asText(row[8]);
    complaint.status = asText(row[9]);
    complaint.lien = static_cast<Paise>(asSigned(row[10]));
    complaint.refunded = static_cast<Paise>(asSigned(row[11]));
    complaint.createdAt = asTime(row[12]);
    complaint.resolvedAt = asOptionalTime(row[13]);
    complaint.resolutionNote = asText(row[14]);
    return complaint;
}

std::optional<FraudComplaint> loadComplaintById(MYSQL* connection, std::uint64_t id) {
    const auto rows = queryRows(
        connection,
        std::string(complaintColumns) + "WHERE c.complaint_id = " + std::to_string(id)
    );
    if (rows.empty()) {
        return std::nullopt;
    }
    return complaintFromRow(rows.front());
}

} // namespace

std::optional<Transaction> Database::findTransactionById(TxnId transactionId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(
        connection_,
        "SELECT transaction_id, sender_id, receiver_id, amount_paise, status, "
        "occurred_at, idempotency_key FROM transactions WHERE transaction_id = " +
        std::to_string(transactionId)
    );

    if (rows.empty()) {
        return std::nullopt;
    }

    const Row& row = rows.front();
    Transaction transaction;
    transaction.id = static_cast<TxnId>(asUnsigned(row[0]));
    transaction.senderId = static_cast<AccountId>(asUnsigned(row[1]));
    transaction.receiverId = static_cast<AccountId>(asUnsigned(row[2]));
    transaction.amount = static_cast<Paise>(asSigned(row[3]));
    transaction.status = statusFromString(asText(row[4]));
    transaction.timestamp = asTime(row[5]);
    transaction.idempotencyKey = asText(row[6]);
    return transaction;
}

std::vector<HeldPayment> Database::loadHeldPayments(std::size_t limit) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }

    // Highest risk first, then oldest first: the order an analyst works in.
    const auto rows = queryRows(
        connection_,
        "SELECT t.transaction_id, t.sender_id, t.receiver_id, t.amount_paise, "
        "t.occurred_at, s.upi_id, s.full_name, r.upi_id, r.full_name, "
        "COALESCE(a.risk_score, 0), COALESCE(a.risk_level, 'low') "
        "FROM transactions t "
        "JOIN accounts s ON s.account_id = t.sender_id "
        "JOIN accounts r ON r.account_id = t.receiver_id "
        "LEFT JOIN fraud_assessments a ON a.transaction_id = t.transaction_id "
        "WHERE t.status = 'pending' "
        "ORDER BY COALESCE(a.risk_score, 0) DESC, t.occurred_at ASC, t.transaction_id ASC "
        "LIMIT " + std::to_string(limit)
    );

    std::vector<HeldPayment> held;
    std::string ids;

    for (const auto& row : rows) {
        HeldPayment payment;
        payment.transaction.id = static_cast<TxnId>(asUnsigned(row[0]));
        payment.transaction.senderId = static_cast<AccountId>(asUnsigned(row[1]));
        payment.transaction.receiverId = static_cast<AccountId>(asUnsigned(row[2]));
        payment.transaction.amount = static_cast<Paise>(asSigned(row[3]));
        payment.transaction.timestamp = asTime(row[4]);
        payment.transaction.status = TxnStatus::Pending;
        payment.senderUpiId = asText(row[5]);
        payment.senderName = asText(row[6]);
        payment.receiverUpiId = asText(row[7]);
        payment.receiverName = asText(row[8]);
        payment.riskScore = static_cast<int>(asSigned(row[9]));
        payment.riskLevel = asText(row[10]);

        ids += (ids.empty() ? "" : ", ") + std::to_string(payment.transaction.id);
        held.push_back(std::move(payment));
    }

    if (ids.empty()) {
        return held;
    }

    const auto hits = queryRows(
        connection_,
        "SELECT transaction_id, rule_code, risk_points, description "
        "FROM fraud_rule_hits WHERE transaction_id IN (" + ids + ") "
        "ORDER BY risk_points DESC, rule_code ASC"
    );

    for (const auto& hit : hits) {
        const auto id = static_cast<TxnId>(asUnsigned(hit[0]));
        for (auto& payment : held) {
            if (payment.transaction.id == id) {
                payment.rules.push_back({
                    asText(hit[1]),
                    static_cast<int>(asSigned(hit[2])),
                    asText(hit[3])
                });
                break;
            }
        }
    }

    return held;
}

ReviewResult Database::decideHeldPayment(
    TxnId transactionId,
    ReviewDecision decision,
    std::optional<std::uint64_t> actorUserId,
    const std::string& note,
    std::optional<AccountId> requiredSender,
    Transaction& decided
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (transactionId == 0 || note.size() > 500) {
        throw std::invalid_argument("Invalid transaction ID or note (at most 500 bytes).");
    }

    TransactionScope scope(connection_);

    const auto rows = queryRows(
        connection_,
        "SELECT sender_id, receiver_id, amount_paise, status, occurred_at, "
        "idempotency_key FROM transactions WHERE transaction_id = " +
        std::to_string(transactionId) + " FOR UPDATE"
    );

    if (rows.empty()) {
        return ReviewResult::NotFound;
    }

    Transaction transaction;
    transaction.id = transactionId;
    transaction.senderId = static_cast<AccountId>(asUnsigned(rows[0][0]));
    transaction.receiverId = static_cast<AccountId>(asUnsigned(rows[0][1]));
    transaction.amount = static_cast<Paise>(asSigned(rows[0][2]));
    transaction.status = statusFromString(asText(rows[0][3]));
    transaction.timestamp = asTime(rows[0][4]);
    transaction.idempotencyKey = asText(rows[0][5]);

    if (requiredSender.has_value() && transaction.senderId != *requiredSender) {
        return ReviewResult::NotOwner;
    }

    if (transaction.status != TxnStatus::Pending) {
        return ReviewResult::NotPending;
    }

    if (decision == ReviewDecision::Approved) {
        const auto locked =
            lockAccountPair(connection_, transaction.senderId, transaction.receiverId);
        const LockedAccount& sender = locked.first;
        const LockedAccount& receiver = locked.second;

        if (sender.frozen) {
            return ReviewResult::SenderFrozen;
        }
        if (receiver.frozen) {
            return ReviewResult::ReceiverFrozen;
        }
        if (sender.balance - sender.lien < transaction.amount) {
            return ReviewResult::InsufficientFunds;
        }
        if (receiver.balance > std::numeric_limits<Paise>::max() - transaction.amount) {
            throw std::overflow_error("Receiver balance would overflow.");
        }

        const Timestamp now = nowMilliseconds();

        adjustBalance(connection_, transaction.senderId, -transaction.amount);
        adjustBalance(connection_, transaction.receiverId, transaction.amount);

        insertLedgerEntry(
            connection_, transaction.senderId, transaction.id, "payment", "debit",
            transaction.amount, sender.balance - transaction.amount, now
        );
        insertLedgerEntry(
            connection_, transaction.receiverId, transaction.id, "payment", "credit",
            transaction.amount, receiver.balance + transaction.amount, now
        );

        transaction.status = TxnStatus::Success;
    }
    else {
        transaction.status = TxnStatus::Failed;
    }

    executeWrite(
        connection_,
        "UPDATE transactions SET status = ? WHERE transaction_id = ?",
        {Param::of(statusToString(transaction.status)), Param::of(static_cast<unsigned long long>(transactionId))},
        "transaction status"
    );

    executeWrite(
        connection_,
        "INSERT INTO payment_reviews "
        "(transaction_id, decision, decided_by_user_id, note, decided_at) "
        "VALUES (?, ?, ?, ?, UTC_TIMESTAMP(3))",
        {
            Param::of(static_cast<unsigned long long>(transactionId)),
            Param::of(std::string(decisionCode(decision))),
            Param::of(actorUserId),
            Param::textOrNull(note)
        },
        "payment review"
    );

    insertAudit(
        connection_, actorUserId,
        std::string("payment.") + decisionCode(decision),
        "transaction", std::to_string(transactionId), note
    );

    scope.commit();
    decided = transaction;
    return ReviewResult::Done;
}

std::vector<Transaction> Database::expireHeldPayments(unsigned int maxAgeHours) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (maxAgeHours == 0) {
        throw std::invalid_argument("Expiry age must be positive.");
    }

    const auto rows = queryRows(
        connection_,
        "SELECT transaction_id FROM transactions WHERE status = 'pending' "
        "AND occurred_at < UTC_TIMESTAMP(3) - INTERVAL " + std::to_string(maxAgeHours) +
        " HOUR ORDER BY occurred_at LIMIT 500"
    );

    const std::string note =
        "Not reviewed within " + std::to_string(maxAgeHours) + " hours.";

    std::vector<Transaction> expired;

    for (const auto& row : rows) {
        Transaction decided;
        if (decideHeldPayment(
                static_cast<TxnId>(asUnsigned(row[0])), ReviewDecision::Expired,
                std::nullopt, note, std::nullopt, decided) == ReviewResult::Done) {
            expired.push_back(decided);
        }
    }

    return expired;
}

AccountControls Database::loadAccountControls(AccountId accountId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(
        connection_,
        "SELECT frozen_at, freeze_reason, lien_paise FROM accounts WHERE account_id = " +
        std::to_string(accountId)
    );

    if (rows.empty()) {
        throw std::invalid_argument("Payment account was not found.");
    }

    AccountControls controls;
    controls.frozenAt = asOptionalTime(rows[0][0]);
    controls.frozen = controls.frozenAt.has_value();
    controls.freezeReason = asText(rows[0][1]);
    controls.lien = static_cast<Paise>(asSigned(rows[0][2]));
    return controls;
}

FreezeResult Database::freezeAccount(
    AccountId accountId,
    const std::string& reason,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (accountId == 0 || reason.empty() || reason.size() > 255) {
        throw std::invalid_argument("A reason of 1-255 bytes is required.");
    }

    TransactionScope scope(connection_);

    const auto rows = queryRows(
        connection_,
        "SELECT frozen_at IS NOT NULL FROM accounts WHERE account_id = " +
        std::to_string(accountId) + " FOR UPDATE"
    );

    if (rows.empty()) {
        return FreezeResult::NotFound;
    }
    if (asSigned(rows[0][0]) != 0) {
        return FreezeResult::NoChange;
    }

    executeWrite(
        connection_,
        "UPDATE accounts SET frozen_at = UTC_TIMESTAMP(3), freeze_reason = ? "
        "WHERE account_id = ?",
        {Param::of(reason), Param::of(static_cast<unsigned long long>(accountId))},
        "account freeze"
    );

    insertAudit(connection_, actorUserId, "account.frozen", "account",
                std::to_string(accountId), reason);

    scope.commit();
    return FreezeResult::Done;
}

FreezeResult Database::unfreezeAccount(
    AccountId accountId,
    const std::string& note,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (accountId == 0 || note.size() > 500) {
        throw std::invalid_argument("Invalid account ID or note.");
    }

    TransactionScope scope(connection_);

    const auto rows = queryRows(
        connection_,
        "SELECT frozen_at IS NOT NULL FROM accounts WHERE account_id = " +
        std::to_string(accountId) + " FOR UPDATE"
    );

    if (rows.empty()) {
        return FreezeResult::NotFound;
    }
    if (asSigned(rows[0][0]) == 0) {
        return FreezeResult::NoChange;
    }

    executeWrite(
        connection_,
        "UPDATE accounts SET frozen_at = NULL, freeze_reason = NULL WHERE account_id = ?",
        {Param::of(static_cast<unsigned long long>(accountId))},
        "account unfreeze"
    );

    insertAudit(connection_, actorUserId, "account.unfrozen", "account",
                std::to_string(accountId), note);

    scope.commit();
    return FreezeResult::Done;
}

ComplaintResult Database::fileComplaint(
    TxnId transactionId,
    std::optional<std::uint64_t> reporterUserId,
    AccountId reporterAccountId,
    const std::string& description,
    unsigned int maxAgeDays,
    FraudComplaint& filed
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (transactionId == 0 || reporterAccountId == 0 ||
        description.empty() || description.size() > 1000 || maxAgeDays == 0) {
        throw std::invalid_argument("A description of 1-1000 bytes is required.");
    }

    TransactionScope scope(connection_);

    const auto rows = queryRows(
        connection_,
        "SELECT sender_id, receiver_id, amount_paise, status, "
        "occurred_at < UTC_TIMESTAMP(3) - INTERVAL " + std::to_string(maxAgeDays) +
        " DAY FROM transactions WHERE transaction_id = " +
        std::to_string(transactionId) + " FOR UPDATE"
    );

    if (rows.empty()) {
        return ComplaintResult::NotFound;
    }

    const auto senderId = static_cast<AccountId>(asUnsigned(rows[0][0]));
    const auto receiverId = static_cast<AccountId>(asUnsigned(rows[0][1]));
    const auto amount = static_cast<Paise>(asSigned(rows[0][2]));

    if (senderId != reporterAccountId) {
        return ComplaintResult::NotOwner;
    }
    if (asText(rows[0][3]) != "success") {
        return ComplaintResult::NotCompleted;
    }
    if (asSigned(rows[0][4]) != 0) {
        return ComplaintResult::TooOld;
    }

    if (!queryRows(connection_,
            "SELECT complaint_id FROM fraud_complaints WHERE transaction_id = " +
            std::to_string(transactionId)).empty()) {
        return ComplaintResult::AlreadyReported;
    }

    // Put a lien on the receiver's money straight away, before it can be
    // moved on: up to the payment amount, out of what is still available.
    const auto receiverRows = queryRows(
        connection_,
        "SELECT balance_paise, lien_paise FROM accounts WHERE account_id = " +
        std::to_string(receiverId) + " FOR UPDATE"
    );

    if (receiverRows.empty()) {
        throw std::runtime_error("Receiver account was not found.");
    }

    const Paise available =
        static_cast<Paise>(asSigned(receiverRows[0][0])) -
        static_cast<Paise>(asSigned(receiverRows[0][1]));
    const Paise lien = std::max<Paise>(0, std::min(amount, available));

    if (lien > 0) {
        executeWrite(
            connection_,
            "UPDATE accounts SET lien_paise = lien_paise + ? WHERE account_id = ?",
            {Param::ofSigned(lien), Param::of(static_cast<unsigned long long>(receiverId))},
            "lien"
        );
    }

    const auto inserted = executeWrite(
        connection_,
        "INSERT INTO fraud_complaints "
        "(transaction_id, reporter_user_id, description, status, lien_paise, created_at) "
        "VALUES (?, ?, ?, 'open', ?, UTC_TIMESTAMP(3))",
        {
            Param::of(static_cast<unsigned long long>(transactionId)),
            Param::of(reporterUserId),
            Param::of(description),
            Param::ofSigned(lien)
        },
        "fraud complaint"
    );

    insertAudit(
        connection_, reporterUserId, "complaint.filed", "complaint",
        std::to_string(inserted.insertId),
        "Transaction " + std::to_string(transactionId) + "; lien " +
            std::to_string(lien) + " paise on account " + std::to_string(receiverId)
    );

    const auto complaint = loadComplaintById(connection_, inserted.insertId);
    scope.commit();

    if (!complaint.has_value()) {
        throw std::runtime_error("Saved complaint could not be read back.");
    }

    filed = *complaint;
    return ComplaintResult::Filed;
}

ComplaintDecisionResult Database::resolveComplaint(
    std::uint64_t complaintId,
    bool refund,
    std::optional<std::uint64_t> actorUserId,
    const std::string& note,
    FraudComplaint& resolved
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (complaintId == 0 || note.size() > 500) {
        throw std::invalid_argument("Invalid complaint ID or note (at most 500 bytes).");
    }

    TransactionScope scope(connection_);

    const auto rows = queryRows(
        connection_,
        "SELECT c.transaction_id, c.status, c.lien_paise, t.sender_id, "
        "t.receiver_id, t.amount_paise FROM fraud_complaints c "
        "JOIN transactions t ON t.transaction_id = c.transaction_id "
        "WHERE c.complaint_id = " + std::to_string(complaintId) + " FOR UPDATE"
    );

    if (rows.empty()) {
        return ComplaintDecisionResult::NotFound;
    }
    if (asText(rows[0][1]) != "open") {
        return ComplaintDecisionResult::NotOpen;
    }

    const auto transactionId = static_cast<TxnId>(asUnsigned(rows[0][0]));
    const auto lien = static_cast<Paise>(asSigned(rows[0][2]));
    const auto senderId = static_cast<AccountId>(asUnsigned(rows[0][3]));
    const auto receiverId = static_cast<AccountId>(asUnsigned(rows[0][4]));
    const auto amount = static_cast<Paise>(asSigned(rows[0][5]));

    const auto locked = lockAccountPair(connection_, senderId, receiverId);
    const LockedAccount& sender = locked.first;
    const LockedAccount& receiver = locked.second;

    if (refund && lien > 0) {
        // One statement changes both balance and lien, so the
        // lien <= balance check holds at every step.
        executeWrite(
            connection_,
            "UPDATE accounts SET balance_paise = balance_paise - ?, "
            "lien_paise = lien_paise - ? WHERE account_id = ?",
            {Param::ofSigned(lien), Param::ofSigned(lien),
             Param::of(static_cast<unsigned long long>(receiverId))},
            "refund debit"
        );
        adjustBalance(connection_, senderId, lien);

        const char* ledgerSql =
            "INSERT INTO ledger_entries "
            "(account_id, transaction_id, entry_type, direction, amount_paise, "
            "balance_after_paise, created_at, complaint_id) "
            "VALUES (?, NULL, 'refund', ?, ?, ?, UTC_TIMESTAMP(3), ?)";

        executeWrite(connection_, ledgerSql, {
            Param::of(static_cast<unsigned long long>(receiverId)),
            Param::of(std::string("debit")),
            Param::ofSigned(lien),
            Param::ofSigned(receiver.balance - lien),
            Param::of(static_cast<unsigned long long>(complaintId))
        }, "refund ledger debit");

        executeWrite(connection_, ledgerSql, {
            Param::of(static_cast<unsigned long long>(senderId)),
            Param::of(std::string("credit")),
            Param::ofSigned(lien),
            Param::ofSigned(sender.balance + lien),
            Param::of(static_cast<unsigned long long>(complaintId))
        }, "refund ledger credit");

        // A full refund reverses the original payment.
        if (lien == amount) {
            executeWrite(
                connection_,
                "UPDATE transactions SET status = 'reversed' WHERE transaction_id = ?",
                {Param::of(static_cast<unsigned long long>(transactionId))},
                "payment reversal"
            );
        }
    }
    else if (lien > 0) {
        executeWrite(
            connection_,
            "UPDATE accounts SET lien_paise = lien_paise - ? WHERE account_id = ?",
            {Param::ofSigned(lien), Param::of(static_cast<unsigned long long>(receiverId))},
            "lien release"
        );
    }

    executeWrite(
        connection_,
        "UPDATE fraud_complaints SET status = ?, refunded_paise = ?, "
        "resolved_at = UTC_TIMESTAMP(3), resolved_by_user_id = ?, resolution_note = ? "
        "WHERE complaint_id = ?",
        {
            Param::of(std::string(refund ? "refunded" : "rejected")),
            Param::ofSigned(refund ? lien : 0),
            Param::of(actorUserId),
            Param::textOrNull(note),
            Param::of(static_cast<unsigned long long>(complaintId))
        },
        "complaint resolution"
    );

    insertAudit(
        connection_, actorUserId,
        refund ? "complaint.refunded" : "complaint.rejected",
        "complaint", std::to_string(complaintId),
        (refund ? "Refunded " + std::to_string(lien) + " paise. " : std::string("Lien released. ")) + note
    );

    const auto complaint = loadComplaintById(connection_, complaintId);
    scope.commit();

    if (!complaint.has_value()) {
        throw std::runtime_error("Resolved complaint could not be read back.");
    }

    resolved = *complaint;
    return ComplaintDecisionResult::Done;
}

std::vector<FraudComplaint> Database::loadComplaints(
    bool onlyOpen,
    std::optional<AccountId> senderAccountId,
    std::size_t limit
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }

    std::string sql = complaintColumns;
    std::string where;

    if (onlyOpen) {
        where += "c.status = 'open'";
    }
    if (senderAccountId.has_value()) {
        where += (where.empty() ? "" : " AND ") +
            std::string("t.sender_id = ") + std::to_string(*senderAccountId);
    }
    if (!where.empty()) {
        sql += "WHERE " + where + " ";
    }

    sql += "ORDER BY c.created_at DESC, c.complaint_id DESC LIMIT " + std::to_string(limit);

    std::vector<FraudComplaint> complaints;
    for (const auto& row : queryRows(connection_, sql)) {
        complaints.push_back(complaintFromRow(row));
    }
    return complaints;
}

void Database::recordAudit(
    std::optional<std::uint64_t> actorUserId,
    const std::string& action,
    const std::string& targetType,
    const std::string& targetId,
    const std::string& details
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (action.empty() || action.size() > 64 ||
        targetType.empty() || targetType.size() > 32 ||
        targetId.empty() || targetId.size() > 64) {
        throw std::invalid_argument("Invalid audit entry.");
    }

    insertAudit(connection_, actorUserId, action, targetType, targetId, details);
}

std::vector<AuditEntry> Database::loadAuditLog(std::size_t limit) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }

    const auto rows = queryRows(
        connection_,
        "SELECT l.audit_id, l.actor_user_id, u.username, l.action, l.target_type, "
        "l.target_id, l.details, l.created_at FROM admin_audit_log l "
        "LEFT JOIN users u ON u.user_id = l.actor_user_id "
        "ORDER BY l.audit_id DESC LIMIT " + std::to_string(limit)
    );

    std::vector<AuditEntry> entries;
    for (const auto& row : rows) {
        AuditEntry entry;
        entry.auditId = asUnsigned(row[0]);
        if (row[1].has_value()) {
            entry.actorUserId = asUnsigned(row[1]);
        }
        entry.actorName = asText(row[2]);
        entry.action = asText(row[3]);
        entry.targetType = asText(row[4]);
        entry.targetId = asText(row[5]);
        entry.details = asText(row[6]);
        entry.createdAt = asTime(row[7]);
        entries.push_back(std::move(entry));
    }
    return entries;
}

FraudDashboard Database::loadFraudDashboard() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    FraudDashboard dashboard;

    auto pairs = [&](const std::string& sql) {
        std::vector<std::pair<std::string, std::uint64_t>> result;
        for (const auto& row : queryRows(connection_, sql)) {
            result.emplace_back(asText(row[0]), asUnsigned(row[1]));
        }
        return result;
    };

    {
        const auto rows = queryRows(connection_,
            "SELECT COUNT(*), CAST(COALESCE(SUM(amount_paise), 0) AS SIGNED) "
            "FROM transactions WHERE status = 'pending'");
        dashboard.pendingCount = asUnsigned(rows[0][0]);
        dashboard.pendingAmount = static_cast<Paise>(asSigned(rows[0][1]));
    }

    {
        const auto rows = queryRows(connection_,
            "SELECT COUNT(*), CAST(COALESCE(SUM(a.recommended_action IN "
            "('manual_review', 'hold_for_review')), 0) AS SIGNED) "
            "FROM transactions t LEFT JOIN fraud_assessments a "
            "ON a.transaction_id = t.transaction_id "
            "WHERE t.occurred_at >= UTC_TIMESTAMP(3) - INTERVAL 1 DAY");
        dashboard.paymentsLast24Hours = asUnsigned(rows[0][0]);
        dashboard.heldLast24Hours = asUnsigned(rows[0][1]);
    }

    dashboard.riskLevelsLast24Hours = pairs(
        "SELECT a.risk_level, COUNT(*) FROM fraud_assessments a "
        "JOIN transactions t ON t.transaction_id = a.transaction_id "
        "WHERE t.occurred_at >= UTC_TIMESTAMP(3) - INTERVAL 1 DAY "
        "GROUP BY a.risk_level ORDER BY FIELD(a.risk_level, 'low', 'medium', 'high', 'critical')");

    dashboard.decisionsLast24Hours = pairs(
        "SELECT decision, COUNT(*) FROM payment_reviews "
        "WHERE decided_at >= UTC_TIMESTAMP(3) - INTERVAL 1 DAY "
        "GROUP BY decision ORDER BY decision");

    dashboard.topRulesLast7Days = pairs(
        "SELECT h.rule_code, COUNT(*) FROM fraud_rule_hits h "
        "JOIN transactions t ON t.transaction_id = h.transaction_id "
        "WHERE t.occurred_at >= UTC_TIMESTAMP(3) - INTERVAL 7 DAY "
        "GROUP BY h.rule_code ORDER BY COUNT(*) DESC, h.rule_code LIMIT 11");

    {
        // Hour buckets for the last 24 hours (missing hours are zero).
        const auto rows = queryRows(connection_,
            "SELECT DATE_FORMAT(t.occurred_at, '%Y-%m-%d %H:00:00'), COUNT(*), "
            "CAST(COALESCE(SUM(a.recommended_action IN "
            "('manual_review', 'hold_for_review')), 0) AS SIGNED) "
            "FROM transactions t LEFT JOIN fraud_assessments a "
            "ON a.transaction_id = t.transaction_id "
            "WHERE t.occurred_at >= DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL 23 HOUR, '%Y-%m-%d %H:00:00') "
            "GROUP BY 1 ORDER BY 1");

        const auto now = std::chrono::floor<std::chrono::hours>(nowMilliseconds());
        for (int offset = 23; offset >= 0; --offset) {
            FraudDashboard::HourBucket bucket;
            bucket.hourStart = std::chrono::time_point_cast<std::chrono::milliseconds>(
                now - std::chrono::hours(offset));
            dashboard.hourly.push_back(bucket);
        }

        for (const auto& row : rows) {
            const Timestamp hour = asTime(row[0]);
            for (auto& bucket : dashboard.hourly) {
                if (bucket.hourStart == hour) {
                    bucket.payments = asUnsigned(row[1]);
                    bucket.held = asUnsigned(row[2]);
                }
            }
        }
    }

    dashboard.openComplaints = asUnsigned(queryRows(connection_,
        "SELECT COUNT(*) FROM fraud_complaints WHERE status = 'open'")[0][0]);

    dashboard.totalLien = static_cast<Paise>(asSigned(queryRows(connection_,
        "SELECT CAST(COALESCE(SUM(lien_paise), 0) AS SIGNED) FROM accounts")[0][0]));

    dashboard.refundedLast30Days = static_cast<Paise>(asSigned(queryRows(connection_,
        "SELECT CAST(COALESCE(SUM(refunded_paise), 0) AS SIGNED) FROM fraud_complaints "
        "WHERE status = 'refunded' AND resolved_at >= UTC_TIMESTAMP(3) - INTERVAL 30 DAY")[0][0]));

    for (const auto& row : queryRows(connection_,
            "SELECT account_id, upi_id, full_name, freeze_reason, frozen_at "
            "FROM accounts WHERE frozen_at IS NOT NULL "
            "ORDER BY frozen_at DESC LIMIT 50")) {
        FrozenAccount account;
        account.accountId = static_cast<AccountId>(asUnsigned(row[0]));
        account.upiId = asText(row[1]);
        account.fullName = asText(row[2]);
        account.reason = asText(row[3]);
        account.frozenAt = asTime(row[4]);
        dashboard.frozenAccounts.push_back(std::move(account));
    }

    return dashboard;
}

// =====================================================
// Stock exchange (Milestone 34)
// =====================================================

namespace {

const char* orderColumns =
    "SELECT order_id, user_id, client_order_id, symbol, side, order_type, validity, "
    "quantity, filled_quantity, limit_price_paise, trigger_price_paise, status, "
    "status_reason, blocked_paise, blocked_quantity, filled_value_paise, "
    "created_at, updated_at FROM exchange_orders ";

ExchangeOrder orderFromRow(const Row& row) {
    ExchangeOrder order;
    order.orderId = asUnsigned(row[0]);
    if (row[1].has_value()) {
        order.userId = asUnsigned(row[1]);
    }
    order.clientOrderId = asText(row[2]);
    order.symbol = asText(row[3]);
    order.side = asText(row[4]);
    order.orderType = asText(row[5]);
    order.validity = asText(row[6]);
    order.quantity = asSigned(row[7]);
    order.filledQuantity = asSigned(row[8]);
    if (row[9].has_value()) {
        order.limitPrice = static_cast<Paise>(asSigned(row[9]));
    }
    if (row[10].has_value()) {
        order.triggerPrice = static_cast<Paise>(asSigned(row[10]));
    }
    order.status = asText(row[11]);
    order.statusReason = asText(row[12]);
    order.blocked = static_cast<Paise>(asSigned(row[13]));
    order.blockedQuantity = asSigned(row[14]);
    order.filledValue = static_cast<Paise>(asSigned(row[15]));
    order.createdAt = asTime(row[16]);
    order.updatedAt = asTime(row[17]);
    return order;
}

const char* tradeColumns =
    "SELECT t.trade_id, t.symbol, t.price_paise, t.quantity, t.buy_order_id, "
    "t.sell_order_id, t.buyer_user_id, t.seller_user_id, t.aggressor, t.executed_at, "
    "DATE_FORMAT(t.settlement_date, '%Y-%m-%d') ";

ExchangeTrade tradeFromRow(const Row& row) {
    ExchangeTrade trade;
    trade.tradeId = asUnsigned(row[0]);
    trade.symbol = asText(row[1]);
    trade.price = static_cast<Paise>(asSigned(row[2]));
    trade.quantity = asSigned(row[3]);
    trade.buyOrderId = asUnsigned(row[4]);
    trade.sellOrderId = asUnsigned(row[5]);
    if (row[6].has_value()) {
        trade.buyerUserId = asUnsigned(row[6]);
    }
    if (row[7].has_value()) {
        trade.sellerUserId = asUnsigned(row[7]);
    }
    trade.aggressor = asText(row[8]);
    trade.executedAt = asTime(row[9]);
    trade.settlementDate = asText(row[10]);
    return trade;
}

// Timestamp as a UTC DATETIME(3) literal for the text protocol.
std::string sqlTime(Timestamp at) {
    const MYSQL_TIME value = toMysqlDateTime(at);
    char buffer[40];
    std::snprintf(buffer, sizeof(buffer), "'%04u-%02u-%02u %02u:%02u:%02u.%03lu'",
                  value.year, value.month, value.day, value.hour, value.minute,
                  value.second, value.second_part / 1000);
    return buffer;
}

bool validSymbol(const std::string& symbol) {
    if (symbol.empty() || symbol.size() > 16) {
        return false;
    }
    for (const unsigned char character : symbol) {
        if (!std::isupper(character) && !std::isdigit(character) &&
            character != '-' && character != '&') {
            return false;
        }
    }
    return true;
}

std::string quotedSymbol(const std::string& symbol) {
    if (!validSymbol(symbol)) {
        throw std::invalid_argument("Invalid symbol.");
    }
    return "'" + symbol + "'";
}

} // namespace

std::vector<Instrument> Database::loadInstruments() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<Instrument> instruments;
    for (const auto& row : queryRows(connection_,
            "SELECT symbol, name, previous_close_paise, band_percent, "
            "DATE_FORMAT(reference_date, '%Y-%m-%d'), sector, "
            "COALESCE(base_price_paise, previous_close_paise), surveillance_stage, "
            "surveillance_reason, trading_halted, halt_reason, trading_window_closed, "
            "trading_window_reason FROM instruments "
            "WHERE is_active = 1 ORDER BY symbol")) {
        Instrument instrument;
        instrument.symbol = asText(row[0]);
        instrument.name = asText(row[1]);
        instrument.previousClose = static_cast<Paise>(asSigned(row[2]));
        instrument.bandPercent = static_cast<int>(asSigned(row[3]));
        instrument.referenceDate = asText(row[4]);
        instrument.sector = asText(row[5]);
        instrument.basePrice = static_cast<Paise>(asSigned(row[6]));
        instrument.surveillanceStage = asText(row[7]);
        instrument.surveillanceReason = asText(row[8]);
        instrument.tradingHalted = asUnsigned(row[9]) != 0;
        instrument.haltReason = asText(row[10]);
        instrument.tradingWindowClosed = asUnsigned(row[11]) != 0;
        instrument.tradingWindowReason = asText(row[12]);
        instruments.push_back(std::move(instrument));
    }
    return instruments;
}

void Database::ensureTradingAccount(std::uint64_t userId) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (userId == 0) {
        throw std::invalid_argument("User ID must be positive.");
    }

    executeWrite(
        connection_,
        "INSERT IGNORE INTO trading_accounts (user_id, cash_paise, blocked_paise, created_at) "
        "VALUES (?, 0, 0, UTC_TIMESTAMP(3))",
        {Param::of(static_cast<unsigned long long>(userId))},
        "trading account"
    );
}

std::optional<TradingAccount> Database::loadTradingAccount(std::uint64_t userId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(connection_,
        "SELECT cash_paise, blocked_paise FROM trading_accounts WHERE user_id = " +
        std::to_string(userId));

    if (rows.empty()) {
        return std::nullopt;
    }

    TradingAccount account;
    account.userId = userId;
    account.cash = static_cast<Paise>(asSigned(rows[0][0]));
    account.blocked = static_cast<Paise>(asSigned(rows[0][1]));
    return account;
}

TradingTransferResult Database::transferTradingFunds(
    std::uint64_t userId,
    AccountId paymentAccountId,
    Paise amount,
    bool toTrading
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (userId == 0 || paymentAccountId == 0 || amount <= 0) {
        throw std::invalid_argument("User, account and a positive amount are required.");
    }

    TransactionScope scope(connection_);

    // Payment account first, then trading account (same order everywhere).
    const auto payment = queryRows(connection_,
        "SELECT balance_paise, lien_paise, frozen_at IS NOT NULL FROM accounts "
        "WHERE account_id = " + std::to_string(paymentAccountId) + " FOR UPDATE");

    if (payment.empty()) {
        throw std::invalid_argument("Payment account was not found.");
    }

    const auto trading = queryRows(connection_,
        "SELECT cash_paise, blocked_paise FROM trading_accounts WHERE user_id = " +
        std::to_string(userId) + " FOR UPDATE");

    if (trading.empty()) {
        throw std::invalid_argument("Trading account was not found.");
    }

    const Paise balance = static_cast<Paise>(asSigned(payment[0][0]));
    const Paise lien = static_cast<Paise>(asSigned(payment[0][1]));
    const bool frozen = asSigned(payment[0][2]) != 0;
    const Paise cash = static_cast<Paise>(asSigned(trading[0][0]));
    const Paise blocked = static_cast<Paise>(asSigned(trading[0][1]));

    if (frozen) {
        return TradingTransferResult::AccountFrozen;
    }

    if (toTrading ? balance - lien < amount : cash - blocked < amount) {
        return TradingTransferResult::InsufficientFunds;
    }

    const Paise newBalance = toTrading ? balance - amount : balance + amount;
    const Paise newCash = toTrading ? cash + amount : cash - amount;

    executeWrite(connection_,
        "UPDATE accounts SET balance_paise = ? WHERE account_id = ?",
        {Param::ofSigned(newBalance), Param::of(static_cast<unsigned long long>(paymentAccountId))},
        "payment balance");

    executeWrite(connection_,
        "UPDATE trading_accounts SET cash_paise = ? WHERE user_id = ?",
        {Param::ofSigned(newCash), Param::of(static_cast<unsigned long long>(userId))},
        "trading cash");

    executeWrite(connection_,
        "INSERT INTO ledger_entries "
        "(account_id, transaction_id, entry_type, direction, amount_paise, "
        "balance_after_paise, created_at) "
        "VALUES (?, NULL, 'trading_transfer', ?, ?, ?, UTC_TIMESTAMP(3))",
        {
            Param::of(static_cast<unsigned long long>(paymentAccountId)),
            Param::of(std::string(toTrading ? "debit" : "credit")),
            Param::ofSigned(amount),
            Param::ofSigned(newBalance)
        },
        "payment ledger transfer");

    executeWrite(connection_,
        "INSERT INTO trading_ledger "
        "(user_id, entry_type, direction, amount_paise, balance_after_paise, created_at) "
        "VALUES (?, ?, ?, ?, ?, UTC_TIMESTAMP(3))",
        {
            Param::of(static_cast<unsigned long long>(userId)),
            Param::of(std::string(toTrading ? "funds_in" : "funds_out")),
            Param::of(std::string(toTrading ? "credit" : "debit")),
            Param::ofSigned(amount),
            Param::ofSigned(newCash)
        },
        "trading ledger transfer");

    scope.commit();
    return TradingTransferResult::Done;
}

std::vector<Holding> Database::loadHoldings(std::uint64_t userId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<Holding> holdings;
    for (const auto& row : queryRows(connection_,
            "SELECT symbol, quantity, blocked_quantity, cost_paise, realized_pnl_paise "
            "FROM holdings WHERE user_id = " + std::to_string(userId) +
            " AND (quantity > 0 OR realized_pnl_paise <> 0) ORDER BY symbol")) {
        Holding holding;
        holding.symbol = asText(row[0]);
        holding.quantity = asSigned(row[1]);
        holding.blockedQuantity = asSigned(row[2]);
        holding.cost = static_cast<Paise>(asSigned(row[3]));
        holding.realizedPnl = static_cast<Paise>(asSigned(row[4]));
        holdings.push_back(std::move(holding));
    }
    return holdings;
}

std::optional<Holding> Database::loadHolding(std::uint64_t userId, const std::string& symbol) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(connection_,
        "SELECT symbol, quantity, blocked_quantity, cost_paise, realized_pnl_paise "
        "FROM holdings WHERE user_id = " + std::to_string(userId) +
        " AND symbol = " + quotedSymbol(symbol));

    if (rows.empty()) {
        return std::nullopt;
    }

    Holding holding;
    holding.symbol = asText(rows[0][0]);
    holding.quantity = asSigned(rows[0][1]);
    holding.blockedQuantity = asSigned(rows[0][2]);
    holding.cost = static_cast<Paise>(asSigned(rows[0][3]));
    holding.realizedPnl = static_cast<Paise>(asSigned(rows[0][4]));
    return holding;
}

void Database::applyExchangeBatch(const ExchangeBatch& batch) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    if (batch.empty()) {
        return;
    }

    TransactionScope scope(connection_);

    auto optionalPrice = [](const std::optional<Paise>& price) {
        return price.has_value() ? Param::ofSigned(*price) : Param{};
    };

    for (const auto& order : batch.newOrders) {
        executeWrite(connection_,
            "INSERT INTO exchange_orders "
            "(order_id, user_id, client_order_id, symbol, side, order_type, validity, "
            "quantity, filled_quantity, limit_price_paise, trigger_price_paise, status, "
            "status_reason, blocked_paise, blocked_quantity, filled_value_paise, "
            "created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(3))",
            {
                Param::of(static_cast<unsigned long long>(order.orderId)),
                Param::of(order.userId),
                Param::textOrNull(order.clientOrderId),
                Param::of(order.symbol),
                Param::of(order.side),
                Param::of(order.orderType),
                Param::of(order.validity),
                Param::ofSigned(order.quantity),
                Param::ofSigned(order.filledQuantity),
                optionalPrice(order.limitPrice),
                optionalPrice(order.triggerPrice),
                Param::of(order.status),
                Param::textOrNull(order.statusReason),
                Param::ofSigned(order.blocked),
                Param::ofSigned(order.blockedQuantity),
                Param::ofSigned(order.filledValue),
                Param::of(sqlTime(order.createdAt).substr(1, 23))
            },
            "exchange order");
    }

    for (const auto& trade : batch.trades) {
        executeWrite(connection_,
            "INSERT INTO exchange_trades "
            "(trade_id, symbol, price_paise, quantity, buy_order_id, sell_order_id, "
            "buyer_user_id, seller_user_id, aggressor, executed_at, settlement_date) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            {
                Param::of(static_cast<unsigned long long>(trade.tradeId)),
                Param::of(trade.symbol),
                Param::ofSigned(trade.price),
                Param::ofSigned(trade.quantity),
                Param::of(static_cast<unsigned long long>(trade.buyOrderId)),
                Param::of(static_cast<unsigned long long>(trade.sellOrderId)),
                Param::of(trade.buyerUserId),
                Param::of(trade.sellerUserId),
                Param::of(trade.aggressor),
                Param::of(sqlTime(trade.executedAt).substr(1, 23)),
                Param::of(trade.settlementDate)
            },
            "exchange trade");
    }

    for (const auto& charge : batch.charges) {
        executeWrite(connection_,
            "INSERT INTO trade_charges "
            "(trade_id, user_id, side, brokerage_paise, stt_paise, exchange_charge_paise, "
            "sebi_fee_paise, stamp_duty_paise, gst_paise, total_paise) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            {
                Param::of(static_cast<unsigned long long>(charge.tradeId)),
                Param::of(static_cast<unsigned long long>(charge.userId)),
                Param::of(charge.side),
                Param::ofSigned(charge.brokerage),
                Param::ofSigned(charge.stt),
                Param::ofSigned(charge.exchangeCharge),
                Param::ofSigned(charge.sebiFee),
                Param::ofSigned(charge.stampDuty),
                Param::ofSigned(charge.gst),
                Param::ofSigned(charge.total)
            },
            "trade charges");
    }

    for (const auto& update : batch.orderUpdates) {
        const auto result = executeWrite(connection_,
            "UPDATE exchange_orders SET quantity = ?, limit_price_paise = ?, "
            "trigger_price_paise = ?, filled_quantity = ?, status = ?, status_reason = ?, "
            "blocked_paise = ?, blocked_quantity = ?, filled_value_paise = ?, "
            "updated_at = UTC_TIMESTAMP(3) WHERE order_id = ?",
            {
                Param::ofSigned(update.quantity),
                optionalPrice(update.limitPrice),
                optionalPrice(update.triggerPrice),
                Param::ofSigned(update.filledQuantity),
                Param::of(update.status),
                Param::textOrNull(update.statusReason),
                Param::ofSigned(update.blocked),
                Param::ofSigned(update.blockedQuantity),
                Param::ofSigned(update.filledValue),
                Param::of(static_cast<unsigned long long>(update.orderId))
            },
            "order update");

        if (result.affectedRows == 0 && !findExchangeOrder(update.orderId).has_value()) {
            throw std::runtime_error("Order to update was not found.");
        }
    }

    // Trading cash: net change per user in one statement each, so the
    // "blocked <= cash" check sees only the final row. Ledger rows carry
    // the running balance.
    std::map<std::uint64_t, std::pair<Paise, Paise>> net;  // user -> (cash, blocked)
    for (const auto& move : batch.cashMoves) {
        net[move.userId];
    }
    for (const auto& change : batch.blockedChanges) {
        net[change.userId].second += change.blockedDelta;
    }

    std::map<std::uint64_t, Paise> running;
    for (const auto& [userId, ignored] : net) {
        const auto rows = queryRows(connection_,
            "SELECT cash_paise FROM trading_accounts WHERE user_id = " +
            std::to_string(userId) + " FOR UPDATE");
        if (rows.empty()) {
            throw std::runtime_error("Trading account was not found.");
        }
        running[userId] = static_cast<Paise>(asSigned(rows[0][0]));
    }

    for (const auto& move : batch.cashMoves) {
        if (move.amount <= 0) {
            continue;
        }
        Paise& balance = running[move.userId];
        balance += move.credit ? move.amount : -move.amount;
        net[move.userId].first += move.credit ? move.amount : -move.amount;

        executeWrite(connection_,
            "INSERT INTO trading_ledger "
            "(user_id, entry_type, direction, amount_paise, balance_after_paise, "
            "trade_id, created_at) VALUES (?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(3))",
            {
                Param::of(static_cast<unsigned long long>(move.userId)),
                Param::of(move.entryType),
                Param::of(std::string(move.credit ? "credit" : "debit")),
                Param::ofSigned(move.amount),
                Param::ofSigned(balance),
                Param::of(move.tradeId)
            },
            "trading ledger");
    }

    for (const auto& [userId, delta] : net) {
        if (delta.first == 0 && delta.second == 0) {
            continue;
        }
        executeWrite(connection_,
            "UPDATE trading_accounts SET cash_paise = cash_paise + ?, "
            "blocked_paise = blocked_paise + ? WHERE user_id = ?",
            {Param::ofSigned(delta.first), Param::ofSigned(delta.second),
             Param::of(static_cast<unsigned long long>(userId))},
            "trading account update");
    }

    // Holdings: net change per (user, symbol).
    std::map<std::pair<std::uint64_t, std::string>, HoldingDelta> holdingNet;
    for (const auto& change : batch.holdingChanges) {
        auto& entry = holdingNet[{change.userId, change.symbol}];
        entry.userId = change.userId;
        entry.symbol = change.symbol;
        entry.quantityDelta += change.quantityDelta;
        entry.blockedDelta += change.blockedDelta;
        entry.costDelta += change.costDelta;
        entry.realizedDelta += change.realizedDelta;
    }

    for (const auto& [key, change] : holdingNet) {
        const auto existing = queryRows(connection_,
            "SELECT quantity FROM holdings WHERE user_id = " + std::to_string(change.userId) +
            " AND symbol = " + quotedSymbol(change.symbol) + " FOR UPDATE");

        if (existing.empty()) {
            executeWrite(connection_,
                "INSERT INTO holdings (user_id, symbol, quantity, blocked_quantity, "
                "cost_paise, realized_pnl_paise, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(3))",
                {
                    Param::of(static_cast<unsigned long long>(change.userId)),
                    Param::of(change.symbol),
                    Param::ofSigned(change.quantityDelta),
                    Param::ofSigned(change.blockedDelta),
                    Param::ofSigned(change.costDelta),
                    Param::ofSigned(change.realizedDelta)
                },
                "holding insert");
        }
        else {
            executeWrite(connection_,
                "UPDATE holdings SET quantity = quantity + ?, "
                "blocked_quantity = blocked_quantity + ?, cost_paise = cost_paise + ?, "
                "realized_pnl_paise = realized_pnl_paise + ?, updated_at = UTC_TIMESTAMP(3) "
                "WHERE user_id = ? AND symbol = ?",
                {
                    Param::ofSigned(change.quantityDelta),
                    Param::ofSigned(change.blockedDelta),
                    Param::ofSigned(change.costDelta),
                    Param::ofSigned(change.realizedDelta),
                    Param::of(static_cast<unsigned long long>(change.userId)),
                    Param::of(change.symbol)
                },
                "holding update");
        }
    }

    for (const auto& closing : batch.closingPrices) {
        executeWrite(connection_,
            "UPDATE instruments SET previous_close_paise = ?, reference_date = ? "
            "WHERE symbol = ?",
            {Param::ofSigned(closing.close), Param::of(closing.referenceDate),
             Param::of(closing.symbol)},
            "closing price");
    }

    scope.commit();
}

std::vector<ExchangeOrder> Database::loadWorkingOrders() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<ExchangeOrder> orders;
    for (const auto& row : queryRows(connection_,
            std::string(orderColumns) +
            "WHERE status IN ('trigger_pending', 'open', 'partially_filled') "
            "ORDER BY created_at ASC, order_id ASC")) {
        orders.push_back(orderFromRow(row));
    }
    return orders;
}

std::optional<ExchangeOrder> Database::findExchangeOrder(std::uint64_t orderId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(connection_,
        std::string(orderColumns) + "WHERE order_id = " + std::to_string(orderId));
    if (rows.empty()) {
        return std::nullopt;
    }
    return orderFromRow(rows.front());
}

std::optional<ExchangeOrder> Database::findOrderByClientId(
    std::uint64_t userId,
    const std::string& clientOrderId
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    // Client order IDs are validated by the caller (8-64 of A-Z a-z 0-9 - _),
    // but go through a prepared lookup of the ID first to be safe.
    for (const unsigned char character : clientOrderId) {
        if (!std::isalnum(character) && character != '-' && character != '_') {
            throw std::invalid_argument("Invalid client order ID.");
        }
    }

    const auto rows = queryRows(connection_,
        std::string(orderColumns) + "WHERE user_id = " + std::to_string(userId) +
        " AND client_order_id = '" + clientOrderId + "'");
    if (rows.empty()) {
        return std::nullopt;
    }
    return orderFromRow(rows.front());
}

std::vector<ExchangeOrder> Database::loadUserOrders(
    std::uint64_t userId,
    bool onlyWorking,
    std::size_t limit
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }

    std::string sql = std::string(orderColumns) + "WHERE user_id = " + std::to_string(userId);
    if (onlyWorking) {
        sql += " AND status IN ('trigger_pending', 'open', 'partially_filled')";
    }
    sql += " ORDER BY created_at DESC, order_id DESC LIMIT " + std::to_string(limit);

    std::vector<ExchangeOrder> orders;
    for (const auto& row : queryRows(connection_, sql)) {
        orders.push_back(orderFromRow(row));
    }
    return orders;
}

std::vector<ExchangeTrade> Database::loadTradesSince(Timestamp since) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<ExchangeTrade> trades;
    for (const auto& row : queryRows(connection_,
            std::string(tradeColumns) + "FROM exchange_trades t WHERE t.executed_at >= " +
            sqlTime(since) + " ORDER BY t.executed_at ASC, t.trade_id ASC")) {
        trades.push_back(tradeFromRow(row));
    }
    return trades;
}

std::vector<ExchangeTrade> Database::loadRecentTrades(
    const std::string& symbol,
    std::size_t limit
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }

    std::vector<ExchangeTrade> trades;
    for (const auto& row : queryRows(connection_,
            std::string(tradeColumns) + "FROM exchange_trades t WHERE t.symbol = " +
            quotedSymbol(symbol) + " ORDER BY t.executed_at DESC, t.trade_id DESC LIMIT " +
            std::to_string(limit))) {
        trades.push_back(tradeFromRow(row));
    }
    return trades;
}

std::vector<UserTrade> Database::loadUserTrades(std::uint64_t userId, std::size_t limit) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }

    const std::string user = std::to_string(userId);

    std::vector<UserTrade> trades;
    for (const auto& row : queryRows(connection_,
            std::string(tradeColumns) +
            ", c.side, c.brokerage_paise, c.stt_paise, c.exchange_charge_paise, "
            "c.sebi_fee_paise, c.stamp_duty_paise, c.gst_paise, c.total_paise "
            "FROM exchange_trades t JOIN trade_charges c "
            "ON c.trade_id = t.trade_id AND c.user_id = " + user +
            " ORDER BY t.executed_at DESC, t.trade_id DESC LIMIT " + std::to_string(limit))) {
        UserTrade item;
        item.trade = tradeFromRow(row);
        item.side = asText(row[11]);
        item.charges.tradeId = item.trade.tradeId;
        item.charges.userId = userId;
        item.charges.side = item.side;
        item.charges.brokerage = static_cast<Paise>(asSigned(row[12]));
        item.charges.stt = static_cast<Paise>(asSigned(row[13]));
        item.charges.exchangeCharge = static_cast<Paise>(asSigned(row[14]));
        item.charges.sebiFee = static_cast<Paise>(asSigned(row[15]));
        item.charges.stampDuty = static_cast<Paise>(asSigned(row[16]));
        item.charges.gst = static_cast<Paise>(asSigned(row[17]));
        item.charges.total = static_cast<Paise>(asSigned(row[18]));
        trades.push_back(std::move(item));
    }
    return trades;
}


// ---------------- Watchlist and price alerts ----------------

namespace {

PriceAlert alertFromRow(const Row& row) {
    PriceAlert alert;
    alert.alertId = asUnsigned(row[0]);
    alert.userId = asUnsigned(row[1]);
    alert.symbol = asText(row[2]);
    alert.direction = asText(row[3]);
    alert.price = static_cast<Paise>(asSigned(row[4]));
    alert.status = asText(row[5]);
    alert.createdAt = asTime(row[6]);
    alert.triggeredAt = asOptionalTime(row[7]);
    if (row[8].has_value()) {
        alert.triggeredPrice = static_cast<Paise>(asSigned(row[8]));
    }
    return alert;
}

const char* alertColumns =
    "SELECT alert_id, user_id, symbol, direction, price_paise, status, created_at, "
    "triggered_at, triggered_price_paise FROM price_alerts ";

} // namespace

std::vector<std::string> Database::loadWatchlist(std::uint64_t userId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<std::string> symbols;
    for (const auto& row : queryRows(connection_,
            "SELECT symbol FROM user_watchlist WHERE user_id = " + std::to_string(userId) +
            " ORDER BY added_at ASC, symbol ASC")) {
        symbols.push_back(asText(row[0]));
    }
    return symbols;
}

bool Database::addToWatchlist(std::uint64_t userId, const std::string& symbol) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (!validSymbol(symbol)) {
        throw std::invalid_argument("Invalid symbol.");
    }

    const auto result = executeWrite(connection_,
        "INSERT IGNORE INTO user_watchlist (user_id, symbol, added_at) "
        "VALUES (?, ?, UTC_TIMESTAMP(3))",
        {Param::of(static_cast<unsigned long long>(userId)), Param::of(symbol)},
        "watchlist add");
    return result.affectedRows == 1;
}

bool Database::removeFromWatchlist(std::uint64_t userId, const std::string& symbol) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto result = executeWrite(connection_,
        "DELETE FROM user_watchlist WHERE user_id = ? AND symbol = ?",
        {Param::of(static_cast<unsigned long long>(userId)), Param::of(symbol)},
        "watchlist remove");
    return result.affectedRows == 1;
}

std::uint64_t Database::createPriceAlert(
    std::uint64_t userId,
    const std::string& symbol,
    const std::string& direction,
    Paise price
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (!validSymbol(symbol) || (direction != "above" && direction != "below") || price <= 0) {
        throw std::invalid_argument("Invalid price alert.");
    }

    return executeWrite(connection_,
        "INSERT INTO price_alerts (user_id, symbol, direction, price_paise, status, created_at) "
        "VALUES (?, ?, ?, ?, 'active', UTC_TIMESTAMP(3))",
        {Param::of(static_cast<unsigned long long>(userId)), Param::of(symbol),
         Param::of(direction), Param::ofSigned(price)},
        "price alert").insertId;
}

std::size_t Database::countActiveAlerts(std::uint64_t userId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    return static_cast<std::size_t>(asUnsigned(queryRows(connection_,
        "SELECT COUNT(*) FROM price_alerts WHERE status = 'active' AND user_id = " +
        std::to_string(userId))[0][0]));
}

std::vector<PriceAlert> Database::loadActiveAlerts() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<PriceAlert> alerts;
    for (const auto& row : queryRows(connection_,
            std::string(alertColumns) + "WHERE status = 'active' ORDER BY alert_id")) {
        alerts.push_back(alertFromRow(row));
    }
    return alerts;
}

std::vector<PriceAlert> Database::loadUserAlerts(std::uint64_t userId, std::size_t limit) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (limit == 0 || limit > 200) {
        throw std::invalid_argument("Limit must be 1-200.");
    }

    std::vector<PriceAlert> alerts;
    for (const auto& row : queryRows(connection_,
            std::string(alertColumns) + "WHERE user_id = " + std::to_string(userId) +
            " AND status <> 'cancelled' ORDER BY alert_id DESC LIMIT " + std::to_string(limit))) {
        alerts.push_back(alertFromRow(row));
    }
    return alerts;
}

bool Database::cancelPriceAlert(std::uint64_t userId, std::uint64_t alertId) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    return executeWrite(connection_,
        "UPDATE price_alerts SET status = 'cancelled' "
        "WHERE alert_id = ? AND user_id = ? AND status = 'active'",
        {Param::of(static_cast<unsigned long long>(alertId)),
         Param::of(static_cast<unsigned long long>(userId))},
        "alert cancel").affectedRows == 1;
}

void Database::markAlertsTriggered(const std::vector<std::uint64_t>& alertIds, Paise price) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    for (const auto alertId : alertIds) {
        executeWrite(connection_,
            "UPDATE price_alerts SET status = 'triggered', triggered_at = UTC_TIMESTAMP(3), "
            "triggered_price_paise = ? WHERE alert_id = ? AND status = 'active'",
            {Param::ofSigned(price), Param::of(static_cast<unsigned long long>(alertId))},
            "alert trigger");
    }
}

// =====================================================
// Market surveillance (Milestone 35)
// =====================================================

namespace {

const char* surveillanceColumns =
    "SELECT a.alert_id, a.alert_type, a.symbol, a.user_id, u.username, a.related_users, "
    "a.score, a.details, a.status, a.created_at, a.updated_at, a.resolved_by_user_id, "
    "a.resolution_note FROM surveillance_alerts a "
    "LEFT JOIN users u ON u.user_id = a.user_id ";

SurveillanceAlert surveillanceFromRow(const Row& row) {
    SurveillanceAlert alert;
    alert.alertId = asUnsigned(row[0]);
    alert.type = asText(row[1]);
    alert.symbol = asText(row[2]);
    if (row[3].has_value()) {
        alert.userId = asUnsigned(row[3]);
    }
    alert.username = asText(row[4]);
    alert.relatedUsers = asText(row[5]);
    alert.score = static_cast<int>(asSigned(row[6]));
    alert.details = asText(row[7]);
    alert.status = asText(row[8]);
    alert.createdAt = asTime(row[9]);
    alert.updatedAt = asTime(row[10]);
    if (row[11].has_value()) {
        alert.resolvedByUserId = asUnsigned(row[11]);
    }
    alert.resolutionNote = asText(row[12]);
    return alert;
}

bool validSurveillanceStatus(const std::string& status) {
    return status == "open" || status == "investigating" ||
           status == "escalated" || status == "closed";
}

} // namespace

std::vector<ExchangeOrder> Database::loadUserOrdersSince(Timestamp since) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<ExchangeOrder> orders;
    for (const auto& row : queryRows(connection_,
            std::string(orderColumns) + "WHERE user_id IS NOT NULL AND created_at >= " +
            sqlTime(since) + " ORDER BY created_at ASC, order_id ASC")) {
        orders.push_back(orderFromRow(row));
    }
    return orders;
}

std::optional<std::uint64_t> Database::insertSurveillanceAlert(const NewSurveillanceAlert& alert) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (alert.dedupeKey.empty() || alert.dedupeKey.size() > 160) {
        throw std::invalid_argument("Alert key must be 1-160 characters.");
    }

    TransactionScope scope(connection_);

    const auto result = executeWrite(connection_,
        "INSERT IGNORE INTO surveillance_alerts "
        "(dedupe_key, alert_type, symbol, user_id, related_users, score, details, status, "
        "created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'open', UTC_TIMESTAMP(3), UTC_TIMESTAMP(3))",
        {Param::of(alert.dedupeKey),
         Param::of(alert.type),
         Param::textOrNull(alert.symbol),
         Param::of(alert.userId),
         Param::of(alert.relatedUsers.substr(0, 255)),
         Param::ofSigned(std::clamp(alert.score, 0, 100)),
         Param::of(alert.details.substr(0, 500))},
        "surveillance alert");

    if (result.affectedRows != 1) {
        return std::nullopt;
    }

    insertAudit(connection_, std::nullopt, "surveillance.alert_raised", "surveillance_alert",
                std::to_string(result.insertId),
                alert.type + (alert.symbol.empty() ? "" : " in " + alert.symbol));

    scope.commit();
    return result.insertId;
}

std::vector<SurveillanceAlert> Database::loadSurveillanceAlerts(
    const std::string& status,
    std::optional<std::uint64_t> userId,
    std::size_t limit
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }

    std::string where = "WHERE 1 = 1";
    if (status == "active") {
        where += " AND a.status <> 'closed'";
    }
    else if (!status.empty()) {
        if (!validSurveillanceStatus(status)) {
            throw std::invalid_argument("Unknown alert status.");
        }
        where += " AND a.status = '" + status + "'";
    }
    if (userId.has_value()) {
        where += " AND a.user_id = " + std::to_string(*userId);
    }

    std::vector<SurveillanceAlert> alerts;
    for (const auto& row : queryRows(connection_,
            std::string(surveillanceColumns) + where +
            " ORDER BY a.alert_id DESC LIMIT " + std::to_string(limit))) {
        alerts.push_back(surveillanceFromRow(row));
    }
    return alerts;
}

std::optional<SurveillanceAlert> Database::findSurveillanceAlert(std::uint64_t alertId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(connection_,
        std::string(surveillanceColumns) + "WHERE a.alert_id = " + std::to_string(alertId));
    if (rows.empty()) {
        return std::nullopt;
    }
    return surveillanceFromRow(rows.front());
}

SurveillanceUpdateResult Database::updateSurveillanceAlert(
    std::uint64_t alertId,
    const std::string& status,
    std::optional<std::uint64_t> actorUserId,
    const std::string& note,
    SurveillanceAlert& updated
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (status != "investigating" && status != "escalated" && status != "closed") {
        throw std::invalid_argument("Status must be investigating, escalated or closed.");
    }

    TransactionScope scope(connection_);

    const auto rows = queryRows(connection_,
        "SELECT status FROM surveillance_alerts WHERE alert_id = " +
        std::to_string(alertId) + " FOR UPDATE");
    if (rows.empty()) {
        return SurveillanceUpdateResult::NotFound;
    }
    if (asText(rows.front()[0]) == "closed") {
        return SurveillanceUpdateResult::AlreadyClosed;
    }

    const bool closing = status == "closed";
    executeWrite(connection_,
        "UPDATE surveillance_alerts SET status = ?, updated_at = UTC_TIMESTAMP(3), "
        "resolved_by_user_id = ?, resolution_note = ? WHERE alert_id = ?",
        {Param::of(status),
         closing ? Param::of(actorUserId) : Param{},
         Param::textOrNull(note.substr(0, 500)),
         Param::of(static_cast<unsigned long long>(alertId))},
        "surveillance alert update");

    insertAudit(connection_, actorUserId, "surveillance.alert_" + status,
                "surveillance_alert", std::to_string(alertId), note.substr(0, 500));

    const auto after = queryRows(connection_,
        std::string(surveillanceColumns) + "WHERE a.alert_id = " + std::to_string(alertId));
    updated = surveillanceFromRow(after.front());

    scope.commit();
    return SurveillanceUpdateResult::Done;
}

std::map<std::string, std::size_t> Database::countActiveSurveillanceAlertsBySymbol(
    Timestamp since
) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::map<std::string, std::size_t> counts;
    for (const auto& row : queryRows(connection_,
            "SELECT symbol, COUNT(*) FROM surveillance_alerts "
            "WHERE symbol IS NOT NULL AND status <> 'closed' AND created_at >= " +
            sqlTime(since) + " GROUP BY symbol")) {
        counts[asText(row[0])] = static_cast<std::size_t>(asUnsigned(row[1]));
    }
    return counts;
}

bool Database::setSurveillanceStage(
    const std::string& symbol,
    const std::string& stage,
    const std::string& reason,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (stage != "none" && stage != "asm1" && stage != "asm2") {
        throw std::invalid_argument("Stage must be none, asm1 or asm2.");
    }
    if (!validSymbol(symbol)) {
        return false;
    }

    TransactionScope scope(connection_);

    const auto result = executeWrite(connection_,
        "UPDATE instruments SET surveillance_stage = ?, surveillance_reason = ?, "
        "surveillance_since = IF(? = 'none', NULL, UTC_TIMESTAMP(3)) WHERE symbol = ?",
        {Param::of(stage),
         stage == "none" ? Param{} : Param::textOrNull(reason.substr(0, 200)),
         Param::of(stage),
         Param::of(symbol)},
        "surveillance stage");

    const auto exists = queryRows(connection_,
        "SELECT 1 FROM instruments WHERE symbol = " + quotedSymbol(symbol));
    if (exists.empty()) {
        return false;
    }

    if (result.affectedRows > 0) {
        insertAudit(connection_, actorUserId, "surveillance.stage_" + stage, "instrument",
                    symbol, reason.substr(0, 500));
    }

    scope.commit();
    return true;
}

bool Database::setTradingSuspension(
    std::uint64_t userId,
    bool suspended,
    const std::string& reason,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (userId == 0) {
        throw std::invalid_argument("User ID must be positive.");
    }

    if (queryRows(connection_, "SELECT 1 FROM users WHERE user_id = " + std::to_string(userId)).empty()) {
        throw std::out_of_range("User was not found.");
    }

    TransactionScope scope(connection_);

    executeWrite(connection_,
        "INSERT IGNORE INTO trading_accounts (user_id, cash_paise, blocked_paise, created_at) "
        "VALUES (?, 0, 0, UTC_TIMESTAMP(3))",
        {Param::of(static_cast<unsigned long long>(userId))},
        "trading account");

    const auto result = suspended
        ? executeWrite(connection_,
            "UPDATE trading_accounts SET suspended_at = UTC_TIMESTAMP(3), suspension_reason = ? "
            "WHERE user_id = ? AND suspended_at IS NULL",
            {Param::textOrNull(reason.substr(0, 200)),
             Param::of(static_cast<unsigned long long>(userId))},
            "trading suspension")
        : executeWrite(connection_,
            "UPDATE trading_accounts SET suspended_at = NULL, suspension_reason = NULL "
            "WHERE user_id = ? AND suspended_at IS NOT NULL",
            {Param::of(static_cast<unsigned long long>(userId))},
            "trading suspension");

    if (result.affectedRows != 1) {
        return false;
    }

    insertAudit(connection_, actorUserId,
                suspended ? "trading.suspended" : "trading.reinstated",
                "user", std::to_string(userId), reason.substr(0, 500));

    scope.commit();
    return true;
}

std::vector<TradingSuspension> Database::loadTradingSuspensions() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<TradingSuspension> suspensions;
    for (const auto& row : queryRows(connection_,
            "SELECT t.user_id, u.username, t.suspension_reason, t.suspended_at "
            "FROM trading_accounts t JOIN users u ON u.user_id = t.user_id "
            "WHERE t.suspended_at IS NOT NULL ORDER BY t.suspended_at DESC")) {
        TradingSuspension suspension;
        suspension.userId = asUnsigned(row[0]);
        suspension.username = asText(row[1]);
        suspension.reason = asText(row[2]);
        suspension.since = asTime(row[3]);
        suspensions.push_back(std::move(suspension));
    }
    return suspensions;
}

std::map<std::uint64_t, AccountId> Database::loadUserPaymentAccounts() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::map<std::uint64_t, AccountId> accounts;
    for (const auto& row : queryRows(connection_,
            "SELECT user_id, account_id FROM users WHERE account_id IS NOT NULL")) {
        accounts[asUnsigned(row[0])] = static_cast<AccountId>(asUnsigned(row[1]));
    }
    return accounts;
}

SurveillanceDashboard Database::loadSurveillanceDashboard() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    SurveillanceDashboard dashboard;

    for (const auto& row : queryRows(connection_,
            "SELECT status, COUNT(*) FROM surveillance_alerts GROUP BY status")) {
        const std::string status = asText(row[0]);
        const auto count = static_cast<std::size_t>(asUnsigned(row[1]));
        if (status == "open") dashboard.open = count;
        else if (status == "investigating") dashboard.investigating = count;
        else if (status == "escalated") dashboard.escalated = count;
        else if (status == "closed") dashboard.closed = count;
    }

    for (const auto& row : queryRows(connection_,
            "SELECT alert_type, COUNT(*) FROM surveillance_alerts "
            "WHERE status <> 'closed' GROUP BY alert_type")) {
        dashboard.activeByType[asText(row[0])] = static_cast<std::size_t>(asUnsigned(row[1]));
    }

    dashboard.last24Hours = static_cast<std::size_t>(asUnsigned(queryRows(connection_,
        "SELECT COUNT(*) FROM surveillance_alerts "
        "WHERE created_at >= UTC_TIMESTAMP(3) - INTERVAL 1 DAY").front()[0]));

    dashboard.asmStocks = static_cast<std::size_t>(asUnsigned(queryRows(connection_,
        "SELECT COUNT(*) FROM instruments WHERE surveillance_stage <> 'none'").front()[0]));

    dashboard.suspendedAccounts = static_cast<std::size_t>(asUnsigned(queryRows(connection_,
        "SELECT COUNT(*) FROM trading_accounts WHERE suspended_at IS NOT NULL").front()[0]));

    return dashboard;
}

// =====================================================
// Market integrity (Milestone 35)
// =====================================================

bool Database::setInstrumentHalt(
    const std::string& symbol,
    bool halted,
    const std::string& reason,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (!validSymbol(symbol)) {
        return false;
    }

    TransactionScope scope(connection_);
    if (queryRows(connection_, "SELECT 1 FROM instruments WHERE symbol = " + quotedSymbol(symbol) +
                               " FOR UPDATE").empty()) {
        return false;
    }

    executeWrite(connection_,
        "UPDATE instruments SET trading_halted = ?, halt_reason = ? WHERE symbol = ?",
        {Param::of(static_cast<unsigned long long>(halted ? 1 : 0)),
         halted ? Param::textOrNull(reason.substr(0, 200)) : Param{},
         Param::of(symbol)},
        "instrument halt");

    insertAudit(connection_, actorUserId, halted ? "market.stock_halted" : "market.stock_resumed",
                "instrument", symbol, reason.substr(0, 500));
    scope.commit();
    return true;
}

bool Database::setTradingWindow(
    const std::string& symbol,
    bool closed,
    const std::string& reason,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (!validSymbol(symbol)) {
        return false;
    }

    TransactionScope scope(connection_);
    if (queryRows(connection_, "SELECT 1 FROM instruments WHERE symbol = " + quotedSymbol(symbol) +
                               " FOR UPDATE").empty()) {
        return false;
    }

    executeWrite(connection_,
        "UPDATE instruments SET trading_window_closed = ?, trading_window_reason = ? WHERE symbol = ?",
        {Param::of(static_cast<unsigned long long>(closed ? 1 : 0)),
         closed ? Param::textOrNull(reason.substr(0, 200)) : Param{},
         Param::of(symbol)},
        "trading window");

    insertAudit(connection_, actorUserId,
                closed ? "insider.window_closed" : "insider.window_opened",
                "instrument", symbol, reason.substr(0, 500));
    scope.commit();
    return true;
}

DesignatedPersonResult Database::addDesignatedPerson(
    std::uint64_t userId,
    const std::string& symbol,
    const std::string& relation,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (relation.empty() || relation.size() > 100) {
        throw std::invalid_argument("Relation must be 1-100 bytes.");
    }
    if (!validSymbol(symbol) ||
        queryRows(connection_, "SELECT 1 FROM instruments WHERE symbol = " + quotedSymbol(symbol)).empty()) {
        return DesignatedPersonResult::UnknownSymbol;
    }
    if (queryRows(connection_, "SELECT 1 FROM users WHERE user_id = " + std::to_string(userId)).empty()) {
        return DesignatedPersonResult::UnknownUser;
    }

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_,
        "INSERT IGNORE INTO designated_persons (user_id, symbol, relation, added_by_user_id, created_at) "
        "VALUES (?, ?, ?, ?, UTC_TIMESTAMP(3))",
        {Param::of(static_cast<unsigned long long>(userId)),
         Param::of(symbol),
         Param::of(relation),
         Param::of(actorUserId)},
        "designated person");
    if (result.affectedRows != 1) {
        return DesignatedPersonResult::AlreadyDesignated;
    }

    insertAudit(connection_, actorUserId, "insider.designated", "user", std::to_string(userId),
                symbol + ": " + relation);
    scope.commit();
    return DesignatedPersonResult::Added;
}

bool Database::removeDesignatedPerson(
    std::uint64_t userId,
    const std::string& symbol,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_,
        "DELETE FROM designated_persons WHERE user_id = ? AND symbol = ?",
        {Param::of(static_cast<unsigned long long>(userId)), Param::of(symbol)},
        "designated person removal");
    if (result.affectedRows != 1) {
        return false;
    }

    insertAudit(connection_, actorUserId, "insider.removed", "user", std::to_string(userId), symbol);
    scope.commit();
    return true;
}

std::vector<DesignatedPerson> Database::loadDesignatedPersons() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<DesignatedPerson> people;
    for (const auto& row : queryRows(connection_,
            "SELECT d.user_id, u.username, d.symbol, d.relation, d.created_at "
            "FROM designated_persons d JOIN users u ON u.user_id = d.user_id "
            "ORDER BY d.symbol, d.created_at")) {
        DesignatedPerson person;
        person.userId = asUnsigned(row[0]);
        person.username = asText(row[1]);
        person.symbol = asText(row[2]);
        person.relation = asText(row[3]);
        person.createdAt = asTime(row[4]);
        people.push_back(std::move(person));
    }
    return people;
}

std::uint64_t Database::insertMarketHalt(
    Timestamp endsAt,
    const std::string& reason,
    int circuitLevel,
    std::optional<std::uint64_t> actorUserId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);

    // A new halt replaces one that is still running.
    executeWrite(connection_,
        "UPDATE market_halts SET ends_at = UTC_TIMESTAMP(3) "
        "WHERE ends_at > UTC_TIMESTAMP(3) AND starts_at <= UTC_TIMESTAMP(3)",
        {}, "market halt replace");

    const std::string insertSql =
        "INSERT INTO market_halts (reason, circuit_level, starts_at, ends_at, created_by_user_id) "
        "VALUES (?, ?, UTC_TIMESTAMP(3), " + sqlTime(endsAt) + ", ?)";
    const auto result = executeWrite(connection_, insertSql.c_str(),
        {Param::of(reason.substr(0, 200)),
         Param::ofSigned(circuitLevel),
         Param::of(actorUserId)},
        "market halt");

    insertAudit(connection_, actorUserId, "market.halted", "market_halt",
                std::to_string(result.insertId), reason.substr(0, 500));
    scope.commit();
    return result.insertId;
}

bool Database::endMarketHalt(std::optional<std::uint64_t> actorUserId, const std::string& reason) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_,
        "UPDATE market_halts SET ends_at = UTC_TIMESTAMP(3), ended_early_by_user_id = ? "
        "WHERE ends_at > UTC_TIMESTAMP(3) AND starts_at <= UTC_TIMESTAMP(3)",
        {Param::of(actorUserId)},
        "market resume");
    if (result.affectedRows == 0) {
        return false;
    }

    insertAudit(connection_, actorUserId, "market.resumed", "market_halt", "", reason.substr(0, 500));
    scope.commit();
    return true;
}

std::optional<MarketHalt> Database::loadActiveMarketHalt() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(connection_,
        "SELECT halt_id, reason, circuit_level, starts_at, ends_at FROM market_halts "
        "WHERE ends_at > UTC_TIMESTAMP(3) AND starts_at <= UTC_TIMESTAMP(3) "
        "ORDER BY halt_id DESC LIMIT 1");
    if (rows.empty()) {
        return std::nullopt;
    }

    MarketHalt halt;
    halt.haltId = asUnsigned(rows.front()[0]);
    halt.reason = asText(rows.front()[1]);
    halt.circuitLevel = static_cast<int>(asSigned(rows.front()[2]));
    halt.startsAt = asTime(rows.front()[3]);
    halt.endsAt = asTime(rows.front()[4]);
    return halt;
}

int Database::highestCircuitLevelSince(Timestamp since) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const auto rows = queryRows(connection_,
        "SELECT COALESCE(MAX(circuit_level), 0) FROM market_halts WHERE starts_at >= " + sqlTime(since));
    return static_cast<int>(asSigned(rows.front()[0]));
}

void Database::setKillSwitch(std::uint64_t userId, Timestamp until) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);
    executeWrite(connection_,
        "INSERT IGNORE INTO trading_accounts (user_id, cash_paise, blocked_paise, created_at) "
        "VALUES (?, 0, 0, UTC_TIMESTAMP(3))",
        {Param::of(static_cast<unsigned long long>(userId))},
        "trading account");
    const std::string updateSql =
        "UPDATE trading_accounts SET kill_switch_until = " + sqlTime(until) + " WHERE user_id = ?";
    executeWrite(connection_, updateSql.c_str(),
        {Param::of(static_cast<unsigned long long>(userId))},
        "kill switch");
    insertAudit(connection_, userId, "trading.kill_switch", "user", std::to_string(userId),
                "Trading blocked by the customer until the next trading day");
    scope.commit();
}

std::map<std::uint64_t, Timestamp> Database::loadActiveKillSwitches() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::map<std::uint64_t, Timestamp> switches;
    for (const auto& row : queryRows(connection_,
            "SELECT user_id, kill_switch_until FROM trading_accounts "
            "WHERE kill_switch_until > UTC_TIMESTAMP(3)")) {
        switches[asUnsigned(row[0])] = asTime(row[1]);
    }
    return switches;
}

std::vector<DailyVolume> Database::loadDailyVolumes(Timestamp since) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<DailyVolume> volumes;
    for (const auto& row : queryRows(connection_,
            "SELECT symbol, DATE_FORMAT(executed_at + INTERVAL 330 MINUTE, '%Y-%m-%d') AS ist_day, "
            "SUM(quantity) FROM exchange_trades WHERE executed_at >= " + sqlTime(since) +
            " GROUP BY symbol, ist_day")) {
        DailyVolume volume;
        volume.symbol = asText(row[0]);
        volume.day = asText(row[1]);
        volume.quantity = asSigned(row[2]);
        volumes.push_back(std::move(volume));
    }
    return volumes;
}

// =====================================================
// Investor features (Milestone 36)
// =====================================================

namespace {

Param ofPaise(Paise value) {
    return Param::ofSigned(static_cast<long long>(value));
}

Param ofOptionalPaise(const std::optional<Paise>& value) {
    return value.has_value() ? ofPaise(*value) : Param{};
}

std::optional<Paise> optionalPaise(const std::optional<std::string>& value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return static_cast<Paise>(asSigned(value));
}

const char* gttColumns =
    "SELECT gtt_id, user_id, symbol, gtt_type, side, quantity, trigger_paise, limit_paise, "
    "target_trigger_paise, target_limit_paise, reference_paise, status, status_reason, order_id, "
    "triggered_leg, created_at, expires_at, updated_at FROM gtt_orders ";

GttOrder gttFromRow(const Row& row) {
    GttOrder gtt;
    gtt.gttId = asUnsigned(row[0]);
    gtt.userId = asUnsigned(row[1]);
    gtt.symbol = asText(row[2]);
    gtt.type = asText(row[3]);
    gtt.side = asText(row[4]);
    gtt.quantity = asSigned(row[5]);
    gtt.trigger = static_cast<Paise>(asSigned(row[6]));
    gtt.limit = static_cast<Paise>(asSigned(row[7]));
    gtt.targetTrigger = optionalPaise(row[8]);
    gtt.targetLimit = optionalPaise(row[9]);
    gtt.reference = static_cast<Paise>(asSigned(row[10]));
    gtt.status = asText(row[11]);
    gtt.statusReason = asText(row[12]);
    if (row[13].has_value()) {
        gtt.orderId = asUnsigned(row[13]);
    }
    gtt.triggeredLeg = asText(row[14]);
    gtt.createdAt = asTime(row[15]);
    gtt.expiresAt = asTime(row[16]);
    gtt.updatedAt = asTime(row[17]);
    return gtt;
}

const char* sipColumns =
    "SELECT p.sip_id, p.user_id, p.symbol, p.amount_paise, p.frequency, p.status, p.next_run_at, "
    "p.created_at, "
    "(SELECT COUNT(*) FROM sip_runs r WHERE r.sip_id = p.sip_id AND r.status = 'placed'), "
    "(SELECT COALESCE(SUM(o.filled_value_paise), 0) FROM sip_runs r "
    " JOIN exchange_orders o ON o.order_id = r.order_id WHERE r.sip_id = p.sip_id) "
    "FROM sip_plans p ";

SipPlan sipFromRow(const Row& row) {
    SipPlan sip;
    sip.sipId = asUnsigned(row[0]);
    sip.userId = asUnsigned(row[1]);
    sip.symbol = asText(row[2]);
    sip.amount = static_cast<Paise>(asSigned(row[3]));
    sip.frequency = asText(row[4]);
    sip.status = asText(row[5]);
    sip.nextRunAt = asTime(row[6]);
    sip.createdAt = asTime(row[7]);
    sip.instalments = static_cast<std::size_t>(asUnsigned(row[8]));
    sip.invested = static_cast<Paise>(asSigned(row[9]));
    return sip;
}

const char* corporateColumns =
    "SELECT action_id, symbol, action_type, dividend_paise, ratio_from, ratio_to, "
    "DATE_FORMAT(record_date, '%Y-%m-%d'), notes, status, announced_at, executed_at "
    "FROM corporate_actions ";

CorporateAction corporateFromRow(const Row& row) {
    CorporateAction action;
    action.actionId = asUnsigned(row[0]);
    action.symbol = asText(row[1]);
    action.type = asText(row[2]);
    action.dividendPerShare = optionalPaise(row[3]);
    action.ratioFrom = row[4].has_value() ? static_cast<int>(asSigned(row[4])) : 0;
    action.ratioTo = row[5].has_value() ? static_cast<int>(asSigned(row[5])) : 0;
    action.recordDate = asText(row[6]);
    action.notes = asText(row[7]);
    action.status = asText(row[8]);
    action.announcedAt = asTime(row[9]);
    action.executedAt = asOptionalTime(row[10]);
    return action;
}

} // namespace

std::vector<UserTrade> Database::loadUserTradesBetween(std::uint64_t userId, Timestamp from, Timestamp to) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<UserTrade> trades;
    for (const auto& row : queryRows(connection_,
            std::string(tradeColumns) +
            ", c.side, c.brokerage_paise, c.stt_paise, c.exchange_charge_paise, "
            "c.sebi_fee_paise, c.stamp_duty_paise, c.gst_paise, c.total_paise "
            "FROM exchange_trades t JOIN trade_charges c "
            "ON c.trade_id = t.trade_id AND c.user_id = " + std::to_string(userId) +
            " WHERE t.executed_at >= " + sqlTime(from) + " AND t.executed_at < " + sqlTime(to) +
            " ORDER BY t.executed_at ASC, t.trade_id ASC")) {
        UserTrade item;
        item.trade = tradeFromRow(row);
        item.side = asText(row[11]);
        item.charges.tradeId = item.trade.tradeId;
        item.charges.userId = userId;
        item.charges.side = item.side;
        item.charges.brokerage = static_cast<Paise>(asSigned(row[12]));
        item.charges.stt = static_cast<Paise>(asSigned(row[13]));
        item.charges.exchangeCharge = static_cast<Paise>(asSigned(row[14]));
        item.charges.sebiFee = static_cast<Paise>(asSigned(row[15]));
        item.charges.stampDuty = static_cast<Paise>(asSigned(row[16]));
        item.charges.gst = static_cast<Paise>(asSigned(row[17]));
        item.charges.total = static_cast<Paise>(asSigned(row[18]));
        trades.push_back(std::move(item));
    }
    return trades;
}

// ---------------- GTT ----------------

std::uint64_t Database::insertGtt(const GttOrder& gtt) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const std::string sql =
        "INSERT INTO gtt_orders (user_id, symbol, gtt_type, side, quantity, trigger_paise, limit_paise, "
        "target_trigger_paise, target_limit_paise, reference_paise, status, created_at, expires_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', UTC_TIMESTAMP(3), " + sqlTime(gtt.expiresAt) +
        ", UTC_TIMESTAMP(3))";

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_, sql.c_str(),
        {Param::of(static_cast<unsigned long long>(gtt.userId)),
         Param::of(gtt.symbol),
         Param::of(gtt.type),
         Param::of(gtt.side),
         Param::ofSigned(gtt.quantity),
         ofPaise(gtt.trigger),
         ofPaise(gtt.limit),
         ofOptionalPaise(gtt.targetTrigger),
         ofOptionalPaise(gtt.targetLimit),
         ofPaise(gtt.reference)},
        "gtt");
    insertAudit(connection_, gtt.userId, "gtt.created", "gtt", std::to_string(result.insertId),
                gtt.type + " " + gtt.side + " " + std::to_string(gtt.quantity) + " " + gtt.symbol);
    scope.commit();
    return result.insertId;
}

std::vector<GttOrder> Database::loadActiveGtts() const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    std::vector<GttOrder> gtts;
    for (const auto& row : queryRows(connection_,
            std::string(gttColumns) + "WHERE status = 'active' ORDER BY gtt_id")) {
        gtts.push_back(gttFromRow(row));
    }
    return gtts;
}

std::vector<GttOrder> Database::loadUserGtts(std::uint64_t userId, std::size_t limit) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }
    std::vector<GttOrder> gtts;
    for (const auto& row : queryRows(connection_,
            std::string(gttColumns) + "WHERE user_id = " + std::to_string(userId) +
            " ORDER BY (status = 'active') DESC, gtt_id DESC LIMIT " + std::to_string(limit))) {
        gtts.push_back(gttFromRow(row));
    }
    return gtts;
}

std::optional<GttOrder> Database::findGtt(std::uint64_t gttId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    const auto rows = queryRows(connection_, std::string(gttColumns) + "WHERE gtt_id = " + std::to_string(gttId));
    if (rows.empty()) {
        return std::nullopt;
    }
    return gttFromRow(rows.front());
}

bool Database::closeGtt(
    std::uint64_t gttId,
    const std::string& status,
    const std::string& reason,
    std::optional<std::uint64_t> orderId,
    const std::string& leg
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (status != "triggered" && status != "cancelled" && status != "expired" && status != "rejected") {
        throw std::invalid_argument("Unknown GTT status.");
    }

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_,
        "UPDATE gtt_orders SET status = ?, status_reason = ?, order_id = ?, triggered_leg = ?, "
        "updated_at = UTC_TIMESTAMP(3) WHERE gtt_id = ? AND status = 'active'",
        {Param::of(status),
         Param::textOrNull(reason.substr(0, 200)),
         Param::of(orderId),
         Param::textOrNull(leg),
         Param::of(static_cast<unsigned long long>(gttId))},
        "gtt close");
    if (result.affectedRows != 1) {
        return false;
    }
    scope.commit();
    return true;
}

std::vector<std::uint64_t> Database::expireGtts(Timestamp now) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);
    std::vector<std::uint64_t> ids;
    for (const auto& row : queryRows(connection_,
            "SELECT gtt_id FROM gtt_orders WHERE status = 'active' AND expires_at <= " + sqlTime(now) +
            " FOR UPDATE")) {
        ids.push_back(asUnsigned(row[0]));
    }
    if (!ids.empty()) {
        const std::string sql =
            "UPDATE gtt_orders SET status = 'expired', status_reason = 'Validity of one year ended', "
            "updated_at = UTC_TIMESTAMP(3) WHERE status = 'active' AND expires_at <= " + sqlTime(now);
        executeWrite(connection_, sql.c_str(), {}, "gtt expiry");
    }
    scope.commit();
    return ids;
}

// ---------------- SIP ----------------

std::uint64_t Database::insertSip(
    std::uint64_t userId,
    const std::string& symbol,
    Paise amount,
    const std::string& frequency,
    Timestamp firstRun
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    const std::string sql =
        "INSERT INTO sip_plans (user_id, symbol, amount_paise, frequency, status, next_run_at, "
        "created_at, updated_at) VALUES (?, ?, ?, ?, 'active', " + sqlTime(firstRun) +
        ", UTC_TIMESTAMP(3), UTC_TIMESTAMP(3))";

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_, sql.c_str(),
        {Param::of(static_cast<unsigned long long>(userId)), Param::of(symbol), ofPaise(amount),
         Param::of(frequency)},
        "sip");
    insertAudit(connection_, userId, "sip.created", "sip", std::to_string(result.insertId),
                frequency + " " + symbol);
    scope.commit();
    return result.insertId;
}

std::vector<SipPlan> Database::loadUserSips(std::uint64_t userId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    std::vector<SipPlan> sips;
    for (const auto& row : queryRows(connection_,
            std::string(sipColumns) + "WHERE p.user_id = " + std::to_string(userId) +
            " ORDER BY (p.status = 'cancelled'), p.sip_id DESC LIMIT 200")) {
        sips.push_back(sipFromRow(row));
    }
    return sips;
}

std::optional<SipPlan> Database::findSip(std::uint64_t sipId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    const auto rows = queryRows(connection_, std::string(sipColumns) + "WHERE p.sip_id = " + std::to_string(sipId));
    if (rows.empty()) {
        return std::nullopt;
    }
    return sipFromRow(rows.front());
}

bool Database::setSipStatus(std::uint64_t sipId, const std::string& status, std::optional<Timestamp> nextRunAt) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (status != "active" && status != "paused" && status != "cancelled") {
        throw std::invalid_argument("Unknown SIP status.");
    }

    const std::string sql =
        "UPDATE sip_plans SET status = ?, updated_at = UTC_TIMESTAMP(3)" +
        (nextRunAt.has_value() ? ", next_run_at = " + sqlTime(*nextRunAt) : std::string()) +
        " WHERE sip_id = ? AND status <> 'cancelled' AND status <> ?";

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_, sql.c_str(),
        {Param::of(status), Param::of(static_cast<unsigned long long>(sipId)), Param::of(status)},
        "sip status");
    if (result.affectedRows != 1) {
        return false;
    }
    scope.commit();
    return true;
}

std::vector<SipPlan> Database::loadDueSips(Timestamp now) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    std::vector<SipPlan> sips;
    for (const auto& row : queryRows(connection_,
            std::string(sipColumns) + "WHERE p.status = 'active' AND p.next_run_at <= " + sqlTime(now) +
            " ORDER BY p.next_run_at, p.sip_id LIMIT 500")) {
        sips.push_back(sipFromRow(row));
    }
    return sips;
}

void Database::recordSipRun(
    std::uint64_t sipId,
    const std::string& status,
    std::optional<std::uint64_t> orderId,
    std::int64_t quantity,
    const std::string& message,
    Timestamp nextRunAt
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);
    executeWrite(connection_,
        "INSERT INTO sip_runs (sip_id, run_at, status, order_id, quantity, message) "
        "VALUES (?, UTC_TIMESTAMP(3), ?, ?, ?, ?)",
        {Param::of(static_cast<unsigned long long>(sipId)), Param::of(status), Param::of(orderId),
         Param::ofSigned(quantity), Param::of(message.substr(0, 200))},
        "sip run");
    const std::string sql =
        "UPDATE sip_plans SET next_run_at = " + sqlTime(nextRunAt) +
        ", updated_at = UTC_TIMESTAMP(3) WHERE sip_id = ?";
    executeWrite(connection_, sql.c_str(), {Param::of(static_cast<unsigned long long>(sipId))}, "sip next run");
    scope.commit();
}

std::vector<SipRun> Database::loadSipRuns(std::uint64_t sipId, std::size_t limit) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    if (limit == 0 || limit > 500) {
        throw std::invalid_argument("Limit must be 1-500.");
    }
    std::vector<SipRun> runs;
    for (const auto& row : queryRows(connection_,
            "SELECT run_id, sip_id, run_at, status, order_id, quantity, message FROM sip_runs "
            "WHERE sip_id = " + std::to_string(sipId) + " ORDER BY run_id DESC LIMIT " + std::to_string(limit))) {
        SipRun run;
        run.runId = asUnsigned(row[0]);
        run.sipId = asUnsigned(row[1]);
        run.runAt = asTime(row[2]);
        run.status = asText(row[3]);
        if (row[4].has_value()) {
            run.orderId = asUnsigned(row[4]);
        }
        run.quantity = asSigned(row[5]);
        run.message = asText(row[6]);
        runs.push_back(std::move(run));
    }
    return runs;
}

// ---------------- Corporate actions ----------------

std::uint64_t Database::insertCorporateAction(const CorporateAction& action, std::optional<std::uint64_t> actorUserId) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);
    const auto result = executeWrite(connection_,
        "INSERT INTO corporate_actions (symbol, action_type, dividend_paise, ratio_from, ratio_to, "
        "record_date, notes, status, announced_at, created_by_user_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'announced', UTC_TIMESTAMP(3), ?)",
        {Param::of(action.symbol),
         Param::of(action.type),
         ofOptionalPaise(action.dividendPerShare),
         action.type == "dividend" ? Param{} : Param::ofSigned(action.ratioFrom),
         action.type == "dividend" ? Param{} : Param::ofSigned(action.ratioTo),
         Param::of(action.recordDate),
         Param::textOrNull(action.notes.substr(0, 200)),
         Param::of(actorUserId)},
        "corporate action");
    insertAudit(connection_, actorUserId, "corporate.announced", "corporate_action",
                std::to_string(result.insertId), action.type + " " + action.symbol);
    scope.commit();
    return result.insertId;
}

std::vector<CorporateAction> Database::loadCorporateActions(const std::string& symbol, const std::string& status) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::string where = "WHERE 1 = 1";
    if (!symbol.empty()) {
        if (!validSymbol(symbol)) {
            return {};
        }
        where += " AND symbol = " + quotedSymbol(symbol);
    }
    if (!status.empty()) {
        if (status != "announced" && status != "executed" && status != "cancelled") {
            throw std::invalid_argument("Unknown status.");
        }
        where += " AND status = '" + status + "'";
    }

    std::vector<CorporateAction> actions;
    for (const auto& row : queryRows(connection_,
            std::string(corporateColumns) + where + " ORDER BY action_id DESC LIMIT 200")) {
        actions.push_back(corporateFromRow(row));
    }
    return actions;
}

std::optional<CorporateAction> Database::findCorporateAction(std::uint64_t actionId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }
    const auto rows = queryRows(connection_,
        std::string(corporateColumns) + "WHERE action_id = " + std::to_string(actionId));
    if (rows.empty()) {
        return std::nullopt;
    }
    return corporateFromRow(rows.front());
}

CorporateActionResult Database::cancelCorporateAction(std::uint64_t actionId, std::optional<std::uint64_t> actorUserId) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);
    const auto rows = queryRows(connection_,
        "SELECT status FROM corporate_actions WHERE action_id = " + std::to_string(actionId) + " FOR UPDATE");
    if (rows.empty()) {
        return CorporateActionResult::NotFound;
    }
    if (asText(rows.front()[0]) != "announced") {
        return CorporateActionResult::NotAnnounced;
    }
    executeWrite(connection_, "UPDATE corporate_actions SET status = 'cancelled' WHERE action_id = ?",
                 {Param::of(static_cast<unsigned long long>(actionId))}, "corporate cancel");
    insertAudit(connection_, actorUserId, "corporate.cancelled", "corporate_action", std::to_string(actionId), "");
    scope.commit();
    return CorporateActionResult::Done;
}

CorporateActionResult Database::executeCorporateAction(
    std::uint64_t actionId,
    std::optional<std::uint64_t> actorUserId,
    CorporateActionOutcome& outcome
) {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    TransactionScope scope(connection_);

    const auto actionRows = queryRows(connection_,
        std::string(corporateColumns) + "WHERE action_id = " + std::to_string(actionId) + " FOR UPDATE");
    if (actionRows.empty()) {
        return CorporateActionResult::NotFound;
    }
    const CorporateAction action = corporateFromRow(actionRows.front());
    if (action.status != "announced") {
        return CorporateActionResult::NotAnnounced;
    }

    const std::string symbol = quotedSymbol(action.symbol);
    const auto holders = queryRows(connection_,
        "SELECT user_id, quantity, blocked_quantity FROM holdings WHERE symbol = " + symbol +
        " AND quantity > 0 ORDER BY user_id FOR UPDATE");

    outcome = CorporateActionOutcome{};

    for (const auto& holder : holders) {
        const std::uint64_t userId = asUnsigned(holder[0]);
        const std::int64_t quantity = asSigned(holder[1]);
        Paise gross = 0;
        Paise tds = 0;
        std::int64_t added = 0;

        if (action.type == "dividend") {
            gross = quantity * action.dividendPerShare.value_or(0);
            // Companies deduct 10% TDS when a holder's dividend is over Rs 5,000.
            tds = gross > 500'000 ? (gross + 5) / 10 : 0;
            const Paise net = gross - tds;

            if (net > 0) {
                executeWrite(connection_,
                    "INSERT IGNORE INTO trading_accounts (user_id, cash_paise, blocked_paise, created_at) "
                    "VALUES (?, 0, 0, UTC_TIMESTAMP(3))",
                    {Param::of(static_cast<unsigned long long>(userId))}, "trading account");
                const auto cash = queryRows(connection_,
                    "SELECT cash_paise FROM trading_accounts WHERE user_id = " + std::to_string(userId) + " FOR UPDATE");
                const Paise balance = static_cast<Paise>(asSigned(cash.front()[0])) + net;
                executeWrite(connection_, "UPDATE trading_accounts SET cash_paise = ? WHERE user_id = ?",
                             {ofPaise(balance), Param::of(static_cast<unsigned long long>(userId))}, "dividend cash");
                executeWrite(connection_,
                    "INSERT INTO trading_ledger (user_id, entry_type, direction, amount_paise, "
                    "balance_after_paise, created_at) VALUES (?, 'dividend', 'credit', ?, ?, UTC_TIMESTAMP(3))",
                    {Param::of(static_cast<unsigned long long>(userId)), ofPaise(net), ofPaise(balance)},
                    "dividend ledger");
            }
            outcome.gross += gross;
            outcome.tds += tds;
            outcome.net += net;
        }
        else {
            if (asSigned(holder[2]) != 0) {
                throw std::runtime_error("Shares are blocked by open orders; cancel them first.");
            }
            added = action.type == "split"
                ? quantity * action.ratioTo / action.ratioFrom - quantity
                : quantity * action.ratioTo / action.ratioFrom;
            if (added > 0) {
                executeWrite(connection_,
                    "UPDATE holdings SET quantity = quantity + ?, updated_at = UTC_TIMESTAMP(3) "
                    "WHERE user_id = ? AND symbol = ?",
                    {Param::ofSigned(added), Param::of(static_cast<unsigned long long>(userId)), Param::of(action.symbol)},
                    "corporate holdings");
            }
            outcome.sharesAdded += added;
        }

        executeWrite(connection_,
            "INSERT INTO corporate_action_entitlements (action_id, user_id, quantity_held, shares_added, "
            "gross_paise, tds_paise, net_paise, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(3))",
            {Param::of(static_cast<unsigned long long>(actionId)), Param::of(static_cast<unsigned long long>(userId)),
             Param::ofSigned(quantity), Param::ofSigned(added), ofPaise(gross), ofPaise(tds), ofPaise(gross - tds)},
            "entitlement");
        ++outcome.holders;
    }

    // A split or bonus divides the price: adjust the previous close (the
    // price band follows) and the index base so the index does not jump.
    const auto prices = queryRows(connection_,
        "SELECT previous_close_paise, COALESCE(base_price_paise, previous_close_paise) FROM instruments "
        "WHERE symbol = " + symbol + " FOR UPDATE");
    outcome.newPreviousClose = static_cast<Paise>(asSigned(prices.front()[0]));
    outcome.newBasePrice = static_cast<Paise>(asSigned(prices.front()[1]));
    if (action.type != "dividend") {
        const long double factor = action.type == "split"
            ? static_cast<long double>(action.ratioFrom) / action.ratioTo
            : static_cast<long double>(action.ratioFrom) / (action.ratioFrom + action.ratioTo);
        const auto adjust = [&](Paise price) {
            const Paise adjusted = static_cast<Paise>(std::llround(price * factor / 5.0L)) * 5;   // whole ticks
            return std::max<Paise>(5, adjusted);
        };
        outcome.newPreviousClose = adjust(outcome.newPreviousClose);
        outcome.newBasePrice = adjust(outcome.newBasePrice);
        executeWrite(connection_,
            "UPDATE instruments SET previous_close_paise = ?, base_price_paise = ? WHERE symbol = ?",
            {ofPaise(outcome.newPreviousClose), ofPaise(outcome.newBasePrice), Param::of(action.symbol)},
            "corporate price adjustment");
    }

    executeWrite(connection_,
        "UPDATE corporate_actions SET status = 'executed', executed_at = UTC_TIMESTAMP(3) WHERE action_id = ?",
        {Param::of(static_cast<unsigned long long>(actionId))}, "corporate executed");
    insertAudit(connection_, actorUserId, "corporate.executed", "corporate_action", std::to_string(actionId),
                action.type + " " + action.symbol + ": " + std::to_string(outcome.holders) + " holder(s)");

    scope.commit();
    return CorporateActionResult::Done;
}

std::vector<Entitlement> Database::loadUserEntitlements(std::uint64_t userId) const {
    if (connection_ == nullptr) {
        throw std::runtime_error("Database is not connected.");
    }

    std::vector<Entitlement> entitlements;
    for (const auto& row : queryRows(connection_,
            "SELECT a.action_id, a.symbol, a.action_type, a.dividend_paise, a.ratio_from, a.ratio_to, "
            "DATE_FORMAT(a.record_date, '%Y-%m-%d'), a.notes, a.status, a.announced_at, a.executed_at, "
            "e.quantity_held, e.shares_added, e.gross_paise, e.tds_paise, e.net_paise, e.created_at "
            "FROM corporate_action_entitlements e JOIN corporate_actions a ON a.action_id = e.action_id "
            "WHERE e.user_id = " + std::to_string(userId) + " ORDER BY e.created_at, a.action_id")) {
        Entitlement entitlement;
        entitlement.action = corporateFromRow(row);
        entitlement.quantityHeld = asSigned(row[11]);
        entitlement.sharesAdded = asSigned(row[12]);
        entitlement.gross = static_cast<Paise>(asSigned(row[13]));
        entitlement.tds = static_cast<Paise>(asSigned(row[14]));
        entitlement.net = static_cast<Paise>(asSigned(row[15]));
        entitlement.creditedAt = asTime(row[16]);
        entitlements.push_back(std::move(entitlement));
    }
    return entitlements;
}

} // END finshield::database
