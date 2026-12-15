
#include "finshield/database/database.hpp"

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
} // END finshield::database
