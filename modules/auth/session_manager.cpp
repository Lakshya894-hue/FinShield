#include "finshield/auth/session_manager.hpp"

#include <sodium.h>

#include <array>
#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include <string>

namespace finshield::auth {

namespace {

constexpr std::size_t tokenBytes = 32;
constexpr std::size_t tokenHashBytes = 32;
constexpr std::size_t tokenHexBytes = tokenBytes * 2;

constexpr std::chrono::hours sessionLifetime{24};

// ============================================
// Prepared Statement RAII
// ============================================

class StatementGuard {
public:
    explicit StatementGuard(MYSQL* connection)
        : statement_(mysql_stmt_init(connection)) {

        if (statement_ == nullptr) {
            throw std::runtime_error(
                "Failed to initialize session statement."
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

// ============================================
// Session Token Validation
// ============================================

bool validTokenFormat(std::string_view token) {

    if (token.size() != tokenHexBytes) {
        return false;
    }

    return std::all_of(
        token.begin(),
        token.end(),
        [](unsigned char character) {
            return std::isxdigit(character) != 0;
        }
    );
}

// ============================================
// BLAKE2b-256 Token Hash
// ============================================

std::array<unsigned char, tokenHashBytes> hashToken(
    std::string_view token
) {
    std::array<unsigned char, tokenHashBytes> hash{};

    if (crypto_generichash(
            hash.data(),
            hash.size(),
            reinterpret_cast<const unsigned char*>(token.data()),
            static_cast<unsigned long long>(token.size()),
            nullptr,
            0
        ) != 0) {

        throw std::runtime_error(
            "Failed to hash session token."
        );
    }

    return hash;
}

// ============================================
// UTC Timestamp Conversion
// ============================================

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
            "Failed to convert session expiration time."
        );
    }
#else
    if (gmtime_r(&rawTime, &calendarTime) == nullptr) {
        throw std::runtime_error(
            "Failed to convert session expiration time."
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

} // anonymous namespace

// ============================================
// Constructor
// ============================================

SessionManager::SessionManager(
    const database::DatabaseConfig& config
) {
    if (sodium_init() < 0) {
        throw std::runtime_error(
            "Failed to initialize libsodium."
        );
    }

    connection_ = mysql_init(nullptr);

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Failed to initialize session database connection."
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
            "Session database configuration failed: " + error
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
            "Session database charset configuration failed: " + error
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
            "Session database connection failed: " + error
        );
    }
}

// ============================================
// Destructor
// ============================================

SessionManager::~SessionManager() {
    if (connection_ != nullptr) {
        mysql_close(connection_);
        connection_ = nullptr;
    }
}

// ============================================
// Create Session
// ============================================

std::string SessionManager::createSession(
    std::uint64_t userId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Session database is not connected."
        );
    }

    if (userId == 0) {
        throw std::invalid_argument(
            "User ID must be positive."
        );
    }

    // Generate 256 bits of cryptographically secure randomness.
    std::array<unsigned char, tokenBytes> randomToken{};

    randombytes_buf(
        randomToken.data(),
        randomToken.size()
    );

    // Encode the raw token as 64 hexadecimal characters.
    std::array<char, tokenHexBytes + 1> encodedToken{};

    sodium_bin2hex(
        encodedToken.data(),
        encodedToken.size(),
        randomToken.data(),
        randomToken.size()
    );

    const std::string rawToken(encodedToken.data());

    // Only the token hash is stored in MySQL.
    const auto tokenHash = hashToken(rawToken);

    // Session expires after 24 hours.
    const Timestamp expiresAt =
        std::chrono::time_point_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now() + sessionLifetime
        );

    MYSQL_TIME expiration =
        toMysqlDateTime(expiresAt);

    StatementGuard statement(connection_);

    const char* sql =
        "INSERT INTO sessions "
        "(user_id, token_hash, expires_at) "
        "VALUES (?, ?, ?)";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing session creation failed"
        );
    }

    unsigned long long databaseUserId = userId;

    MYSQL_BIND parameters[3]{};

    // User ID.
    parameters[0].buffer_type = MYSQL_TYPE_LONGLONG;
    parameters[0].buffer = &databaseUserId;
    parameters[0].is_unsigned = 1;

    // Hashed token.
    parameters[1].buffer_type = MYSQL_TYPE_BLOB;
    parameters[1].buffer =
        const_cast<unsigned char*>(tokenHash.data());
    parameters[1].buffer_length =
        static_cast<unsigned long>(tokenHash.size());

    // Expiration time in UTC.
    parameters[2].buffer_type = MYSQL_TYPE_DATETIME;
    parameters[2].buffer = &expiration;
    parameters[2].buffer_length = sizeof(MYSQL_TIME);

    if (mysql_stmt_bind_param(
            statement.get(), parameters
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding session creation parameters failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Creating session failed"
        );
    }

    // Clear temporary random token bytes.
    sodium_memzero(
        randomToken.data(),
        randomToken.size()
    );

    return rawToken;
}

// ============================================
// Validate Session
// ============================================

std::optional<SessionIdentity> SessionManager::validateSession(
    std::string_view token
) const {

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Session database is not connected."
        );
    }

    if (!validTokenFormat(token)) {
        return std::nullopt;
    }

    const auto tokenHash = hashToken(token);

    StatementGuard statement(connection_);

    const char* sql =
        "SELECT u.user_id, u.username, u.email, u.role, "
        "u.account_id, u.is_active "
        "FROM sessions s "
        "INNER JOIN users u ON s.user_id = u.user_id "
        "WHERE s.token_hash = ? "
        "AND s.revoked_at IS NULL "
        "AND s.expires_at > UTC_TIMESTAMP(3) "
        "AND u.is_active = TRUE "
        "LIMIT 1";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing session validation failed"
        );
    }

    MYSQL_BIND parameter{};

    parameter.buffer_type = MYSQL_TYPE_BLOB;
    parameter.buffer =
        const_cast<unsigned char*>(tokenHash.data());
    parameter.buffer_length =
        static_cast<unsigned long>(tokenHash.size());

    if (mysql_stmt_bind_param(
            statement.get(), &parameter
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding session validation token failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Executing session validation failed"
        );
    }

    unsigned long long userId = 0;
    unsigned long long accountId = 0;

    char username[51]{};
    char email[255]{};
    char role[9]{};

    unsigned long usernameLength = 0;
    unsigned long emailLength = 0;
    unsigned long roleLength = 0;

    unsigned char active = 0;

    my_bool isNull[6]{};

    MYSQL_BIND results[6]{};

    results[0].buffer_type = MYSQL_TYPE_LONGLONG;
    results[0].buffer = &userId;
    results[0].is_unsigned = 1;
    results[0].is_null = &isNull[0];

    results[1].buffer_type = MYSQL_TYPE_STRING;
    results[1].buffer = username;
    results[1].buffer_length = sizeof(username);
    results[1].length = &usernameLength;
    results[1].is_null = &isNull[1];

    results[2].buffer_type = MYSQL_TYPE_STRING;
    results[2].buffer = email;
    results[2].buffer_length = sizeof(email);
    results[2].length = &emailLength;
    results[2].is_null = &isNull[2];

    results[3].buffer_type = MYSQL_TYPE_STRING;
    results[3].buffer = role;
    results[3].buffer_length = sizeof(role);
    results[3].length = &roleLength;
    results[3].is_null = &isNull[3];

    results[4].buffer_type = MYSQL_TYPE_LONGLONG;
    results[4].buffer = &accountId;
    results[4].is_unsigned = 1;
    results[4].is_null = &isNull[4];

    results[5].buffer_type = MYSQL_TYPE_TINY;
    results[5].buffer = &active;
    results[5].is_unsigned = 1;
    results[5].is_null = &isNull[5];

    if (mysql_stmt_bind_result(
            statement.get(), results
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding session validation results failed"
        );
    }

    if (mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Storing session validation result failed"
        );
    }

    const int fetchResult =
        mysql_stmt_fetch(statement.get());

    if (fetchResult == MYSQL_NO_DATA) {
        return std::nullopt;
    }

    if (fetchResult != 0) {
        checkStatement(
            statement.get(),
            "Fetching authenticated session failed"
        );

        throw std::runtime_error(
            "Unexpected session validation result."
        );
    }

    for (int i = 0; i < 6; ++i) {
        if (i != 4 && isNull[i]) {
            throw std::runtime_error(
                "Unexpected NULL in authenticated user record."
            );
        }
    }

    if (usernameLength > sizeof(username) ||
        emailLength > sizeof(email) ||
        roleLength > sizeof(role)) {

        throw std::runtime_error(
            "Authenticated user record exceeds expected limits."
        );
    }

    SessionIdentity identity;

    identity.userId = userId;

    identity.username =
        std::string(username, usernameLength);

    identity.email =
        std::string(email, emailLength);

    const std::string roleText(role, roleLength);

    if (roleText == "admin") {
        identity.role = UserRole::Admin;
    }
    else if (roleText == "customer") {
        identity.role = UserRole::Customer;
    }
    else {
        throw std::runtime_error(
            "Unknown user role in authenticated session."
        );
    }

    if (!isNull[4]) {
        identity.accountId =
            static_cast<AccountId>(accountId);
    }

    return identity;
}

// ============================================
// Revoke Session
// ============================================

bool SessionManager::revokeSession(
    std::string_view token
) {
    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Session database is not connected."
        );
    }

    if (!validTokenFormat(token)) {
        return false;
    }

    const auto tokenHash = hashToken(token);

    StatementGuard statement(connection_);

    const char* sql =
        "UPDATE sessions "
        "SET revoked_at = UTC_TIMESTAMP(3) "
        "WHERE token_hash = ? "
        "AND revoked_at IS NULL "
        "AND expires_at > UTC_TIMESTAMP(3)";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing session revocation failed"
        );
    }

    MYSQL_BIND parameter{};

    parameter.buffer_type = MYSQL_TYPE_BLOB;
    parameter.buffer =
        const_cast<unsigned char*>(tokenHash.data());
    parameter.buffer_length =
        static_cast<unsigned long>(tokenHash.size());

    if (mysql_stmt_bind_param(
            statement.get(), &parameter
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding session revocation token failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Revoking session failed"
        );
    }

    return mysql_stmt_affected_rows(statement.get()) > 0;
}

} // namespace finshield::auth