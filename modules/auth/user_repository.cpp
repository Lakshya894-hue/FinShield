#include "finshield/auth/user_repository.hpp"

#include <cstring>
#include <stdexcept>
#include <string>

namespace finshield::auth {

namespace {

class StatementGuard {
public:
    explicit StatementGuard(MYSQL* connection)
        : statement_(mysql_stmt_init(connection)) {

        if (statement_ == nullptr) {
            throw std::runtime_error(
                "Failed to initialize user statement."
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

void bindText(
    MYSQL_BIND& parameter,
    const std::string& value,
    unsigned long& length
) {
    length = static_cast<unsigned long>(value.size());

    parameter.buffer_type = MYSQL_TYPE_STRING;
    parameter.buffer = const_cast<char*>(value.data());
    parameter.buffer_length = length;
    parameter.length = &length;
}

} // anonymous namespace

// ============================================
// Constructor
// ============================================

UserRepository::UserRepository(
    const database::DatabaseConfig& config
) {
    connection_ = mysql_init(nullptr);

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "Failed to initialize user database connection."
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
            "User database configuration failed: " + error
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
            "User database charset configuration failed: " + error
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
            "User database connection failed: " + error
        );
    }
}

// ============================================
// Destructor
// ============================================

UserRepository::~UserRepository() {
    if (connection_ != nullptr) {
        mysql_close(connection_);
        connection_ = nullptr;
    }
}

// ============================================
// Create Customer
// ============================================

CreateUserResult UserRepository::createCustomer(
    const std::string& username,
    const std::string& email,
    const std::string& passwordHash,
    std::optional<AccountId> accountId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error(
            "User repository is not connected."
        );
    }

    if (username.empty() || username.size() > 50 ||
        email.empty() || email.size() > 254 ||
        passwordHash.empty() || passwordHash.size() > 255) {

        throw std::invalid_argument(
            "Invalid user registration data."
        );
    }

    StatementGuard statement(connection_);

    const char* sql =
        "INSERT INTO users "
        "(username, email, password_hash, role, account_id) "
        "VALUES (?, ?, ?, 'customer', ?)";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing user registration failed"
        );
    }

    unsigned long usernameLength = 0;
    unsigned long emailLength = 0;
    unsigned long hashLength = 0;

    unsigned long long linkedAccountId =
        accountId.value_or(0);

    my_bool accountIsNull =
        accountId.has_value() ? 0 : 1;

    MYSQL_BIND parameters[4]{};

    bindText(parameters[0], username, usernameLength);
    bindText(parameters[1], email, emailLength);
    bindText(parameters[2], passwordHash, hashLength);

    parameters[3].buffer_type = MYSQL_TYPE_LONGLONG;
    parameters[3].buffer = &linkedAccountId;
    parameters[3].is_unsigned = 1;
    parameters[3].is_null = &accountIsNull;

    if (mysql_stmt_bind_param(
            statement.get(), parameters
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding user registration parameters failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {

        // Duplicate username or email.
        if (mysql_stmt_errno(statement.get()) == 1062) {
            return CreateUserResult::Duplicate;
        }

        checkStatement(
            statement.get(),
            "Creating customer failed"
        );
    }

    return CreateUserResult::Created;
}

// ============================================
// Find User by Email
// ============================================

std::optional<UserRecord> UserRepository::findByEmail(
    const std::string& email
) const {

    if (connection_ == nullptr) {
        throw std::runtime_error(
            "User repository is not connected."
        );
    }

    StatementGuard statement(connection_);

    const char* sql =
        "SELECT user_id, username, email, password_hash, "
        "role, account_id, is_active "
        "FROM users WHERE email = ? LIMIT 1";

    if (mysql_stmt_prepare(
            statement.get(),
            sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {

        checkStatement(
            statement.get(),
            "Preparing user lookup failed"
        );
    }

    unsigned long emailLength =
        static_cast<unsigned long>(email.size());

    MYSQL_BIND parameter{};

    bindText(parameter, email, emailLength);

    if (mysql_stmt_bind_param(
            statement.get(), &parameter
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding user lookup parameter failed"
        );
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Looking up user failed"
        );
    }

    // Fetch buffers.
    unsigned long long userId = 0;
    unsigned long long accountId = 0;

    char username[51]{};
    char emailBuffer[255]{};
    char passwordHash[256]{};
    char roleBuffer[9]{};

    unsigned long usernameLength = 0;
    unsigned long emailResultLength = 0;
    unsigned long hashLength = 0;
    unsigned long roleLength = 0;

    unsigned char active = 0;

    my_bool isNull[7]{};

    MYSQL_BIND results[7]{};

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
    results[2].buffer = emailBuffer;
    results[2].buffer_length = sizeof(emailBuffer);
    results[2].length = &emailResultLength;
    results[2].is_null = &isNull[2];

    results[3].buffer_type = MYSQL_TYPE_STRING;
    results[3].buffer = passwordHash;
    results[3].buffer_length = sizeof(passwordHash);
    results[3].length = &hashLength;
    results[3].is_null = &isNull[3];

    results[4].buffer_type = MYSQL_TYPE_STRING;
    results[4].buffer = roleBuffer;
    results[4].buffer_length = sizeof(roleBuffer);
    results[4].length = &roleLength;
    results[4].is_null = &isNull[4];

    results[5].buffer_type = MYSQL_TYPE_LONGLONG;
    results[5].buffer = &accountId;
    results[5].is_unsigned = 1;
    results[5].is_null = &isNull[5];

    results[6].buffer_type = MYSQL_TYPE_TINY;
    results[6].buffer = &active;
    results[6].is_unsigned = 1;
    results[6].is_null = &isNull[6];

    if (mysql_stmt_bind_result(
            statement.get(), results
        ) != 0) {

        checkStatement(
            statement.get(),
            "Binding user lookup results failed"
        );
    }

    if (mysql_stmt_store_result(statement.get()) != 0) {
        checkStatement(
            statement.get(),
            "Storing user lookup result failed"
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
            "Fetching user record failed"
        );

        throw std::runtime_error(
            "Unexpected user lookup result."
        );
    }

    for (int i = 0; i < 7; ++i) {
        if (i != 5 && isNull[i]) {
            throw std::runtime_error(
                "Unexpected NULL in user record."
            );
        }
    }

    if (usernameLength > sizeof(username) ||
        emailResultLength > sizeof(emailBuffer) ||
        hashLength > sizeof(passwordHash) ||
        roleLength > sizeof(roleBuffer)) {

        throw std::runtime_error(
            "User record exceeds expected field limits."
        );
    }

    UserRecord user;

    user.userId = static_cast<std::uint64_t>(userId);

    user.username =
        std::string(username, usernameLength);

    user.email =
        std::string(emailBuffer, emailResultLength);

    user.passwordHash =
        std::string(passwordHash, hashLength);

    const std::string role(
        roleBuffer, roleLength
    );

    if (role == "admin") {
        user.role = UserRole::Admin;
    }
    else if (role == "customer") {
        user.role = UserRole::Customer;
    }
    else {
        throw std::runtime_error(
            "Unknown user role in database."
        );
    }

    if (!isNull[5]) {
        user.accountId =
            static_cast<AccountId>(accountId);
    }

    user.isActive = active != 0;

    return user;
}

// ============================================
// Promote Customer to Admin (local bootstrap)
// ============================================

bool UserRepository::promoteCustomerToAdmin(
    const std::string& email
) {
    if (connection_ == nullptr) {
        throw std::runtime_error(
            "User repository is not connected."
        );
    }

    if (email.empty() || email.size() > 254) {
        throw std::invalid_argument("Invalid email address.");
    }

    // Confirm the account exists before issuing the role update.
    if (!findByEmail(email).has_value()) {
        return false;
    }

    StatementGuard statement(connection_);
    const char* sql =
        "UPDATE users SET role = 'admin' WHERE email = ?";

    if (mysql_stmt_prepare(
            statement.get(), sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {
        checkStatement(statement.get(), "Preparing admin promotion failed");
    }

    unsigned long emailLength = 0;
    MYSQL_BIND parameter{};
    bindText(parameter, email, emailLength);

    if (mysql_stmt_bind_param(statement.get(), &parameter) != 0) {
        checkStatement(statement.get(), "Binding admin promotion email failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        checkStatement(statement.get(), "Promoting user to admin failed");
    }

    return true;
}

// ============================================
// Link Existing Payment Account to User
// ============================================

LinkAccountResult UserRepository::linkAccount(
    std::uint64_t userId,
    AccountId accountId
) {
    if (connection_ == nullptr) {
        throw std::runtime_error(
            "User repository is not connected."
        );
    }

    if (userId == 0 || accountId == 0) {
        throw std::invalid_argument(
            "User ID and account ID must be positive."
        );
    }

    bool userExists = false;
    bool accountExists = false;
    bool accountLinkedElsewhere = false;

    {
        StatementGuard statement(connection_);
        const char* sql =
            "SELECT "
            "EXISTS(SELECT 1 FROM users WHERE user_id = ?), "
            "EXISTS(SELECT 1 FROM accounts WHERE account_id = ?), "
            "EXISTS(SELECT 1 FROM users WHERE account_id = ? AND user_id <> ?)";

        if (mysql_stmt_prepare(
                statement.get(), sql,
                static_cast<unsigned long>(std::strlen(sql))
            ) != 0) {
            checkStatement(statement.get(), "Preparing account-link validation failed");
        }

        unsigned long long databaseUserId = userId;
        unsigned long long databaseAccountId = accountId;
        unsigned long long otherAccountId = accountId;
        unsigned long long otherUserId = userId;
        MYSQL_BIND parameters[4]{};

        parameters[0].buffer_type = MYSQL_TYPE_LONGLONG;
        parameters[0].buffer = &databaseUserId;
        parameters[0].is_unsigned = 1;

        parameters[1].buffer_type = MYSQL_TYPE_LONGLONG;
        parameters[1].buffer = &databaseAccountId;
        parameters[1].is_unsigned = 1;

        parameters[2].buffer_type = MYSQL_TYPE_LONGLONG;
        parameters[2].buffer = &otherAccountId;
        parameters[2].is_unsigned = 1;

        parameters[3].buffer_type = MYSQL_TYPE_LONGLONG;
        parameters[3].buffer = &otherUserId;
        parameters[3].is_unsigned = 1;

        if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
            checkStatement(statement.get(), "Binding account-link validation failed");
        }

        if (mysql_stmt_execute(statement.get()) != 0) {
            checkStatement(statement.get(), "Executing account-link validation failed");
        }

        unsigned char userFound = 0;
        unsigned char accountFound = 0;
        unsigned char linkedElsewhere = 0;
        MYSQL_BIND results[3]{};

        results[0].buffer_type = MYSQL_TYPE_TINY;
        results[0].buffer = &userFound;
        results[0].is_unsigned = 1;

        results[1].buffer_type = MYSQL_TYPE_TINY;
        results[1].buffer = &accountFound;
        results[1].is_unsigned = 1;

        results[2].buffer_type = MYSQL_TYPE_TINY;
        results[2].buffer = &linkedElsewhere;
        results[2].is_unsigned = 1;

        if (mysql_stmt_bind_result(statement.get(), results) != 0) {
            checkStatement(statement.get(), "Binding account-link validation results failed");
        }

        if (mysql_stmt_store_result(statement.get()) != 0) {
            checkStatement(statement.get(), "Storing account-link validation failed");
        }

        const int fetchResult = mysql_stmt_fetch(statement.get());
        if (fetchResult != 0) {
            checkStatement(statement.get(), "Fetching account-link validation failed");
            throw std::runtime_error("Account-link validation returned no result.");
        }

        userExists = userFound != 0;
        accountExists = accountFound != 0;
        accountLinkedElsewhere = linkedElsewhere != 0;
    }

    if (!userExists) {
        return LinkAccountResult::UserNotFound;
    }

    if (!accountExists) {
        return LinkAccountResult::AccountNotFound;
    }

    // A payment account belongs to at most one authentication user.
    if (accountLinkedElsewhere != 0) {
        return LinkAccountResult::AccountAlreadyLinked;
    }

    StatementGuard statement(connection_);
    const char* sql =
        "UPDATE users SET account_id = ? WHERE user_id = ?";

    if (mysql_stmt_prepare(
            statement.get(), sql,
            static_cast<unsigned long>(std::strlen(sql))
        ) != 0) {
        checkStatement(statement.get(), "Preparing user account link failed");
    }

    unsigned long long databaseAccountId = accountId;
    unsigned long long databaseUserId = userId;
    MYSQL_BIND parameters[2]{};

    parameters[0].buffer_type = MYSQL_TYPE_LONGLONG;
    parameters[0].buffer = &databaseAccountId;
    parameters[0].is_unsigned = 1;

    parameters[1].buffer_type = MYSQL_TYPE_LONGLONG;
    parameters[1].buffer = &databaseUserId;
    parameters[1].is_unsigned = 1;

    if (mysql_stmt_bind_param(statement.get(), parameters) != 0) {
        checkStatement(statement.get(), "Binding user account link failed");
    }

    if (mysql_stmt_execute(statement.get()) != 0) {
        // Another process linked the same account between the check above
        // and this update; the unique key on users.account_id caught it.
        if (mysql_stmt_errno(statement.get()) == 1062) {
            return LinkAccountResult::AccountAlreadyLinked;
        }

        checkStatement(statement.get(), "Linking payment account failed");
    }

    return LinkAccountResult::Linked;
}

} // namespace finshield::auth