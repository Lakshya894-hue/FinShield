#include "finshield/auth/auth_service.hpp"

#include <sodium.h>

#include <array>
#include <cctype>
#include <string_view>
#include <stdexcept>
#include <string>

namespace finshield::auth {

namespace {

// Username: ASCII letters, digits, underscore, hyphen and dot.
bool validUsername(const std::string& username) {

    if (username.size() < 3 || username.size() > 50) {
        return false;
    }

    if (!std::isalnum(
            static_cast<unsigned char>(username.front()))) {
        return false;
    }

    for (unsigned char character : username) {

        if (!std::isalnum(character) &&
            character != '_' &&
            character != '-' &&
            character != '.') {

            return false;
        }
    }

    return true;
}

// Basic email validation.
// The database enforces uniqueness.
bool validEmail(const std::string& email) {

    if (email.empty() || email.size() > 254) {
        return false;
    }

    const auto at = email.find('@');

    if (at == std::string::npos ||
        at == 0 ||
        at == email.size() - 1 ||
        email.find('@', at + 1) != std::string::npos) {

        return false;
    }

    const auto dot = email.find('.', at + 1);

    if (dot == std::string::npos ||
        dot == at + 1 ||
        dot == email.size() - 1) {

        return false;
    }

    for (unsigned char character : email) {

        if (std::isspace(character) ||
            std::iscntrl(character)) {

            return false;
        }
    }

    return true;
}

} // anonymous namespace

// ============================================
// Constructor
// ============================================

AuthService::AuthService(
    const database::DatabaseConfig& config
)
    : passwordHasher_(),
      users_(config),
      sessions_(config) {
    // Create a random dummy hash once so unknown/inactive accounts still
    // incur an Argon2id verification during login attempts.
    std::array<unsigned char, 32> dummyPassword{};
    randombytes_buf(dummyPassword.data(), dummyPassword.size());

    dummyPasswordHash_ = passwordHasher_.hash(
        std::string_view(
            reinterpret_cast<const char*>(dummyPassword.data()),
            dummyPassword.size()
        )
    );

    sodium_memzero(dummyPassword.data(), dummyPassword.size());
}

// ============================================
// Registration Validation
// ============================================

void AuthService::validateRegistration(
    const std::string& username,
    const std::string& email,
    const std::string& password
) {
    if (!validUsername(username)) {
        throw std::invalid_argument(
            "Username must be 3-50 characters and contain "
            "only letters, digits, dots, hyphens or underscores."
        );
    }

    if (!validEmail(email)) {
        throw std::invalid_argument(
            "Please provide a valid email address."
        );
    }

    if (password.size() < 12 || password.size() > 1024) {
        throw std::invalid_argument(
            "Password must contain at least 12 bytes "
            "and cannot exceed 1024 bytes."
        );
    }
}

// ============================================
// Register Customer
// ============================================

CreateUserResult AuthService::registerCustomer(
    const std::string& username,
    const std::string& email,
    const std::string& password,
    std::optional<AccountId> accountId
) {
    validateRegistration(username, email, password);

    // Hash outside the repository lock.
    const std::string passwordHash =
        passwordHasher_.hash(password);

    std::lock_guard<std::mutex> lock(mutex_);

    return users_.createCustomer(
        username,
        email,
        passwordHash,
        accountId
    );
}

// ============================================
// Login
// ============================================

LoginResult AuthService::login(
    const std::string& email,
    const std::string& password
) {
    LoginResult result;

    if (!validEmail(email) ||
        password.empty() ||
        password.size() > 1024) {

        return result;
    }

    std::optional<UserRecord> user;

    {
        std::lock_guard<std::mutex> lock(mutex_);

        user = users_.findByEmail(email);
    }

    // Perform the same expensive password-hash verification for unknown
    // and inactive accounts to reduce account-enumeration timing differences.
    if (!user.has_value() || !user->isActive) {
        (void)passwordHasher_.verify(password, dummyPasswordHash_);
        return result;
    }

    // Verify the supplied password.
    if (!passwordHasher_.verify(
            password,
            user->passwordHash
        )) {

        return result;
    }

    // Generate a new session token.
    std::string token;

    {
        std::lock_guard<std::mutex> lock(mutex_);

        token = sessions_.createSession(user->userId);
    }

    SessionIdentity identity;

    identity.userId = user->userId;
    identity.username = user->username;
    identity.email = user->email;
    identity.role = user->role;
    identity.accountId = user->accountId;

    result.status = LoginStatus::Authenticated;
    result.sessionToken = std::move(token);
    result.identity = std::move(identity);

    return result;
}

// ============================================
// Authenticate Existing Session
// ============================================

std::optional<SessionIdentity> AuthService::authenticate(
    const std::string& token
) const {
    std::lock_guard<std::mutex> lock(mutex_);

    return sessions_.validateSession(token);
}

// ============================================
// Logout
// ============================================

bool AuthService::logout(const std::string& token) {
    std::lock_guard<std::mutex> lock(mutex_);

    return sessions_.revokeSession(token);
}

LinkAccountResult AuthService::linkAccount(
    std::uint64_t userId,
    AccountId accountId
) {
    std::lock_guard<std::mutex> lock(mutex_);

    return users_.linkAccount(userId, accountId);
}

} // namespace finshield::auth