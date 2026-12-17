#ifndef FINSHIELD_AUTH_AUTH_SERVICE_HPP
#define FINSHIELD_AUTH_AUTH_SERVICE_HPP

#include "finshield/auth/password_hasher.hpp"
#include "finshield/auth/user_repository.hpp"
#include "finshield/auth/session_manager.hpp"

#include <mutex>
#include <optional>
#include <string>

namespace finshield::auth {

enum class LoginStatus {
    Authenticated,
    InvalidCredentials
};

struct LoginResult {
    LoginStatus status = LoginStatus::InvalidCredentials;

    std::string sessionToken;

    std::optional<SessionIdentity> identity;
};

class AuthService {
public:
    explicit AuthService(
        const database::DatabaseConfig& config
    );

    // Public registration always creates a customer.
    CreateUserResult registerCustomer(
        const std::string& username,
        const std::string& email,
        const std::string& password,
        std::optional<AccountId> accountId = std::nullopt
    );

    // Authenticate credentials and create a session.
    LoginResult login(
        const std::string& email,
        const std::string& password
    );

    // Validate an existing session.
    std::optional<SessionIdentity> authenticate(
        const std::string& token
    ) const;

    // Revoke a session.
    bool logout(const std::string& token);

    // Administrative account linking. Authorization is enforced by the API layer.
    LinkAccountResult linkAccount(
        std::uint64_t userId,
        AccountId accountId
    );

private:
    static void validateRegistration(
        const std::string& username,
        const std::string& email,
        const std::string& password
    );

    PasswordHasher passwordHasher_;
    UserRepository users_;
    SessionManager sessions_;

    // Used to perform Argon2id verification for unknown/inactive users.
    std::string dummyPasswordHash_;

    // Protect database connections owned by the repositories.
    mutable std::mutex mutex_;
};

} // namespace finshield::auth

#endif