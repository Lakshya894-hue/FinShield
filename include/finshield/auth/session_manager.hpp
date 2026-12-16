#ifndef FINSHIELD_AUTH_SESSION_MANAGER_HPP
#define FINSHIELD_AUTH_SESSION_MANAGER_HPP

#include "finshield/auth/user_repository.hpp"

#include <mysql.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace finshield::auth {

struct SessionIdentity {
    std::uint64_t userId{};
    std::string username;
    std::string email;
    UserRole role = UserRole::Customer;
    std::optional<AccountId> accountId;
};

class SessionManager {
public:
    explicit SessionManager(
        const database::DatabaseConfig& config
    );

    ~SessionManager();

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    SessionManager(SessionManager&&) = delete;
    SessionManager& operator=(SessionManager&&) = delete;

    // Generate and persist a 24-hour session.
    // Returns the raw token exactly once.
    std::string createSession(std::uint64_t userId);

    // Validate a raw session token.
    std::optional<SessionIdentity> validateSession(
        std::string_view token
    ) const;

    // Revoke an active session.
    bool revokeSession(std::string_view token);

private:
    MYSQL* connection_ = nullptr;
};

} // namespace finshield::auth

#endif