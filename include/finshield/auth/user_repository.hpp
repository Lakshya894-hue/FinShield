#ifndef FINSHIELD_AUTH_USER_REPOSITORY_HPP
#define FINSHIELD_AUTH_USER_REPOSITORY_HPP

#include "finshield/core/types.hpp"
#include "finshield/database/database.hpp"

#include <mysql.h>

#include <cstdint>
#include <optional>
#include <string>

namespace finshield::auth {

enum class UserRole {
    Customer,
    Admin
};

struct UserRecord {
    std::uint64_t userId{};
    std::string username;
    std::string email;
    std::string passwordHash;

    UserRole role = UserRole::Customer;

    std::optional<AccountId> accountId;

    bool isActive = true;
};

enum class CreateUserResult {
    Created,
    Duplicate
};

enum class LinkAccountResult {
    Linked,
    UserNotFound,
    AccountNotFound,
    AccountAlreadyLinked
};

class UserRepository {
public:
    explicit UserRepository(
        const database::DatabaseConfig& config
    );

    ~UserRepository();

    UserRepository(const UserRepository&) = delete;
    UserRepository& operator=(const UserRepository&) = delete;

    UserRepository(UserRepository&&) = delete;
    UserRepository& operator=(UserRepository&&) = delete;

    // Public registration always creates a customer.
    CreateUserResult createCustomer(
        const std::string& username,
        const std::string& email,
        const std::string& passwordHash,
        std::optional<AccountId> accountId = std::nullopt
    );

    // Retrieve a user for authentication by email.
    std::optional<UserRecord> findByEmail(
        const std::string& email
    ) const;

    // Local administrative bootstrap only; never exposed as a public API route.
    bool promoteCustomerToAdmin(const std::string& email);

    // Link an existing payment account to an existing authentication user.
    LinkAccountResult linkAccount(
        std::uint64_t userId,
        AccountId accountId
    );

private:
    MYSQL* connection_ = nullptr;
};

} // namespace finshield::auth

#endif