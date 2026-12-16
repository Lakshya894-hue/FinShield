#include "finshield/auth/password_hasher.hpp"
#include "finshield/auth/user_repository.hpp"

#include <chrono>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

int main() {
    try {
        using namespace finshield::auth;

        const auto config =
            finshield::database::DatabaseConfig::fromEnvironment();

        PasswordHasher hasher;
        UserRepository repository(config);

        // Generate unique test identity for repeatable test runs.
        const auto suffix =
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count();

        const std::string username =
            "testuser_" + std::to_string(suffix);

        const std::string email =
            "test_" + std::to_string(suffix) + "@example.test";

        const std::string password =
            "FinShield-Repository-Test-2026!";

        const std::string passwordHash =
            hasher.hash(password);

        std::cout << "\n--- USER REPOSITORY TEST ---\n";

        // TEST 1: Register a customer.
        const auto createResult =
            repository.createCustomer(
                username,
                email,
                passwordHash
            );

        require(
            createResult == CreateUserResult::Created,
            "Customer registration failed."
        );

        std::cout << "[PASS] Customer registration.\n";

        // TEST 2: Retrieve the registered customer.
        const auto user = repository.findByEmail(email);

        require(
            user.has_value(),
            "Registered customer could not be retrieved."
        );

        std::cout << "[PASS] User retrieval by email.\n";

        // TEST 3: Verify stored identity details.
        require(user->username == username, "Username mismatch.");
        require(user->email == email, "Email mismatch.");
        require(user->isActive, "New account should be active.");
        require(!user->accountId.has_value(),
                "Unexpected linked payment account.");

        require(
            user->role == UserRole::Customer,
            "Public registration did not produce a customer role."
        );

        std::cout << "[PASS] User details and customer role.\n";

        // TEST 4: Verify that the stored password hash works.
        require(
            hasher.verify(password, user->passwordHash),
            "Stored password hash could not be verified."
        );

        std::cout << "[PASS] Stored password hash verification.\n";

        // TEST 5: Reject duplicate username.
        const auto duplicateUsername =
            repository.createCustomer(
                username,
                "another_" + std::to_string(suffix) + "@example.test",
                passwordHash
            );

        require(
            duplicateUsername == CreateUserResult::Duplicate,
            "Duplicate username was accepted."
        );

        std::cout << "[PASS] Duplicate username rejection.\n";

        // TEST 6: Reject duplicate email.
        const auto duplicateEmail =
            repository.createCustomer(
                "anotheruser_" + std::to_string(suffix),
                email,
                passwordHash
            );

        require(
            duplicateEmail == CreateUserResult::Duplicate,
            "Duplicate email was accepted."
        );

        std::cout << "[PASS] Duplicate email rejection.\n";

        // TEST 7: Unknown email should return no user.
        const auto missingUser =
            repository.findByEmail(
                "missing_" + std::to_string(suffix) + "@example.test"
            );

        require(
            !missingUser.has_value(),
            "Unknown email unexpectedly returned a user."
        );

        std::cout << "[PASS] Unknown user lookup.\n";

        // TEST 8: Reject invalid registration data.
        bool invalidDataRejected = false;

        try {
            repository.createCustomer(
                "",
                email,
                passwordHash
            );
        }
        catch (const std::invalid_argument&) {
            invalidDataRejected = true;
        }

        require(
            invalidDataRejected,
            "Empty username was accepted."
        );

        std::cout << "[PASS] Invalid registration data rejection.\n";

        std::cout << "\nAll user repository tests passed!\n";

        return 0;
    }
    catch (const std::exception& exception) {
        std::cerr << "\nUser repository test failed: "
                  << exception.what() << '\n';

        return 1;
    }
}