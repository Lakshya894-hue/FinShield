
#include "finshield/auth/password_hasher.hpp"
#include "finshield/auth/session_manager.hpp"
#include "finshield/auth/user_repository.hpp"

#include <chrono>
#include <cctype>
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
        SessionManager sessions(config);

        const auto suffix =
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count();

        const std::string username =
            "sessionuser_" + std::to_string(suffix);

        const std::string email =
            "session_" + std::to_string(suffix) + "@example.test";

        const std::string password =
            "FinShield-Session-Test-2026!";

        const std::string passwordHash =
            hasher.hash(password);

        std::cout << "\n--- SESSION MANAGER TEST ---\n";

        // Create a test user.
        const auto createResult =
            repository.createCustomer(
                username,
                email,
                passwordHash
            );

        require(
            createResult == CreateUserResult::Created,
            "Unable to create test customer."
        );

        const auto user = repository.findByEmail(email);

        require(user.has_value(), "Test customer not found.");

        // TEST 1: Create a session.
        const std::string token =
            sessions.createSession(user->userId);

        require(
            !token.empty(),
            "Session token is empty."
        );

        std::cout << "[PASS] Session creation.\n";

        // TEST 2: Verify token format.
        require(
            token.size() == 64,
            "Session token must contain 64 hexadecimal characters."
        );

        for (unsigned char character : token) {
            require(
                std::isxdigit(character) != 0,
                "Session token contains invalid characters."
            );
        }

        std::cout << "[PASS] Cryptographically generated token format.\n";

        // TEST 3: Validate the correct session.
        const auto identity =
            sessions.validateSession(token);

        require(
            identity.has_value(),
            "Valid session was rejected."
        );

        require(
            identity->userId == user->userId,
            "Session returned an incorrect user ID."
        );

        require(
            identity->username == username,
            "Session returned an incorrect username."
        );

        require(
            identity->email == email,
            "Session returned an incorrect email."
        );

        require(
            identity->role == UserRole::Customer,
            "Session returned an incorrect role."
        );

        std::cout << "[PASS] Valid session verification.\n";

        // TEST 4: Reject an unknown token.
        std::string invalidToken = token;

        invalidToken[0] =
            invalidToken[0] == '0' ? '1' : '0';

        require(
            !sessions.validateSession(invalidToken).has_value(),
            "Unknown session token was accepted."
        );

        std::cout << "[PASS] Invalid session rejection.\n";

        // TEST 5: Revoke the valid session.
        require(
            sessions.revokeSession(token),
            "Session revocation failed."
        );

        std::cout << "[PASS] Session revocation.\n";

        // TEST 6: Reject the revoked session.
        require(
            !sessions.validateSession(token).has_value(),
            "Revoked session was accepted."
        );

        std::cout << "[PASS] Revoked session rejection.\n";

        // TEST 7: A second revocation should make no changes.
        require(
            !sessions.revokeSession(token),
            "Already revoked session was revoked again."
        );

        std::cout << "[PASS] Repeated logout rejection.\n";

        // TEST 8: Reject malformed tokens.
        require(
            !sessions.validateSession("invalid-token").has_value(),
            "Malformed session token was accepted."
        );

        std::cout << "[PASS] Malformed token rejection.\n";

        std::cout << "\nAll session manager tests passed!\n";

        return 0;
    }
    catch (const std::exception& exception) {
        std::cerr << "\nSession manager test failed: "
                  << exception.what() << '\n';

        return 1;
    }
}
