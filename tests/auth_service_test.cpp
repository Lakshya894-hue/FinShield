
#include "finshield/auth/auth_service.hpp"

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

        AuthService auth(config);

        const auto suffix =
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count();

        const std::string username =
            "authuser_" + std::to_string(suffix);

        const std::string email =
            "auth_" + std::to_string(suffix) + "@example.test";

        const std::string password =
            "FinShield-Auth-Test-2026!";

        std::cout << "\n--- AUTH SERVICE TEST ---\n";

        // TEST 1: Register a customer.
        const auto registration =
            auth.registerCustomer(
                username,
                email,
                password
            );

        require(
            registration == CreateUserResult::Created,
            "Customer registration failed."
        );

        std::cout << "[PASS] Customer registration.\n";

        // TEST 2: Login with correct credentials.
        LoginResult login =
            auth.login(email, password);

        require(
            login.status == LoginStatus::Authenticated,
            "Valid login credentials were rejected."
        );

        require(
            !login.sessionToken.empty(),
            "Login did not produce a session token."
        );

        require(
            login.identity.has_value(),
            "Authenticated identity is missing."
        );

        std::cout << "[PASS] Login with valid credentials.\n";

        // TEST 3: Verify authenticated identity.
        require(
            login.identity->username == username,
            "Authenticated username mismatch."
        );

        require(
            login.identity->email == email,
            "Authenticated email mismatch."
        );

        require(
            login.identity->role == UserRole::Customer,
            "Newly registered user did not receive customer role."
        );

        std::cout << "[PASS] Authenticated identity verification.\n";

        // TEST 4: Reject incorrect password.
        const auto invalidLogin =
            auth.login(email, "Incorrect-Password-2026!");

        require(
            invalidLogin.status == LoginStatus::InvalidCredentials,
            "Incorrect password was accepted."
        );

        require(
            invalidLogin.sessionToken.empty(),
            "Invalid login unexpectedly generated a session."
        );

        std::cout << "[PASS] Incorrect password rejection.\n";

        // TEST 5: Reject unknown email.
        const auto unknownLogin =
            auth.login(
                "missing_" + std::to_string(suffix) + "@example.test",
                password
            );

        require(
            unknownLogin.status == LoginStatus::InvalidCredentials,
            "Unknown email was accepted."
        );

        std::cout << "[PASS] Unknown user rejection.\n";

        // TEST 6: Validate the created session.
        const auto identity =
            auth.authenticate(login.sessionToken);

        require(
            identity.has_value(),
            "Valid session was rejected."
        );

        require(
            identity->userId == login.identity->userId,
            "Session user ID mismatch."
        );

        std::cout << "[PASS] Session authentication.\n";

        // TEST 7: Logout.
        require(
            auth.logout(login.sessionToken),
            "Logout failed."
        );

        std::cout << "[PASS] Logout and session revocation.\n";

        // TEST 8: Reject the logged-out session.
        require(
            !auth.authenticate(login.sessionToken).has_value(),
            "Logged-out session was still accepted."
        );

        std::cout << "[PASS] Logged-out session rejection.\n";

        // TEST 9: Reject invalid registration data.
        bool weakPasswordRejected = false;

        try {
            auth.registerCustomer(
                "weakuser_" + std::to_string(suffix),
                "weak_" + std::to_string(suffix) + "@example.test",
                "short"
            );
        }
        catch (const std::invalid_argument&) {
            weakPasswordRejected = true;
        }

        require(
            weakPasswordRejected,
            "Weak password was accepted."
        );

        std::cout << "[PASS] Weak password rejection.\n";

        std::cout << "\nAll AuthService tests passed!\n";

        return 0;
    }
    catch (const std::exception& exception) {
        std::cerr << "\nAuthService test failed: "
                  << exception.what() << '\n';

        return 1;
    }
}
