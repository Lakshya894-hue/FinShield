#include "finshield/auth/password_hasher.hpp"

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
        finshield::auth::PasswordHasher hasher;

        const std::string password =
            "FinShield-Strong-Test-Password-2026!";

        // Test 1: Generate a password hash.
        const std::string firstHash = hasher.hash(password);

        require(!firstHash.empty(), "Password hash is empty.");
        require(firstHash != password, "Password was not hashed.");

        std::cout << "[PASS] Argon2id password hashing.\n";

        // Test 2: Verify the correct password.
        require(
            hasher.verify(password, firstHash),
            "Correct password was rejected."
        );

        std::cout << "[PASS] Correct password verification.\n";

        // Test 3: Reject an incorrect password.
        require(
            !hasher.verify("Incorrect-Password", firstHash),
            "Incorrect password was accepted."
        );

        std::cout << "[PASS] Incorrect password rejection.\n";

        // Test 4: Different salts produce different hashes.
        const std::string secondHash = hasher.hash(password);

        require(
            firstHash != secondHash,
            "Identical passwords unexpectedly produced identical hashes."
        );

        std::cout << "[PASS] Random salt generation.\n";

        // Test 5: Check current hashing parameters.
        require(
            !hasher.needsRehash(firstHash),
            "New hash unexpectedly requires rehashing."
        );

        std::cout << "[PASS] Password hash parameter validation.\n";

        // Test 6: Reject an empty password.
        bool emptyPasswordRejected = false;

        try {
            hasher.hash("");
        }
        catch (const std::invalid_argument&) {
            emptyPasswordRejected = true;
        }

        require(
            emptyPasswordRejected,
            "Empty password was accepted."
        );

        std::cout << "[PASS] Empty password rejection.\n";

        std::cout << "\nAll password hashing tests passed!\n";

        return 0;
    }
    catch (const std::exception& exception) {
        std::cerr << "\nPassword hashing test failed: "
                  << exception.what() << '\n';

        return 1;
    }
}