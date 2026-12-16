#include "finshield/auth/password_hasher.hpp"

#include <sodium.h>

#include <array>
#include <stdexcept>
#include <string>

namespace finshield::auth {

PasswordHasher::PasswordHasher() {
    if (sodium_init() < 0) {
        throw std::runtime_error(
            "Failed to initialize libsodium."
        );
    }
}

std::string PasswordHasher::hash(
    std::string_view password
) const {

    if (password.empty()) {
        throw std::invalid_argument(
            "Password cannot be empty."
        );
    }

    if (password.size() > maxPasswordBytes) {
        throw std::invalid_argument(
            "Password exceeds the maximum allowed length."
        );
    }

    std::array<char, crypto_pwhash_STRBYTES> encodedHash{};

    const int result = crypto_pwhash_str(
        encodedHash.data(),
        password.data(),
        static_cast<unsigned long long>(password.size()),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE
    );

    if (result != 0) {
        throw std::runtime_error(
            "Argon2id password hashing failed."
        );
    }

    return std::string(encodedHash.data());
}

bool PasswordHasher::verify(
    std::string_view password,
    std::string_view encodedHash
) const {

    if (password.empty() ||
        password.size() > maxPasswordBytes ||
        encodedHash.empty() ||
        encodedHash.size() >= crypto_pwhash_STRBYTES) {
        return false;
    }

    std::string storedHash(encodedHash);

    if (storedHash.find('\0') != std::string::npos) {
        return false;
    }

    return crypto_pwhash_str_verify(
        storedHash.c_str(),
        password.data(),
        static_cast<unsigned long long>(password.size())
    ) == 0;
}

bool PasswordHasher::needsRehash(
    std::string_view encodedHash
) const {

    if (encodedHash.empty() ||
        encodedHash.size() >= crypto_pwhash_STRBYTES) {
        throw std::invalid_argument(
            "Invalid encoded password hash."
        );
    }

    std::string storedHash(encodedHash);

    if (storedHash.find('\0') != std::string::npos) {
        throw std::invalid_argument(
            "Invalid encoded password hash."
        );
    }

    const int result = crypto_pwhash_str_needs_rehash(
        storedHash.c_str(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE
    );

    if (result < 0) {
        throw std::invalid_argument(
            "Stored password hash is invalid."
        );
    }

    return result == 1;
}

} // namespace finshield::auth