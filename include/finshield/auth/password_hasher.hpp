#ifndef FINSHIELD_AUTH_PASSWORD_HASHER_HPP
#define FINSHIELD_AUTH_PASSWORD_HASHER_HPP

#include <string>
#include <string_view>
#include <cstddef>

namespace finshield::auth {

class PasswordHasher {
public:
    PasswordHasher();

    // Generate an Argon2id password hash.
    std::string hash(std::string_view password) const;

    // Verify a password against its stored hash.
    bool verify(
        std::string_view password,
        std::string_view encodedHash
    ) const;

    // Check whether the stored hash needs updated parameters.
    bool needsRehash(std::string_view encodedHash) const;

private:
    static constexpr std::size_t maxPasswordBytes = 1024;
};

} // namespace finshield::auth

#endif