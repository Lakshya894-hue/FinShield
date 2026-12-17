#include "finshield/auth/user_repository.hpp"
#include "finshield/database/database.hpp"

#include <exception>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (argc != 4 || std::string(argv[1]) != "promote" ||
        std::string(argv[3]) != "--confirm") {
        std::cerr
            << "Usage: finshield_admin_bootstrap promote <registered-email> --confirm\n"
            << "This local utility requires database credentials and must not be exposed over HTTP.\n";
        return 2;
    }

    try {
        const auto config =
            finshield::database::DatabaseConfig::fromEnvironment();
        finshield::auth::UserRepository users(config);

        const std::string email = argv[2];
        if (!users.promoteCustomerToAdmin(email)) {
            std::cerr << "No registered user found for that email.\n";
            return 1;
        }

        std::cout << "Administrator role assigned successfully.\n";
        std::cout << "The user must sign in again to receive an updated role in the login response.\n";
        return 0;
    }
    catch (const std::exception& exception) {
        std::cerr << "Admin bootstrap failed: " << exception.what() << '\n';
        return 1;
    }
}
