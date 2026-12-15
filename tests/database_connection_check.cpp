
#include "finshield/database/database.hpp"

#include <exception>
#include <iostream>

int main() {
    try {
        const auto config =
            finshield::database::DatabaseConfig::fromEnvironment();

        finshield::database::Database database(config);

        if (!database.ping()) {
            std::cerr << "Database ping failed.\n";
            return 1;
        }

        std::cout << "================================\n";
        std::cout << "  FINSHIELD DATABASE CONNECTION \n";
        std::cout << "================================\n";

        std::cout << "Connection: Successful\n";
        std::cout << "Server version: "
                  << database.serverVersion() << '\n';

        std::cout << "Database: finshield_db\n";

        return 0;
    }
    catch (const std::exception& exception) {
        std::cerr << "Database connection error: "
                  << exception.what() << '\n';

        return 1;
    }
}
