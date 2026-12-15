
#ifndef FINSHIELD_DATABASE_DATABASE_HPP
#define FINSHIELD_DATABASE_DATABASE_HPP

#include <vector>
#include <mysql.h>
#include "finshield/core/types.hpp"
#include <string>

namespace finshield::database {

struct DatabaseConfig {
    std::string host = "127.0.0.1";
    unsigned int port = 3306;
    std::string username = "root";
    std::string password;
    std::string database = "finshield_db";

    static DatabaseConfig fromEnvironment();
};


enum class PersistResult {
    Inserted,
    Duplicate
};

class Database {
public:
    explicit Database(const DatabaseConfig& config);

    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    Database(Database&&) = delete;
    Database& operator=(Database&&) = delete;

    bool ping() const;

    std::string serverVersion() const;

    PersistResult saveTransaction(const Transaction& transaction);

    std::vector<Transaction> loadSuccessfulTransactions() const;

private:
    MYSQL* connection_ = nullptr;
};

} // namespace finshield::database

#endif
