#include <cstddef>
#ifndef FINSHIELD_DATABASE_DATABASE_HPP
#define FINSHIELD_DATABASE_DATABASE_HPP

#include <mysql.h>

#include "finshield/core/types.hpp"
#include "finshield/fraud/fraud_detection.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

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

// One row of the fraud blacklist.
struct BlacklistEntry {
    AccountId accountId{};
    std::string reason;
    std::optional<std::uint64_t> addedByUserId;
    Timestamp addedAt{};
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

    // Existing transaction persistence interface.
    PersistResult saveTransaction(
        const Transaction& transaction
    );

    // Atomically save a transaction, its fraud assessment,
    // and all triggered fraud rules.
    PersistResult saveTransaction(
        const Transaction& transaction,
        const finshield::fraud::FraudAssessment& assessment
    );

    std::vector<Transaction> loadSuccessfulTransactions() const;

    std::vector<Transaction> loadRecentTransactions(
        std::size_t limit = 10'000
    ) const;

    // Add an account to the fraud blacklist.
    // Returns Duplicate if it is already blacklisted.
    PersistResult addBlacklistedAccount(
        AccountId accountId,
        const std::string& reason,
        std::uint64_t addedByUserId
    );

    // Load the whole blacklist, oldest entry first.
    std::vector<BlacklistEntry> loadBlacklistedAccounts() const;

private:

    // Shared implementation. A null assessment preserves
    // the original transaction-only persistence behaviour.
    PersistResult saveTransactionInternal(
        const Transaction& transaction,
        const finshield::fraud::FraudAssessment* assessment
    );

    MYSQL* connection_ = nullptr;
};

} // namespace finshield::database

#endif
