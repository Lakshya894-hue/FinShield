
#include "finshield/database/database.hpp"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

int main() {
    try {
        using namespace finshield;

        // Read database configuration.
        const auto config =
            database::DatabaseConfig::fromEnvironment();

        // Connect to MySQL.
        database::Database db(config);

        if (!db.ping()) {
            throw std::runtime_error(
                "Database connection failed."
            );
        }

        // Generate a unique transaction ID using current time.
        const auto now =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()
            );

        const TxnId transactionId =
            static_cast<TxnId>(now.count());

        // Create a test transaction.
        Transaction transaction;

        transaction.id = transactionId;
        transaction.idempotencyKey =
            "finshield-test-" + std::to_string(transactionId);

        transaction.senderId = 900001;
        transaction.receiverId = 900002;

        // ₹125.50 = 12550 paise.
        transaction.amount = 12550;

        transaction.timestamp = Timestamp{now};
        transaction.status = TxnStatus::Success;

        std::cout << "\n--- FINSHIELD PERSISTENCE TEST ---\n";

        // TEST 1: Insert a new transaction.
        const auto firstResult =
            db.saveTransaction(transaction);

        if (firstResult != database::PersistResult::Inserted) {
            throw std::runtime_error(
                "TEST 1 FAILED: New transaction was not inserted."
            );
        }

        std::cout << "[PASS] New transaction inserted.\n";


        // TEST 2: Recover the transaction from MySQL.
        const auto recoveredTransactions =
            db.loadSuccessfulTransactions();

        const auto recovered = std::find_if(
            recoveredTransactions.begin(),
            recoveredTransactions.end(),
            [&](const Transaction& saved) {
                return saved.id == transaction.id;
            }
        );

        if(recovered == recoveredTransactions.end()) {
            throw std::runtime_error(
                "TEST FAILED: Transaction was not recovered from MySQL."
            );
        }

        if (recovered->amount != transaction.amount ||
            recovered->senderId != transaction.senderId ||
            recovered->receiverId != transaction.receiverId ||
            recovered->timestamp != transaction.timestamp) {

            throw std::runtime_error(
                "TEST FAILED: Recovered transaction data does not match."
            );
        }

        std::cout << "[PASS] Successful transaction recovered from MySQL.\n";

        // TEST 2: Submit the exact same transaction again.
        const auto secondResult =
            db.saveTransaction(transaction);

        if (secondResult != database::PersistResult::Duplicate) {
            throw std::runtime_error(
                "TEST 2 FAILED: Duplicate transaction was not detected."
            );
        }

        std::cout << "[PASS] Duplicate transaction ID detected.\n";

        // TEST 3: Different transaction ID, same idempotency key.
        Transaction duplicateKeyTransaction = transaction;

        duplicateKeyTransaction.id = transactionId + 1;

        const auto thirdResult =
            db.saveTransaction(duplicateKeyTransaction);

        if (thirdResult != database::PersistResult::Duplicate) {
            throw std::runtime_error(
                "TEST 3 FAILED: Duplicate idempotency key was not detected."
            );
        }

        std::cout << "[PASS] Duplicate idempotency key detected.\n";

        std::cout << "\nAll persistence tests passed!\n";

        std::cout << "Saved transaction ID: "
                  << transactionId << '\n';

        std::cout << "Amount: 12550 paise\n";
        std::cout << "Idempotency key: "
                  << transaction.idempotencyKey << '\n';

        return 0;
    }
    catch (const std::exception& exception) {
        std::cerr << "\nPersistence test failed: "
                  << exception.what() << '\n';

        return 1;
    }
}
