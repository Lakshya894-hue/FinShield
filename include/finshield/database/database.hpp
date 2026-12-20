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

// A device an account has used (Milestone 32).
struct AccountDevice {
    AccountId accountId{};
    std::string deviceId;
};

// =====================================================
// Payments (Milestone 31)
// =====================================================

// A payment account (one per customer, identified by a UPI ID).
struct PaymentAccount {
    AccountId accountId{};
    std::string upiId;
    std::string fullName;
    Paise balance = 0;
};

enum class CreateAccountResult {
    Created,
    UpiIdTaken,
    UserAlreadyLinked
};

enum class PaymentStatus {
    // Money moved: sender debited, receiver credited, ledger written.
    Completed,
    // Saved as pending for manual review; no money moved.
    HeldForReview,
    // Sender balance is lower than the amount; nothing saved.
    InsufficientFunds,
    // Transaction ID or idempotency key already exists; nothing saved.
    Duplicate,
    // Rolling 24-hour amount limit would be exceeded; nothing saved.
    DailyAmountLimitExceeded,
    // Rolling 24-hour payment count limit reached; nothing saved.
    DailyCountLimitExceeded,
    // Account is under 24 hours old and its lower cap would be exceeded.
    NewAccountLimitExceeded
};

// Sending limits checked inside the payment's database transaction.
// A zero value disables that limit.
struct PaymentLimits {
    Paise dailyAmountLimit = 0;
    unsigned int dailyCountLimit = 0;
    Paise newAccountDailyLimit = 0;
};

// What an account has sent in the last 24 hours. Payments that are
// completed or held for review both count.
struct PaymentUsage {
    Paise amountLast24Hours = 0;
    unsigned int countLast24Hours = 0;
    bool isNewAccount = false;
};

// UPI PIN state of one account.
struct PinState {
    std::optional<std::string> pinHash;
    unsigned int failedAttempts = 0;
    std::optional<Timestamp> lockedUntil;

    bool isSet() const noexcept { return pinHash.has_value(); }
};

// One transaction as seen from one account's side.
struct AccountTransaction {
    TxnId transactionId{};
    bool outgoing = false;
    AccountId counterpartyId{};
    std::string counterpartyUpiId;
    std::string counterpartyName;
    Paise amount = 0;
    TxnStatus status = TxnStatus::Pending;
    Timestamp occurredAt{};
};

// An account whose balance does not match its ledger.
struct LedgerMismatch {
    AccountId accountId{};
    Paise balance = 0;
    Paise ledgerBalance = 0;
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

    // ---------------- Payments (Milestone 31) ----------------

    // Create a payment account with a random 12-digit account number and
    // an opening balance (recorded in the ledger). If linkUserId is given,
    // the account is linked to that user in the same database transaction.
    CreateAccountResult createPaymentAccount(
        const std::string& upiId,
        const std::string& fullName,
        Paise openingBalance,
        std::optional<std::uint64_t> linkUserId,
        PaymentAccount& created
    );

    std::optional<PaymentAccount> findAccountById(AccountId accountId) const;

    std::optional<PaymentAccount> findAccountByUpiId(
        const std::string& upiId
    ) const;

    // Find an earlier transaction by its idempotency key.
    std::optional<Transaction> findTransactionByIdempotencyKey(
        const std::string& idempotencyKey
    ) const;

    // Atomically: lock both accounts, check funds, save the transaction
    // with its fraud assessment and, if transaction.status is Success,
    // move the money and write two ledger entries.
    // A Pending transaction is saved but moves no money.
    // Limits are checked after the sender row is locked, so two
    // concurrent payments cannot both slip under a limit.
    PaymentStatus executePayment(
        const Transaction& transaction,
        const finshield::fraud::FraudAssessment& assessment,
        const PaymentLimits& limits = {}
    );

    PaymentUsage loadPaymentUsage(AccountId accountId) const;

    // ---------------- UPI PIN ----------------

    PinState loadPinState(AccountId accountId) const;

    // Store a new PIN hash and clear failed attempts and any lock.
    void setPinHash(AccountId accountId, const std::string& pinHash);

    // Count one wrong PIN. When the count reaches maxAttempts the PIN is
    // locked for lockHours and the count starts again. Returns the new state.
    PinState recordPinFailure(
        AccountId accountId,
        unsigned int maxAttempts,
        unsigned int lockHours
    );

    void clearPinFailures(AccountId accountId);

    // Most recent transactions where the account is sender or receiver.
    std::vector<AccountTransaction> loadAccountTransactions(
        AccountId accountId,
        std::size_t limit
    ) const;

    // Accounts whose stored balance differs from credits minus debits
    // in the ledger. An empty result means the books balance.
    std::vector<LedgerMismatch> reconcileLedger() const;

    // ---------------- Fraud network (Milestone 32) ----------------

    // Remember that an account used a device. Returns Inserted the first
    // time the pair is seen and Duplicate after that (last_seen is updated).
    PersistResult recordAccountDevice(
        AccountId accountId,
        const std::string& deviceId
    );

    // Every (account, device) pair, oldest first.
    std::vector<AccountDevice> loadAccountDevices() const;

    // Mark or unmark an account as a verified merchant.
    // Returns false if the account does not exist.
    bool setVerifiedMerchant(AccountId accountId, bool verified);

    // UPI IDs of all verified merchants.
    std::vector<std::string> loadVerifiedMerchantUpiIds() const;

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
