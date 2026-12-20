// Milestone 31-32: payment and fraud-network persistence tests against a
// real database.
// Uses FINSHIELD_DB_NAME (set to finshield_auth_test_db by CTest).

#include "finshield/database/database.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace finshield;
using namespace finshield::database;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

// Unique suffix so repeated runs never clash on UPI IDs.
std::string runTag() {
    return std::to_string(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );
}

TxnId nextTransactionId() {
    static std::atomic<TxnId> next{
        static_cast<TxnId>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count()
        ) * 16
    };
    return next++;
}

PaymentAccount createAccount(
    Database& database,
    const std::string& upiId,
    Paise opening
) {
    PaymentAccount account;
    const auto result = database.createPaymentAccount(
        upiId, "Test Holder", opening, std::nullopt, account
    );
    check(result == CreateAccountResult::Created,
          "Could not create account " + upiId);
    return account;
}

Transaction makePayment(
    AccountId sender,
    AccountId receiver,
    Paise amount,
    TxnStatus status
) {
    Transaction transaction;
    transaction.id = nextTransactionId();
    transaction.idempotencyKey = "test-" + std::to_string(transaction.id);
    transaction.senderId = sender;
    transaction.receiverId = receiver;
    transaction.amount = amount;
    transaction.status = status;
    transaction.timestamp =
        std::chrono::time_point_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now()
        );
    return transaction;
}

Paise balanceOf(Database& database, AccountId accountId) {
    const auto account = database.findAccountById(accountId);
    check(account.has_value(), "Account disappeared.");
    return account->balance;
}

const DatabaseConfig& config() {
    static const DatabaseConfig value = DatabaseConfig::fromEnvironment();
    return value;
}

void testCompletedPaymentMovesMoney() {
    Database database(config());
    const std::string tag = runTag();

    const auto alice = createAccount(database, "alice" + tag + "@test", 10'000);
    const auto bob = createAccount(database, "bob" + tag + "@test", 0);

    const auto payment = makePayment(alice.accountId, bob.accountId, 2'500, TxnStatus::Success);
    check(database.executePayment(payment, {}) == PaymentStatus::Completed,
          "Payment should complete.");

    check(balanceOf(database, alice.accountId) == 7'500, "Sender was not debited.");
    check(balanceOf(database, bob.accountId) == 2'500, "Receiver was not credited.");

    const auto found = database.findTransactionByIdempotencyKey(payment.idempotencyKey);
    check(found.has_value() && found->id == payment.id,
          "Payment not found by idempotency key.");

    const auto history = database.loadAccountTransactions(bob.accountId, 10);
    check(history.size() == 1 && !history[0].outgoing &&
              history[0].counterpartyUpiId == alice.upiId,
          "Receiver history is wrong.");
}

void testHeldPaymentMovesNoMoney() {
    Database database(config());
    const std::string tag = runTag();

    const auto alice = createAccount(database, "heldA" + tag + "@test", 10'000);
    const auto bob = createAccount(database, "heldB" + tag + "@test", 0);

    const auto payment = makePayment(alice.accountId, bob.accountId, 4'000, TxnStatus::Pending);
    check(database.executePayment(payment, {}) == PaymentStatus::HeldForReview,
          "Pending payment should be held.");

    check(balanceOf(database, alice.accountId) == 10'000, "Held payment debited the sender.");
    check(balanceOf(database, bob.accountId) == 0, "Held payment credited the receiver.");
}

void testInsufficientFundsSavesNothing() {
    Database database(config());
    const std::string tag = runTag();

    const auto alice = createAccount(database, "poorA" + tag + "@test", 1'000);
    const auto bob = createAccount(database, "poorB" + tag + "@test", 0);

    const auto payment = makePayment(alice.accountId, bob.accountId, 1'001, TxnStatus::Success);
    check(database.executePayment(payment, {}) == PaymentStatus::InsufficientFunds,
          "Overdraft should be refused.");

    check(balanceOf(database, alice.accountId) == 1'000, "Refused payment changed a balance.");
    check(!database.findTransactionByIdempotencyKey(payment.idempotencyKey).has_value(),
          "Refused payment was saved.");
}

void testDuplicateKeyIsRejected() {
    Database database(config());
    const std::string tag = runTag();

    const auto alice = createAccount(database, "dupA" + tag + "@test", 10'000);
    const auto bob = createAccount(database, "dupB" + tag + "@test", 0);

    const auto first = makePayment(alice.accountId, bob.accountId, 100, TxnStatus::Success);
    check(database.executePayment(first, {}) == PaymentStatus::Completed,
          "First payment should complete.");

    auto retry = makePayment(alice.accountId, bob.accountId, 100, TxnStatus::Success);
    retry.idempotencyKey = first.idempotencyKey;
    check(database.executePayment(retry, {}) == PaymentStatus::Duplicate,
          "Reused idempotency key should be a duplicate.");

    check(balanceOf(database, alice.accountId) == 9'900, "Duplicate charged twice.");
}

void testDuplicateUpiId() {
    Database database(config());
    const std::string upiId = "same" + runTag() + "@test";

    createAccount(database, upiId, 0);

    PaymentAccount second;
    check(database.createPaymentAccount(upiId, "Other", 0, std::nullopt, second) ==
              CreateAccountResult::UpiIdTaken,
          "Duplicate UPI ID should be refused.");
}

// 20 connections race to spend the same Rs 10 in Rs 1 payments.
// Row locks must let exactly 10 succeed and never overdraw the account.
void testConcurrentPaymentsNeverOverdraw() {
    std::string tag = runTag();
    PaymentAccount source;
    PaymentAccount sink;
    {
        Database setup(config());
        source = createAccount(setup, "raceA" + tag + "@test", 1'000);
        sink = createAccount(setup, "raceB" + tag + "@test", 0);
    }

    constexpr int workers = 20;
    std::atomic<int> completed{0};
    std::atomic<int> refused{0};
    std::atomic<int> errors{0};
    std::vector<std::thread> threads;

    for (int i = 0; i < workers; ++i) {
        threads.emplace_back([&]() {
            try {
                Database connection(config());
                const auto payment = makePayment(
                    source.accountId, sink.accountId, 100, TxnStatus::Success
                );
                const auto status = connection.executePayment(payment, {});
                if (status == PaymentStatus::Completed) {
                    ++completed;
                }
                else if (status == PaymentStatus::InsufficientFunds) {
                    ++refused;
                }
            }
            catch (const std::exception&) {
                ++errors;
            }
        });
    }

    for (auto& thread : threads) {
        thread.join();
    }

    Database database(config());

    check(errors == 0, "A concurrent payment threw an error.");
    check(completed == 10 && refused == 10,
          "Expected 10 completed and 10 refused, got " +
              std::to_string(completed) + " and " + std::to_string(refused) + ".");
    check(balanceOf(database, source.accountId) == 0, "Source balance is wrong.");
    check(balanceOf(database, sink.accountId) == 1'000, "Sink balance is wrong.");
}

void testDailyCountLimit() {
    Database database(config());
    const std::string tag = runTag();
    const auto alice = createAccount(database, "countA" + tag + "@test", 10'000);
    const auto bob = createAccount(database, "countB" + tag + "@test", 0);

    PaymentLimits limits;
    limits.dailyCountLimit = 3;

    for (int i = 0; i < 3; ++i) {
        check(database.executePayment(
                  makePayment(alice.accountId, bob.accountId, 100, TxnStatus::Success),
                  {}, limits) == PaymentStatus::Completed,
              "Payments under the count limit should complete.");
    }

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 100, TxnStatus::Success),
              {}, limits) == PaymentStatus::DailyCountLimitExceeded,
          "Fourth payment should hit the count limit.");

    check(balanceOf(database, alice.accountId) == 9'700, "Refused payment moved money.");

    const auto usage = database.loadPaymentUsage(alice.accountId);
    check(usage.countLast24Hours == 3 && usage.amountLast24Hours == 300,
          "Usage should show 3 payments totalling 300.");
}

void testDailyAmountLimit() {
    Database database(config());
    const std::string tag = runTag();
    const auto alice = createAccount(database, "amtA" + tag + "@test", 10'000);
    const auto bob = createAccount(database, "amtB" + tag + "@test", 0);

    PaymentLimits limits;
    limits.dailyAmountLimit = 1'000;

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 600, TxnStatus::Success),
              {}, limits) == PaymentStatus::Completed,
          "First payment should complete.");

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 500, TxnStatus::Success),
              {}, limits) == PaymentStatus::DailyAmountLimitExceeded,
          "600 + 500 should exceed the 1,000 limit.");

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 400, TxnStatus::Success),
              {}, limits) == PaymentStatus::Completed,
          "600 + 400 should be exactly at the limit.");
}

void testHeldPaymentsCountTowardsLimit() {
    Database database(config());
    const std::string tag = runTag();
    const auto alice = createAccount(database, "holdLimA" + tag + "@test", 10'000);
    const auto bob = createAccount(database, "holdLimB" + tag + "@test", 0);

    PaymentLimits limits;
    limits.dailyAmountLimit = 1'000;

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 800, TxnStatus::Pending),
              {}, limits) == PaymentStatus::HeldForReview,
          "Held payment should be saved.");

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 300, TxnStatus::Success),
              {}, limits) == PaymentStatus::DailyAmountLimitExceeded,
          "A held payment must count towards the limit.");
}

void testNewAccountLimit() {
    Database database(config());
    const std::string tag = runTag();
    const auto alice = createAccount(database, "newA" + tag + "@test", 10'000);
    const auto bob = createAccount(database, "newB" + tag + "@test", 0);

    check(database.loadPaymentUsage(alice.accountId).isNewAccount,
          "An account created just now should be new.");

    PaymentLimits limits;
    limits.dailyAmountLimit = 100'000;
    limits.newAccountDailyLimit = 500;

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 300, TxnStatus::Success),
              {}, limits) == PaymentStatus::Completed,
          "300 is under the new-account cap.");

    check(database.executePayment(
              makePayment(alice.accountId, bob.accountId, 300, TxnStatus::Success),
              {}, limits) == PaymentStatus::NewAccountLimitExceeded,
          "300 + 300 is over the 500 new-account cap.");
}

// 20 connections each try to send 100 under a 1,000 daily limit.
// The sender row lock must let exactly 10 through.
void testConcurrentPaymentsRespectDailyLimit() {
    std::string tag = runTag();
    PaymentAccount source;
    PaymentAccount sink;
    {
        Database setup(config());
        source = createAccount(setup, "limRaceA" + tag + "@test", 100'000);
        sink = createAccount(setup, "limRaceB" + tag + "@test", 0);
    }

    PaymentLimits limits;
    limits.dailyAmountLimit = 1'000;

    std::atomic<int> completed{0};
    std::atomic<int> limited{0};
    std::atomic<int> errors{0};
    std::vector<std::thread> threads;

    for (int i = 0; i < 20; ++i) {
        threads.emplace_back([&]() {
            try {
                Database connection(config());
                const auto status = connection.executePayment(
                    makePayment(source.accountId, sink.accountId, 100, TxnStatus::Success),
                    {}, limits
                );
                if (status == PaymentStatus::Completed) {
                    ++completed;
                }
                else if (status == PaymentStatus::DailyAmountLimitExceeded) {
                    ++limited;
                }
            }
            catch (const std::exception&) {
                ++errors;
            }
        });
    }

    for (auto& thread : threads) {
        thread.join();
    }

    check(errors == 0, "A concurrent payment threw an error.");
    check(completed == 10 && limited == 10,
          "Expected 10 completed and 10 limited, got " +
              std::to_string(completed) + " and " + std::to_string(limited) + ".");
}

void testPinLockout() {
    Database database(config());
    const auto account = createAccount(database, "pin" + runTag() + "@test", 0);

    check(!database.loadPinState(account.accountId).isSet(),
          "A new account has no PIN.");

    database.setPinHash(account.accountId, "test-hash");
    check(database.loadPinState(account.accountId).isSet(), "PIN should be set.");

    auto state = database.recordPinFailure(account.accountId, 3, 24);
    check(state.failedAttempts == 1 && !state.lockedUntil, "First failure: 1 attempt, not locked.");

    state = database.recordPinFailure(account.accountId, 3, 24);
    check(state.failedAttempts == 2 && !state.lockedUntil, "Second failure: 2 attempts, not locked.");

    state = database.recordPinFailure(account.accountId, 3, 24);
    check(state.lockedUntil.has_value() && state.failedAttempts == 0,
          "Third failure should lock the PIN and reset the count.");

    check(database.loadPinState(account.accountId).lockedUntil.has_value(),
          "Lock should persist.");

    database.setPinHash(account.accountId, "new-hash");
    state = database.loadPinState(account.accountId);
    check(!state.lockedUntil && state.failedAttempts == 0 && *state.pinHash == "new-hash",
          "Setting a new PIN should clear the lock.");

    database.recordPinFailure(account.accountId, 3, 24);
    database.clearPinFailures(account.accountId);
    check(database.loadPinState(account.accountId).failedAttempts == 0,
          "A correct PIN should clear earlier failures.");
}

void testAccountDevices() {
    Database database(config());
    const std::string tag = runTag();
    const auto first = createAccount(database, "devA" + tag + "@test", 0);
    const auto second = createAccount(database, "devB" + tag + "@test", 0);
    const std::string device = "dev-" + tag;

    check(database.recordAccountDevice(first.accountId, device) == PersistResult::Inserted,
          "First use of a device is new.");
    check(database.recordAccountDevice(first.accountId, device) == PersistResult::Duplicate,
          "Second use of the same device is not new.");
    check(database.recordAccountDevice(second.accountId, device) == PersistResult::Inserted,
          "Another account on the same device is new.");

    const auto devices = database.loadAccountDevices();
    const auto count = std::count_if(devices.begin(), devices.end(),
        [&](const AccountDevice& entry) { return entry.deviceId == device; });
    check(count == 2, "Both accounts are linked to the device.");

    bool rejected = false;
    try {
        database.recordAccountDevice(first.accountId, std::string(65, 'x'));
    }
    catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "Over-long device IDs are rejected.");
}

void testVerifiedMerchants() {
    Database database(config());
    const std::string upiId = "shop" + runTag() + "@test";
    const auto account = createAccount(database, upiId, 0);

    auto merchants = database.loadVerifiedMerchantUpiIds();
    check(std::find(merchants.begin(), merchants.end(), upiId) == merchants.end(),
          "A new account is not a verified merchant.");

    check(database.setVerifiedMerchant(account.accountId, true), "Account can be verified.");
    check(database.setVerifiedMerchant(account.accountId, true),
          "Verifying twice still reports the account exists.");

    merchants = database.loadVerifiedMerchantUpiIds();
    check(std::find(merchants.begin(), merchants.end(), upiId) != merchants.end(),
          "Verified merchant is loaded.");

    check(!database.setVerifiedMerchant(987654321098765ULL, true),
          "A missing account cannot be verified.");
}

void testLedgerBalances() {
    Database database(config());

    const auto mismatches = database.reconcileLedger();
    check(mismatches.empty(),
          "Ledger does not match balances for " +
              std::to_string(mismatches.size()) + " account(s).");
}

} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"Completed payment moves money", testCompletedPaymentMovesMoney},
        {"Held payment moves no money", testHeldPaymentMovesNoMoney},
        {"Insufficient funds saves nothing", testInsufficientFundsSavesNothing},
        {"Duplicate idempotency key", testDuplicateKeyIsRejected},
        {"Duplicate UPI ID", testDuplicateUpiId},
        {"Concurrent payments never overdraw", testConcurrentPaymentsNeverOverdraw},
        {"Daily count limit", testDailyCountLimit},
        {"Daily amount limit", testDailyAmountLimit},
        {"Held payments count towards limits", testHeldPaymentsCountTowardsLimit},
        {"New-account limit", testNewAccountLimit},
        {"Concurrent payments respect daily limit", testConcurrentPaymentsRespectDailyLimit},
        {"UPI PIN lockout", testPinLockout},
        {"Account devices", testAccountDevices},
        {"Verified merchants", testVerifiedMerchants},
        {"Ledger balances", testLedgerBalances}
    };

    std::size_t passed = 0;

    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        }
        catch (const std::exception& exception) {
            std::cerr << "[FAIL] " << name << ": " << exception.what() << '\n';
        }
    }

    std::cout << "\nResults: " << passed << "/" << tests.size()
              << " tests passed.\n";

    return passed == tests.size() ? 0 : 1;
}
