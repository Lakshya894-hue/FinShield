#include "finshield/analytics/transaction_analytics.hpp"
#include "finshield/auth/auth_service.hpp"
#include "finshield/auth/password_hasher.hpp"
#include "finshield/database/database.hpp"
#include "finshield/dsa/lru_cache.hpp"
#include "finshield/core/id_generator.hpp"
#include "finshield/exchange/exchange_service.hpp"
#include "finshield/fraud/fraud_detection.hpp"
#include "finshield/scam/scam_detector.hpp"
#include "finshield/surveillance/surveillance_service.hpp"
#include "finshield/investor/investor.hpp"
#include "crow/middlewares/cors.h"

#include <crow.h>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <thread>
#include <atomic>
#include <cstdlib>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <deque>
#include <iomanip>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using finshield::AccountId;
using finshield::Paise;
using finshield::Transaction;
using finshield::TxnId;
using finshield::TxnStatus;

using finshield::analytics::IngestResult;
using finshield::analytics::TransactionAnalytics;

using finshield::database::Database;
using finshield::database::PersistResult;

// Shared analytics and fraud engines.
TransactionAnalytics analytics;
finshield::fraud::FraudDetectionEngine fraudEngine;

// Protect shared analytics data because Crow handles requests concurrently.
std::mutex analyticsMutex;

// Serialize the complete fraud assess -> persist -> record pipeline.
// This prevents two concurrent requests from assessing against stale history.
std::mutex fraudPipelineMutex;

// Create a JSON error response.
crow::response errorResponse(
    int status,
    const std::string& message
) {
    crow::json::wvalue body;

    body["error"] = message;

    return crow::response(status, std::move(body));
}

// Parse a decimal string into uint64_t.
bool parseUnsignedText(
    std::string_view text,
    std::uint64_t& result
) {
    if (text.empty()) {
        return false;
    }

    const char* begin = text.data();
    const char* end = begin + text.size();

    auto conversion = std::from_chars(begin, end, result);

    return conversion.ec == std::errc{} &&
           conversion.ptr == end;
}

std::string formatDecimal(long double value) {
    std::ostringstream output;

    output << std::setprecision(
        std::numeric_limits<long double>::max_digits10
    ) << value;

    return output.str();
}

// Read an unsigned integer field.
// Strings are supported to preserve full 64-bit precision
// in JavaScript clients.
bool readUnsignedField(
    const crow::json::rvalue& object,
    const char* fieldName,
    std::uint64_t& result
) {
    if (!object.has(fieldName)) {
        return false;
    }

    const auto& field = object[fieldName];

    if (field.t() == crow::json::type::String) {
        const std::string text =
            static_cast<std::string>(field);

        return parseUnsignedText(text, result);
    }

    if (field.t() != crow::json::type::Number) {
        return false;
    }

    if (field.nt() == crow::json::num_type::Signed_integer) {
        const std::int64_t value = field.i();

        if (value < 0) {
            return false;
        }

        result = static_cast<std::uint64_t>(value);
        return true;
    }

    if (field.nt() == crow::json::num_type::Unsigned_integer) {
        result = field.u();
        return true;
    }

    // Reject floating-point values for IDs and money.
    return false;
}

// Read a string field without accepting implicit JSON conversions.
bool readStringField(
    const crow::json::rvalue& object,
    const char* fieldName,
    std::string& result,
    std::size_t maximumBytes
) {
    if (!object.has(fieldName) ||
        object[fieldName].t() != crow::json::type::String) {
        return false;
    }

    result = static_cast<std::string>(object[fieldName]);
    return !result.empty() && result.size() <= maximumBytes;
}

// A bounded per-email limiter. It tracks at most 4096 keys and permits
// five registration/login attempts per email in a rolling 15-minute window.
// This is an in-process development safeguard, not a substitute for
// IP-aware rate limiting at a production reverse proxy/API gateway.
class AuthAttemptLimiter {
public:
    bool allow(const std::string& operation, const std::string& email) {
        using Clock = std::chrono::steady_clock;
        const auto now = Clock::now();
        const std::string key = makeKey(operation, email);

        std::lock_guard<std::mutex> lock(mutex_);
        auto entry = attempts_.find(key);

        if (entry == attempts_.end() &&
            attempts_.size() >= maximumTrackedKeys_) {
            pruneAll(now);
            entry = attempts_.find(key);
        }

        if (entry == attempts_.end()) {
            if (attempts_.size() >= maximumTrackedKeys_) {
                return false;
            }
            entry = attempts_.try_emplace(key).first;
        }

        pruneEntry(entry->second, now);
        if (entry->second.size() >= maximumAttempts_) {
            return false;
        }

        entry->second.push_back(now);
        return true;
    }

    // Report whether a key has reached its limit, without recording anything.
    // When the table is full of other active keys, new keys are treated as
    // blocked, matching allow().
    bool isBlocked(const std::string& operation, const std::string& email) {
        const auto now = Clock::now();
        const std::string key = makeKey(operation, email);

        std::lock_guard<std::mutex> lock(mutex_);
        auto entry = attempts_.find(key);

        if (entry == attempts_.end()) {
            if (attempts_.size() >= maximumTrackedKeys_) {
                pruneAll(now);
                return attempts_.size() >= maximumTrackedKeys_;
            }
            return false;
        }

        pruneEntry(entry->second, now);
        return entry->second.size() >= maximumAttempts_;
    }

    // Record one failed attempt.
    void recordFailure(const std::string& operation, const std::string& email) {
        (void)allow(operation, email);
    }

    // Forget earlier failures after a successful attempt.
    void clear(const std::string& operation, const std::string& email) {
        const std::string key = makeKey(operation, email);

        std::lock_guard<std::mutex> lock(mutex_);
        attempts_.erase(key);
    }

private:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    static constexpr std::size_t maximumTrackedKeys_ = 4096;
    static constexpr std::size_t maximumAttempts_ = 5;
    static constexpr auto attemptWindow_ = std::chrono::minutes(15);

    static std::string makeKey(
        const std::string& operation,
        const std::string& email
    ) {
        std::string key = operation + ":";
        key.reserve(key.size() + email.size());
        for (unsigned char character : email) {
            key.push_back(static_cast<char>(std::tolower(character)));
        }
        return key;
    }

    static void pruneEntry(
        std::deque<TimePoint>& timestamps,
        TimePoint now
    ) {
        while (!timestamps.empty() &&
               now - timestamps.front() >= attemptWindow_) {
            timestamps.pop_front();
        }
    }

    void pruneAll(TimePoint now) {
        for (auto entry = attempts_.begin(); entry != attempts_.end();) {
            pruneEntry(entry->second, now);
            if (entry->second.empty()) {
                entry = attempts_.erase(entry);
            } else {
                ++entry;
            }
        }
    }

    std::mutex mutex_;
    std::unordered_map<std::string, std::deque<TimePoint>> attempts_;
};

// Bound expensive Argon2id work so concurrent requests cannot cause
// unbounded memory/CPU pressure. Two operations may run simultaneously.
class AuthWorkLimiter {
public:
    bool tryAcquire() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (active_ >= maximumConcurrent_) {
            return false;
        }
        ++active_;
        return true;
    }

    void release() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (active_ > 0) {
            --active_;
        }
    }

private:
    static constexpr std::size_t maximumConcurrent_ = 2;
    std::mutex mutex_;
    std::size_t active_ = 0;
};

class AuthWorkGuard {
public:
    explicit AuthWorkGuard(AuthWorkLimiter& limiter)
        : limiter_(&limiter), acquired_(limiter.tryAcquire()) {}

    ~AuthWorkGuard() {
        if (acquired_) {
            limiter_->release();
        }
    }

    AuthWorkGuard(const AuthWorkGuard&) = delete;
    AuthWorkGuard& operator=(const AuthWorkGuard&) = delete;

    bool acquired() const noexcept { return acquired_; }

private:
    AuthWorkLimiter* limiter_;
    bool acquired_;
};

std::optional<std::string> readBearerToken(const crow::request& request) {
    const std::string authorization =
        request.get_header_value("Authorization");
    constexpr std::string_view prefix = "Bearer ";

    if (authorization.size() != prefix.size() + 64 ||
        authorization.compare(0, prefix.size(), prefix) != 0) {
        return std::nullopt;
    }

    return authorization.substr(prefix.size());
}

std::optional<finshield::auth::SessionIdentity> authenticateRequest(
    const crow::request& request,
    const finshield::auth::AuthService& authService
) {
    const auto token = readBearerToken(request);
    if (!token.has_value()) {
        return std::nullopt;
    }

    return authService.authenticate(*token);
}

crow::json::wvalue identityJson(
    const finshield::auth::SessionIdentity& identity
) {
    crow::json::wvalue user;
    user["userId"] = std::to_string(identity.userId);
    user["username"] = identity.username;
    user["email"] = identity.email;
    user["role"] = identity.role == finshield::auth::UserRole::Admin
        ? "admin"
        : "customer";

    if (identity.accountId.has_value()) {
        user["accountId"] = std::to_string(*identity.accountId);
    }

    return user;
}

// =====================================================
// Payments (Milestone 31) helpers
// =====================================================

// Simulated opening balance for a customer's self-created account: ₹10,000.
constexpr Paise customerOpeningBalance = 1'000'000;

// NPCI's standard per-transaction UPI limit: ₹1,00,000.
constexpr Paise upiPerTransactionLimit = 10'000'000;

// Rolling 24-hour sending limits, as UPI apps apply them:
// ₹1,00,000 and 20 payments. A new account may send only ₹5,000 in its
// first 24 hours (a common bank rule that slows down mule accounts).
constexpr Paise dailyAmountLimit = 10'000'000;
constexpr unsigned int dailyCountLimit = 20;
constexpr Paise newAccountDailyLimit = 500'000;

// Three wrong UPI PINs lock the PIN for 24 hours.
constexpr unsigned int pinMaxAttempts = 3;
constexpr unsigned int pinLockHours = 24;

// Fraud operations (Milestone 33).
// A held payment nobody reviews is declined after 24 hours, so money is
// never stuck indefinitely (FINSHIELD_REVIEW_EXPIRY_HOURS overrides it).
constexpr unsigned int defaultReviewExpiryHours = 24;
// Customers can report a completed payment as fraud for 30 days.
constexpr unsigned int complaintWindowDays = 30;

unsigned int reviewExpiryHours() {
    const char* text = std::getenv("FINSHIELD_REVIEW_EXPIRY_HOURS");
    std::uint64_t hours = 0;
    if (text != nullptr && parseUnsignedText(text, hours) && hours >= 1 && hours <= 720) {
        return static_cast<unsigned int>(hours);
    }
    return defaultReviewExpiryHours;
}

// Optional JSON body for actions such as approve: an empty body is {}.
// Returns false if the body is present but not a JSON object.
// HTTP status for an order the exchange refused.
int rejectionStatus(const std::string& code) {
    if (code == "MARKET_CLOSED" || code == "MARKET_HALTED" || code == "TRADING_HALTED") {
        return 409;
    }
    if (code == "UNKNOWN_SYMBOL") {
        return 404;
    }
    if (code == "TRADING_SUSPENDED" || code == "KILL_SWITCH_ACTIVE" || code == "TRADING_WINDOW_CLOSED") {
        return 403;
    }
    if (code == "RATE_LIMITED") {
        return 429;
    }
    return 422;
}

bool loadOptionalBody(const crow::request& request, crow::json::rvalue& body) {
    if (request.body.empty()) {
        body = crow::json::load("{}");
        return true;
    }
    body = crow::json::load(request.body);
    return body && body.t() == crow::json::type::Object;
}

// Optional string field. Returns false only if it is present but is not
// a string or is longer than maximumBytes.
bool readOptionalString(
    const crow::json::rvalue& object,
    const char* fieldName,
    std::string& result,
    std::size_t maximumBytes
) {
    result.clear();
    if (!object.has(fieldName)) {
        return true;
    }
    if (object[fieldName].t() != crow::json::type::String) {
        return false;
    }
    result = static_cast<std::string>(object[fieldName]);
    return result.size() <= maximumBytes;
}

std::string epochMsText(finshield::Timestamp at) {
    return std::to_string(at.time_since_epoch().count());
}

crow::response errorWithCode(
    int status,
    const std::string& code,
    const std::string& message
) {
    crow::json::wvalue body;
    body["error"] = message;
    body["code"] = code;
    return crow::response(status, std::move(body));
}

// A UPI PIN is 4 or 6 digits.
bool validPinFormat(const std::string& pin) {
    if (pin.size() != 4 && pin.size() != 6) {
        return false;
    }
    for (unsigned char character : pin) {
        if (!std::isdigit(character)) {
            return false;
        }
    }
    return true;
}

// Reject PINs that are easy to guess: all one digit (000000) or a
// straight run up or down (123456, 654321).
bool weakPin(const std::string& pin) {
    bool allSame = true;
    bool ascending = true;
    bool descending = true;

    for (std::size_t i = 1; i < pin.size(); ++i) {
        const int previous = pin[i - 1] - '0';
        const int current = pin[i] - '0';

        allSame = allSame && current == previous;
        ascending = ascending && current == (previous + 1) % 10;
        descending = descending && current == (previous + 9) % 10;
    }

    return allSame || ascending || descending;
}

// Lower-case a UPI ID so lookups are case-insensitive.
std::string normalizeUpiId(const std::string& upiId) {
    std::string result;
    result.reserve(upiId.size());
    for (unsigned char character : upiId) {
        result.push_back(static_cast<char>(std::tolower(character)));
    }
    return result;
}

// handle@bank: handle is 3-50 of a-z 0-9 . _ - starting with a letter or
// digit; bank is 2-30 letters. Expects a normalized (lower-case) ID.
bool validUpiId(const std::string& upiId) {
    const auto at = upiId.find('@');
    if (at == std::string::npos || upiId.find('@', at + 1) != std::string::npos) {
        return false;
    }

    const std::string handle = upiId.substr(0, at);
    const std::string bank = upiId.substr(at + 1);

    if (handle.size() < 3 || handle.size() > 50 ||
        bank.size() < 2 || bank.size() > 30) {
        return false;
    }

    if (!std::isalnum(static_cast<unsigned char>(handle.front()))) {
        return false;
    }

    for (unsigned char character : handle) {
        if (!std::isalnum(character) &&
            character != '.' && character != '_' && character != '-') {
            return false;
        }
    }

    for (unsigned char character : bank) {
        if (!std::isalpha(character)) {
            return false;
        }
    }

    return true;
}

// Account holder name: 2-120 bytes, no control characters.
bool validFullName(const std::string& name) {
    if (name.size() < 2 || name.size() > 120) {
        return false;
    }
    for (unsigned char character : name) {
        if (std::iscntrl(character)) {
            return false;
        }
    }
    return std::isspace(static_cast<unsigned char>(name.front())) == 0 &&
           std::isspace(static_cast<unsigned char>(name.back())) == 0;
}

// Device ID sent by the app in X-Device-Id: 8-64 of A-Z a-z 0-9 - _.
bool validDeviceId(const std::string& deviceId) {
    if (deviceId.size() < 8 || deviceId.size() > 64) {
        return false;
    }
    for (unsigned char character : deviceId) {
        if (!std::isalnum(character) && character != '-' && character != '_') {
            return false;
        }
    }
    return true;
}

// Read the optional X-Device-Id header. Returns false if it is present
// but malformed; an absent header leaves deviceId empty.
bool readDeviceId(const crow::request& request, std::string& deviceId) {
    deviceId = request.get_header_value("X-Device-Id");
    return deviceId.empty() || validDeviceId(deviceId);
}

// Convert a byte offset in UTF-8 text to a UTF-16 offset, which is how
// JavaScript strings count characters (for highlighting in the browser).
std::size_t utf16Offset(const std::string& text, std::size_t byteOffset) {
    std::size_t units = 0;
    for (std::size_t index = 0; index < byteOffset && index < text.size(); ++index) {
        const auto byte = static_cast<unsigned char>(text[index]);
        if ((byte & 0xC0) == 0x80) {
            continue;  // continuation byte
        }
        units += byte >= 0xF0 ? 2 : 1;  // 4-byte sequences are surrogate pairs
    }
    return units;
}

// Idempotency key: 8-128 of A-Z a-z 0-9 - _ (a UUID fits).
bool validIdempotencyKey(const std::string& key) {
    if (key.size() < 8 || key.size() > 128) {
        return false;
    }
    for (unsigned char character : key) {
        if (!std::isalnum(character) && character != '-' && character != '_') {
            return false;
        }
    }
    return true;
}

// Server-generated transaction IDs (see finshield/core/id_generator.hpp).
using TransactionIdGenerator = finshield::IdGenerator;

crow::json::wvalue accountJson(
    const finshield::database::PaymentAccount& account,
    bool includeBalance
) {
    crow::json::wvalue json;
    json["accountId"] = std::to_string(account.accountId);
    json["upiId"] = account.upiId;
    json["fullName"] = account.fullName;
    if (includeBalance) {
        json["balancePaise"] = std::to_string(account.balance);
    }
    return json;
}

// Add risk fields of an assessment to a response.
void addAssessmentJson(
    crow::json::wvalue& response,
    const finshield::fraud::FraudAssessment& assessment
) {
    response["riskScore"] = assessment.riskScore;
    response["riskLevel"] = finshield::fraud::toString(assessment.riskLevel);
    response["recommendedAction"] =
        finshield::fraud::toString(assessment.recommendedAction);

    crow::json::wvalue::list triggeredRules;
    for (const auto& hit : assessment.triggeredRules) {
        crow::json::wvalue rule;
        rule["rule"] = finshield::fraud::toString(hit.rule);
        rule["riskPoints"] = hit.riskPoints;
        rule["description"] = hit.description;
        triggeredRules.emplace_back(std::move(rule));
    }
    response["triggeredRules"] = std::move(triggeredRules);
}

const char* statusName(TxnStatus status) {
    switch (status) {
        case TxnStatus::Pending: return "pending";
        case TxnStatus::Success: return "success";
        case TxnStatus::Failed: return "failed";
        case TxnStatus::Reversed: return "reversed";
    }
    return "unknown";
}

crow::response rateLimitedResponse() {
    crow::response response = errorResponse(
        429,
        "Too many attempts. Please wait before trying again."
    );
    response.add_header("Retry-After", "900");
    return response;
}

} // namespace

int main() {

    // Initialize database and authentication services before accepting requests.
    std::unique_ptr<Database> database;
    std::unique_ptr<finshield::auth::AuthService> authService;

    try {
        const auto config =
            finshield::database::DatabaseConfig::fromEnvironment();

        database = std::make_unique<Database>(config);
        authService = std::make_unique<finshield::auth::AuthService>(config);

        std::cout << "MySQL connected successfully.\n";
        std::cout << "Database: " << config.database << "\n";
        std::cout << "Authentication service initialized.\n\n";
    }
    catch (const std::exception& exception) {
        std::cerr << "Database/authentication initialization failed: "
                  << exception.what() << '\n';
        return 1;
    }


    // ==========================================
    // Recover fraud detection history from MySQL
    // ==========================================

    try {
        std::cout << "Recovering fraud detection history...\n";

        const auto recoveredFraudTransactions =
            database->loadRecentTransactions();

        std::size_t recoveredFraudCount = 0;
        for (const auto& transaction : recoveredFraudTransactions) {
            if (!fraudEngine.record(transaction)) {
                throw std::runtime_error(
                    "Duplicate transaction encountered during fraud recovery."
                );
            }
            ++recoveredFraudCount;
        }

        std::cout << "Fraud history recovery successful.\n";
        std::cout << "Recovered transactions: "
                  << recoveredFraudCount << "\n\n";
    }
    catch (const std::exception& exception) {
        std::cerr << "Fraud history recovery failed: "
                  << exception.what() << '\n';
        return 1;
    }

    // ==========================================
    // Recover the fraud blacklist from MySQL
    // ==========================================

    try {
        std::cout << "Recovering fraud blacklist...\n";

        const auto blacklist = database->loadBlacklistedAccounts();

        for (const auto& entry : blacklist) {
            fraudEngine.addToBlacklist(entry.accountId);
        }

        std::cout << "Blacklisted accounts: "
                  << fraudEngine.blacklistSize() << "\n\n";
    }
    catch (const std::exception& exception) {
        std::cerr << "Blacklist recovery failed: "
                  << exception.what() << '\n';
        return 1;
    }

    // ==========================================
    // Recover devices and verified merchants (Milestone 32)
    // ==========================================

    try {
        std::cout << "Recovering fraud network...\n";

        const auto devices = database->loadAccountDevices();
        for (const auto& device : devices) {
            fraudEngine.recordDevice(device.accountId, device.deviceId);
        }

        const auto merchants = database->loadVerifiedMerchantUpiIds();
        for (const auto& upiId : merchants) {
            fraudEngine.addVerifiedMerchant(upiId);
        }

        std::cout << "Account devices: " << devices.size() << '\n';
        std::cout << "Verified merchants: " << merchants.size() << "\n\n";
    }
    catch (const std::exception& exception) {
        std::cerr << "Fraud network recovery failed: "
                  << exception.what() << '\n';
        return 1;
    }

    const finshield::scam::ScamDetector scamDetector;

    std::cout << "Held payments expire after " << reviewExpiryHours() << " hours.\n\n";

    // ==========================================
    // Recover analytics from MySQL at startup
    // ==========================================

    try {

        std::cout << "Recovering historical analytics...\n";

        const auto recoveredTransactions =
            database->loadSuccessfulTransactions();

        std::size_t recoveredCount = 0;

        {
            std::lock_guard<std::mutex> lock(analyticsMutex);

            for (const auto& transaction : recoveredTransactions) {

                const IngestResult result =
                    analytics.ingest(transaction);

                if (result != IngestResult::Recorded) {
                    throw std::runtime_error(
                        "Unexpected result while restoring analytics."
                    );
                }

                ++recoveredCount;
            }
        }

        std::cout << "Analytics recovery successful.\n";
        std::cout << "Recovered successful transactions: "
                  << recoveredCount << "\n\n";

    }
    catch (const std::exception& exception) {

        std::cerr << "Analytics recovery failed: "
                  << exception.what() << '\n';

        return 1;
    }

    // MariaDB connection handles one operation at a time.
    // Protect this shared connection from concurrent API requests.
    std::mutex databaseMutex;

    AuthAttemptLimiter authAttemptLimiter;
    AuthWorkLimiter authWorkLimiter;

    TransactionIdGenerator transactionIds;

    // Hashes UPI PINs with Argon2id, like passwords. Hashing is bounded by
    // authWorkLimiter so a burst of PIN checks cannot exhaust memory.
    finshield::auth::PasswordHasher pinHasher;

    // UPI ID -> account (number and name) cache. Account numbers and names
    // never change once created, so entries never go stale; balances are
    // never cached. Only successful lookups are cached.
    finshield::LRUCache<std::string, finshield::database::PaymentAccount>
        upiLookupCache(1024);
    std::mutex upiLookupCacheMutex;

    // Resolve a normalized UPI ID, using the cache first.
    auto resolveUpiId = [&](const std::string& upiId)
        -> std::optional<finshield::database::PaymentAccount> {
        {
            std::lock_guard<std::mutex> cacheLock(upiLookupCacheMutex);
            if (auto* cached = upiLookupCache.get(upiId)) {
                return *cached;
            }
        }

        std::optional<finshield::database::PaymentAccount> account;
        {
            std::lock_guard<std::mutex> databaseLock(databaseMutex);
            account = database->findAccountByUpiId(upiId);
        }

        if (account.has_value()) {
            account->balance = 0;  // never cache balances
            std::lock_guard<std::mutex> cacheLock(upiLookupCacheMutex);
            upiLookupCache.put(upiId, *account);
        }

        return account;
    };

    // Authenticate a request; on failure, fill `failure` with the response.
    auto requireIdentity = [&](const crow::request& request,
                               crow::response& failure)
        -> std::optional<finshield::auth::SessionIdentity> {
        try {
            auto identity = authenticateRequest(request, *authService);
            if (!identity.has_value()) {
                failure = errorResponse(401, "Authentication is required for this endpoint.");
            }
            return identity;
        }
        catch (const std::exception&) {
            failure = errorResponse(500, "Session validation could not be completed.");
            return std::nullopt;
        }
    };

    // Save that an account used a device, then tell the fraud engine.
    // Saved first so a restart never loses a device link.
    auto rememberDevice = [&](AccountId accountId, const std::string& deviceId) {
        if (deviceId.empty()) {
            return;
        }
        {
            std::lock_guard<std::mutex> databaseLock(databaseMutex);
            database->recordAccountDevice(accountId, deviceId);
        }
        fraudEngine.recordDevice(accountId, deviceId);
    };

    // Authenticate an administrator; on failure, fill `failure`.
    auto requireAdmin = [&](const crow::request& request,
                            crow::response& failure)
        -> std::optional<finshield::auth::SessionIdentity> {
        auto identity = requireIdentity(request, failure);
        if (identity.has_value() &&
            identity->role != finshield::auth::UserRole::Admin) {
            failure = errorResponse(403, "Administrator privileges are required.");
            return std::nullopt;
        }
        return identity;
    };

    // ---------------- Fraud operations (Milestone 33) ----------------

    const unsigned int expiryHours = reviewExpiryHours();

    // After a held payment is decided, update the in-memory fraud engine
    // and, for an approval, the analytics.
    auto applyDecision = [&](const Transaction& decided) {
        const bool settled = decided.status == TxnStatus::Success;
        fraudEngine.resolveHeld(decided, settled);
        if (settled) {
            std::lock_guard<std::mutex> analyticsLock(analyticsMutex);
            analytics.ingest(decided);
        }
    };

    // Decline payments held longer than expiryHours. Runs at startup and
    // whenever the review queue, dashboard or a customer's history is read.
    auto sweepExpiredReviews = [&]() {
        std::vector<Transaction> expired;
        {
            std::lock_guard<std::mutex> databaseLock(databaseMutex);
            expired = database->expireHeldPayments(expiryHours);
        }
        for (const auto& transaction : expired) {
            applyDecision(transaction);
        }
        return expired.size();
    };

    auto reviewFailure = [](finshield::database::ReviewResult result) {
        using finshield::database::ReviewResult;
        switch (result) {
            case ReviewResult::NotFound:
                return errorResponse(404, "Payment was not found.");
            case ReviewResult::NotPending:
                return errorWithCode(409, "ALREADY_DECIDED",
                    "This payment is no longer waiting for review.");
            case ReviewResult::NotOwner:
                return errorResponse(403, "You can only cancel your own payments.");
            case ReviewResult::InsufficientFunds:
                return errorWithCode(422, "INSUFFICIENT_FUNDS",
                    "The sender no longer has enough available balance for this payment.");
            case ReviewResult::SenderFrozen:
                return errorWithCode(423, "ACCOUNT_FROZEN", "The sender's account is frozen.");
            case ReviewResult::ReceiverFrozen:
                return errorWithCode(423, "PAYEE_FROZEN", "The receiver's account is frozen.");
            case ReviewResult::Done:
                break;
        }
        return errorResponse(500, "Unexpected review result.");
    };

    auto complaintJson = [](const finshield::database::FraudComplaint& complaint) {
        crow::json::wvalue json;
        json["complaintId"] = std::to_string(complaint.complaintId);
        json["transactionId"] = std::to_string(complaint.transactionId);
        json["senderAccountId"] = std::to_string(complaint.senderAccountId);
        json["receiverAccountId"] = std::to_string(complaint.receiverAccountId);
        json["senderUpiId"] = complaint.senderUpiId;
        json["receiverUpiId"] = complaint.receiverUpiId;
        json["receiverName"] = complaint.receiverName;
        json["amountPaise"] = std::to_string(complaint.amount);
        json["description"] = complaint.description;
        json["status"] = complaint.status;
        json["lienPaise"] = std::to_string(complaint.lien);
        json["refundedPaise"] = std::to_string(complaint.refunded);
        json["createdAtEpochMs"] = epochMsText(complaint.createdAt);
        if (complaint.resolvedAt.has_value()) {
            json["resolvedAtEpochMs"] = epochMsText(*complaint.resolvedAt);
        }
        if (!complaint.resolutionNote.empty()) {
            json["resolutionNote"] = complaint.resolutionNote;
        }
        return json;
    };

    // Locked-PIN response with the time the lock ends.
    auto pinLockedResponse = [](finshield::Timestamp lockedUntil) {
        crow::json::wvalue body;
        body["error"] =
            "UPI PIN is locked after 3 wrong attempts. Try again after the lock ends.";
        body["code"] = "PIN_LOCKED";
        body["lockedUntilEpochMs"] =
            std::to_string(lockedUntil.time_since_epoch().count());
        return crow::response(423, std::move(body));
    };

    // Check a UPI PIN. Returns a response to send on failure, or nothing
    // when the PIN is correct.
    auto checkUpiPin = [&](AccountId accountId, const std::string& pin)
        -> std::optional<crow::response> {
        finshield::database::PinState state;
        {
            std::lock_guard<std::mutex> databaseLock(databaseMutex);
            state = database->loadPinState(accountId);
        }

        if (!state.isSet()) {
            return errorWithCode(403, "PIN_NOT_SET",
                "Set a UPI PIN for your account before making payments.");
        }

        if (state.lockedUntil.has_value()) {
            return pinLockedResponse(*state.lockedUntil);
        }

        // A malformed PIN is an input error, not a wrong guess.
        if (!validPinFormat(pin)) {
            return errorWithCode(422, "PIN_FORMAT", "UPI PIN must be 4 or 6 digits.");
        }

        bool correct = false;
        {
            AuthWorkGuard workGuard(authWorkLimiter);
            if (!workGuard.acquired()) {
                return errorResponse(503, "Too many requests are being verified. Please retry.");
            }
            correct = pinHasher.verify(pin, *state.pinHash);
        }

        if (!correct) {
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                state = database->recordPinFailure(accountId, pinMaxAttempts, pinLockHours);
            }

            if (state.lockedUntil.has_value()) {
                return pinLockedResponse(*state.lockedUntil);
            }

            crow::json::wvalue body;
            const unsigned int remaining =
                pinMaxAttempts > state.failedAttempts
                    ? pinMaxAttempts - state.failedAttempts
                    : 0;
            body["error"] = "Incorrect UPI PIN. " + std::to_string(remaining) +
                (remaining == 1 ? " attempt" : " attempts") + " left.";
            body["code"] = "PIN_INCORRECT";
            body["attemptsRemaining"] = remaining;
            return crow::response(403, std::move(body));
        }

        if (state.failedAttempts > 0) {
            std::lock_guard<std::mutex> databaseLock(databaseMutex);
            database->clearPinFailures(accountId);
        }

        return std::nullopt;
    };

    // ==========================================
    // Stock exchange (Milestone 34)
    // ==========================================

    finshield::exchange::ExchangeConfig exchangeConfig;
    if (const char* hours = std::getenv("FINSHIELD_MARKET_HOURS");
        hours != nullptr && std::string(hours) == "nse") {
        exchangeConfig.session = finshield::exchange::SessionMode::Nse;
    }
    if (const char* maker = std::getenv("FINSHIELD_MARKET_MAKER");
        maker != nullptr && std::string(maker) == "off") {
        exchangeConfig.marketMaker = false;
    }
    // Order-rate limit per user (Milestone 35), like a broker's OPS limit:
    // FINSHIELD_ORDER_RATE_LIMIT=off or 1-1000 orders per second (default 10).
    exchangeConfig.maximumOrdersPerSecond = 10;
    if (const char* text = std::getenv("FINSHIELD_ORDER_RATE_LIMIT")) {
        std::uint64_t limit = 0;
        if (std::string(text) == "off") {
            exchangeConfig.maximumOrdersPerSecond = 0;
        }
        else if (parseUnsignedText(text, limit) && limit >= 1 && limit <= 1000) {
            exchangeConfig.maximumOrdersPerSecond = static_cast<std::size_t>(limit);
        }
    }

    finshield::exchange::ExchangeService exchange(
        *database, databaseMutex, transactionIds, exchangeConfig);

    try {
        exchange.recover();
        std::cout << "Stock exchange: " << exchange.quotes().size() << " instruments, "
                  << (exchangeConfig.session == finshield::exchange::SessionMode::Nse
                          ? "NSE hours" : "open around the clock")
                  << ", market maker " << (exchangeConfig.marketMaker ? "on" : "off")
                  << ".\n\n";
    }
    catch (const std::exception& exception) {
        std::cerr << "Stock exchange recovery failed: " << exception.what() << '\n';
        return 1;
    }

    // Market surveillance (Milestone 35). Two customers are linked when
    // their UPI accounts share a device (the fraud engine's device clusters).
    finshield::surveillance::SurveillanceService surveillance(
        *database, databaseMutex, exchange,
        [](AccountId first, AccountId second) {
            const auto cluster = fraudEngine.networkReport(first).deviceCluster;
            return std::find(cluster.begin(), cluster.end(), second) != cluster.end();
        });

    try {
        const auto expired = sweepExpiredReviews();
        std::cout << "Expired held payments: " << expired << "\n\n";
    }
    catch (const std::exception& exception) {
        std::cerr << "Held payment expiry failed: " << exception.what() << '\n';
        return 1;
    }

    crow::App<crow::CORSHandler> app;
    auto& cors = app.get_middleware<crow::CORSHandler>();

    cors.global()
    .origin("http://127.0.0.1:5500")
    .methods(
        crow::HTTPMethod::Get,
        crow::HTTPMethod::Post,
        crow::HTTPMethod::Options
    )
    .headers("Content-Type", "Authorization", "X-Device-Id")
    .max_age(600);

    // =====================================================
    // 1. Health Check
    // =====================================================

    CROW_ROUTE(app, "/api/health")
    ([] {

        crow::json::wvalue response;

        response["status"] = "ok";
        response["service"] = "FinShield API";

        return response;
    });


    // =====================================================
    // Authentication: Register Customer
    // =====================================================

    CROW_ROUTE(app, "/api/auth/register")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::string username;
        std::string email;
        std::string password;

        if (!readStringField(body, "username", username, 50) ||
            !readStringField(body, "email", email, 254) ||
            !readStringField(body, "password", password, 1024)) {
            return errorResponse(
                400,
                "username, email and password must be non-empty strings "
                "within their allowed size limits."
            );
        }

        if (!authAttemptLimiter.allow("register", email)) {
            return rateLimitedResponse();
        }

        AuthWorkGuard workGuard(authWorkLimiter);
        if (!workGuard.acquired()) {
            return errorResponse(
                503,
                "Authentication capacity is temporarily busy. Please retry."
            );
        }

        try {
            // Do not accept accountId or role from public registration.
            const auto result = authService->registerCustomer(
                username,
                email,
                password,
                std::nullopt
            );

            if (result == finshield::auth::CreateUserResult::Duplicate) {
                return errorResponse(
                    409,
                    "Username or email is already registered."
                );
            }

            crow::json::wvalue response;
            response["message"] = "Customer account registered successfully.";
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Registration could not be completed.");
        }
    });

    // =====================================================
    // Authentication: Login
    // =====================================================

    CROW_ROUTE(app, "/api/auth/login")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::string email;
        std::string password;
        if (!readStringField(body, "email", email, 254) ||
            !readStringField(body, "password", password, 1024)) {
            return errorResponse(
                400,
                "email and password must be non-empty strings "
                "within their allowed size limits."
            );
        }

        // Only failed logins count towards the limit, so a user who signs in
        // correctly several times (for example during a demo) is never locked out.
        if (authAttemptLimiter.isBlocked("login", email)) {
            return rateLimitedResponse();
        }

        AuthWorkGuard workGuard(authWorkLimiter);
        if (!workGuard.acquired()) {
            return errorResponse(
                503,
                "Authentication capacity is temporarily busy. Please retry."
            );
        }

        try {
            const auto result = authService->login(email, password);
            if (result.status != finshield::auth::LoginStatus::Authenticated ||
                !result.identity.has_value()) {
                authAttemptLimiter.recordFailure("login", email);
                return errorResponse(401, "Invalid email or password.");
            }

            authAttemptLimiter.clear("login", email);

            crow::json::wvalue response;
            response["sessionToken"] = result.sessionToken;
            response["tokenType"] = "Bearer";
            response["expiresInSeconds"] = 86400;
            response["user"] = identityJson(*result.identity);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Login could not be completed.");
        }
    });

    // =====================================================
    // Authentication: Current User
    // =====================================================

    CROW_ROUTE(app, "/api/auth/me")
    ([&](const crow::request& request) -> crow::response {
        const auto token = readBearerToken(request);
        if (!token.has_value()) {
            return errorResponse(401, "A valid Bearer session token is required.");
        }

        try {
            const auto identity = authService->authenticate(*token);
            if (!identity.has_value()) {
                return errorResponse(401, "Session is invalid or has expired.");
            }

            crow::json::wvalue response;
            response["user"] = identityJson(*identity);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Session validation could not be completed.");
        }
    });

    // =====================================================
    // Authentication: Logout
    // =====================================================

    CROW_ROUTE(app, "/api/auth/logout")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        const auto token = readBearerToken(request);
        if (!token.has_value()) {
            return errorResponse(401, "A valid Bearer session token is required.");
        }

        try {
            if (!authService->logout(*token)) {
                return errorResponse(401, "Session is invalid or has expired.");
            }

            crow::json::wvalue response;
            response["message"] = "Logged out successfully.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Logout could not be completed.");
        }
    });

    // =====================================================
    // Administrative: Link Existing Payment Account to User
    // =====================================================

    CROW_ROUTE(app, "/api/admin/users/<string>/link-account")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& userIdText) -> crow::response {
        std::optional<finshield::auth::SessionIdentity> identity;
        try {
            identity = authenticateRequest(request, *authService);
        }
        catch (const std::exception&) {
            return errorResponse(500, "Session validation could not be completed.");
        }

        if (!identity.has_value()) {
            return errorResponse(401, "A valid Bearer session token is required.");
        }

        if (identity->role != finshield::auth::UserRole::Admin) {
            return errorResponse(403, "Administrator privileges are required.");
        }

        std::uint64_t userId = 0;
        if (!parseUnsignedText(userIdText, userId) || userId == 0) {
            return errorResponse(400, "User ID must be a positive integer.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::uint64_t accountId = 0;
        if (!readUnsignedField(body, "accountId", accountId) || accountId == 0) {
            return errorResponse(400, "accountId must be a positive integer.");
        }

        try {
            const auto result = authService->linkAccount(
                userId,
                static_cast<AccountId>(accountId)
            );

            if (result == finshield::auth::LinkAccountResult::UserNotFound) {
                return errorResponse(404, "User was not found.");
            }
            if (result == finshield::auth::LinkAccountResult::AccountNotFound) {
                return errorResponse(404, "Payment account was not found.");
            }
            if (result == finshield::auth::LinkAccountResult::AccountAlreadyLinked) {
                return errorResponse(409, "Payment account is already linked to another user.");
            }

            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                database->recordAudit(identity->userId, "account.linked", "account",
                    std::to_string(accountId), "Linked to user " + std::to_string(userId));
            }

            crow::json::wvalue response;
            response["message"] = "Payment account linked successfully.";
            response["userId"] = std::to_string(userId);
            response["accountId"] = std::to_string(accountId);
            return crow::response(200, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(400, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Payment account could not be linked.");
        }
    });

    // =====================================================
    // Administrative: Fraud Blacklist
    // =====================================================

    CROW_ROUTE(app, "/api/admin/blacklist")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        std::optional<finshield::auth::SessionIdentity> identity;
        try {
            identity = authenticateRequest(request, *authService);
        }
        catch (const std::exception&) {
            return errorResponse(500, "Session validation could not be completed.");
        }

        if (!identity.has_value()) {
            return errorResponse(401, "A valid Bearer session token is required.");
        }

        if (identity->role != finshield::auth::UserRole::Admin) {
            return errorResponse(403, "Administrator privileges are required.");
        }

        // GET: list every blacklisted account.
        if (request.method == crow::HTTPMethod::Get) {
            try {
                std::vector<finshield::database::BlacklistEntry> entries;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    entries = database->loadBlacklistedAccounts();
                }

                crow::json::wvalue::list accounts;
                for (const auto& entry : entries) {
                    crow::json::wvalue item;
                    item["accountId"] = std::to_string(entry.accountId);
                    item["reason"] = entry.reason;
                    if (entry.addedByUserId.has_value()) {
                        item["addedByUserId"] = std::to_string(*entry.addedByUserId);
                    }
                    item["addedAtEpochMs"] = std::to_string(
                        entry.addedAt.time_since_epoch().count()
                    );
                    accounts.emplace_back(std::move(item));
                }

                crow::json::wvalue response;
                response["count"] = std::to_string(entries.size());
                response["accounts"] = std::move(accounts);
                return crow::response(200, std::move(response));
            }
            catch (const std::exception&) {
                return errorResponse(500, "Blacklist could not be loaded.");
            }
        }

        // POST: add one account.
        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::uint64_t accountId = 0;
        if (!readUnsignedField(body, "accountId", accountId) || accountId == 0) {
            return errorResponse(400, "accountId must be a positive integer.");
        }

        std::string reason;
        if (!readStringField(body, "reason", reason, 255)) {
            return errorResponse(
                400,
                "reason must be a non-empty string of at most 255 bytes."
            );
        }

        try {
            finshield::database::PersistResult result;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                result = database->addBlacklistedAccount(
                    static_cast<AccountId>(accountId),
                    reason,
                    identity->userId
                );
            }

            if (result == finshield::database::PersistResult::Duplicate) {
                return errorResponse(409, "Account is already blacklisted.");
            }

            // Saved first, then applied, so a restart never loses an entry.
            fraudEngine.addToBlacklist(static_cast<AccountId>(accountId));

            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                database->recordAudit(identity->userId, "account.blacklisted", "account",
                    std::to_string(accountId), reason);
            }

            crow::json::wvalue response;
            response["message"] = "Account added to the fraud blacklist.";
            response["accountId"] = std::to_string(accountId);
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Account could not be blacklisted.");
        }
    });

    // =====================================================
    // Payments (Milestone 31): My Account
    // =====================================================

    CROW_ROUTE(app, "/api/accounts/me")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (!identity->accountId.has_value()) {
            return errorResponse(404, "No payment account is linked to this profile yet.");
        }

        try {
            std::optional<finshield::database::PaymentAccount> account;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                account = database->findAccountById(*identity->accountId);
            }

            if (!account.has_value()) {
                return errorResponse(404, "Linked payment account was not found.");
            }

            finshield::database::PinState pin;
            finshield::database::PaymentUsage usage;
            finshield::database::AccountControls controls;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                pin = database->loadPinState(account->accountId);
                usage = database->loadPaymentUsage(account->accountId);
                controls = database->loadAccountControls(account->accountId);
            }

            crow::json::wvalue response;
            response["account"] = accountJson(*account, true);

            // Milestone 33: freeze and lien.
            response["frozen"] = controls.frozen;
            if (controls.frozen) {
                response["freezeReason"] = controls.freezeReason;
            }
            response["lienPaise"] = std::to_string(controls.lien);
            response["availablePaise"] = std::to_string(account->balance - controls.lien);
            response["pinSet"] = pin.isSet();
            response["pinLocked"] = pin.lockedUntil.has_value();
            if (pin.lockedUntil.has_value()) {
                response["pinLockedUntilEpochMs"] =
                    std::to_string(pin.lockedUntil->time_since_epoch().count());
            }

            crow::json::wvalue limits;
            limits["dailyAmountLimitPaise"] = std::to_string(
                usage.isNewAccount ? newAccountDailyLimit : dailyAmountLimit
            );
            limits["usedLast24HoursPaise"] = std::to_string(usage.amountLast24Hours);
            limits["dailyCountLimit"] = dailyCountLimit;
            limits["countLast24Hours"] = usage.countLast24Hours;
            limits["newAccount"] = usage.isNewAccount;
            limits["perPaymentLimitPaise"] = std::to_string(upiPerTransactionLimit);
            response["limits"] = std::move(limits);

            response["moneyUnit"] = "paise";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Account could not be loaded.");
        }
    });

    // =====================================================
    // Payments: Create My Account (self-service)
    // =====================================================

    CROW_ROUTE(app, "/api/accounts")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (identity->accountId.has_value()) {
            return errorResponse(409, "A payment account is already linked to this profile.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::string upiId;
        std::string fullName;
        if (!readStringField(body, "upiId", upiId, 100) ||
            !readStringField(body, "fullName", fullName, 120)) {
            return errorResponse(400, "upiId and fullName are required strings.");
        }

        upiId = normalizeUpiId(upiId);
        if (!validUpiId(upiId)) {
            return errorResponse(422, "UPI ID must look like name@bank (3-50 characters before @, letters after).");
        }

        std::string deviceId;
        if (!readDeviceId(request, deviceId)) {
            return errorResponse(400, "X-Device-Id must be 8-64 letters, digits, hyphens or underscores.");
        }

        if (!validFullName(fullName)) {
            return errorResponse(422, "Full name must be 2-120 characters.");
        }

        try {
            finshield::database::PaymentAccount created;
            finshield::database::CreateAccountResult result;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                result = database->createPaymentAccount(
                    upiId, fullName, customerOpeningBalance,
                    identity->userId, created
                );
            }

            if (result == finshield::database::CreateAccountResult::UpiIdTaken) {
                return errorResponse(409, "That UPI ID is already taken.");
            }
            if (result == finshield::database::CreateAccountResult::UserAlreadyLinked) {
                return errorResponse(409, "A payment account is already linked to this profile.");
            }

            rememberDevice(created.accountId, deviceId);

            crow::json::wvalue response;
            response["message"] =
                "Payment account created with a simulated opening balance.";
            response["account"] = accountJson(created, true);
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Payment account could not be created.");
        }
    });

    // =====================================================
    // Payments: Set or Change My UPI PIN
    // =====================================================

    CROW_ROUTE(app, "/api/accounts/me/pin")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (!identity->accountId.has_value()) {
            return errorResponse(403, "Create or link a payment account first.");
        }
        const AccountId accountId = *identity->accountId;

        if (request.body.size() > 1024) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::string newPin;
        if (!readStringField(body, "newPin", newPin, 16)) {
            return errorResponse(400, "newPin is required.");
        }

        if (!validPinFormat(newPin)) {
            return errorWithCode(422, "PIN_FORMAT", "UPI PIN must be 4 or 6 digits.");
        }

        if (weakPin(newPin)) {
            return errorWithCode(422, "PIN_WEAK",
                "Choose a PIN that is not one repeated digit or a sequence like 123456.");
        }

        try {
            finshield::database::PinState state;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                state = database->loadPinState(accountId);
            }

            // Changing an existing PIN needs the current one.
            if (state.isSet()) {
                std::string currentPin;
                if (!readStringField(body, "currentPin", currentPin, 16)) {
                    return errorResponse(400, "currentPin is required to change your UPI PIN.");
                }

                if (auto pinFailure = checkUpiPin(accountId, currentPin)) {
                    return std::move(*pinFailure);
                }

                if (currentPin == newPin) {
                    return errorWithCode(422, "PIN_UNCHANGED",
                        "The new PIN must be different from the current one.");
                }
            }

            std::string pinHash;
            {
                AuthWorkGuard workGuard(authWorkLimiter);
                if (!workGuard.acquired()) {
                    return errorResponse(503, "Too many requests are being verified. Please retry.");
                }
                pinHash = pinHasher.hash(newPin);
            }

            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                database->setPinHash(accountId, pinHash);
            }

            crow::json::wvalue response;
            response["message"] = state.isSet()
                ? "UPI PIN changed."
                : "UPI PIN set. You can now make payments.";
            return crow::response(200, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "UPI PIN could not be saved.");
        }
    });

    // =====================================================
    // Payments: Look Up a Payee by UPI ID
    // =====================================================

    CROW_ROUTE(app, "/api/accounts/lookup")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        const char* upiParameter = request.url_params.get("upiId");
        if (upiParameter == nullptr) {
            return errorResponse(400, "upiId query parameter is required.");
        }

        const std::string upiId = normalizeUpiId(upiParameter);
        if (!validUpiId(upiId)) {
            return errorResponse(422, "UPI ID must look like name@bank.");
        }

        try {
            const auto account = resolveUpiId(upiId);
            if (!account.has_value()) {
                return errorResponse(404, "No account has that UPI ID.");
            }

            // Like a UPI app, show the registered name before paying.
            crow::json::wvalue response;
            response["upiId"] = account->upiId;
            response["fullName"] = account->fullName;

            // Milestone 32: warn when a payee imitates a verified merchant.
            response["verifiedMerchant"] = fraudEngine.isVerifiedMerchant(account->upiId);
            if (const auto original = fraudEngine.lookalikeMerchant(account->upiId)) {
                response["lookalikeOf"] = *original;
            }
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "UPI ID could not be looked up.");
        }
    });

    // =====================================================
    // Payments: Send Money
    // =====================================================

    CROW_ROUTE(app, "/api/payments")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        // Every user, admin included, pays only from their own linked account.
        if (!identity->accountId.has_value()) {
            return errorResponse(403, "Create or link a payment account before sending money.");
        }
        const AccountId senderId = *identity->accountId;

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        // The server chooses the transaction ID, the sender and the status.
        if (body.has("transactionId") || body.has("senderId") || body.has("status")) {
            return errorResponse(
                400,
                "transactionId, senderId and status are set by the server and must not be supplied."
            );
        }

        std::string receiverUpiId;
        std::string idempotencyKey;
        std::string upiPin;
        std::uint64_t amount = 0;

        if (!readStringField(body, "receiverUpiId", receiverUpiId, 100) ||
            !readUnsignedField(body, "amountPaise", amount) ||
            !readStringField(body, "idempotencyKey", idempotencyKey, 128) ||
            !readStringField(body, "upiPin", upiPin, 16)) {
            return errorResponse(
                400,
                "receiverUpiId, amountPaise, idempotencyKey and upiPin are required."
            );
        }

        receiverUpiId = normalizeUpiId(receiverUpiId);
        if (!validUpiId(receiverUpiId)) {
            return errorResponse(422, "Receiver UPI ID must look like name@bank.");
        }

        if (!validIdempotencyKey(idempotencyKey)) {
            return errorResponse(
                422,
                "idempotencyKey must be 8-128 letters, digits, hyphens or underscores."
            );
        }

        if (amount == 0) {
            return errorResponse(422, "amountPaise must be positive.");
        }

        if (amount > static_cast<std::uint64_t>(upiPerTransactionLimit)) {
            return errorResponse(422, "Amount exceeds the UPI per-transaction limit of Rs 1,00,000.");
        }

        std::string deviceId;
        if (!readDeviceId(request, deviceId)) {
            return errorResponse(400, "X-Device-Id must be 8-64 letters, digits, hyphens or underscores.");
        }

        try {
            const auto receiver = resolveUpiId(receiverUpiId);
            if (!receiver.has_value()) {
                return errorResponse(404, "No account has that UPI ID.");
            }

            if (receiver->accountId == senderId) {
                return errorResponse(422, "Sender and receiver accounts must be different.");
            }

            // Reply to a retried request with the original result.
            auto replay = [&](const Transaction& original) -> crow::response {
                if (original.senderId != senderId) {
                    return errorResponse(409, "That idempotency key was already used by another account.");
                }
                crow::json::wvalue response;
                response["result"] = "duplicate";
                response["message"] =
                    "This payment was already processed; the original result is returned.";
                response["transactionId"] = std::to_string(original.id);
                response["transactionStatus"] = statusName(original.status);
                response["amountPaise"] = std::to_string(original.amount);
                return crow::response(200, std::move(response));
            };

            // A retry of a payment that already happened gets its original
            // result without asking for the PIN again.
            {
                std::optional<Transaction> existing;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    existing = database->findTransactionByIdempotencyKey(idempotencyKey);
                }
                if (existing.has_value()) {
                    return replay(*existing);
                }
            }

            // Every new payment is authorised with the UPI PIN.
            if (auto pinFailure = checkUpiPin(senderId, upiPin)) {
                return std::move(*pinFailure);
            }

            // The device is linked before the fraud check so the
            // shared-device rule sees this payment's device.
            rememberDevice(senderId, deviceId);

            std::lock_guard<std::mutex> pipelineLock(fraudPipelineMutex);

            {
                std::optional<Transaction> existing;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    existing = database->findTransactionByIdempotencyKey(idempotencyKey);
                }
                if (existing.has_value()) {
                    return replay(*existing);
                }
            }

            Transaction transaction;
            transaction.id = transactionIds.next();
            transaction.idempotencyKey = idempotencyKey;
            transaction.senderId = senderId;
            transaction.receiverId = receiver->accountId;
            transaction.amount = static_cast<Paise>(amount);
            transaction.status = TxnStatus::Pending;
            transaction.timestamp =
                std::chrono::time_point_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now()
                );

            finshield::fraud::AssessmentContext context;
            context.receiverUpiId = receiver->upiId;

            const auto assessment = fraudEngine.assess(transaction, context);

            const bool requiresReview =
                assessment.recommendedAction ==
                    finshield::fraud::RecommendedAction::ManualReview ||
                assessment.recommendedAction ==
                    finshield::fraud::RecommendedAction::HoldForReview;

            transaction.status = requiresReview ? TxnStatus::Pending : TxnStatus::Success;

            finshield::database::PaymentStatus paymentStatus;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                finshield::database::PaymentLimits limits;
                limits.dailyAmountLimit = dailyAmountLimit;
                limits.dailyCountLimit = dailyCountLimit;
                limits.newAccountDailyLimit = newAccountDailyLimit;

                paymentStatus = database->executePayment(transaction, assessment, limits);
            }

            using finshield::database::PaymentStatus;

            if (paymentStatus == PaymentStatus::InsufficientFunds) {
                return errorWithCode(422, "INSUFFICIENT_FUNDS",
                    "Insufficient available balance for this payment.");
            }

            if (paymentStatus == PaymentStatus::DailyAmountLimitExceeded) {
                return errorWithCode(422, "DAILY_LIMIT",
                    "This payment would take you over the Rs 1,00,000 limit for the last 24 hours.");
            }

            if (paymentStatus == PaymentStatus::DailyCountLimitExceeded) {
                return errorWithCode(422, "DAILY_COUNT_LIMIT",
                    "You have made 20 payments in the last 24 hours. Please try again later.");
            }

            if (paymentStatus == PaymentStatus::NewAccountLimitExceeded) {
                return errorWithCode(422, "NEW_ACCOUNT_LIMIT",
                    "New accounts can send up to Rs 5,000 in their first 24 hours.");
            }

            if (paymentStatus == PaymentStatus::SenderFrozen) {
                return errorWithCode(423, "ACCOUNT_FROZEN",
                    "Your account is frozen. Contact support to review it.");
            }

            if (paymentStatus == PaymentStatus::ReceiverFrozen) {
                return errorWithCode(423, "PAYEE_FROZEN",
                    "This payee's account is frozen and cannot receive money.");
            }

            if (paymentStatus == finshield::database::PaymentStatus::Duplicate) {
                std::optional<Transaction> existing;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    existing = database->findTransactionByIdempotencyKey(idempotencyKey);
                }
                if (existing.has_value()) {
                    return replay(*existing);
                }
                return errorResponse(409, "Payment could not be recorded; please retry.");
            }

            // Saved: update in-memory fraud history and analytics.
            if (!fraudEngine.record(transaction)) {
                throw std::runtime_error("Fraud history rejected a saved payment.");
            }

            if (transaction.status == TxnStatus::Success) {
                std::lock_guard<std::mutex> analyticsLock(analyticsMutex);
                if (analytics.ingest(transaction) != IngestResult::Recorded) {
                    throw std::runtime_error("Saved payment could not be added to analytics.");
                }
            }

            std::optional<finshield::database::PaymentAccount> senderAccount;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                senderAccount = database->findAccountById(senderId);
            }

            crow::json::wvalue response;
            response["transactionId"] = std::to_string(transaction.id);
            response["amountPaise"] = std::to_string(transaction.amount);
            response["transactionStatus"] = statusName(transaction.status);
            response["receiver"] = accountJson(*receiver, false);
            if (senderAccount.has_value()) {
                response["balancePaise"] = std::to_string(senderAccount->balance);
            }
            addAssessmentJson(response, assessment);

            if (requiresReview) {
                response["result"] = "review";
                response["message"] =
                    "Payment held for fraud review. No money has moved yet.";
                return crow::response(202, std::move(response));
            }

            response["result"] = "completed";
            response["message"] =
                assessment.recommendedAction == finshield::fraud::RecommendedAction::Monitor
                    ? "Payment completed and flagged for monitoring."
                    : "Payment completed.";
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::overflow_error& exception) {
            return errorResponse(409, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Payment could not be completed.");
        }
    });

    // =====================================================
    // Milestone 32: Admin - Mark an Account as a Verified Merchant
    // =====================================================

    CROW_ROUTE(app, "/api/admin/accounts/<string>/verify-merchant")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& accountIdText) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        std::uint64_t accountId = 0;
        if (!parseUnsignedText(accountIdText, accountId) || accountId == 0) {
            return errorResponse(400, "Account ID must be a positive integer.");
        }

        try {
            std::optional<finshield::database::PaymentAccount> account;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                if (database->setVerifiedMerchant(static_cast<AccountId>(accountId), true)) {
                    account = database->findAccountById(static_cast<AccountId>(accountId));
                }
            }

            if (!account.has_value()) {
                return errorResponse(404, "Payment account was not found.");
            }

            if (account->upiId.empty()) {
                return errorResponse(422, "Only accounts with a UPI ID can be verified merchants.");
            }

            const bool added = fraudEngine.addVerifiedMerchant(account->upiId);

            if (added) {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                database->recordAudit(admin->userId, "merchant.verified", "account",
                    std::to_string(account->accountId), account->upiId);
            }

            crow::json::wvalue response;
            response["message"] = added
                ? "Account marked as a verified merchant. Payees imitating it will be flagged."
                : "Account was already a verified merchant.";
            response["accountId"] = std::to_string(account->accountId);
            response["upiId"] = account->upiId;
            return crow::response(added ? 201 : 200, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Merchant could not be verified.");
        }
    });

    // =====================================================
    // Milestone 32: Admin - Fraud Rings (Tarjan SCC)
    // =====================================================

    CROW_ROUTE(app, "/api/admin/fraud/rings")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        try {
            const auto rings = fraudEngine.fraudRings();

            crow::json::wvalue::list ringList;
            for (const auto& ring : rings) {
                crow::json::wvalue::list members;
                for (const AccountId member : ring) {
                    members.emplace_back(std::to_string(member));
                }

                crow::json::wvalue item;
                item["size"] = ring.size();
                item["accountIds"] = std::move(members);
                ringList.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["count"] = rings.size();
            response["rings"] = std::move(ringList);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Fraud rings could not be computed.");
        }
    });

    // =====================================================
    // Milestone 32: Admin - One Account's Fraud Network
    // =====================================================

    CROW_ROUTE(app, "/api/admin/fraud/accounts/<string>/network")
    ([&](const crow::request& request,
         const std::string& accountIdText) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        std::uint64_t accountId = 0;
        if (!parseUnsignedText(accountIdText, accountId) || accountId == 0) {
            return errorResponse(400, "Account ID must be a positive integer.");
        }

        try {
            const auto report = fraudEngine.networkReport(static_cast<AccountId>(accountId));

            auto idList = [](const std::vector<AccountId>& ids) {
                crow::json::wvalue::list list;
                for (const AccountId id : ids) {
                    list.emplace_back(std::to_string(id));
                }
                return list;
            };

            crow::json::wvalue::list chains;
            for (const auto& chain : report.muleChains) {
                crow::json::wvalue::list hops;
                for (const auto& hop : chain) {
                    crow::json::wvalue item;
                    item["transactionId"] = std::to_string(hop.transactionId);
                    item["fromAccountId"] = std::to_string(hop.from);
                    item["toAccountId"] = std::to_string(hop.to);
                    item["amountPaise"] = std::to_string(hop.amount);
                    item["atEpochMs"] = std::to_string(hop.at.time_since_epoch().count());
                    hops.emplace_back(std::move(item));
                }
                chains.emplace_back(std::move(hops));
            }

            crow::json::wvalue response;
            response["accountId"] = std::to_string(accountId);
            response["inFraudRing"] = !report.ring.empty();
            response["ring"] = idList(report.ring);
            response["deviceCluster"] = idList(report.deviceCluster);
            response["muleChains"] = std::move(chains);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Account network could not be computed.");
        }
    });

    // =====================================================
    // Milestone 32: Scam Message Checker
    // =====================================================

    CROW_ROUTE(app, "/api/scam/check-message")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        if (request.body.size() > 16384) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::string message;
        if (!readStringField(body, "message", message, 2000)) {
            return errorResponse(400, "message must be a non-empty string of at most 2000 bytes.");
        }

        try {
            const auto report = scamDetector.analyze(message);

            crow::json::wvalue::list phrases;
            for (const auto& phrase : report.phrases) {
                crow::json::wvalue item;
                item["phrase"] = phrase.phrase;
                item["category"] = finshield::scam::toCode(phrase.category);
                item["categoryName"] = finshield::scam::toString(phrase.category);
                const auto start = utf16Offset(message, phrase.start);
                item["start"] = start;
                item["length"] = utf16Offset(message, phrase.start + phrase.length) - start;
                phrases.emplace_back(std::move(item));
            }

            int linkedRisk = 0;

            crow::json::wvalue::list links;
            for (const auto& link : report.links) {
                crow::json::wvalue item;
                item["url"] = link.url;
                item["host"] = link.host;
                const auto start = utf16Offset(message, link.start);
                item["start"] = start;
                item["length"] = utf16Offset(message, link.start + link.length) - start;
                item["riskPoints"] = link.riskPoints;

                crow::json::wvalue::list reasons;
                for (const auto& reason : link.reasons) {
                    reasons.emplace_back(reason);
                }
                item["reasons"] = std::move(reasons);
                links.emplace_back(std::move(item));
            }

            // UPI IDs in the message are checked against verified merchants.
            crow::json::wvalue::list upiIds;
            for (const auto& mention : report.upiIds) {
                crow::json::wvalue item;
                item["upiId"] = mention.upiId;
                const auto start = utf16Offset(message, mention.start);
                item["start"] = start;
                item["length"] = utf16Offset(message, mention.start + mention.length) - start;
                item["verifiedMerchant"] = fraudEngine.isVerifiedMerchant(mention.upiId);
                if (const auto original = fraudEngine.lookalikeMerchant(mention.upiId)) {
                    item["lookalikeOf"] = *original;
                    linkedRisk += 30;
                }
                upiIds.emplace_back(std::move(item));
            }

            const int score = std::min(report.riskScore + linkedRisk, 100);
            const auto verdict =
                score >= 50 ? finshield::scam::Verdict::LikelyScam
                : score >= 20 ? finshield::scam::Verdict::Suspicious
                              : finshield::scam::Verdict::Safe;

            crow::json::wvalue::list advice;
            for (const auto& tip : report.advice) {
                advice.emplace_back(tip);
            }
            if (linkedRisk > 0) {
                advice.emplace_back(
                    "A UPI ID in this message imitates a verified merchant. "
                    "Check the name shown before paying."
                );
            }

            crow::json::wvalue response;
            response["riskScore"] = score;
            response["verdict"] =
                verdict == finshield::scam::Verdict::LikelyScam ? "likely_scam"
                : verdict == finshield::scam::Verdict::Suspicious ? "suspicious"
                                                                  : "safe";
            response["verdictName"] = finshield::scam::toString(verdict);
            response["phrases"] = std::move(phrases);
            response["links"] = std::move(links);
            response["upiIds"] = std::move(upiIds);
            response["advice"] = std::move(advice);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Message could not be checked.");
        }
    });

    // =====================================================
    // Milestone 33: Admin - Fraud Monitoring Dashboard
    // =====================================================

    CROW_ROUTE(app, "/api/admin/fraud/dashboard")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        try {
            sweepExpiredReviews();

            finshield::database::FraudDashboard dashboard;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                dashboard = database->loadFraudDashboard();
            }

            auto pairList = [](const auto& pairs, const char* labelName) {
                crow::json::wvalue::list list;
                for (const auto& [label, count] : pairs) {
                    crow::json::wvalue item;
                    item[labelName] = label;
                    item["count"] = count;
                    list.emplace_back(std::move(item));
                }
                return list;
            };

            crow::json::wvalue::list hourly;
            for (const auto& bucket : dashboard.hourly) {
                crow::json::wvalue item;
                item["hourStartEpochMs"] = epochMsText(bucket.hourStart);
                item["payments"] = bucket.payments;
                item["held"] = bucket.held;
                hourly.emplace_back(std::move(item));
            }

            crow::json::wvalue::list frozen;
            for (const auto& account : dashboard.frozenAccounts) {
                crow::json::wvalue item;
                item["accountId"] = std::to_string(account.accountId);
                item["upiId"] = account.upiId;
                item["fullName"] = account.fullName;
                item["reason"] = account.reason;
                item["frozenAtEpochMs"] = epochMsText(account.frozenAt);
                frozen.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["pendingReviews"] = dashboard.pendingCount;
            response["pendingAmountPaise"] = std::to_string(dashboard.pendingAmount);
            response["paymentsLast24Hours"] = dashboard.paymentsLast24Hours;
            response["heldLast24Hours"] = dashboard.heldLast24Hours;
            response["riskLevelsLast24Hours"] = pairList(dashboard.riskLevelsLast24Hours, "riskLevel");
            response["decisionsLast24Hours"] = pairList(dashboard.decisionsLast24Hours, "decision");
            response["topRulesLast7Days"] = pairList(dashboard.topRulesLast7Days, "rule");
            response["hourly"] = std::move(hourly);
            response["openComplaints"] = dashboard.openComplaints;
            response["totalLienPaise"] = std::to_string(dashboard.totalLien);
            response["refundedLast30DaysPaise"] = std::to_string(dashboard.refundedLast30Days);
            response["frozenAccounts"] = std::move(frozen);
            response["fraudRings"] = fraudEngine.fraudRings().size();
            response["reviewExpiryHours"] = expiryHours;
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Dashboard could not be loaded.");
        }
    });

    // =====================================================
    // Milestone 33: Admin - Review Queue of Held Payments
    // =====================================================

    CROW_ROUTE(app, "/api/admin/reviews")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        std::uint64_t limit = 50;
        if (const char* limitText = request.url_params.get("limit")) {
            if (!parseUnsignedText(limitText, limit) || limit == 0 || limit > 200) {
                return errorResponse(400, "limit must be between 1 and 200.");
            }
        }

        try {
            sweepExpiredReviews();

            std::vector<finshield::database::HeldPayment> held;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                held = database->loadHeldPayments(static_cast<std::size_t>(limit));
            }

            const auto expiryWindow = std::chrono::hours(expiryHours);

            crow::json::wvalue::list items;
            for (const auto& payment : held) {
                crow::json::wvalue item;
                item["transactionId"] = std::to_string(payment.transaction.id);
                item["senderAccountId"] = std::to_string(payment.transaction.senderId);
                item["receiverAccountId"] = std::to_string(payment.transaction.receiverId);
                item["senderUpiId"] = payment.senderUpiId;
                item["senderName"] = payment.senderName;
                item["receiverUpiId"] = payment.receiverUpiId;
                item["receiverName"] = payment.receiverName;
                item["amountPaise"] = std::to_string(payment.transaction.amount);
                item["heldAtEpochMs"] = epochMsText(payment.transaction.timestamp);
                item["expiresAtEpochMs"] = epochMsText(
                    payment.transaction.timestamp +
                    std::chrono::duration_cast<std::chrono::milliseconds>(expiryWindow));
                item["riskScore"] = payment.riskScore;
                item["riskLevel"] = payment.riskLevel;

                crow::json::wvalue::list rules;
                for (const auto& rule : payment.rules) {
                    crow::json::wvalue ruleJson;
                    ruleJson["rule"] = rule.ruleCode;
                    ruleJson["riskPoints"] = rule.riskPoints;
                    ruleJson["description"] = rule.description;
                    rules.emplace_back(std::move(ruleJson));
                }
                item["rules"] = std::move(rules);
                items.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["count"] = held.size();
            response["reviewExpiryHours"] = expiryHours;
            response["payments"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Review queue could not be loaded.");
        }
    });

    // =====================================================
    // Milestone 33: Admin - Approve or Reject a Held Payment
    // =====================================================

    CROW_ROUTE(app, "/api/admin/reviews/<string>/<string>")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& transactionIdText,
         const std::string& action) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        if (action != "approve" && action != "reject") {
            return errorResponse(404, "Unknown review action. Use approve or reject.");
        }

        std::uint64_t transactionId = 0;
        if (!parseUnsignedText(transactionIdText, transactionId) || transactionId == 0) {
            return errorResponse(400, "Transaction ID must be a positive integer.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        crow::json::rvalue body;
        std::string note;
        if (!loadOptionalBody(request, body) || !readOptionalString(body, "note", note, 500)) {
            return errorResponse(400, "note must be a string of at most 500 bytes.");
        }

        // A rejection must say why: the customer and later reviewers see it.
        if (action == "reject" && note.empty()) {
            return errorResponse(400, "A note explaining the rejection is required.");
        }

        try {
            using finshield::database::ReviewDecision;
            using finshield::database::ReviewResult;

            Transaction decided;
            ReviewResult result;
            {
                std::lock_guard<std::mutex> pipelineLock(fraudPipelineMutex);
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    result = database->decideHeldPayment(
                        static_cast<TxnId>(transactionId),
                        action == "approve" ? ReviewDecision::Approved : ReviewDecision::Rejected,
                        admin->userId, note, std::nullopt, decided);
                }

                if (result == ReviewResult::Done) {
                    applyDecision(decided);
                }
            }

            if (result != ReviewResult::Done) {
                return reviewFailure(result);
            }

            crow::json::wvalue response;
            response["message"] = action == "approve"
                ? "Payment approved. The money has moved."
                : "Payment rejected. No money moved.";
            response["transactionId"] = std::to_string(decided.id);
            response["transactionStatus"] = statusName(decided.status);
            return crow::response(200, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Review decision could not be saved.");
        }
    });

    // =====================================================
    // Milestone 33: Customer - Cancel My Held Payment
    // =====================================================

    CROW_ROUTE(app, "/api/payments/<string>/cancel")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& transactionIdText) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (!identity->accountId.has_value()) {
            return errorResponse(403, "No payment account is linked to this profile.");
        }

        std::uint64_t transactionId = 0;
        if (!parseUnsignedText(transactionIdText, transactionId) || transactionId == 0) {
            return errorResponse(400, "Transaction ID must be a positive integer.");
        }

        try {
            using finshield::database::ReviewResult;

            Transaction decided;
            ReviewResult result;
            {
                std::lock_guard<std::mutex> pipelineLock(fraudPipelineMutex);
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    result = database->decideHeldPayment(
                        static_cast<TxnId>(transactionId),
                        finshield::database::ReviewDecision::Cancelled,
                        identity->userId, "Cancelled by the sender.",
                        *identity->accountId, decided);
                }

                if (result == ReviewResult::Done) {
                    applyDecision(decided);
                }
            }

            if (result != ReviewResult::Done) {
                return reviewFailure(result);
            }

            crow::json::wvalue response;
            response["message"] = "Payment cancelled. No money moved.";
            response["transactionId"] = std::to_string(decided.id);
            response["transactionStatus"] = statusName(decided.status);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Payment could not be cancelled.");
        }
    });

    // =====================================================
    // Milestone 33: Customer - Report a Payment as Fraud
    // =====================================================

    CROW_ROUTE(app, "/api/complaints")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (!identity->accountId.has_value()) {
            return errorResponse(403, "No payment account is linked to this profile.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::uint64_t transactionId = 0;
        std::string description;
        if (!readUnsignedField(body, "transactionId", transactionId) || transactionId == 0 ||
            !readStringField(body, "description", description, 1000)) {
            return errorResponse(400,
                "transactionId and a description of 1-1000 bytes are required.");
        }

        try {
            using finshield::database::ComplaintResult;

            finshield::database::FraudComplaint complaint;
            ComplaintResult result;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                result = database->fileComplaint(
                    static_cast<TxnId>(transactionId), identity->userId,
                    *identity->accountId, description, complaintWindowDays, complaint);
            }

            switch (result) {
                case ComplaintResult::NotFound:
                    return errorResponse(404, "Payment was not found.");
                case ComplaintResult::NotOwner:
                    return errorResponse(403, "You can only report payments you sent.");
                case ComplaintResult::NotCompleted:
                    return errorWithCode(422, "NOT_COMPLETED",
                        "Only completed payments can be reported. Held payments can be cancelled.");
                case ComplaintResult::TooOld:
                    return errorWithCode(422, "TOO_OLD",
                        "Payments can be reported within 30 days.");
                case ComplaintResult::AlreadyReported:
                    return errorWithCode(409, "ALREADY_REPORTED",
                        "This payment has already been reported.");
                case ComplaintResult::Filed:
                    break;
            }

            crow::json::wvalue response;
            response["message"] = complaint.lien > 0
                ? "Complaint registered. The money still in the receiver's account has been put on hold."
                : "Complaint registered. The receiver has already moved the money, so nothing could be put on hold.";
            response["complaint"] = complaintJson(complaint);
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Complaint could not be registered.");
        }
    });

    CROW_ROUTE(app, "/api/complaints/mine")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (!identity->accountId.has_value()) {
            return errorResponse(404, "No payment account is linked to this profile yet.");
        }

        try {
            std::vector<finshield::database::FraudComplaint> complaints;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                complaints = database->loadComplaints(false, *identity->accountId, 50);
            }

            crow::json::wvalue::list items;
            for (const auto& complaint : complaints) {
                items.emplace_back(complaintJson(complaint));
            }

            crow::json::wvalue response;
            response["complaints"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Complaints could not be loaded.");
        }
    });

    // =====================================================
    // Milestone 33: Admin - Fraud Complaints
    // =====================================================

    CROW_ROUTE(app, "/api/admin/complaints")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        bool onlyOpen = true;
        if (const char* status = request.url_params.get("status")) {
            const std::string value(status);
            if (value == "all") {
                onlyOpen = false;
            }
            else if (value != "open") {
                return errorResponse(400, "status must be open or all.");
            }
        }

        try {
            std::vector<finshield::database::FraudComplaint> complaints;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                complaints = database->loadComplaints(onlyOpen, std::nullopt, 100);
            }

            crow::json::wvalue::list items;
            for (const auto& complaint : complaints) {
                items.emplace_back(complaintJson(complaint));
            }

            crow::json::wvalue response;
            response["count"] = complaints.size();
            response["complaints"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Complaints could not be loaded.");
        }
    });

    CROW_ROUTE(app, "/api/admin/complaints/<string>/<string>")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& complaintIdText,
         const std::string& action) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        if (action != "refund" && action != "reject") {
            return errorResponse(404, "Unknown complaint action. Use refund or reject.");
        }

        std::uint64_t complaintId = 0;
        if (!parseUnsignedText(complaintIdText, complaintId) || complaintId == 0) {
            return errorResponse(400, "Complaint ID must be a positive integer.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        crow::json::rvalue body;
        std::string note;
        if (!loadOptionalBody(request, body) || !readOptionalString(body, "note", note, 500) ||
            note.empty()) {
            return errorResponse(400, "A note of 1-500 bytes explaining the decision is required.");
        }

        try {
            using finshield::database::ComplaintDecisionResult;

            finshield::database::FraudComplaint complaint;
            ComplaintDecisionResult result;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                result = database->resolveComplaint(
                    complaintId, action == "refund", admin->userId, note, complaint);
            }

            if (result == ComplaintDecisionResult::NotFound) {
                return errorResponse(404, "Complaint was not found.");
            }
            if (result == ComplaintDecisionResult::NotOpen) {
                return errorWithCode(409, "ALREADY_RESOLVED", "This complaint is already resolved.");
            }

            crow::json::wvalue response;
            response["message"] = action == "refund"
                ? "Refund sent to the customer from the money on hold."
                : "Complaint rejected. The hold on the receiver's money is released.";
            response["complaint"] = complaintJson(complaint);
            return crow::response(200, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Complaint could not be resolved.");
        }
    });

    // =====================================================
    // Milestone 33: Admin - Freeze / Unfreeze an Account
    // =====================================================

    CROW_ROUTE(app, "/api/admin/accounts/<string>/<string>")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& accountIdText,
         const std::string& action) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        if (action != "freeze" && action != "unfreeze") {
            return errorResponse(404, "Unknown account action. Use freeze or unfreeze.");
        }

        std::uint64_t accountId = 0;
        if (!parseUnsignedText(accountIdText, accountId) || accountId == 0) {
            return errorResponse(400, "Account ID must be a positive integer.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        crow::json::rvalue body;
        std::string reason;
        if (!loadOptionalBody(request, body) || !readOptionalString(body, "reason", reason, 255)) {
            return errorResponse(400, "reason must be a string of at most 255 bytes.");
        }

        if (action == "freeze" && reason.empty()) {
            return errorResponse(400, "A reason is required to freeze an account.");
        }

        try {
            using finshield::database::FreezeResult;

            FreezeResult result;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                result = action == "freeze"
                    ? database->freezeAccount(static_cast<AccountId>(accountId), reason, admin->userId)
                    : database->unfreezeAccount(static_cast<AccountId>(accountId), reason, admin->userId);
            }

            if (result == FreezeResult::NotFound) {
                return errorResponse(404, "Payment account was not found.");
            }
            if (result == FreezeResult::NoChange) {
                return errorResponse(409, action == "freeze"
                    ? "Account is already frozen."
                    : "Account is not frozen.");
            }

            crow::json::wvalue response;
            response["message"] = action == "freeze"
                ? "Account frozen. It can no longer send or receive money."
                : "Account unfrozen.";
            response["accountId"] = std::to_string(accountId);
            response["frozen"] = action == "freeze";
            return crow::response(200, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Account could not be updated.");
        }
    });

    // =====================================================
    // Milestone 33: Admin - Audit Log
    // =====================================================

    CROW_ROUTE(app, "/api/admin/audit")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        std::uint64_t limit = 50;
        if (const char* limitText = request.url_params.get("limit")) {
            if (!parseUnsignedText(limitText, limit) || limit == 0 || limit > 200) {
                return errorResponse(400, "limit must be between 1 and 200.");
            }
        }

        try {
            std::vector<finshield::database::AuditEntry> entries;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                entries = database->loadAuditLog(static_cast<std::size_t>(limit));
            }

            crow::json::wvalue::list items;
            for (const auto& entry : entries) {
                crow::json::wvalue item;
                item["auditId"] = std::to_string(entry.auditId);
                if (entry.actorUserId.has_value()) {
                    item["actorUserId"] = std::to_string(*entry.actorUserId);
                }
                item["actor"] = entry.actorUserId.has_value()
                    ? (entry.actorName.empty() ? "user " + std::to_string(*entry.actorUserId)
                                               : entry.actorName)
                    : std::string("system");
                item["action"] = entry.action;
                item["targetType"] = entry.targetType;
                item["targetId"] = entry.targetId;
                item["details"] = entry.details;
                item["createdAtEpochMs"] = epochMsText(entry.createdAt);
                items.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["entries"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Audit log could not be loaded.");
        }
    });

    // =====================================================
    // Milestone 34: Stock Exchange - Market Data
    // =====================================================

    auto optionalPaise = [](crow::json::wvalue& json, const char* name,
                            const std::optional<Paise>& value) {
        if (value.has_value()) {
            json[name] = std::to_string(*value);
        }
    };

    auto quoteJson = [&](const finshield::exchange::InstrumentQuote& quote) {
        crow::json::wvalue json;
        json["symbol"] = quote.symbol;
        json["name"] = quote.name;
        json["sector"] = quote.sector;
        if (quote.lastPrice.has_value()) {
            // Price band hit: the stock is "locked" at its circuit limit.
            if (*quote.lastPrice >= quote.band.upper) json["circuit"] = "upper";
            if (*quote.lastPrice <= quote.band.lower) json["circuit"] = "lower";
        }
        json["previousClosePaise"] = std::to_string(quote.previousClose);
        json["bandLowerPaise"] = std::to_string(quote.band.lower);
        json["bandUpperPaise"] = std::to_string(quote.band.upper);
        optionalPaise(json, "lastPricePaise", quote.lastPrice);
        optionalPaise(json, "openPaise", quote.open);
        optionalPaise(json, "highPaise", quote.high);
        optionalPaise(json, "lowPaise", quote.low);
        optionalPaise(json, "bestBidPaise", quote.bestBid);
        optionalPaise(json, "bestAskPaise", quote.bestAsk);
        json["volume"] = std::to_string(quote.volume);
        json["turnoverPaise"] = std::to_string(quote.turnover);
        // Additional Surveillance Measure stage (Milestone 35).
        json["surveillanceStage"] = quote.surveillanceStage;
        if (!quote.surveillanceReason.empty()) {
            json["surveillanceReason"] = quote.surveillanceReason;
        }
        json["halted"] = quote.halted;
        if (quote.halted && !quote.haltReason.empty()) {
            json["haltReason"] = quote.haltReason;
        }
        json["tradingWindowClosed"] = quote.tradingWindowClosed;
        return json;
    };

    auto orderJson = [](const finshield::database::ExchangeOrder& order) {
        crow::json::wvalue json;
        json["orderId"] = std::to_string(order.orderId);
        if (!order.clientOrderId.empty()) {
            json["clientOrderId"] = order.clientOrderId;
        }
        json["symbol"] = order.symbol;
        json["side"] = order.side;
        json["orderType"] = order.orderType;
        json["validity"] = order.validity;
        json["quantity"] = std::to_string(order.quantity);
        json["filledQuantity"] = std::to_string(order.filledQuantity);
        if (order.limitPrice.has_value()) {
            json["limitPricePaise"] = std::to_string(*order.limitPrice);
        }
        if (order.triggerPrice.has_value()) {
            json["triggerPricePaise"] = std::to_string(*order.triggerPrice);
        }
        if (order.filledQuantity > 0) {
            json["averagePricePaise"] = std::to_string(order.filledValue / order.filledQuantity);
        }
        json["status"] = order.status;
        if (!order.statusReason.empty()) {
            json["statusReason"] = order.statusReason;
        }
        json["blockedPaise"] = std::to_string(order.blocked);
        json["createdAtEpochMs"] = epochMsText(order.createdAt);
        json["updatedAtEpochMs"] = epochMsText(order.updatedAt);
        return json;
    };

    auto tradeJson = [](const finshield::database::ExchangeTrade& trade) {
        crow::json::wvalue json;
        json["tradeId"] = std::to_string(trade.tradeId);
        json["symbol"] = trade.symbol;
        json["pricePaise"] = std::to_string(trade.price);
        json["quantity"] = std::to_string(trade.quantity);
        json["aggressor"] = trade.aggressor;
        json["executedAtEpochMs"] = epochMsText(trade.executedAt);
        json["settlementDate"] = trade.settlementDate;
        return json;
    };

    CROW_ROUTE(app, "/api/market/status")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        const auto state = exchange.session();
        crow::json::wvalue response;
        response["open"] = state.open;
        response["session"] = state.label;
        response["message"] = state.message;
        response["hours"] = exchangeConfig.session == finshield::exchange::SessionMode::Nse
            ? "nse" : "always";
        response["marketMaker"] = exchangeConfig.marketMaker;
        response["tickSizePaise"] = finshield::exchange::tickSizePaise;
        response["orderRateLimitPerSecond"] = exchangeConfig.maximumOrdersPerSecond;
        if (const auto halt = exchange.marketHalt()) {
            response["halted"] = true;
            response["haltReason"] = halt->reason;
            response["haltUntilEpochMs"] = epochMsText(halt->until);
            response["circuitLevel"] = halt->circuitLevel;
        }
        else {
            response["halted"] = false;
        }
        return crow::response(200, std::move(response));
    });

    CROW_ROUTE(app, "/api/market/instruments")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        try {
            crow::json::wvalue::list items;
            for (const auto& quote : exchange.quotes()) {
                items.emplace_back(quoteJson(quote));
            }
            crow::json::wvalue response;
            response["instruments"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Market data could not be loaded.");
        }
    });

    CROW_ROUTE(app, "/api/market/instruments/<string>")
    ([&](const crow::request& request, const std::string& symbol) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        try {
            const auto quote = exchange.quote(symbol);
            const auto depth = exchange.depth(symbol, 5);
            if (!quote.has_value() || !depth.has_value()) {
                return errorResponse(404, "No instrument with that symbol.");
            }

            auto levels = [](const auto& side) {
                crow::json::wvalue::list list;
                for (const auto& level : side) {
                    crow::json::wvalue item;
                    item["pricePaise"] = std::to_string(level.price);
                    item["quantity"] = std::to_string(level.quantity);
                    item["orders"] = level.orders;
                    list.emplace_back(std::move(item));
                }
                return list;
            };

            crow::json::wvalue response = quoteJson(*quote);
            response["bids"] = levels(depth->bids);
            response["asks"] = levels(depth->asks);

            // Total quantity waiting on each side (all levels), as trading
            // terminals show under the depth.
            const auto all = exchange.depth(symbol, 10'000);
            long long totalBid = 0;
            long long totalAsk = 0;
            for (const auto& level : all->bids) totalBid += level.quantity;
            for (const auto& level : all->asks) totalAsk += level.quantity;
            response["totalBidQuantity"] = std::to_string(totalBid);
            response["totalAskQuantity"] = std::to_string(totalAsk);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Market data could not be loaded.");
        }
    });

    CROW_ROUTE(app, "/api/market/instruments/<string>/candles")
    ([&](const crow::request& request, const std::string& symbol) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        std::uint64_t count = 120;
        if (const char* text = request.url_params.get("count")) {
            if (!parseUnsignedText(text, count) || count == 0 || count > 900) {
                return errorResponse(400, "count must be between 1 and 900.");
            }
        }

        const auto candles = exchange.candles(symbol, static_cast<std::size_t>(count));
        if (!candles.has_value()) {
            return errorResponse(404, "No instrument with that symbol.");
        }

        crow::json::wvalue::list items;
        for (const auto& candle : *candles) {
            crow::json::wvalue item;
            item["startEpochMs"] = epochMsText(candle.start);
            item["openPaise"] = std::to_string(candle.open);
            item["highPaise"] = std::to_string(candle.high);
            item["lowPaise"] = std::to_string(candle.low);
            item["closePaise"] = std::to_string(candle.close);
            item["volume"] = std::to_string(candle.volume);
            items.emplace_back(std::move(item));
        }

        crow::json::wvalue response;
        response["symbol"] = symbol;
        response["intervalSeconds"] = 60;
        response["candles"] = std::move(items);
        return crow::response(200, std::move(response));
    });

    CROW_ROUTE(app, "/api/market/instruments/<string>/trades")
    ([&](const crow::request& request, const std::string& symbol) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        if (!exchange.knows(symbol)) {
            return errorResponse(404, "No instrument with that symbol.");
        }

        std::uint64_t limit = 20;
        if (const char* text = request.url_params.get("limit")) {
            if (!parseUnsignedText(text, limit) || limit == 0 || limit > 100) {
                return errorResponse(400, "limit must be between 1 and 100.");
            }
        }

        try {
            std::vector<finshield::database::ExchangeTrade> trades;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                trades = database->loadRecentTrades(symbol, static_cast<std::size_t>(limit));
            }

            // Public "time and sales": no order or user details.
            crow::json::wvalue::list items;
            for (const auto& trade : trades) {
                items.emplace_back(tradeJson(trade));
            }
            crow::json::wvalue response;
            response["trades"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Trades could not be loaded.");
        }
    });

    // =====================================================
    // Milestone 34: Stock Exchange - Trading Account
    // =====================================================

    CROW_ROUTE(app, "/api/trading/account")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        try {
            std::optional<finshield::database::TradingAccount> account;
            std::vector<finshield::database::Holding> holdings;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                database->ensureTradingAccount(identity->userId);
                account = database->loadTradingAccount(identity->userId);
                holdings = database->loadHoldings(identity->userId);
            }

            Paise invested = 0;
            Paise current = 0;
            Paise realized = 0;
            Paise dayChange = 0;
            for (const auto& holding : holdings) {
                const auto quote = exchange.quote(holding.symbol);
                const Paise last = exchange.referencePrice(holding.symbol).value_or(0);
                invested += holding.cost;
                current += holding.quantity * last;
                realized += holding.realizedPnl;
                if (quote.has_value()) {
                    dayChange += holding.quantity * (last - quote->previousClose);
                }
            }

            crow::json::wvalue response;
            response["cashPaise"] = std::to_string(account->cash);
            response["blockedPaise"] = std::to_string(account->blocked);
            response["availablePaise"] = std::to_string(account->cash - account->blocked);
            response["investedPaise"] = std::to_string(invested);
            response["currentValuePaise"] = std::to_string(current);
            response["unrealizedPnlPaise"] = std::to_string(current - invested);
            response["realizedPnlPaise"] = std::to_string(realized);
            response["dayPnlPaise"] = std::to_string(dayChange);
            response["suspended"] = exchange.isSuspended(identity->userId);
            if (const auto until = exchange.killSwitchUntil(identity->userId)) {
                response["killSwitchUntilEpochMs"] = epochMsText(*until);
            }
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Trading account could not be loaded.");
        }
    });

    CROW_ROUTE(app, "/api/trading/funds")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (!identity->accountId.has_value()) {
            return errorResponse(403, "Link a UPI payment account to add or withdraw funds.");
        }

        if (request.body.size() > 4096) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::string direction;
        std::uint64_t amount = 0;
        std::string upiPin;
        if (!readStringField(body, "direction", direction, 16) ||
            (direction != "add" && direction != "withdraw") ||
            !readUnsignedField(body, "amountPaise", amount) || amount == 0 ||
            amount > static_cast<std::uint64_t>(upiPerTransactionLimit) ||
            !readStringField(body, "upiPin", upiPin, 16)) {
            return errorResponse(400,
                "direction (add or withdraw), amountPaise (1 to 1,00,000 rupees) and upiPin are required.");
        }

        // Moving money out of the UPI account needs the UPI PIN, like any
        // UPI payment; withdrawals need it too.
        if (auto pinFailure = checkUpiPin(*identity->accountId, upiPin)) {
            return std::move(*pinFailure);
        }

        try {
            const auto result = exchange.transferFunds(
                identity->userId, *identity->accountId, static_cast<Paise>(amount),
                direction == "add");

            if (result == finshield::exchange::FundsStatus::AccountFrozen) {
                return errorWithCode(423, "ACCOUNT_FROZEN", "Your UPI account is frozen.");
            }
            if (result == finshield::exchange::FundsStatus::InsufficientFunds) {
                return errorWithCode(422, "INSUFFICIENT_FUNDS", direction == "add"
                    ? "Not enough available balance in your UPI account."
                    : "Not enough free trading cash (money blocked for open orders cannot be withdrawn).");
            }

            crow::json::wvalue response;
            response["message"] = direction == "add"
                ? "Funds added to your trading account."
                : "Funds withdrawn to your UPI account.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Funds could not be moved.");
        }
    });

    // =====================================================
    // Milestone 34: Stock Exchange - Orders
    // =====================================================

    CROW_ROUTE(app, "/api/trading/orders")
        .methods(crow::HTTPMethod::Post, crow::HTTPMethod::Get)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (request.method == crow::HTTPMethod::Get) {
            bool onlyWorking = false;
            if (const char* status = request.url_params.get("status")) {
                const std::string value(status);
                if (value == "open") {
                    onlyWorking = true;
                }
                else if (value != "all") {
                    return errorResponse(400, "status must be open or all.");
                }
            }

            try {
                std::vector<finshield::database::ExchangeOrder> orders;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    orders = database->loadUserOrders(identity->userId, onlyWorking, 100);
                }
                crow::json::wvalue::list items;
                for (const auto& order : orders) {
                    items.emplace_back(orderJson(order));
                }
                crow::json::wvalue response;
                response["orders"] = std::move(items);
                return crow::response(200, std::move(response));
            }
            catch (const std::exception&) {
                return errorResponse(500, "Orders could not be loaded.");
            }
        }

        if (request.body.size() > 4096) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        using namespace finshield::exchange;

        PlaceOrderRequest order;
        order.userId = identity->userId;

        std::string side;
        std::string type;
        std::string validity = "day";
        std::uint64_t quantity = 0;

        if (!readStringField(body, "symbol", order.symbol, 16) ||
            !readStringField(body, "side", side, 8) ||
            !readStringField(body, "orderType", type, 16) ||
            !readUnsignedField(body, "quantity", quantity) ||
            !readOptionalString(body, "validity", validity, 8) ||
            !readOptionalString(body, "clientOrderId", order.clientOrderId, 64)) {
            return errorResponse(400,
                "symbol, side, orderType and quantity are required.");
        }

        if (validity.empty()) {
            validity = "day";
        }

        if (side != "buy" && side != "sell") {
            return errorResponse(400, "side must be buy or sell.");
        }
        order.side = side == "buy" ? Side::Buy : Side::Sell;

        if (type == "limit") order.type = OrderType::Limit;
        else if (type == "market") order.type = OrderType::Market;
        else if (type == "stop_limit") order.type = OrderType::StopLimit;
        else if (type == "stop_market") order.type = OrderType::StopMarket;
        else {
            return errorResponse(400, "orderType must be limit, market, stop_limit or stop_market.");
        }

        if (validity != "day" && validity != "ioc") {
            return errorResponse(400, "validity must be day or ioc.");
        }
        order.validity = validity == "ioc" ? Validity::Ioc : Validity::Day;

        if (quantity == 0 || quantity > 1'000'000) {
            return errorResponse(400, "quantity must be a positive whole number.");
        }
        order.quantity = static_cast<Quantity>(quantity);

        if (!order.clientOrderId.empty() && !validIdempotencyKey(order.clientOrderId)) {
            return errorResponse(400, "clientOrderId must be 8-64 letters, digits, hyphens or underscores.");
        }

        for (const auto& [field, target] : {
                std::pair{"limitPricePaise", &order.limitPrice},
                std::pair{"triggerPricePaise", &order.triggerPrice}}) {
            if (body.has(field)) {
                std::uint64_t value = 0;
                if (!readUnsignedField(body, field, value) || value == 0 ||
                    value > 100'000'000'000ULL) {
                    return errorResponse(400, std::string(field) + " must be a positive amount in paise.");
                }
                *target = static_cast<Paise>(value);
            }
        }

        try {
            const auto result = exchange.placeOrder(order);

            if (result.status == PlaceStatus::Rejected) {
                const int status = rejectionStatus(result.code);
                return errorWithCode(status, result.code, result.message);
            }

            crow::json::wvalue::list trades;
            for (const auto& trade : result.trades) {
                trades.emplace_back(tradeJson(trade));
            }

            crow::json::wvalue response;
            response["result"] = result.status == PlaceStatus::Duplicate ? "duplicate" : "accepted";
            response["message"] = result.status == PlaceStatus::Duplicate
                ? "This order was already placed."
                : (result.order.status == "filled" ? "Order executed."
                   : result.order.status == "trigger_pending" ? "Stop-loss order placed. It waits for its trigger price."
                   : result.order.status == "cancelled" ? result.order.statusReason
                   : "Order placed.");
            response["order"] = orderJson(result.order);
            response["trades"] = std::move(trades);
            return crow::response(result.status == PlaceStatus::Duplicate ? 200 : 201,
                                  std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Order could not be placed.");
        }
    });

    CROW_ROUTE(app, "/api/trading/orders/<string>/cancel")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request, const std::string& orderIdText) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        std::uint64_t orderId = 0;
        if (!parseUnsignedText(orderIdText, orderId) || orderId == 0) {
            return errorResponse(400, "Order ID must be a positive integer.");
        }

        try {
            finshield::database::ExchangeOrder cancelled;
            switch (exchange.cancelOrder(identity->userId, orderId, cancelled)) {
                case finshield::exchange::CancelStatus::NotFound:
                case finshield::exchange::CancelStatus::NotOwner:
                    // Someone else's order looks the same as no order.
                    return errorResponse(404, "Order was not found.");
                case finshield::exchange::CancelStatus::NotWorking:
                    return errorWithCode(409, "NOT_WORKING", "This order is no longer open.");
                case finshield::exchange::CancelStatus::Cancelled:
                    break;
            }

            crow::json::wvalue response;
            response["message"] = "Order cancelled.";
            response["order"] = orderJson(cancelled);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Order could not be cancelled.");
        }
    });

    CROW_ROUTE(app, "/api/trading/holdings")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        try {
            std::vector<finshield::database::Holding> holdings;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                holdings = database->loadHoldings(identity->userId);
            }

            crow::json::wvalue::list items;
            for (const auto& holding : holdings) {
                const Paise last = exchange.referencePrice(holding.symbol).value_or(0);
                const auto quote = exchange.quote(holding.symbol);
                crow::json::wvalue item;
                item["symbol"] = holding.symbol;
                if (quote.has_value()) {
                    item["sector"] = quote->sector;
                    // Today's change on the shares held.
                    item["dayPnlPaise"] = std::to_string(holding.quantity * (last - quote->previousClose));
                }
                item["quantity"] = std::to_string(holding.quantity);
                item["blockedQuantity"] = std::to_string(holding.blockedQuantity);
                item["averagePricePaise"] = std::to_string(
                    holding.quantity > 0 ? holding.cost / holding.quantity : 0);
                item["investedPaise"] = std::to_string(holding.cost);
                item["lastPricePaise"] = std::to_string(last);
                item["currentValuePaise"] = std::to_string(holding.quantity * last);
                item["unrealizedPnlPaise"] = std::to_string(holding.quantity * last - holding.cost);
                item["realizedPnlPaise"] = std::to_string(holding.realizedPnl);
                items.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["holdings"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Holdings could not be loaded.");
        }
    });

    CROW_ROUTE(app, "/api/trading/trades")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        std::uint64_t limit = 50;
        if (const char* text = request.url_params.get("limit")) {
            if (!parseUnsignedText(text, limit) || limit == 0 || limit > 200) {
                return errorResponse(400, "limit must be between 1 and 200.");
            }
        }

        try {
            std::vector<finshield::database::UserTrade> trades;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                trades = database->loadUserTrades(identity->userId, static_cast<std::size_t>(limit));
            }

            // Contract-note lines: each trade with its charges.
            crow::json::wvalue::list items;
            for (const auto& item : trades) {
                crow::json::wvalue json = tradeJson(item.trade);
                json["side"] = item.side;
                json["valuePaise"] = std::to_string(item.trade.price * item.trade.quantity);
                crow::json::wvalue charges;
                charges["brokeragePaise"] = std::to_string(item.charges.brokerage);
                charges["sttPaise"] = std::to_string(item.charges.stt);
                charges["exchangePaise"] = std::to_string(item.charges.exchangeCharge);
                charges["sebiPaise"] = std::to_string(item.charges.sebiFee);
                charges["stampDutyPaise"] = std::to_string(item.charges.stampDuty);
                charges["gstPaise"] = std::to_string(item.charges.gst);
                charges["totalPaise"] = std::to_string(item.charges.total);
                json["charges"] = std::move(charges);
                const Paise value = item.trade.price * item.trade.quantity;
                json["netAmountPaise"] = std::to_string(
                    item.side == "buy" ? -(value + item.charges.total) : value - item.charges.total);
                items.emplace_back(std::move(json));
            }

            crow::json::wvalue response;
            response["trades"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Trades could not be loaded.");
        }
    });

    // =====================================================
    // Milestone 34: Indices, Movers, Watchlist, Alerts, Modify
    // =====================================================

    CROW_ROUTE(app, "/api/market/indices")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        crow::json::wvalue::list items;
        for (const auto& index : exchange.indices()) {
            crow::json::wvalue item;
            item["name"] = index.name;
            if (!index.sector.empty()) {
                item["sector"] = index.sector;
            }
            item["value"] = std::round(index.value * 100.0) / 100.0;
            item["previousClose"] = std::round(index.previousClose * 100.0) / 100.0;
            item["changePercent"] = index.previousClose > 0
                ? std::round((index.value / index.previousClose - 1.0) * 10'000.0) / 100.0
                : 0.0;
            item["constituents"] = index.constituents;
            items.emplace_back(std::move(item));
        }

        crow::json::wvalue response;
        response["indices"] = std::move(items);
        response["method"] = "Equal-weighted: 10,000 x average of (price / base price)";
        return crow::response(200, std::move(response));
    });

    // Milestone 37: a public market snapshot for the landing page (no
    // sign-in, no user data): session, the main indices and every stock's
    // last price and change, like a broker's public ticker.
    CROW_ROUTE(app, "/api/public/market")
    ([&](const crow::request&) -> crow::response {
        const auto state = exchange.session();

        crow::json::wvalue::list indices;
        for (const auto& index : exchange.indices()) {
            crow::json::wvalue item;
            item["name"] = index.name;
            item["value"] = std::round(index.value * 100.0) / 100.0;
            item["changePercent"] = index.previousClose > 0
                ? std::round((index.value / index.previousClose - 1.0) * 10'000.0) / 100.0
                : 0.0;
            indices.emplace_back(std::move(item));
        }

        crow::json::wvalue::list stocks;
        std::size_t count = 0;
        for (const auto& quote : exchange.quotes()) {
            const Paise last = quote.lastPrice.value_or(quote.previousClose);
            crow::json::wvalue item;
            item["symbol"] = quote.symbol;
            item["name"] = quote.name;
            item["sector"] = quote.sector;
            item["lastPricePaise"] = std::to_string(last);
            item["changePercent"] = quote.previousClose > 0
                ? std::round((static_cast<double>(last) / static_cast<double>(quote.previousClose) - 1.0) * 10'000.0) / 100.0
                : 0.0;
            stocks.emplace_back(std::move(item));
            ++count;
        }

        crow::json::wvalue response;
        response["open"] = state.open;
        response["session"] = state.label;
        response["indices"] = std::move(indices);
        response["stocks"] = std::move(stocks);
        response["stockCount"] = count;
        crow::response result(200, std::move(response));
        // Cacheable for a few seconds by browsers and proxies.
        result.set_header("Cache-Control", "public, max-age=5");
        return result;
    });

    CROW_ROUTE(app, "/api/market/movers")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }

        auto quotes = exchange.quotes();

        // Change in basis points (1/100 of a percent) from the previous close.
        auto changeBp = [](const finshield::exchange::InstrumentQuote& quote) -> long long {
            const Paise last = quote.lastPrice.value_or(quote.previousClose);
            return quote.previousClose > 0 ? (last - quote.previousClose) * 10'000 / quote.previousClose : 0;
        };

        auto list = [&](auto compare, auto keep) {
            auto sorted = quotes;
            std::stable_sort(sorted.begin(), sorted.end(), compare);
            crow::json::wvalue::list items;
            for (const auto& quote : sorted) {
                if (items.size() >= 5) {
                    break;
                }
                if (!keep(quote)) {
                    continue;
                }
                crow::json::wvalue item = quoteJson(quote);
                item["changePercent"] = static_cast<double>(changeBp(quote)) / 100.0;
                items.emplace_back(std::move(item));
            }
            return items;
        };

        crow::json::wvalue response;
        response["gainers"] = list(
            [&](const auto& a, const auto& b) { return changeBp(a) > changeBp(b); },
            [&](const auto& quote) { return changeBp(quote) > 0; });
        response["losers"] = list(
            [&](const auto& a, const auto& b) { return changeBp(a) < changeBp(b); },
            [&](const auto& quote) { return changeBp(quote) < 0; });
        response["mostActive"] = list(
            [](const auto& a, const auto& b) { return a.turnover > b.turnover; },
            [](const auto& quote) { return quote.volume > 0; });
        return crow::response(200, std::move(response));
    });

    CROW_ROUTE(app, "/api/trading/watchlist")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        try {
            if (request.method == crow::HTTPMethod::Post) {
                if (request.body.size() > 1024) {
                    return errorResponse(413, "Request body is too large.");
                }
                const auto body = crow::json::load(request.body);
                std::string symbol;
                if (!body || body.t() != crow::json::type::Object ||
                    !readStringField(body, "symbol", symbol, 16)) {
                    return errorResponse(400, "symbol is required.");
                }
                if (!exchange.knows(symbol)) {
                    return errorResponse(404, "No instrument with that symbol.");
                }

                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                if (database->loadWatchlist(identity->userId).size() >= 50) {
                    return errorWithCode(422, "WATCHLIST_FULL", "A watchlist holds up to 50 stocks.");
                }
                const bool added = database->addToWatchlist(identity->userId, symbol);
                crow::json::wvalue response;
                response["message"] = added ? "Added to your watchlist." : "Already on your watchlist.";
                return crow::response(added ? 201 : 200, std::move(response));
            }

            std::vector<std::string> symbols;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                symbols = database->loadWatchlist(identity->userId);
            }

            crow::json::wvalue::list items;
            for (const auto& symbol : symbols) {
                if (const auto quote = exchange.quote(symbol)) {
                    items.emplace_back(quoteJson(*quote));
                }
            }
            crow::json::wvalue response;
            response["watchlist"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Watchlist could not be updated.");
        }
    });

    CROW_ROUTE(app, "/api/trading/watchlist/<string>/remove")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request, const std::string& symbol) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        try {
            bool removed = false;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                removed = database->removeFromWatchlist(identity->userId, symbol);
            }
            if (!removed) {
                return errorResponse(404, "That stock is not on your watchlist.");
            }
            crow::json::wvalue response;
            response["message"] = "Removed from your watchlist.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Watchlist could not be updated.");
        }
    });

    CROW_ROUTE(app, "/api/trading/alerts")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        try {
            if (request.method == crow::HTTPMethod::Post) {
                if (request.body.size() > 1024) {
                    return errorResponse(413, "Request body is too large.");
                }
                const auto body = crow::json::load(request.body);
                std::string symbol;
                std::string direction;
                std::uint64_t price = 0;
                if (!body || body.t() != crow::json::type::Object ||
                    !readStringField(body, "symbol", symbol, 16) ||
                    !readStringField(body, "direction", direction, 8) ||
                    (direction != "above" && direction != "below") ||
                    !readUnsignedField(body, "pricePaise", price) || price == 0 ||
                    price > 100'000'000'000ULL) {
                    return errorResponse(400,
                        "symbol, direction (above or below) and pricePaise are required.");
                }

                std::uint64_t alertId = 0;
                switch (exchange.createAlert(identity->userId, symbol, direction == "above",
                                             static_cast<Paise>(price), alertId)) {
                    case finshield::exchange::AlertStatus::UnknownSymbol:
                        return errorResponse(404, "No instrument with that symbol.");
                    case finshield::exchange::AlertStatus::AlreadyCrossed:
                        return errorWithCode(422, "ALREADY_CROSSED", direction == "above"
                            ? "The price is already at or above that level."
                            : "The price is already at or below that level.");
                    case finshield::exchange::AlertStatus::TooMany:
                        return errorWithCode(422, "TOO_MANY_ALERTS", "You can have up to 20 active alerts.");
                    case finshield::exchange::AlertStatus::Created:
                        break;
                }

                crow::json::wvalue response;
                response["message"] = "Alert set. You will see it here when the price gets there.";
                response["alertId"] = std::to_string(alertId);
                return crow::response(201, std::move(response));
            }

            std::vector<finshield::database::PriceAlert> alerts;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                alerts = database->loadUserAlerts(identity->userId, 50);
            }

            crow::json::wvalue::list items;
            for (const auto& alert : alerts) {
                crow::json::wvalue item;
                item["alertId"] = std::to_string(alert.alertId);
                item["symbol"] = alert.symbol;
                item["direction"] = alert.direction;
                item["pricePaise"] = std::to_string(alert.price);
                item["status"] = alert.status;
                item["createdAtEpochMs"] = epochMsText(alert.createdAt);
                if (alert.triggeredAt.has_value()) {
                    item["triggeredAtEpochMs"] = epochMsText(*alert.triggeredAt);
                }
                if (alert.triggeredPrice.has_value()) {
                    item["triggeredPricePaise"] = std::to_string(*alert.triggeredPrice);
                }
                items.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["alerts"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Alerts could not be updated.");
        }
    });

    CROW_ROUTE(app, "/api/trading/alerts/<string>/cancel")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request, const std::string& alertIdText) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        std::uint64_t alertId = 0;
        if (!parseUnsignedText(alertIdText, alertId) || alertId == 0) {
            return errorResponse(400, "Alert ID must be a positive integer.");
        }

        try {
            if (!exchange.cancelAlert(identity->userId, alertId)) {
                return errorResponse(404, "No active alert with that ID.");
            }
            crow::json::wvalue response;
            response["message"] = "Alert cancelled.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Alert could not be cancelled.");
        }
    });

    CROW_ROUTE(app, "/api/trading/orders/<string>/modify")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request, const std::string& orderIdText) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        finshield::exchange::ModifyOrderRequest modify;
        modify.userId = identity->userId;
        if (!parseUnsignedText(orderIdText, modify.orderId) || modify.orderId == 0) {
            return errorResponse(400, "Order ID must be a positive integer.");
        }

        if (request.body.size() > 1024) {
            return errorResponse(413, "Request body is too large.");
        }
        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        for (const auto& [field, kind] : {std::pair{"quantity", 0}, std::pair{"limitPricePaise", 1},
                                          std::pair{"triggerPricePaise", 2}}) {
            if (!body.has(field)) {
                continue;
            }
            std::uint64_t value = 0;
            if (!readUnsignedField(body, field, value) || value == 0 || value > 100'000'000'000ULL) {
                return errorResponse(400, std::string(field) + " must be a positive whole number.");
            }
            if (kind == 0) modify.quantity = static_cast<finshield::exchange::Quantity>(value);
            if (kind == 1) modify.limitPrice = static_cast<Paise>(value);
            if (kind == 2) modify.triggerPrice = static_cast<Paise>(value);
        }

        if (!modify.quantity && !modify.limitPrice && !modify.triggerPrice) {
            return errorResponse(400, "Give quantity, limitPricePaise or triggerPricePaise to change.");
        }

        try {
            const auto result = exchange.modifyOrder(modify);
            if (result.status == finshield::exchange::PlaceStatus::Rejected) {
                const int status = result.code == "NOT_FOUND" ? 404
                                 : result.code == "NOT_WORKING" ? 409
                                                                : rejectionStatus(result.code);
                return errorWithCode(status, result.code, result.message);
            }

            crow::json::wvalue::list trades;
            for (const auto& trade : result.trades) {
                trades.emplace_back(tradeJson(trade));
            }
            crow::json::wvalue response;
            response["message"] = result.trades.empty()
                ? "Order modified."
                : "Order modified and traded at the new price.";
            response["order"] = orderJson(result.order);
            response["trades"] = std::move(trades);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Order could not be modified.");
        }
    });

    CROW_ROUTE(app, "/api/admin/exchange/end-of-day")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        try {
            const auto expired = exchange.runEndOfDay();
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                database->recordAudit(admin->userId, "exchange.end_of_day", "exchange", "all",
                    std::to_string(expired) + " working orders expired");
            }

            crow::json::wvalue response;
            response["message"] = "End of day complete. Working orders expired and closing prices set.";
            response["expiredOrders"] = expired;
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "End of day failed.");
        }
    });

    // =====================================================
    // Milestone 35: Market Surveillance (admin)
    // =====================================================

    auto surveillanceAlertJson = [](const finshield::database::SurveillanceAlert& alert) {
        crow::json::wvalue json;
        json["alertId"] = std::to_string(alert.alertId);
        json["type"] = alert.type;
        if (!alert.symbol.empty()) {
            json["symbol"] = alert.symbol;
        }
        if (alert.userId.has_value()) {
            json["userId"] = std::to_string(*alert.userId);
            json["username"] = alert.username;
        }
        crow::json::wvalue::list related;
        std::size_t start = 0;
        while (start < alert.relatedUsers.size()) {
            const std::size_t comma = alert.relatedUsers.find(',', start);
            const std::size_t end = comma == std::string::npos ? alert.relatedUsers.size() : comma;
            related.emplace_back(alert.relatedUsers.substr(start, end - start));
            start = end + 1;
        }
        json["relatedUsers"] = std::move(related);
        json["score"] = alert.score;
        json["details"] = alert.details;
        json["status"] = alert.status;
        json["createdAtEpochMs"] = epochMsText(alert.createdAt);
        json["updatedAtEpochMs"] = epochMsText(alert.updatedAt);
        if (!alert.resolutionNote.empty()) {
            json["note"] = alert.resolutionNote;
        }
        return json;
    };

    CROW_ROUTE(app, "/api/admin/surveillance/dashboard")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        try {
            finshield::database::SurveillanceDashboard dashboard;
            std::vector<finshield::database::TradingSuspension> suspensions;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                dashboard = database->loadSurveillanceDashboard();
                suspensions = database->loadTradingSuspensions();
            }

            crow::json::wvalue response;
            response["open"] = dashboard.open;
            response["investigating"] = dashboard.investigating;
            response["escalated"] = dashboard.escalated;
            response["closed"] = dashboard.closed;
            response["last24Hours"] = dashboard.last24Hours;

            crow::json::wvalue byType;
            for (const char* type : {"wash_trade", "circular_trading", "spoofing",
                                     "high_order_to_trade", "pump_and_dump"}) {
                const auto found = dashboard.activeByType.find(type);
                byType[type] = found == dashboard.activeByType.end() ? 0 : found->second;
            }
            response["activeByType"] = std::move(byType);

            crow::json::wvalue::list asmList;
            for (const auto& quote : exchange.quotes()) {
                if (quote.surveillanceStage == "none") {
                    continue;
                }
                crow::json::wvalue item;
                item["symbol"] = quote.symbol;
                item["name"] = quote.name;
                item["stage"] = quote.surveillanceStage;
                item["reason"] = quote.surveillanceReason;
                item["bandLowerPaise"] = std::to_string(quote.band.lower);
                item["bandUpperPaise"] = std::to_string(quote.band.upper);
                asmList.emplace_back(std::move(item));
            }
            response["asmStocks"] = std::move(asmList);

            crow::json::wvalue::list suspended;
            for (const auto& suspension : suspensions) {
                crow::json::wvalue item;
                item["userId"] = std::to_string(suspension.userId);
                item["username"] = suspension.username;
                item["reason"] = suspension.reason;
                item["sinceEpochMs"] = epochMsText(suspension.since);
                suspended.emplace_back(std::move(item));
            }
            response["suspendedAccounts"] = std::move(suspended);

            // Milestone 35: halts, closed trading windows and insiders.
            crow::json::wvalue::list haltedStocks;
            crow::json::wvalue::list closedWindows;
            for (const auto& quote : exchange.quotes()) {
                if (quote.halted) {
                    crow::json::wvalue item;
                    item["symbol"] = quote.symbol;
                    item["reason"] = quote.haltReason;
                    haltedStocks.emplace_back(std::move(item));
                }
                if (quote.tradingWindowClosed) {
                    closedWindows.emplace_back(quote.symbol);
                }
            }
            response["haltedStocks"] = std::move(haltedStocks);
            response["closedTradingWindows"] = std::move(closedWindows);
            if (const auto halt = exchange.marketHalt()) {
                crow::json::wvalue item;
                item["reason"] = halt->reason;
                item["untilEpochMs"] = epochMsText(halt->until);
                item["circuitLevel"] = halt->circuitLevel;
                response["marketHalt"] = std::move(item);
            }
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Surveillance dashboard could not be loaded.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/alerts")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }

        std::string status = "active";
        if (const char* text = request.url_params.get("status")) {
            status = text;
            if (status == "all") {
                status.clear();
            }
            else if (status != "active" && status != "open" && status != "investigating" &&
                     status != "escalated" && status != "closed") {
                return errorResponse(400,
                    "status must be active, all, open, investigating, escalated or closed.");
            }
        }

        std::optional<std::uint64_t> userId;
        if (const char* text = request.url_params.get("userId")) {
            std::uint64_t value = 0;
            if (!parseUnsignedText(text, value) || value == 0) {
                return errorResponse(400, "userId must be a positive integer.");
            }
            userId = value;
        }

        std::uint64_t limit = 100;
        if (const char* text = request.url_params.get("limit")) {
            if (!parseUnsignedText(text, limit) || limit == 0 || limit > 500) {
                return errorResponse(400, "limit must be between 1 and 500.");
            }
        }

        try {
            std::vector<finshield::database::SurveillanceAlert> alerts;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                alerts = database->loadSurveillanceAlerts(status, userId, static_cast<std::size_t>(limit));
            }

            crow::json::wvalue::list items;
            for (const auto& alert : alerts) {
                items.emplace_back(surveillanceAlertJson(alert));
            }
            crow::json::wvalue response;
            response["alerts"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Surveillance alerts could not be loaded.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/alerts/<string>/<string>")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& alertIdText,
         const std::string& action) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        const std::string status = action == "investigate" ? "investigating"
                                 : action == "escalate" ? "escalated"
                                 : action == "close" ? "closed" : "";
        if (status.empty()) {
            return errorResponse(404, "Unknown alert action. Use investigate, escalate or close.");
        }

        std::uint64_t alertId = 0;
        if (!parseUnsignedText(alertIdText, alertId) || alertId == 0) {
            return errorResponse(400, "Alert ID must be a positive integer.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        crow::json::rvalue body;
        std::string note;
        if (!loadOptionalBody(request, body) || !readOptionalString(body, "note", note, 500)) {
            return errorResponse(400, "note must be a string of at most 500 bytes.");
        }
        if (status != "investigating" && note.empty()) {
            return errorResponse(400, "A note of 1-500 bytes explaining the decision is required.");
        }

        try {
            using finshield::database::SurveillanceUpdateResult;

            finshield::database::SurveillanceAlert alert;
            SurveillanceUpdateResult result;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                result = database->updateSurveillanceAlert(alertId, status, admin->userId, note, alert);
            }

            if (result == SurveillanceUpdateResult::NotFound) {
                return errorResponse(404, "Alert was not found.");
            }
            if (result == SurveillanceUpdateResult::AlreadyClosed) {
                return errorWithCode(409, "ALREADY_CLOSED", "This alert is already closed.");
            }

            crow::json::wvalue response;
            response["message"] = status == "investigating" ? "Alert marked as under investigation."
                                : status == "escalated" ? "Alert escalated to the exchange / regulator."
                                                        : "Alert closed.";
            response["alert"] = surveillanceAlertJson(alert);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Alert could not be updated.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/scan")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        try {
            const auto result = surveillance.scan();

            crow::json::wvalue::list newAlerts;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                for (const auto id : result.newAlertIds) {
                    if (const auto alert = database->findSurveillanceAlert(id)) {
                        newAlerts.emplace_back(surveillanceAlertJson(*alert));
                    }
                }
            }

            crow::json::wvalue::list changes;
            for (const auto& change : result.stageChanges) {
                crow::json::wvalue item;
                item["symbol"] = change.symbol;
                item["stage"] = change.stage;
                item["reason"] = change.reason;
                changes.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["ordersScanned"] = result.ordersScanned;
            response["tradesScanned"] = result.tradesScanned;
            response["findings"] = result.findings;
            response["newAlerts"] = std::move(newAlerts);
            response["stageChanges"] = std::move(changes);
            response["circuitBreakerLevel"] = result.circuitBreakerLevel;
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Surveillance scan failed.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/asm")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        std::string symbol;
        std::string stage;
        std::string reason;
        if (!body || !readStringField(body, "symbol", symbol, 16) ||
            !readStringField(body, "stage", stage, 8)) {
            return errorResponse(400, "symbol and stage are required.");
        }
        if (stage != "none" && stage != "asm1" && stage != "asm2") {
            return errorResponse(400, "stage must be none, asm1 or asm2.");
        }
        if (!readOptionalString(body, "reason", reason, 200) || (stage != "none" && reason.empty())) {
            return errorResponse(400, "A reason of 1-200 bytes is required.");
        }

        try {
            if (!exchange.setSurveillanceStage(symbol, stage, reason, admin->userId)) {
                return errorResponse(404, "No instrument with that symbol.");
            }
            const auto quote = exchange.quote(symbol);

            crow::json::wvalue response;
            response["message"] = stage == "none"
                ? symbol + " is no longer under surveillance measures."
                : symbol + " moved to ASM stage " + stage.substr(3) +
                  (stage == "asm2" ? ": 2% band, limit orders only." : ": 5% band.");
            response["instrument"] = quoteJson(*quote);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Surveillance stage could not be changed.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/users/<string>/<string>")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request,
         const std::string& userIdText,
         const std::string& action) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        if (action != "suspend" && action != "reinstate") {
            return errorResponse(404, "Unknown action. Use suspend or reinstate.");
        }

        std::uint64_t userId = 0;
        if (!parseUnsignedText(userIdText, userId) || userId == 0) {
            return errorResponse(400, "User ID must be a positive integer.");
        }
        if (userId == admin->userId) {
            return errorResponse(422, "You cannot change your own trading status.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        crow::json::rvalue body;
        std::string reason;
        if (!loadOptionalBody(request, body) || !readOptionalString(body, "reason", reason, 200) ||
            reason.empty()) {
            return errorResponse(400, "A reason of 1-200 bytes is required.");
        }

        try {
            bool changed = false;
            const auto cancelled = exchange.setTradingSuspended(
                userId, action == "suspend", reason, admin->userId, changed);

            if (!changed) {
                return errorWithCode(409, action == "suspend" ? "ALREADY_SUSPENDED" : "NOT_SUSPENDED",
                    action == "suspend" ? "This user's trading is already suspended."
                                        : "This user's trading is not suspended.");
            }

            crow::json::wvalue response;
            response["message"] = action == "suspend"
                ? "Trading suspended. " + std::to_string(cancelled) + " open order(s) cancelled."
                : "Trading reinstated.";
            response["userId"] = std::to_string(userId);
            response["suspended"] = action == "suspend";
            response["cancelledOrders"] = cancelled;
            return crow::response(200, std::move(response));
        }
        catch (const std::out_of_range&) {
            return errorResponse(404, "User was not found.");
        }
        catch (const std::exception&) {
            return errorResponse(500, "Trading status could not be changed.");
        }
    });

    // =====================================================
    // Milestone 36: investor features
    // =====================================================

    auto paiseText = [](Paise value) { return std::to_string(value); };

    auto gttJson = [&](const finshield::database::GttOrder& gtt) {
        crow::json::wvalue json;
        json["gttId"] = std::to_string(gtt.gttId);
        json["symbol"] = gtt.symbol;
        json["type"] = gtt.type;
        json["side"] = gtt.side;
        json["quantity"] = std::to_string(gtt.quantity);
        json["triggerPricePaise"] = paiseText(gtt.trigger);
        json["limitPricePaise"] = paiseText(gtt.limit);
        if (gtt.targetTrigger.has_value()) {
            json["targetTriggerPaise"] = paiseText(*gtt.targetTrigger);
            json["targetLimitPaise"] = paiseText(gtt.targetLimit.value_or(0));
        }
        json["referencePricePaise"] = paiseText(gtt.reference);
        json["status"] = gtt.status;
        if (!gtt.statusReason.empty()) {
            json["statusReason"] = gtt.statusReason;
        }
        if (gtt.orderId.has_value()) {
            json["orderId"] = std::to_string(*gtt.orderId);
        }
        if (!gtt.triggeredLeg.empty()) {
            json["triggeredLeg"] = gtt.triggeredLeg;
        }
        json["createdAtEpochMs"] = epochMsText(gtt.createdAt);
        json["expiresAtEpochMs"] = epochMsText(gtt.expiresAt);
        return json;
    };

    CROW_ROUTE(app, "/api/trading/gtt")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (request.method == crow::HTTPMethod::Get) {
            try {
                std::vector<finshield::database::GttOrder> gtts;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    gtts = database->loadUserGtts(identity->userId, 100);
                }
                crow::json::wvalue::list items;
                for (const auto& gtt : gtts) {
                    items.emplace_back(gttJson(gtt));
                }
                crow::json::wvalue response;
                response["gtts"] = std::move(items);
                return crow::response(200, std::move(response));
            }
            catch (const std::exception&) {
                return errorResponse(500, "GTT orders could not be loaded.");
            }
        }

        if (request.body.size() > 2048) {
            return errorResponse(413, "Request body is too large.");
        }
        const auto body = crow::json::load(request.body);
        std::string symbol;
        std::string type;
        std::string side;
        std::uint64_t quantity = 0;
        std::uint64_t trigger = 0;
        std::uint64_t limit = 0;
        if (!body || body.t() != crow::json::type::Object ||
            !readStringField(body, "symbol", symbol, 16) ||
            !readStringField(body, "type", type, 8) || (type != "single" && type != "oco") ||
            !readStringField(body, "side", side, 4) || (side != "buy" && side != "sell") ||
            !readUnsignedField(body, "quantity", quantity) ||
            !readUnsignedField(body, "triggerPricePaise", trigger) ||
            !readUnsignedField(body, "limitPricePaise", limit) ||
            trigger > 100'000'000'000ULL || limit > 100'000'000'000ULL || quantity > 1'000'000ULL) {
            return errorResponse(400,
                "symbol, type (single or oco), side, quantity, triggerPricePaise and limitPricePaise are required.");
        }

        finshield::exchange::GttRequest gtt;
        gtt.userId = identity->userId;
        gtt.symbol = symbol;
        gtt.oco = type == "oco";
        gtt.side = side == "buy" ? finshield::exchange::Side::Buy : finshield::exchange::Side::Sell;
        gtt.quantity = static_cast<finshield::exchange::Quantity>(quantity);
        gtt.trigger = static_cast<Paise>(trigger);
        gtt.limit = static_cast<Paise>(limit);
        if (gtt.oco) {
            std::uint64_t targetTrigger = 0;
            std::uint64_t targetLimit = 0;
            if (!readUnsignedField(body, "targetTriggerPaise", targetTrigger) ||
                !readUnsignedField(body, "targetLimitPaise", targetLimit) ||
                targetTrigger > 100'000'000'000ULL || targetLimit > 100'000'000'000ULL) {
                return errorResponse(400, "An OCO needs targetTriggerPaise and targetLimitPaise.");
            }
            gtt.targetTrigger = static_cast<Paise>(targetTrigger);
            gtt.targetLimit = static_cast<Paise>(targetLimit);
        }

        try {
            const auto result = exchange.createGtt(gtt);
            if (!result.created) {
                return errorWithCode(result.code == "UNKNOWN_SYMBOL" ? 404 : 422, result.code, result.message);
            }
            crow::json::wvalue response;
            response["message"] = "GTT created. It stays active for a year or until it triggers.";
            response["gtt"] = gttJson(result.gtt);
            return crow::response(201, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "GTT could not be created.");
        }
    });

    CROW_ROUTE(app, "/api/trading/gtt/<string>/cancel")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request, const std::string& idText) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }
        std::uint64_t gttId = 0;
        if (!parseUnsignedText(idText, gttId) || gttId == 0) {
            return errorResponse(400, "GTT ID must be a positive integer.");
        }
        try {
            if (!exchange.cancelGtt(identity->userId, gttId)) {
                return errorResponse(404, "No active GTT with that ID.");
            }
            crow::json::wvalue response;
            response["message"] = "GTT cancelled.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "GTT could not be cancelled.");
        }
    });

    auto sipJson = [&](const finshield::database::SipPlan& sip) {
        crow::json::wvalue json;
        json["sipId"] = std::to_string(sip.sipId);
        json["symbol"] = sip.symbol;
        json["amountPaise"] = paiseText(sip.amount);
        json["frequency"] = sip.frequency;
        json["status"] = sip.status;
        json["nextRunAtEpochMs"] = epochMsText(sip.nextRunAt);
        json["createdAtEpochMs"] = epochMsText(sip.createdAt);
        json["instalments"] = sip.instalments;
        json["investedPaise"] = paiseText(sip.invested);
        return json;
    };

    CROW_ROUTE(app, "/api/trading/sips")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (request.method == crow::HTTPMethod::Get) {
            try {
                std::vector<finshield::database::SipPlan> sips;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    sips = database->loadUserSips(identity->userId);
                }
                crow::json::wvalue::list items;
                for (const auto& sip : sips) {
                    items.emplace_back(sipJson(sip));
                }
                crow::json::wvalue response;
                response["sips"] = std::move(items);
                return crow::response(200, std::move(response));
            }
            catch (const std::exception&) {
                return errorResponse(500, "SIPs could not be loaded.");
            }
        }

        const auto body = crow::json::load(request.body);
        std::string symbol;
        std::string frequency;
        std::uint64_t amount = 0;
        if (request.body.size() > 1024 || !body || body.t() != crow::json::type::Object ||
            !readStringField(body, "symbol", symbol, 16) ||
            !readStringField(body, "frequency", frequency, 8) ||
            !readUnsignedField(body, "amountPaise", amount) || amount > 100'000'000ULL) {
            return errorResponse(400, "symbol, amountPaise and frequency (daily, weekly or monthly) are required.");
        }

        try {
            const auto sipId = exchange.createSip(identity->userId, symbol, static_cast<Paise>(amount), frequency);
            std::optional<finshield::database::SipPlan> sip;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                sip = database->findSip(sipId);
            }
            crow::json::wvalue response;
            response["message"] = "SIP started. The first instalment is bought on the next scheduled run.";
            response["sip"] = sipJson(*sip);
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "SIP could not be created.");
        }
    });

    CROW_ROUTE(app, "/api/trading/sips/<string>/<string>")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request, const std::string& idText, const std::string& action) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }
        std::uint64_t sipId = 0;
        if (!parseUnsignedText(idText, sipId) || sipId == 0) {
            return errorResponse(400, "SIP ID must be a positive integer.");
        }

        try {
            std::lock_guard<std::mutex> databaseLock(databaseMutex);
            const auto sip = database->findSip(sipId);
            if (!sip.has_value() || sip->userId != identity->userId) {
                return errorResponse(404, "SIP was not found.");
            }

            if (request.method == crow::HTTPMethod::Get) {
                if (action != "runs") {
                    return errorResponse(404, "Not found.");
                }
                crow::json::wvalue::list items;
                for (const auto& run : database->loadSipRuns(sipId, 50)) {
                    crow::json::wvalue item;
                    item["runAtEpochMs"] = epochMsText(run.runAt);
                    item["status"] = run.status;
                    if (run.orderId.has_value()) {
                        item["orderId"] = std::to_string(*run.orderId);
                    }
                    item["quantity"] = std::to_string(run.quantity);
                    item["message"] = run.message;
                    items.emplace_back(std::move(item));
                }
                crow::json::wvalue response;
                response["runs"] = std::move(items);
                return crow::response(200, std::move(response));
            }

            const std::string status = action == "pause" ? "paused"
                                     : action == "resume" ? "active"
                                     : action == "cancel" ? "cancelled" : "";
            if (status.empty()) {
                return errorResponse(404, "Unknown action. Use pause, resume or cancel.");
            }
            // Resuming does not buy the missed instalments: the next one
            // is due one period from now.
            std::optional<finshield::Timestamp> next;
            if (status == "active") {
                next = finshield::investor::nextSipRun(
                    std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now()),
                    sip->frequency);
            }
            if (!database->setSipStatus(sipId, status, next)) {
                return errorWithCode(409, "SIP_STATE", "The SIP is already " + sip->status + ".");
            }
            crow::json::wvalue response;
            response["message"] = status == "paused" ? "SIP paused." : status == "active" ? "SIP resumed." : "SIP cancelled.";
            response["sip"] = sipJson(*database->findSip(sipId));
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "SIP could not be changed.");
        }
    });

    auto corporateJson = [&](const finshield::database::CorporateAction& action) {
        crow::json::wvalue json;
        json["actionId"] = std::to_string(action.actionId);
        json["symbol"] = action.symbol;
        json["type"] = action.type;
        if (action.dividendPerShare.has_value()) {
            json["dividendPerSharePaise"] = paiseText(*action.dividendPerShare);
        }
        if (action.type != "dividend") {
            json["ratioFrom"] = action.ratioFrom;
            json["ratioTo"] = action.ratioTo;
        }
        json["recordDate"] = action.recordDate;
        if (!action.notes.empty()) {
            json["notes"] = action.notes;
        }
        json["status"] = action.status;
        json["announcedAtEpochMs"] = epochMsText(action.announcedAt);
        if (action.executedAt.has_value()) {
            json["executedAtEpochMs"] = epochMsText(*action.executedAt);
        }
        return json;
    };

    // Public: corporate actions of a stock (or all).
    CROW_ROUTE(app, "/api/market/corporate-actions")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireIdentity(request, failure).has_value()) {
            return failure;
        }
        const std::string symbol = request.url_params.get("symbol") ? request.url_params.get("symbol") : "";
        try {
            std::vector<finshield::database::CorporateAction> actions;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                actions = database->loadCorporateActions(symbol, "");
            }
            crow::json::wvalue::list items;
            for (const auto& action : actions) {
                if (action.status != "cancelled") {
                    items.emplace_back(corporateJson(action));
                }
            }
            crow::json::wvalue response;
            response["corporateActions"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Corporate actions could not be loaded.");
        }
    });

    // What the customer received: dividends (with TDS), split and bonus shares.
    CROW_ROUTE(app, "/api/trading/corporate-actions")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }
        try {
            std::vector<finshield::database::Entitlement> entitlements;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                entitlements = database->loadUserEntitlements(identity->userId);
            }
            crow::json::wvalue::list items;
            Paise dividends = 0;
            Paise tds = 0;
            for (auto it = entitlements.rbegin(); it != entitlements.rend(); ++it) {
                crow::json::wvalue item;
                item["action"] = corporateJson(it->action);
                item["quantityHeld"] = std::to_string(it->quantityHeld);
                item["sharesAdded"] = std::to_string(it->sharesAdded);
                item["grossPaise"] = paiseText(it->gross);
                item["tdsPaise"] = paiseText(it->tds);
                item["netPaise"] = paiseText(it->net);
                item["creditedAtEpochMs"] = epochMsText(it->creditedAt);
                dividends += it->gross;
                tds += it->tds;
                items.emplace_back(std::move(item));
            }
            crow::json::wvalue response;
            response["entitlements"] = std::move(items);
            response["totalDividendPaise"] = paiseText(dividends);
            response["totalTdsPaise"] = paiseText(tds);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Corporate actions could not be loaded.");
        }
    });

    // Capital gains (FIFO) for a financial year, with estimated tax.
    CROW_ROUTE(app, "/api/trading/capital-gains")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        const auto current = std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now());
        std::string year = finshield::investor::financialYear(current);
        if (const char* text = request.url_params.get("fy")) {
            year = text;
            if (!finshield::investor::validFinancialYear(year)) {
                return errorResponse(400, "fy must look like 2026-27.");
            }
        }
        const bool csv = request.url_params.get("format") && std::string(request.url_params.get("format")) == "csv";

        try {
            std::vector<finshield::database::UserTrade> trades;
            std::vector<finshield::database::Entitlement> entitlements;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                trades = database->loadUserTradesBetween(identity->userId, finshield::Timestamp{},
                                                         current + std::chrono::hours(1));
                entitlements = database->loadUserEntitlements(identity->userId);
            }
            const auto events = finshield::exchange::buildLotEvents(trades, entitlements);
            const auto summary = finshield::investor::summarise(finshield::investor::matchFifo(events), year);

            if (csv) {
                std::string text = "Symbol,Quantity,Buy date,Sell date,Term,Buy cost (Rs),Sale value (Rs),Gain (Rs)\r\n";
                const auto rupees = [](Paise value) {
                    const Paise whole = (value < 0 ? -value : value) / 100;
                    const Paise part = (value < 0 ? -value : value) % 100;
                    return std::string(value < 0 ? "-" : "") + std::to_string(whole) + "." +
                           (part < 10 ? "0" : "") + std::to_string(part);
                };
                for (const auto& line : summary.lines) {
                    text += line.symbol + "," + std::to_string(line.quantity) + "," +
                            (line.unmatched ? "unknown" : line.buyDate + (line.bonus ? " (bonus)" : "")) + "," +
                            line.sellDate + "," + (line.longTerm ? "Long term" : "Short term") + "," +
                            rupees(line.buyCost) + "," + rupees(line.sellValue) + "," + rupees(line.gain) + "\r\n";
                }
                text += "\r\nShort-term gain,,,,," + rupees(summary.shortTermGain) + "\r\n";
                text += "Long-term gain,,,,," + rupees(summary.longTermGain) + "\r\n";
                text += "Estimated tax incl. 4% cess,,,,," + rupees(summary.estimatedTax) + "\r\n";

                crow::response response(200, text);
                response.set_header("Content-Type", "text/csv; charset=utf-8");
                response.set_header("Content-Disposition",
                                    "attachment; filename=\"capital-gains-" + year + ".csv\"");
                return response;
            }

            crow::json::wvalue::list lines;
            for (const auto& line : summary.lines) {
                crow::json::wvalue item;
                item["symbol"] = line.symbol;
                item["quantity"] = std::to_string(line.quantity);
                item["buyDate"] = line.buyDate;
                item["sellDate"] = line.sellDate;
                item["term"] = line.longTerm ? "long" : "short";
                item["bonus"] = line.bonus;
                item["unmatched"] = line.unmatched;
                item["buyCostPaise"] = paiseText(line.buyCost);
                item["saleValuePaise"] = paiseText(line.sellValue);
                item["gainPaise"] = paiseText(line.gain);
                lines.emplace_back(std::move(item));
            }

            crow::json::wvalue::list open;
            for (const auto& lot : finshield::investor::openLots(events, current)) {
                crow::json::wvalue item;
                item["symbol"] = lot.symbol;
                item["quantity"] = std::to_string(lot.quantity);
                item["buyDate"] = lot.buyDate;
                item["costPaise"] = paiseText(lot.cost);
                item["longTermNow"] = lot.longTermNow;
                open.emplace_back(std::move(item));
            }

            crow::json::wvalue response;
            response["financialYear"] = summary.financialYear;
            response["lines"] = std::move(lines);
            response["openLots"] = std::move(open);
            response["shortTermGainPaise"] = paiseText(summary.shortTermGain);
            response["longTermGainPaise"] = paiseText(summary.longTermGain);
            response["shortTermLossSetOffPaise"] = paiseText(summary.shortTermLossSetOff);
            response["taxableShortTermPaise"] = paiseText(summary.taxableShortTerm);
            response["longTermExemptionUsedPaise"] = paiseText(summary.exemptionUsed);
            response["taxableLongTermPaise"] = paiseText(summary.taxableLongTerm);
            response["shortTermTaxPaise"] = paiseText(summary.shortTermTax);
            response["longTermTaxPaise"] = paiseText(summary.longTermTax);
            response["cessPaise"] = paiseText(summary.cess);
            response["estimatedTaxPaise"] = paiseText(summary.estimatedTax);
            response["longTermLossCarriedForwardPaise"] = paiseText(summary.longTermLossCarriedForward);
            response["note"] = "Estimate: STCG 20%, LTCG 12.5% above Rs 1.25 lakh, plus 4% cess; "
                               "surcharge and other income are not included. Not tax advice.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Capital gains could not be worked out.");
        }
    });

    // Contract note: a day's trades with every charge.
    CROW_ROUTE(app, "/api/trading/contract-note")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        const auto current = std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now());
        std::string day = finshield::investor::istDay(current);
        if (const char* text = request.url_params.get("date")) {
            day = text;
        }
        const auto start = finshield::investor::istDayStart(day);
        if (!start.has_value()) {
            return errorResponse(400, "date must be YYYY-MM-DD.");
        }

        try {
            std::vector<finshield::database::UserTrade> trades;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                trades = database->loadUserTradesBetween(identity->userId, *start, *start + std::chrono::hours(24));
            }

            crow::json::wvalue::list items;
            Paise bought = 0;
            Paise sold = 0;
            finshield::database::TradeChargeRecord totals;
            for (const auto& item : trades) {
                const Paise value = item.trade.price * item.trade.quantity;
                (item.side == "buy" ? bought : sold) += value;
                totals.brokerage += item.charges.brokerage;
                totals.stt += item.charges.stt;
                totals.exchangeCharge += item.charges.exchangeCharge;
                totals.sebiFee += item.charges.sebiFee;
                totals.stampDuty += item.charges.stampDuty;
                totals.gst += item.charges.gst;
                totals.total += item.charges.total;

                crow::json::wvalue line;
                line["tradeId"] = std::to_string(item.trade.tradeId);
                line["orderId"] = std::to_string(item.side == "buy" ? item.trade.buyOrderId : item.trade.sellOrderId);
                line["timeEpochMs"] = epochMsText(item.trade.executedAt);
                line["symbol"] = item.trade.symbol;
                line["side"] = item.side;
                line["quantity"] = std::to_string(item.trade.quantity);
                line["pricePaise"] = paiseText(item.trade.price);
                line["valuePaise"] = paiseText(value);
                line["totalChargesPaise"] = paiseText(item.charges.total);
                line["settlementDate"] = item.trade.settlementDate;
                items.emplace_back(std::move(line));
            }

            crow::json::wvalue charges;
            charges["brokeragePaise"] = paiseText(totals.brokerage);
            charges["sttPaise"] = paiseText(totals.stt);
            charges["exchangeChargePaise"] = paiseText(totals.exchangeCharge);
            charges["sebiFeePaise"] = paiseText(totals.sebiFee);
            charges["stampDutyPaise"] = paiseText(totals.stampDuty);
            charges["gstPaise"] = paiseText(totals.gst);
            charges["totalPaise"] = paiseText(totals.total);

            crow::json::wvalue response;
            response["date"] = day;
            response["contractNoteNumber"] = "CN-" + day + "-" + std::to_string(identity->userId);
            response["trades"] = std::move(items);
            response["boughtValuePaise"] = paiseText(bought);
            response["soldValuePaise"] = paiseText(sold);
            response["charges"] = std::move(charges);
            // Positive: the customer pays; negative: the customer receives.
            response["netPayablePaise"] = paiseText(bought - sold + totals.total);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Contract note could not be prepared.");
        }
    });

    // Administrators: corporate actions and scheduled jobs.
    CROW_ROUTE(app, "/api/admin/corporate-actions")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        if (request.method == crow::HTTPMethod::Get) {
            std::string status = request.url_params.get("status") ? request.url_params.get("status") : "";
            if (!status.empty() && status != "announced" && status != "executed" && status != "cancelled") {
                return errorResponse(400, "status must be announced, executed or cancelled.");
            }
            try {
                std::vector<finshield::database::CorporateAction> actions;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    actions = database->loadCorporateActions("", status);
                }
                crow::json::wvalue::list items;
                for (const auto& action : actions) {
                    items.emplace_back(corporateJson(action));
                }
                crow::json::wvalue response;
                response["corporateActions"] = std::move(items);
                return crow::response(200, std::move(response));
            }
            catch (const std::exception&) {
                return errorResponse(500, "Corporate actions could not be loaded.");
            }
        }

        const auto body = crow::json::load(request.body);
        finshield::database::CorporateAction action;
        if (request.body.size() > 2048 || !body || body.t() != crow::json::type::Object ||
            !readStringField(body, "symbol", action.symbol, 16) ||
            !readStringField(body, "type", action.type, 10) ||
            !readStringField(body, "recordDate", action.recordDate, 10) ||
            !readOptionalString(body, "notes", action.notes, 200)) {
            return errorResponse(400, "symbol, type (dividend, split or bonus) and recordDate are required.");
        }
        if (!finshield::investor::istDayStart(action.recordDate).has_value()) {
            return errorResponse(400, "recordDate must be YYYY-MM-DD.");
        }
        const auto quote = exchange.quote(action.symbol);
        if (!quote.has_value()) {
            return errorResponse(404, "No instrument with that symbol.");
        }

        if (action.type == "dividend") {
            std::uint64_t perShare = 0;
            if (!readUnsignedField(body, "dividendPerSharePaise", perShare) || perShare == 0 ||
                static_cast<Paise>(perShare) > quote->previousClose) {
                return errorResponse(400, "dividendPerSharePaise must be positive and at most the share price.");
            }
            action.dividendPerShare = static_cast<Paise>(perShare);
        }
        else if (action.type == "split" || action.type == "bonus") {
            std::uint64_t from = 0;
            std::uint64_t to = 0;
            if (!readUnsignedField(body, "ratioFrom", from) || !readUnsignedField(body, "ratioTo", to) ||
                from == 0 || to == 0 || from > 100 || to > 100) {
                return errorResponse(400, "ratioFrom and ratioTo (1-100) are required.");
            }
            if (action.type == "split" && (to <= from || to % from != 0)) {
                return errorResponse(400, "A split must turn each share into a whole number of shares (e.g. 1:2, 1:5).");
            }
            action.ratioFrom = static_cast<int>(from);
            action.ratioTo = static_cast<int>(to);
        }
        else {
            return errorResponse(400, "type must be dividend, split or bonus.");
        }

        try {
            std::uint64_t actionId = 0;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                actionId = database->insertCorporateAction(action, admin->userId);
                action = *database->findCorporateAction(actionId);
            }
            crow::json::wvalue response;
            response["message"] = "Corporate action announced. Run it on the record date.";
            response["corporateAction"] = corporateJson(action);
            return crow::response(201, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Corporate action could not be announced.");
        }
    });

    CROW_ROUTE(app, "/api/admin/corporate-actions/<string>/<string>")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request, const std::string& idText, const std::string& action) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }
        std::uint64_t actionId = 0;
        if (!parseUnsignedText(idText, actionId) || actionId == 0) {
            return errorResponse(400, "Action ID must be a positive integer.");
        }

        try {
            if (action == "cancel") {
                finshield::database::CorporateActionResult result;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    result = database->cancelCorporateAction(actionId, admin->userId);
                }
                if (result == finshield::database::CorporateActionResult::NotFound) {
                    return errorResponse(404, "Corporate action was not found.");
                }
                if (result == finshield::database::CorporateActionResult::NotAnnounced) {
                    return errorWithCode(409, "NOT_ANNOUNCED", "Only an announced action can be cancelled.");
                }
                crow::json::wvalue response;
                response["message"] = "Corporate action cancelled.";
                return crow::response(200, std::move(response));
            }
            if (action != "execute") {
                return errorResponse(404, "Unknown action. Use execute or cancel.");
            }

            finshield::database::CorporateActionOutcome outcome;
            std::size_t cancelled = 0;
            switch (exchange.executeCorporateAction(actionId, admin->userId, outcome, cancelled)) {
                case finshield::exchange::CorporateActionStatus::NotFound:
                case finshield::exchange::CorporateActionStatus::UnknownSymbol:
                    return errorResponse(404, "Corporate action was not found.");
                case finshield::exchange::CorporateActionStatus::NotAnnounced:
                    return errorWithCode(409, "NOT_ANNOUNCED", "This action was already run or cancelled.");
                case finshield::exchange::CorporateActionStatus::Done:
                    break;
            }

            crow::json::wvalue response;
            response["message"] = "Corporate action run for " + std::to_string(outcome.holders) + " holder(s).";
            response["holders"] = outcome.holders;
            response["sharesAdded"] = std::to_string(outcome.sharesAdded);
            response["grossPaise"] = paiseText(outcome.gross);
            response["tdsPaise"] = paiseText(outcome.tds);
            response["netPaise"] = paiseText(outcome.net);
            response["cancelledOrders"] = cancelled;
            response["newPreviousClosePaise"] = paiseText(outcome.newPreviousClose);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Corporate action could not be run.");
        }
    });

    CROW_ROUTE(app, "/api/admin/investor/run-scheduled")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        if (!requireAdmin(request, failure).has_value()) {
            return failure;
        }
        try {
            const auto run = exchange.runScheduledTasks();
            crow::json::wvalue response;
            response["sipOrders"] = run.sipOrders;
            response["sipSkipped"] = run.sipSkipped;
            response["gttsExpired"] = run.gttsExpired;
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Scheduled jobs failed.");
        }
    });

    // =====================================================
    // Milestone 35: market integrity controls
    // =====================================================

    // Kill switch (customer): cancel every open order and block trading
    // until the next trading day.
    CROW_ROUTE(app, "/api/trading/kill-switch")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        const auto body = crow::json::load(request.body);
        if (!body || !body.has("confirm") || body["confirm"].t() != crow::json::type::True) {
            return errorResponse(400, "Send {\"confirm\": true} to turn on the kill switch.");
        }

        try {
            finshield::Timestamp until{};
            bool alreadyActive = false;
            const auto cancelled = exchange.activateKillSwitch(identity->userId, until, alreadyActive);
            if (alreadyActive) {
                return errorWithCode(409, "KILL_SWITCH_ACTIVE", "The kill switch is already on.");
            }

            crow::json::wvalue response;
            response["message"] = "Kill switch on: " + std::to_string(cancelled) +
                                  " open order(s) cancelled. Trading is blocked until the next trading day.";
            response["cancelledOrders"] = cancelled;
            response["untilEpochMs"] = epochMsText(until);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Kill switch could not be turned on.");
        }
    });

    // Halt a stock, or the whole market (no symbol) for some minutes.
    CROW_ROUTE(app, "/api/admin/surveillance/halt")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }
        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        crow::json::rvalue body;
        std::string symbol;
        std::string reason;
        if (!loadOptionalBody(request, body) || !readOptionalString(body, "symbol", symbol, 16) ||
            !readOptionalString(body, "reason", reason, 200) || reason.empty()) {
            return errorResponse(400, "A reason of 1-200 bytes is required.");
        }

        try {
            if (!symbol.empty()) {
                if (!exchange.setInstrumentHalt(symbol, true, reason, admin->userId)) {
                    return errorResponse(404, "No instrument with that symbol.");
                }
                crow::json::wvalue response;
                response["message"] = "Trading in " + symbol + " is halted.";
                response["instrument"] = quoteJson(*exchange.quote(symbol));
                return crow::response(200, std::move(response));
            }

            std::uint64_t minutes = 0;
            std::string minutesText;
            if (!readOptionalString(body, "minutes", minutesText, 4) ||
                !parseUnsignedText(minutesText, minutes) || minutes < 1 || minutes > 375) {
                return errorResponse(400, "A market-wide halt needs minutes (1-375).");
            }

            const auto until = std::chrono::time_point_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now()) + std::chrono::minutes(minutes);
            exchange.haltMarket(until, reason, 0, admin->userId);

            crow::json::wvalue response;
            response["message"] = "The whole market is halted for " + std::to_string(minutes) + " minute(s).";
            response["untilEpochMs"] = epochMsText(until);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Trading could not be halted.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/resume")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }
        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        crow::json::rvalue body;
        std::string symbol;
        std::string reason;
        if (!loadOptionalBody(request, body) || !readOptionalString(body, "symbol", symbol, 16) ||
            !readOptionalString(body, "reason", reason, 200)) {
            return errorResponse(400, "symbol and reason must be strings.");
        }

        try {
            if (!symbol.empty()) {
                const auto quote = exchange.quote(symbol);
                if (!quote.has_value()) {
                    return errorResponse(404, "No instrument with that symbol.");
                }
                if (!quote->halted) {
                    return errorWithCode(409, "NOT_HALTED", symbol + " is not halted.");
                }
                exchange.setInstrumentHalt(symbol, false, reason, admin->userId);
                crow::json::wvalue response;
                response["message"] = "Trading in " + symbol + " resumed.";
                response["instrument"] = quoteJson(*exchange.quote(symbol));
                return crow::response(200, std::move(response));
            }

            if (!exchange.resumeMarket(admin->userId, reason)) {
                return errorWithCode(409, "NOT_HALTED", "The market is not halted.");
            }
            crow::json::wvalue response;
            response["message"] = "Market-wide trading resumed.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Trading could not be resumed.");
        }
    });

    // Close or open a stock's trading window for its designated persons.
    CROW_ROUTE(app, "/api/admin/surveillance/trading-window")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }
        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        std::string symbol;
        std::string reason;
        if (!body || !readStringField(body, "symbol", symbol, 16) || !body.has("closed") ||
            (body["closed"].t() != crow::json::type::True && body["closed"].t() != crow::json::type::False)) {
            return errorResponse(400, "symbol and closed (true or false) are required.");
        }
        const bool closed = body["closed"].t() == crow::json::type::True;
        if (!readOptionalString(body, "reason", reason, 200) || (closed && reason.empty())) {
            return errorResponse(400, "A reason of 1-200 bytes is required to close a window.");
        }

        try {
            if (!exchange.setTradingWindow(symbol, closed, reason, admin->userId)) {
                return errorResponse(404, "No instrument with that symbol.");
            }
            crow::json::wvalue response;
            response["message"] = closed
                ? symbol + " trading window closed: its designated persons cannot trade."
                : symbol + " trading window opened.";
            response["instrument"] = quoteJson(*exchange.quote(symbol));
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Trading window could not be changed.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/insiders")
        .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        if (request.method == crow::HTTPMethod::Get) {
            try {
                std::vector<finshield::database::DesignatedPerson> people;
                {
                    std::lock_guard<std::mutex> databaseLock(databaseMutex);
                    people = database->loadDesignatedPersons();
                }
                crow::json::wvalue::list items;
                for (const auto& person : people) {
                    crow::json::wvalue item;
                    item["userId"] = std::to_string(person.userId);
                    item["username"] = person.username;
                    item["symbol"] = person.symbol;
                    item["relation"] = person.relation;
                    item["createdAtEpochMs"] = epochMsText(person.createdAt);
                    items.emplace_back(std::move(item));
                }
                crow::json::wvalue response;
                response["designatedPersons"] = std::move(items);
                return crow::response(200, std::move(response));
            }
            catch (const std::exception&) {
                return errorResponse(500, "Designated persons could not be loaded.");
            }
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }
        const auto body = crow::json::load(request.body);
        std::string userIdText;
        std::string symbol;
        std::string relation;
        std::uint64_t userId = 0;
        if (!body || !readStringField(body, "userId", userIdText, 20) ||
            !parseUnsignedText(userIdText, userId) || userId == 0 ||
            !readStringField(body, "symbol", symbol, 16) ||
            !readStringField(body, "relation", relation, 100)) {
            return errorResponse(400, "userId, symbol and relation (e.g. Director) are required.");
        }

        try {
            using finshield::database::DesignatedPersonResult;
            switch (exchange.addDesignatedPerson(userId, symbol, relation, admin->userId)) {
                case DesignatedPersonResult::UnknownUser:
                    return errorResponse(404, "User was not found.");
                case DesignatedPersonResult::UnknownSymbol:
                    return errorResponse(404, "No instrument with that symbol.");
                case DesignatedPersonResult::AlreadyDesignated:
                    return errorWithCode(409, "ALREADY_DESIGNATED",
                                         "This user is already a designated person for " + symbol + ".");
                case DesignatedPersonResult::Added:
                    break;
            }
            crow::json::wvalue response;
            response["message"] = "User " + userIdText + " is now a designated person for " + symbol + ".";
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(400, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Designated person could not be added.");
        }
    });

    CROW_ROUTE(app, "/api/admin/surveillance/insiders/remove")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto admin = requireAdmin(request, failure);
        if (!admin.has_value()) {
            return failure;
        }

        const auto body = crow::json::load(request.body);
        std::string userIdText;
        std::string symbol;
        std::uint64_t userId = 0;
        if (request.body.size() > 8192 || !body || !readStringField(body, "userId", userIdText, 20) ||
            !parseUnsignedText(userIdText, userId) || userId == 0 ||
            !readStringField(body, "symbol", symbol, 16)) {
            return errorResponse(400, "userId and symbol are required.");
        }

        try {
            if (!exchange.removeDesignatedPerson(userId, symbol, admin->userId)) {
                return errorResponse(404, "That user is not a designated person for " + symbol + ".");
            }
            crow::json::wvalue response;
            response["message"] = "Designated person removed.";
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Designated person could not be removed.");
        }
    });

    // =====================================================
    // Payments: My Transaction History
    // =====================================================

    CROW_ROUTE(app, "/api/accounts/me/transactions")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (!identity->accountId.has_value()) {
            return errorResponse(404, "No payment account is linked to this profile yet.");
        }

        std::uint64_t limit = 20;
        if (const char* limitText = request.url_params.get("limit")) {
            if (!parseUnsignedText(limitText, limit) || limit == 0 || limit > 100) {
                return errorResponse(400, "limit must be between 1 and 100.");
            }
        }

        try {
            sweepExpiredReviews();

            std::vector<finshield::database::AccountTransaction> history;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                history = database->loadAccountTransactions(
                    *identity->accountId, static_cast<std::size_t>(limit)
                );
            }

            crow::json::wvalue::list items;
            for (const auto& item : history) {
                crow::json::wvalue json;
                json["transactionId"] = std::to_string(item.transactionId);
                json["direction"] = item.outgoing ? "sent" : "received";
                json["counterpartyUpiId"] = item.counterpartyUpiId;
                json["counterpartyName"] = item.counterpartyName;
                json["amountPaise"] = std::to_string(item.amount);
                json["status"] = statusName(item.status);
                json["occurredAtEpochMs"] = std::to_string(
                    item.occurredAt.time_since_epoch().count()
                );
                if (item.reviewDecision.has_value()) {
                    json["reviewDecision"] = *item.reviewDecision;
                }
                if (item.complaintStatus.has_value()) {
                    json["complaintStatus"] = *item.complaintStatus;
                }
                items.emplace_back(std::move(json));
            }

            crow::json::wvalue response;
            response["transactions"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Transaction history could not be loaded.");
        }
    });

    // =====================================================
    // Administrative: Create Payment Account
    // =====================================================

    CROW_ROUTE(app, "/api/admin/accounts")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (identity->role != finshield::auth::UserRole::Admin) {
            return errorResponse(403, "Administrator privileges are required.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        std::string upiId;
        std::string fullName;
        if (!readStringField(body, "upiId", upiId, 100) ||
            !readStringField(body, "fullName", fullName, 120)) {
            return errorResponse(400, "upiId and fullName are required strings.");
        }

        std::uint64_t openingBalance = 0;
        if (body.has("openingBalancePaise") &&
            !readUnsignedField(body, "openingBalancePaise", openingBalance)) {
            return errorResponse(400, "openingBalancePaise must be a non-negative integer.");
        }

        // Cap simulated money at Rs 10 crore per account.
        if (openingBalance > 1'000'000'000ULL) {
            return errorResponse(422, "openingBalancePaise is too large for the simulation.");
        }

        upiId = normalizeUpiId(upiId);
        if (!validUpiId(upiId)) {
            return errorResponse(422, "UPI ID must look like name@bank.");
        }

        if (!validFullName(fullName)) {
            return errorResponse(422, "Full name must be 2-120 characters.");
        }

        try {
            finshield::database::PaymentAccount created;
            finshield::database::CreateAccountResult result;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                result = database->createPaymentAccount(
                    upiId, fullName, static_cast<Paise>(openingBalance),
                    std::nullopt, created
                );
            }

            if (result == finshield::database::CreateAccountResult::UpiIdTaken) {
                return errorResponse(409, "That UPI ID is already taken.");
            }

            crow::json::wvalue response;
            response["message"] = "Payment account created.";
            response["account"] = accountJson(created, true);
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Payment account could not be created.");
        }
    });

    // =====================================================
    // Administrative: Ledger Reconciliation
    // =====================================================

    CROW_ROUTE(app, "/api/admin/ledger/reconcile")
    ([&](const crow::request& request) -> crow::response {
        crow::response failure;
        const auto identity = requireIdentity(request, failure);
        if (!identity.has_value()) {
            return failure;
        }

        if (identity->role != finshield::auth::UserRole::Admin) {
            return errorResponse(403, "Administrator privileges are required.");
        }

        try {
            std::vector<finshield::database::LedgerMismatch> mismatches;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                mismatches = database->reconcileLedger();
            }

            crow::json::wvalue::list items;
            for (const auto& mismatch : mismatches) {
                crow::json::wvalue json;
                json["accountId"] = std::to_string(mismatch.accountId);
                json["balancePaise"] = std::to_string(mismatch.balance);
                json["ledgerBalancePaise"] = std::to_string(mismatch.ledgerBalance);
                items.emplace_back(std::move(json));
            }

            crow::json::wvalue response;
            response["balanced"] = mismatches.empty();
            response["mismatches"] = std::move(items);
            return crow::response(200, std::move(response));
        }
        catch (const std::exception&) {
            return errorResponse(500, "Ledger could not be reconciled.");
        }
    });

    // =====================================================
    // 2. Submit Transaction
    // =====================================================

    CROW_ROUTE(app, "/api/analytics/transactions")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {
        std::optional<finshield::auth::SessionIdentity> identity;
        try {
            identity = authenticateRequest(request, *authService);
        }
        catch (const std::exception&) {
            return errorResponse(500, "Session validation could not be completed.");
        }

        if (!identity.has_value()) {
            return errorResponse(401, "Authentication is required for this endpoint.");
        }

        if (request.body.size() > 8192) {
            return errorResponse(413, "Request body is too large.");
        }

        const auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object) {
            return errorResponse(400, "Request body must be a JSON object.");
        }

        // A client must never decide whether a payment succeeds or fails.
        // Final transaction status is assigned by the server after risk assessment.
        if (body.has("status")) {
            return errorResponse(
                400,
                "Transaction status is determined by the FinShield server and must not be supplied."
            );
        }

        std::uint64_t transactionId = 0;
        std::uint64_t senderId = 0;
        std::uint64_t receiverId = 0;
        std::uint64_t amount = 0;

        if (!readUnsignedField(body, "transactionId", transactionId) ||
            !readUnsignedField(body, "senderId", senderId) ||
            !readUnsignedField(body, "receiverId", receiverId) ||
            !readUnsignedField(body, "amountPaise", amount)) {
            return errorResponse(
                400,
                "Missing or invalid transactionId, senderId, receiverId or amountPaise."
            );
        }

        if (transactionId == 0 || senderId == 0 || receiverId == 0) {
            return errorResponse(
                400,
                "Transaction and account IDs must be positive."
            );
        }

        // A payment must move money between two different accounts.
        if (senderId == receiverId) {
            return errorResponse(
                422,
                "Sender and receiver accounts must be different."
            );
        }

        // Customers may submit only from their administrator-linked payment account.
        if (identity->role == finshield::auth::UserRole::Customer) {
            if (!identity->accountId.has_value()) {
                return errorResponse(
                    403,
                    "Your customer profile is not linked to a payment account. Contact an administrator."
                );
            }

            if (senderId != static_cast<std::uint64_t>(*identity->accountId)) {
                return errorResponse(
                    403,
                    "You may submit transactions only from your linked payment account."
                );
            }
        }

        if (amount == 0 ||
            amount > static_cast<std::uint64_t>(
                std::numeric_limits<Paise>::max()
            )) {
            return errorResponse(
                422,
                "amountPaise must be positive and within the Paise range."
            );
        }

        std::string idempotencyKey;
        if (body.has("idempotencyKey")) {
            if (body["idempotencyKey"].t() != crow::json::type::String) {
                return errorResponse(400, "idempotencyKey must be a string.");
            }

            idempotencyKey = static_cast<std::string>(body["idempotencyKey"]);
            if (idempotencyKey.size() > 128) {
                return errorResponse(422, "idempotencyKey cannot exceed 128 characters.");
            }
        }

        Transaction transaction;
        transaction.id = static_cast<TxnId>(transactionId);
        transaction.idempotencyKey = std::move(idempotencyKey);
        transaction.senderId = static_cast<AccountId>(senderId);
        transaction.receiverId = static_cast<AccountId>(receiverId);
        transaction.amount = static_cast<Paise>(amount);
        transaction.status = TxnStatus::Pending;
        transaction.timestamp =
            std::chrono::time_point_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now()
            );

        try {
            // Keep the complete decision/persistence/history update atomic
            // with respect to other API transaction submissions.
            std::lock_guard<std::mutex> pipelineLock(fraudPipelineMutex);

            finshield::fraud::FraudAssessment assessment;
            try {
                assessment = fraudEngine.assess(transaction);
            }
            catch (const std::invalid_argument& exception) {
                // A transaction ID already in the in-memory history is already
                // persisted in MySQL. Preserve the existing idempotent response.
                if (std::string_view(exception.what()) ==
                    "Transaction has already been recorded.") {
                    crow::json::wvalue duplicateResponse;
                    duplicateResponse["transactionId"] = std::to_string(transactionId);
                    duplicateResponse["result"] = "duplicate";
                    duplicateResponse["message"] =
                        "Transaction ID has already been processed.";
                    return crow::response(200, std::move(duplicateResponse));
                }
                throw;
            }

            // Low-risk payments are allowed; medium-risk payments are accepted
            // with monitoring. High and critical risk payments are held pending review.
            const bool requiresReview =
                assessment.recommendedAction ==
                    finshield::fraud::RecommendedAction::ManualReview ||
                assessment.recommendedAction ==
                    finshield::fraud::RecommendedAction::HoldForReview;

            transaction.status = requiresReview
                ? TxnStatus::Pending
                : TxnStatus::Success;

            PersistResult persistenceResult;
            {
                std::lock_guard<std::mutex> databaseLock(databaseMutex);
                persistenceResult =
                    database->saveTransaction(transaction, assessment);
            }

            crow::json::wvalue response;
            response["transactionId"] = std::to_string(transactionId);

            if (persistenceResult == PersistResult::Duplicate) {
                response["result"] = "duplicate";
                response["message"] =
                    "Transaction ID or idempotency key already exists.";
                return crow::response(200, std::move(response));
            }

            if (!fraudEngine.record(transaction)) {
                throw std::runtime_error(
                    "Fraud history rejected a newly persisted transaction."
                );
            }

            if (transaction.status == TxnStatus::Success) {
                std::lock_guard<std::mutex> analyticsLock(analyticsMutex);
                const IngestResult analyticsResult = analytics.ingest(transaction);
                if (analyticsResult != IngestResult::Recorded) {
                    throw std::runtime_error(
                        "Persisted transaction could not be added to analytics."
                    );
                }
            }

            response["riskScore"] = assessment.riskScore;
            response["riskLevel"] =
                finshield::fraud::toString(assessment.riskLevel);
            response["recommendedAction"] =
                finshield::fraud::toString(assessment.recommendedAction);
            response["transactionStatus"] =
                transaction.status == TxnStatus::Success ? "success" : "pending";

            crow::json::wvalue::list triggeredRules;
            for (const auto& hit : assessment.triggeredRules) {
                crow::json::wvalue rule;
                rule["rule"] = finshield::fraud::toString(hit.rule);
                rule["riskPoints"] = hit.riskPoints;
                rule["description"] = hit.description;
                triggeredRules.emplace_back(std::move(rule));
            }
            response["triggeredRules"] = std::move(triggeredRules);

            if (requiresReview) {
                response["result"] = "review";
                response["message"] =
                    "Transaction has been saved and held for manual review.";
                return crow::response(202, std::move(response));
            }

            response["result"] = "recorded";
            response["message"] =
                assessment.recommendedAction ==
                    finshield::fraud::RecommendedAction::Monitor
                ? "Transaction recorded and flagged for additional monitoring."
                : "Transaction passed fraud assessment and was recorded.";
            return crow::response(201, std::move(response));
        }
        catch (const std::invalid_argument& exception) {
            return errorResponse(422, exception.what());
        }
        catch (const std::overflow_error& exception) {
            return errorResponse(409, exception.what());
        }
        catch (const std::exception&) {
            return errorResponse(500, "Transaction processing could not be completed.");
        }
    });

    // =====================================================
    // 3. Overall Analytics Summary
    // =====================================================

    CROW_ROUTE(app, "/api/analytics/summary")
    ([&](const crow::request& request) -> crow::response {
        std::optional<finshield::auth::SessionIdentity> identity;
        try {
            identity = authenticateRequest(request, *authService);
        }
        catch (const std::exception&) {
            return errorResponse(500, "Session validation could not be completed.");
        }

        if (!identity.has_value()) {
            return errorResponse(401, "Authentication is required for this endpoint.");
        }

        // This is an aggregate-only snapshot (no user-level transaction records),
        // so it remains available to all authenticated roles for the dashboard.
        finshield::analytics::TransactionAnalyticsSnapshot summary;

        {
            std::lock_guard<std::mutex> lock(analyticsMutex);
            summary = analytics.snapshot();
        }

        crow::json::wvalue response;

        response["totalSuccessfulTransactions"] =
            std::to_string(summary.totalSuccessfulTransactions);

        response["recentTransactionCount"] =
            std::to_string(summary.recentTransactionCount);

        // Money is returned as decimal strings to preserve
        // exact paise values in JavaScript clients.
        response["recentAmountSumPaise"] =
            std::to_string(summary.recentAmountSum);

        if (summary.recentAverageAmount.has_value()) {
            response["recentAverageAmountPaise"] =
                formatDecimal(*summary.recentAverageAmount);
        }

        if (summary.recentMinimumAmount.has_value()) {
            response["recentMinimumAmountPaise"] =
                std::to_string(*summary.recentMinimumAmount);
        }

        if (summary.recentMaximumAmount.has_value()) {
            response["recentMaximumAmountPaise"] =
                std::to_string(*summary.recentMaximumAmount);
        }

        if (summary.lifetimeMedianAmount.has_value()) {
            response["lifetimeMedianAmountPaise"] =
                formatDecimal(*summary.lifetimeMedianAmount);
        }

        response["estimatedUniqueRecipients"] =
            summary.estimatedUniqueRecipients;

        response["estimatedBloomFalsePositiveProbability"] =
            summary.estimatedBloomFalsePositiveProbability;

        response["moneyUnit"] = "paise";

        return crow::response(200, std::move(response));
    });

    // =====================================================
    // 4. Recipient Analytics
    // =====================================================

    CROW_ROUTE(app, "/api/analytics/recipients/<string>")
    ([&](const crow::request& request,
         const std::string& recipientText) -> crow::response {
        std::optional<finshield::auth::SessionIdentity> identity;
        try {
            identity = authenticateRequest(request, *authService);
        }
        catch (const std::exception&) {
            return errorResponse(500, "Session validation could not be completed.");
        }

        if (!identity.has_value()) {
            return errorResponse(401, "Authentication is required for this endpoint.");
        }

        std::uint64_t recipientId = 0;

        if (!parseUnsignedText(recipientText, recipientId) ||
            recipientId == 0) {

            return errorResponse(
                400,
                "Recipient ID must be a positive integer."
            );
        }

        // Customers may inspect only their own linked account's recipient metrics.
        if (identity->role == finshield::auth::UserRole::Customer) {
            if (!identity->accountId.has_value() ||
                recipientId != static_cast<std::uint64_t>(*identity->accountId)) {
                return errorResponse(
                    403,
                    "Customers may access recipient analytics only for their linked account."
                );
            }
        }

        std::uint64_t estimatedFrequency = 0;
        bool possiblySeen = false;

        {
            std::lock_guard<std::mutex> lock(analyticsMutex);

            estimatedFrequency =
                analytics.recipientTransactionEstimate(recipientId);

            possiblySeen =
                analytics.recipientMayHaveBeenSeen(recipientId);
        }

        crow::json::wvalue response;

        response["recipientId"] =
            std::to_string(recipientId);

        response["estimatedTransactionCount"] =
            std::to_string(estimatedFrequency);

        response["possiblySeen"] = possiblySeen;

        response["note"] =
            "Frequency and membership are probabilistic estimates.";

        return crow::response(200, std::move(response));
    });

    // =====================================================
    // Start Server
    // =====================================================

    std::cout
        << "=====================================\n"
        << "          FINSHIELD API              \n"
        << "=====================================\n";

    std::cout
        << "Server: http://127.0.0.1:8080\n\n";

    std::cout
        << "Available endpoints:\n"
        << "GET  /api/health\n"
        << "POST /api/auth/register\n"
        << "POST /api/auth/login\n"
        << "GET  /api/auth/me\n"
        << "POST /api/auth/logout\n"
        << "POST /api/admin/users/{id}/link-account (admin)\n"
        << "GET  /api/accounts/me (authenticated)\n"
        << "POST /api/accounts (authenticated)\n"
        << "POST /api/accounts/me/pin (authenticated)\n"
        << "GET  /api/accounts/lookup?upiId= (authenticated)\n"
        << "POST /api/payments (authenticated)\n"
        << "GET  /api/accounts/me/transactions (authenticated)\n"
        << "POST /api/admin/accounts (admin)\n"
        << "GET  /api/admin/ledger/reconcile (admin)\n"
        << "GET  /api/admin/blacklist (admin)\n"
        << "POST /api/admin/blacklist (admin)\n"
        << "GET  /api/admin/surveillance/dashboard (admin)\n"
        << "GET  /api/admin/surveillance/alerts (admin)\n"
        << "POST /api/admin/surveillance/alerts/{id}/{investigate|escalate|close} (admin)\n"
        << "POST /api/admin/surveillance/scan (admin)\n"
        << "POST /api/admin/surveillance/asm (admin)\n"
        << "POST /api/admin/surveillance/users/{id}/{suspend|reinstate} (admin)\n"
        << "POST /api/admin/surveillance/halt, /resume (admin)\n"
        << "POST /api/admin/surveillance/trading-window (admin)\n"
        << "GET/POST /api/admin/surveillance/insiders, POST .../insiders/remove (admin)\n"
        << "POST /api/trading/kill-switch (authenticated)\n"
        << "GET/POST /api/trading/gtt, POST /api/trading/gtt/{id}/cancel (authenticated)\n"
        << "GET/POST /api/trading/sips, POST /api/trading/sips/{id}/{pause|resume|cancel} (authenticated)\n"
        << "GET  /api/trading/capital-gains?fy=2026-27[&format=csv] (authenticated)\n"
        << "GET  /api/trading/contract-note?date=YYYY-MM-DD (authenticated)\n"
        << "GET  /api/trading/corporate-actions, /api/market/corporate-actions (authenticated)\n"
        << "GET/POST /api/admin/corporate-actions, POST .../{id}/{execute|cancel} (admin)\n"
        << "POST /api/admin/investor/run-scheduled (admin)\n"
        << "GET  /api/public/market (public, landing page ticker)\n"
        << "POST /api/analytics/transactions (authenticated)\n"
        << "GET  /api/analytics/summary (authenticated)\n"
        << "GET  /api/analytics/recipients/{id} (authenticated)\n\n";

    // Simulated market activity (Milestone 34): every few seconds a
    // simulated trader sends a small market order, so prices, charts and
    // stop-losses move. FINSHIELD_MARKET_SIMULATION=off disables it, or
    // sets the interval in seconds (1-60, default 3).
    unsigned int simulationSeconds = exchangeConfig.marketMaker ? 3 : 0;
    if (const char* text = std::getenv("FINSHIELD_MARKET_SIMULATION")) {
        std::uint64_t seconds = 0;
        if (std::string(text) == "off") {
            simulationSeconds = 0;
        }
        else if (parseUnsignedText(text, seconds) && seconds >= 1 && seconds <= 60) {
            simulationSeconds = static_cast<unsigned int>(seconds);
        }
    }

    std::atomic<bool> simulationRunning{simulationSeconds > 0};
    std::atomic<bool> stopBackground{false};
    std::thread simulation;
    if (simulationSeconds > 0) {
        simulation = std::thread([&] {
            while (simulationRunning.load()) {
                for (unsigned int step = 0; step < simulationSeconds * 10 && simulationRunning.load(); ++step) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                try {
                    exchange.simulateActivity();
                }
                catch (const std::exception&) {
                    // Database hiccup: try again on the next tick.
                }
            }
        });
        std::cout << "Simulated market activity every " << simulationSeconds << " s.\n";
    }

    // Market surveillance scan (Milestone 35): every minute the scanner
    // looks at the last 24 hours of orders and trades and raises alerts.
    // FINSHIELD_SURVEILLANCE_SCAN=off disables it, or sets the interval in
    // seconds (10-3600, default 60).
    unsigned int scanSeconds = 60;
    if (const char* text = std::getenv("FINSHIELD_SURVEILLANCE_SCAN")) {
        std::uint64_t seconds = 0;
        if (std::string(text) == "off") {
            scanSeconds = 0;
        }
        else if (parseUnsignedText(text, seconds) && seconds >= 10 && seconds <= 3600) {
            scanSeconds = static_cast<unsigned int>(seconds);
        }
    }

    std::thread scanner;
    if (scanSeconds > 0) {
        scanner = std::thread([&] {
            while (!stopBackground.load()) {
                for (unsigned int step = 0; step < scanSeconds * 10 && !stopBackground.load(); ++step) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                if (stopBackground.load()) {
                    break;
                }
                try {
                    const auto result = surveillance.scan();
                    if (!result.newAlertIds.empty() || !result.stageChanges.empty()) {
                        std::cout << "Surveillance: " << result.newAlertIds.size() << " new alert(s), "
                                  << result.stageChanges.size() << " ASM change(s).\n";
                    }
                }
                catch (const std::exception&) {
                    // Database hiccup: try again on the next scan.
                }
            }
        });
        std::cout << "Market surveillance scan every " << scanSeconds << " s.\n";
    }

    // Investor jobs (Milestone 36): SIP instalments and GTT expiry.
    // FINSHIELD_INVESTOR_SCHEDULER=off or 10-3600 seconds (default 60).
    unsigned int schedulerSeconds = 60;
    if (const char* text = std::getenv("FINSHIELD_INVESTOR_SCHEDULER")) {
        std::uint64_t seconds = 0;
        if (std::string(text) == "off") {
            schedulerSeconds = 0;
        }
        else if (parseUnsignedText(text, seconds) && seconds >= 10 && seconds <= 3600) {
            schedulerSeconds = static_cast<unsigned int>(seconds);
        }
    }

    std::thread scheduler;
    if (schedulerSeconds > 0) {
        scheduler = std::thread([&] {
            while (!stopBackground.load()) {
                try {
                    const auto run = exchange.runScheduledTasks();
                    if (run.sipOrders + run.sipSkipped + run.gttsExpired > 0) {
                        std::cout << "Investor jobs: " << run.sipOrders << " SIP order(s), " << run.sipSkipped
                                  << " skipped, " << run.gttsExpired << " GTT(s) expired.\n";
                    }
                }
                catch (const std::exception&) {
                    // Database hiccup: try again next time.
                }
                for (unsigned int step = 0; step < schedulerSeconds * 10 && !stopBackground.load(); ++step) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
            }
        });
        std::cout << "Investor jobs (SIP, GTT expiry) every " << schedulerSeconds << " s.\n";
    }

    // Stop the background threads however main() exits.
    struct SimulationStopper {
        std::atomic<bool>& running;
        std::thread& thread;
        ~SimulationStopper() {
            running.store(false);
            if (thread.joinable()) {
                thread.join();
            }
        }
    } simulationStopper{simulationRunning, simulation};

    struct ScannerStopper {
        std::atomic<bool>& stop;
        std::thread& thread;
        ~ScannerStopper() {
            stop.store(true);
            if (thread.joinable()) {
                thread.join();
            }
        }
    } scannerStopper{stopBackground, scanner};

    ScannerStopper schedulerStopper{stopBackground, scheduler};

    std::cout << "Starting server...\n";

    try {

        app.bindaddr("127.0.0.1")
           .port(8080)
           .run();

    }
    catch (const std::exception& exception) {

        std::cerr
            << "Server error: "
            << exception.what()
            << '\n';

        return 1;
    }

    return 0;
}