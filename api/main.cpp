#include "finshield/analytics/transaction_analytics.hpp"
#include "finshield/auth/auth_service.hpp"
#include "finshield/database/database.hpp"
#include "finshield/fraud/fraud_detection.hpp"
#include "crow/middlewares/cors.h"

#include <crow.h>

#include <algorithm>
#include <charconv>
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

    crow::App<crow::CORSHandler> app;
    auto& cors = app.get_middleware<crow::CORSHandler>();

    cors.global()
    .origin("http://127.0.0.1:5500")
    .methods(
        crow::HTTPMethod::Get,
        crow::HTTPMethod::Post,
        crow::HTTPMethod::Options
    )
    .headers("Content-Type", "Authorization")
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
        << "GET  /api/admin/blacklist (admin)\n"
        << "POST /api/admin/blacklist (admin)\n"
        << "POST /api/analytics/transactions (authenticated)\n"
        << "GET  /api/analytics/summary (authenticated)\n"
        << "GET  /api/analytics/recipients/{id} (authenticated)\n\n";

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