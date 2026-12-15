#include "finshield/analytics/transaction_analytics.hpp"
#include "crow/middlewares/cors.h"

#include "finshield/database/database.hpp"

#include <chrono>
#include <memory>

#include <crow.h>
#include <iomanip>
#include <sstream>

#include "finshield/analytics/transaction_analytics.hpp"
#include "crow/middlewares/cors.h"

#include <stdexcept>
#include <charconv>
#include <cstdint>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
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

// Shared analytics engine.
TransactionAnalytics analytics;

// Protect shared data because Crow handles requests concurrently.
std::mutex analyticsMutex;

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

// Convert incoming status text into the project enum.
bool parseTransactionStatus(
    const std::string& text,
    TxnStatus& status
) {
    if (text == "pending") {
        status = TxnStatus::Pending;
    }
    else if (text == "success") {
        status = TxnStatus::Success;
    }
    else if (text == "failed") {
        status = TxnStatus::Failed;
    }
    else if (text == "reversed") {
        status = TxnStatus::Reversed;
    }
    else {
        return false;
    }

    return true;
}

} // namespace

int main() {

    // Initialize the database connection before accepting requests.
    std::unique_ptr<Database> database;

    try {
        const auto config =
            finshield::database::DatabaseConfig::fromEnvironment();

        database = std::make_unique<Database>(config);

        std::cout << "MySQL connected successfully.\n";
        std::cout << "Database: " << config.database << "\n\n";
    }
    catch (const std::exception& exception) {
        std::cerr << "Database initialization failed: "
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

    crow::App<crow::CORSHandler> app;
    auto& cors = app.get_middleware<crow::CORSHandler>();

    cors.global()
    .origin("http://127.0.0.1:5500")
    .methods(
        crow::HTTPMethod::Get,
        crow::HTTPMethod::Post
    )
    .headers("Content-Type")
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
    // 2. Submit Transaction
    // =====================================================

    CROW_ROUTE(app, "/api/analytics/transactions")
        .methods(crow::HTTPMethod::Post)
    ([&](const crow::request& request) -> crow::response {

        auto body = crow::json::load(request.body);

        if (!body) {
            return errorResponse(
                400,
                "Invalid JSON request body."
            );
        }

        if (body.t() != crow::json::type::Object) {
            return errorResponse(
                400,
                "Request body must be a JSON object."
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
                "Missing or invalid transactionId, senderId, "
                "receiverId or amountPaise."
            );
        }

        if (transactionId == 0 ||
            senderId == 0 ||
            receiverId == 0) {

            return errorResponse(
                400,
                "Transaction and account IDs must be positive."
            );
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

        if (!body.has("status") ||
            body["status"].t() != crow::json::type::String) {

            return errorResponse(
                400,
                "A transaction status string is required."
            );
        }

        const std::string statusText =
            static_cast<std::string>(body["status"]);

        TxnStatus status;

        if (!parseTransactionStatus(statusText, status)) {
            return errorResponse(
                400,
                "Status must be pending, success, failed or reversed."
            );
        }


        // Read optional idempotency key.
        std::string idempotencyKey;

        if (body.has("idempotencyKey")) {

        if (body["idempotencyKey"].t() != crow::json::type::String) {
        return errorResponse(
            400,
            "idempotencyKey must be a string."
        );
    }

            idempotencyKey =
                static_cast<std::string>(body["idempotencyKey"]);

            if (idempotencyKey.size() > 128) {
                 return errorResponse(
            422,
            "idempotencyKey cannot exceed 128 characters."
                );
            }
        }

        Transaction transaction;

        transaction.id = static_cast<TxnId>(transactionId);
        transaction.idempotencyKey = std::move(idempotencyKey);

        transaction.senderId = static_cast<AccountId>(senderId);
        transaction.receiverId = static_cast<AccountId>(receiverId);

        transaction.amount = static_cast<Paise>(amount);
        transaction.status = status;

        // Store the current time with millisecond precision.
        transaction.timestamp =
            std::chrono::time_point_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now()
            );

        try {

            // ==========================================
            // STEP 1: Save transaction in MySQL
            // ==========================================

            PersistResult persistenceResult;

            {
                std::lock_guard<std::mutex> lock(databaseMutex);

                persistenceResult =
                    database->saveTransaction(transaction);
            }

            crow::json::wvalue response;

            response["transactionId"] =
                std::to_string(transactionId);

            // ==========================================
            // STEP 2: Handle database duplicate
            // ==========================================

            if (persistenceResult == PersistResult::Duplicate) {

                response["result"] = "duplicate";

                response["message"] =
            "Transaction ID or idempotency key already exists.";

                return crow::response(
                    200,
                    std::move(response)
                );
            }

            // ==========================================
            // STEP 3: Process transaction analytics
            // ==========================================

            IngestResult result;

            {
                std::lock_guard<std::mutex> lock(analyticsMutex);

                result = analytics.ingest(transaction);
            }

            // ==========================================
            // STEP 4: Return API response
            // ==========================================

            if (result == IngestResult::Recorded) {

                response["result"] = "recorded";

                response["message"] =
                    "Transaction saved to MySQL and added to analytics.";

                return crow::response(
                    201,
                    std::move(response)
                );
            }

            if (result == IngestResult::Duplicate) {

                response["result"] = "duplicate";

                response["message"] =
                    "Transaction was already processed.";

                return crow::response(
                    200,
                    std::move(response)
                );
            }

            response["result"] = "ignored";

            response["message"] =
                "Transaction saved to MySQL but excluded from analytics.";

            return crow::response(
                202,
                std::move(response)
            );
        }
        catch (const std::invalid_argument& exception) {

            return errorResponse(422, exception.what());

        }
        catch (const std::overflow_error& exception) {

            return errorResponse(409, exception.what());

        }
        catch (const std::exception& exception) {

            return errorResponse(500, exception.what());

        }
    });

    // =====================================================
    // 3. Overall Analytics Summary
    // =====================================================

    CROW_ROUTE(app, "/api/analytics/summary")
    ([&] {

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

        return response;
    });

    // =====================================================
    // 4. Recipient Analytics
    // =====================================================

    CROW_ROUTE(app, "/api/analytics/recipients/<string>")
    ([&](const std::string& recipientText) -> crow::response {

        std::uint64_t recipientId = 0;

        if (!parseUnsignedText(recipientText, recipientId) ||
            recipientId == 0) {

            return errorResponse(
                400,
                "Recipient ID must be a positive integer."
            );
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

        return response;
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
        << "POST /api/analytics/transactions\n"
        << "GET  /api/analytics/summary\n"
        << "GET  /api/analytics/recipients/{id}\n\n";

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