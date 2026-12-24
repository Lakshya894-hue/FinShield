#include <cstddef>
#ifndef FINSHIELD_DATABASE_DATABASE_HPP
#define FINSHIELD_DATABASE_DATABASE_HPP

#include <mysql.h>

#include "finshield/core/types.hpp"
#include "finshield/fraud/fraud_detection.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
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
    NewAccountLimitExceeded,
    // Sender's account is frozen (Milestone 33); nothing saved.
    SenderFrozen,
    // Receiver's account is frozen; nothing saved.
    ReceiverFrozen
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

    // Milestone 33: decision on a held payment ("approved", "rejected",
    // "expired", "cancelled") and the status of a fraud complaint
    // ("open", "refunded", "rejected"), if any.
    std::optional<std::string> reviewDecision;
    std::optional<std::string> complaintStatus;
};

// =====================================================
// Fraud operations (Milestone 33)
// =====================================================

enum class ReviewDecision {
    Approved,
    Rejected,
    Expired,
    Cancelled
};

enum class ReviewResult {
    Done,
    NotFound,
    // Already approved, rejected, cancelled or expired.
    NotPending,
    // A customer tried to cancel someone else's payment.
    NotOwner,
    // Approval only: the sender can no longer cover the payment.
    InsufficientFunds,
    SenderFrozen,
    ReceiverFrozen
};

struct RuleHitRecord {
    std::string ruleCode;
    int riskPoints = 0;
    std::string description;
};

// A payment the fraud engine held, waiting for a decision.
struct HeldPayment {
    Transaction transaction;
    std::string senderUpiId;
    std::string senderName;
    std::string receiverUpiId;
    std::string receiverName;
    int riskScore = 0;
    std::string riskLevel;
    std::vector<RuleHitRecord> rules;
};

// Freeze and lien state of one account.
struct AccountControls {
    bool frozen = false;
    std::string freezeReason;
    std::optional<Timestamp> frozenAt;
    Paise lien = 0;
};

enum class FreezeResult {
    Done,
    NotFound,
    // Freezing a frozen account, or unfreezing an active one.
    NoChange
};

enum class ComplaintResult {
    Filed,
    NotFound,
    // Only the sender of a payment can report it.
    NotOwner,
    // Only completed payments can be reported.
    NotCompleted,
    TooOld,
    AlreadyReported
};

enum class ComplaintDecisionResult {
    Done,
    NotFound,
    NotOpen
};

struct FraudComplaint {
    std::uint64_t complaintId = 0;
    TxnId transactionId{};
    AccountId senderAccountId{};
    AccountId receiverAccountId{};
    std::string senderUpiId;
    std::string receiverUpiId;
    std::string receiverName;
    Paise amount = 0;
    std::string description;
    std::string status;
    Paise lien = 0;
    Paise refunded = 0;
    Timestamp createdAt{};
    std::optional<Timestamp> resolvedAt;
    std::string resolutionNote;
};

struct AuditEntry {
    std::uint64_t auditId = 0;
    std::optional<std::uint64_t> actorUserId;
    std::string actorName;
    std::string action;
    std::string targetType;
    std::string targetId;
    std::string details;
    Timestamp createdAt{};
};

struct FrozenAccount {
    AccountId accountId{};
    std::string upiId;
    std::string fullName;
    std::string reason;
    Timestamp frozenAt{};
};

// Numbers for the fraud monitoring dashboard.
struct FraudDashboard {
    std::uint64_t pendingCount = 0;
    Paise pendingAmount = 0;
    std::uint64_t paymentsLast24Hours = 0;
    std::uint64_t heldLast24Hours = 0;
    // (label, count) pairs.
    std::vector<std::pair<std::string, std::uint64_t>> riskLevelsLast24Hours;
    std::vector<std::pair<std::string, std::uint64_t>> decisionsLast24Hours;
    std::vector<std::pair<std::string, std::uint64_t>> topRulesLast7Days;
    // 24 hourly buckets, oldest first: (hour start, payments, held).
    struct HourBucket {
        Timestamp hourStart{};
        std::uint64_t payments = 0;
        std::uint64_t held = 0;
    };
    std::vector<HourBucket> hourly;
    std::uint64_t openComplaints = 0;
    Paise totalLien = 0;
    Paise refundedLast30Days = 0;
    std::vector<FrozenAccount> frozenAccounts;
};

// An account whose balance does not match its ledger.
struct LedgerMismatch {
    AccountId accountId{};
    Paise balance = 0;
    Paise ledgerBalance = 0;
};

// =====================================================
// Stock exchange (Milestone 34)
// =====================================================

struct Instrument {
    std::string symbol;
    std::string name;
    Paise previousClose = 0;
    int bandPercent = 10;
    std::string referenceDate;   // YYYY-MM-DD, empty if never set
    std::string sector;
    Paise basePrice = 0;         // index base (counts as 100)
    // Additional Surveillance Measure stage (Milestone 35):
    // "none", "asm1" (5% band) or "asm2" (2% band, limit orders only).
    std::string surveillanceStage = "none";
    std::string surveillanceReason;
    // Trading halt and insiders' trading window (Milestone 35).
    bool tradingHalted = false;
    std::string haltReason;
    bool tradingWindowClosed = false;
    std::string tradingWindowReason;
};

struct DesignatedPerson {
    std::uint64_t userId = 0;
    std::string username;
    std::string symbol;
    std::string relation;
    Timestamp createdAt{};
};

enum class DesignatedPersonResult {
    Added,
    AlreadyDesignated,
    UnknownUser,
    UnknownSymbol
};

struct MarketHalt {
    std::uint64_t haltId = 0;
    std::string reason;
    int circuitLevel = 0;
    Timestamp startsAt{};
    Timestamp endsAt{};
};

// ---------------- Investor features (Milestone 36) ----------------

struct GttOrder {
    std::uint64_t gttId = 0;
    std::uint64_t userId = 0;
    std::string symbol;
    std::string type;                 // "single" / "oco"
    std::string side;                 // "buy" / "sell"
    std::int64_t quantity = 0;
    Paise trigger = 0;                // single trigger, or the OCO stop-loss
    Paise limit = 0;
    std::optional<Paise> targetTrigger;
    std::optional<Paise> targetLimit;
    Paise reference = 0;              // last price when created
    std::string status;               // active, triggered, cancelled, expired, rejected
    std::string statusReason;
    std::optional<std::uint64_t> orderId;
    std::string triggeredLeg;         // "", "stoploss", "target"
    Timestamp createdAt{};
    Timestamp expiresAt{};
    Timestamp updatedAt{};
};

struct SipPlan {
    std::uint64_t sipId = 0;
    std::uint64_t userId = 0;
    std::string symbol;
    Paise amount = 0;
    std::string frequency;            // daily, weekly, monthly
    std::string status;               // active, paused, cancelled
    Timestamp nextRunAt{};
    Timestamp createdAt{};
    std::size_t instalments = 0;      // orders placed so far
    Paise invested = 0;               // value of those orders' fills
};

struct SipRun {
    std::uint64_t runId = 0;
    std::uint64_t sipId = 0;
    Timestamp runAt{};
    std::string status;               // placed / skipped
    std::optional<std::uint64_t> orderId;
    std::int64_t quantity = 0;
    std::string message;
};

struct CorporateAction {
    std::uint64_t actionId = 0;
    std::string symbol;
    std::string type;                 // dividend, split, bonus
    std::optional<Paise> dividendPerShare;
    int ratioFrom = 0;
    int ratioTo = 0;
    std::string recordDate;           // YYYY-MM-DD
    std::string notes;
    std::string status;               // announced, executed, cancelled
    Timestamp announcedAt{};
    std::optional<Timestamp> executedAt;
};

struct CorporateActionOutcome {
    std::size_t holders = 0;
    std::int64_t sharesAdded = 0;
    Paise gross = 0;
    Paise tds = 0;
    Paise net = 0;
    // Split or bonus: the stock's new previous close and index base.
    Paise newPreviousClose = 0;
    Paise newBasePrice = 0;
};

struct Entitlement {
    CorporateAction action;
    std::int64_t quantityHeld = 0;
    std::int64_t sharesAdded = 0;
    Paise gross = 0;
    Paise tds = 0;
    Paise net = 0;
    Timestamp creditedAt{};
};

enum class CorporateActionResult {
    Done,
    NotFound,
    NotAnnounced
};

struct DailyVolume {
    std::string symbol;
    std::string day;          // IST date
    std::int64_t quantity = 0;
};

// ---------------- Market surveillance (Milestone 35) ----------------

struct NewSurveillanceAlert {
    std::string dedupeKey;
    std::string type;                     // wash_trade, circular_trading, ...
    std::string symbol;                   // empty for account-wide alerts
    std::optional<std::uint64_t> userId;
    std::string relatedUsers;             // comma separated
    int score = 0;
    std::string details;
};

struct SurveillanceAlert {
    std::uint64_t alertId = 0;
    std::string type;
    std::string symbol;
    std::optional<std::uint64_t> userId;
    std::string username;
    std::string relatedUsers;
    int score = 0;
    std::string details;
    std::string status;                   // open, investigating, escalated, closed
    Timestamp createdAt{};
    Timestamp updatedAt{};
    std::optional<std::uint64_t> resolvedByUserId;
    std::string resolutionNote;
};

enum class SurveillanceUpdateResult {
    Done,
    NotFound,
    AlreadyClosed
};

struct TradingSuspension {
    std::uint64_t userId = 0;
    std::string username;
    std::string reason;
    Timestamp since{};
};

struct SurveillanceDashboard {
    std::size_t open = 0;
    std::size_t investigating = 0;
    std::size_t escalated = 0;
    std::size_t closed = 0;
    std::size_t last24Hours = 0;
    // Alerts not closed, by type.
    std::map<std::string, std::size_t> activeByType;
    std::size_t asmStocks = 0;
    std::size_t suspendedAccounts = 0;
};

struct PriceAlert {
    std::uint64_t alertId = 0;
    std::uint64_t userId = 0;
    std::string symbol;
    std::string direction;       // "above" / "below"
    Paise price = 0;
    std::string status;          // "active", "triggered", "cancelled"
    Timestamp createdAt{};
    std::optional<Timestamp> triggeredAt;
    std::optional<Paise> triggeredPrice;
};

struct ClosingPrice {
    std::string symbol;
    Paise close = 0;
    std::string referenceDate;   // the trading day this close is the reference for
};

// An exchange order as stored. side: "buy" / "sell"; orderType: "limit",
// "market", "stop_limit", "stop_market"; validity: "day" / "ioc";
// status: "trigger_pending", "open", "partially_filled", "filled",
// "cancelled", "rejected". userId is empty for the market maker.
struct ExchangeOrder {
    std::uint64_t orderId = 0;
    std::optional<std::uint64_t> userId;
    std::string clientOrderId;
    std::string symbol;
    std::string side;
    std::string orderType;
    std::string validity;
    std::int64_t quantity = 0;
    std::int64_t filledQuantity = 0;
    std::optional<Paise> limitPrice;
    std::optional<Paise> triggerPrice;
    std::string status;
    std::string statusReason;
    Paise blocked = 0;
    std::int64_t blockedQuantity = 0;
    Paise filledValue = 0;
    Timestamp createdAt{};
    Timestamp updatedAt{};
};

// New state of an existing order.
struct ExchangeOrderUpdate {
    std::uint64_t orderId = 0;
    // Quantity and prices can change when an order is modified.
    std::int64_t quantity = 0;
    std::optional<Paise> limitPrice;
    std::optional<Paise> triggerPrice;
    std::int64_t filledQuantity = 0;
    std::string status;
    std::string statusReason;
    Paise blocked = 0;
    std::int64_t blockedQuantity = 0;
    Paise filledValue = 0;
};

struct ExchangeTrade {
    std::uint64_t tradeId = 0;
    std::string symbol;
    Paise price = 0;
    std::int64_t quantity = 0;
    std::uint64_t buyOrderId = 0;
    std::uint64_t sellOrderId = 0;
    std::optional<std::uint64_t> buyerUserId;
    std::optional<std::uint64_t> sellerUserId;
    std::string aggressor;   // "buy" / "sell"
    Timestamp executedAt{};
    std::string settlementDate;  // YYYY-MM-DD
};

struct TradeChargeRecord {
    std::uint64_t tradeId = 0;
    std::uint64_t userId = 0;
    std::string side;
    Paise brokerage = 0;
    Paise stt = 0;
    Paise exchangeCharge = 0;
    Paise sebiFee = 0;
    Paise stampDuty = 0;
    Paise gst = 0;
    Paise total = 0;
};

// One movement of trading cash; posted to trading_ledger.
struct TradingCashMove {
    std::uint64_t userId = 0;
    std::string entryType;   // "buy", "sell", "charges"
    Paise amount = 0;        // positive
    bool credit = false;
    std::optional<std::uint64_t> tradeId;
};

// Changes to apply to a user's trading account and holdings.
struct TradingAccountDelta {
    std::uint64_t userId = 0;
    Paise blockedDelta = 0;
};

struct HoldingDelta {
    std::uint64_t userId = 0;
    std::string symbol;
    std::int64_t quantityDelta = 0;
    std::int64_t blockedDelta = 0;
    Paise costDelta = 0;
    Paise realizedDelta = 0;
};

// Everything one exchange step changes, saved in one database
// transaction: orders placed, orders updated, trades, charges, cash
// moves, blocked cash and holdings.
struct ExchangeBatch {
    std::vector<ExchangeOrder> newOrders;
    std::vector<ExchangeOrderUpdate> orderUpdates;
    std::vector<ExchangeTrade> trades;
    std::vector<TradeChargeRecord> charges;
    std::vector<TradingCashMove> cashMoves;
    std::vector<TradingAccountDelta> blockedChanges;
    std::vector<HoldingDelta> holdingChanges;
    // Instruments whose previous close changes (end of day).
    std::vector<ClosingPrice> closingPrices;

    bool empty() const {
        return newOrders.empty() && orderUpdates.empty() && trades.empty() &&
               charges.empty() && cashMoves.empty() && blockedChanges.empty() &&
               holdingChanges.empty() && closingPrices.empty();
    }
};

struct TradingAccount {
    std::uint64_t userId = 0;
    Paise cash = 0;
    Paise blocked = 0;
};

struct Holding {
    std::string symbol;
    std::int64_t quantity = 0;
    std::int64_t blockedQuantity = 0;
    Paise cost = 0;
    Paise realizedPnl = 0;
};

// A user's trade with its charges (one line of a contract note).
struct UserTrade {
    ExchangeTrade trade;
    std::string side;
    TradeChargeRecord charges;
};

enum class TradingTransferResult {
    Done,
    // Not enough available money in the source account.
    InsufficientFunds,
    // The UPI payment account is frozen (Milestone 33).
    AccountFrozen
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

    // ---------------- Fraud operations (Milestone 33) ----------------

    std::optional<Transaction> findTransactionById(TxnId transactionId) const;

    // Held payments, highest risk first, then oldest first.
    std::vector<HeldPayment> loadHeldPayments(std::size_t limit) const;

    // Decide a held payment. Approving moves the money and writes the
    // ledger; any other decision marks it failed. Everything, including
    // the audit entry, happens in one database transaction.
    // requiredSender: if set, the payment must have been sent by this
    // account (a customer cancelling their own payment).
    // decided: receives the transaction with its new status.
    ReviewResult decideHeldPayment(
        TxnId transactionId,
        ReviewDecision decision,
        std::optional<std::uint64_t> actorUserId,
        const std::string& note,
        std::optional<AccountId> requiredSender,
        Transaction& decided
    );

    // Expire payments held for longer than maxAgeHours. Returns them.
    std::vector<Transaction> expireHeldPayments(unsigned int maxAgeHours);

    AccountControls loadAccountControls(AccountId accountId) const;

    FreezeResult freezeAccount(
        AccountId accountId,
        const std::string& reason,
        std::optional<std::uint64_t> actorUserId
    );

    FreezeResult unfreezeAccount(
        AccountId accountId,
        const std::string& note,
        std::optional<std::uint64_t> actorUserId
    );

    // A sender reports a completed payment as fraud. A lien for up to the
    // payment amount is put on the receiver's available balance at once.
    ComplaintResult fileComplaint(
        TxnId transactionId,
        std::optional<std::uint64_t> reporterUserId,
        AccountId reporterAccountId,
        const std::string& description,
        unsigned int maxAgeDays,
        FraudComplaint& filed
    );

    // refund = true: move the lien back to the sender (ledger "refund"
    // entries). refund = false: release the lien.
    ComplaintDecisionResult resolveComplaint(
        std::uint64_t complaintId,
        bool refund,
        std::optional<std::uint64_t> actorUserId,
        const std::string& note,
        FraudComplaint& resolved
    );

    // onlyOpen: open complaints only. senderAccountId: one sender's only.
    std::vector<FraudComplaint> loadComplaints(
        bool onlyOpen,
        std::optional<AccountId> senderAccountId,
        std::size_t limit
    ) const;

    // Record an administrator action outside the operations above
    // (blacklist, verified merchant, account link).
    void recordAudit(
        std::optional<std::uint64_t> actorUserId,
        const std::string& action,
        const std::string& targetType,
        const std::string& targetId,
        const std::string& details
    );

    std::vector<AuditEntry> loadAuditLog(std::size_t limit) const;

    FraudDashboard loadFraudDashboard() const;

    // ---------------- Stock exchange (Milestone 34) ----------------

    std::vector<Instrument> loadInstruments() const;

    // Create the user's trading account if it does not exist.
    void ensureTradingAccount(std::uint64_t userId);

    std::optional<TradingAccount> loadTradingAccount(std::uint64_t userId) const;

    // Move money between the user's UPI payment account and trading
    // account (toTrading = true adds funds). Writes both ledgers.
    TradingTransferResult transferTradingFunds(
        std::uint64_t userId,
        AccountId paymentAccountId,
        Paise amount,
        bool toTrading
    );

    std::vector<Holding> loadHoldings(std::uint64_t userId) const;
    std::optional<Holding> loadHolding(std::uint64_t userId, const std::string& symbol) const;

    // Save an exchange step atomically. Throws (and saves nothing) if any
    // check fails, e.g. blocked cash would exceed cash.
    void applyExchangeBatch(const ExchangeBatch& batch);

    // Orders still working: trigger_pending, open, partially_filled.
    std::vector<ExchangeOrder> loadWorkingOrders() const;

    std::optional<ExchangeOrder> findExchangeOrder(std::uint64_t orderId) const;
    std::optional<ExchangeOrder> findOrderByClientId(
        std::uint64_t userId, const std::string& clientOrderId) const;

    std::vector<ExchangeOrder> loadUserOrders(
        std::uint64_t userId, bool onlyWorking, std::size_t limit) const;

    // Trades executed at or after `since`, oldest first.
    std::vector<ExchangeTrade> loadTradesSince(Timestamp since) const;

    std::vector<ExchangeTrade> loadRecentTrades(
        const std::string& symbol, std::size_t limit) const;

    std::vector<UserTrade> loadUserTrades(std::uint64_t userId, std::size_t limit) const;

    // Personal watchlist.
    std::vector<std::string> loadWatchlist(std::uint64_t userId) const;
    // Returns false if the symbol was already on the list.
    bool addToWatchlist(std::uint64_t userId, const std::string& symbol);
    // Returns false if the symbol was not on the list.
    bool removeFromWatchlist(std::uint64_t userId, const std::string& symbol);

    // Price alerts.
    std::uint64_t createPriceAlert(std::uint64_t userId, const std::string& symbol,
                                   const std::string& direction, Paise price);
    std::size_t countActiveAlerts(std::uint64_t userId) const;
    std::vector<PriceAlert> loadActiveAlerts() const;
    std::vector<PriceAlert> loadUserAlerts(std::uint64_t userId, std::size_t limit) const;
    // Returns false if no active alert with that ID belongs to the user.
    bool cancelPriceAlert(std::uint64_t userId, std::uint64_t alertId);
    void markAlertsTriggered(const std::vector<std::uint64_t>& alertIds, Paise price);

    // ---------------- Market surveillance (Milestone 35) ----------------

    // Customer orders (not the market maker's) created at or after `since`.
    std::vector<ExchangeOrder> loadUserOrdersSince(Timestamp since) const;

    // Stores the alert unless one with the same dedupe key exists.
    // Returns the new alert's ID, or nothing if it was a duplicate.
    std::optional<std::uint64_t> insertSurveillanceAlert(const NewSurveillanceAlert& alert);

    // status: "" = all, "active" = not closed, or one status.
    std::vector<SurveillanceAlert> loadSurveillanceAlerts(
        const std::string& status, std::optional<std::uint64_t> userId, std::size_t limit) const;

    std::optional<SurveillanceAlert> findSurveillanceAlert(std::uint64_t alertId) const;

    // Move an alert to investigating, escalated or closed (with a note).
    SurveillanceUpdateResult updateSurveillanceAlert(
        std::uint64_t alertId,
        const std::string& status,
        std::optional<std::uint64_t> actorUserId,
        const std::string& note,
        SurveillanceAlert& updated
    );

    // Alerts that are not closed, per symbol, created at or after `since`.
    std::map<std::string, std::size_t> countActiveSurveillanceAlertsBySymbol(Timestamp since) const;

    // Set a stock's ASM stage ("none", "asm1", "asm2"). Returns false if
    // the symbol is unknown. actorUserId is empty for automatic changes.
    bool setSurveillanceStage(
        const std::string& symbol,
        const std::string& stage,
        const std::string& reason,
        std::optional<std::uint64_t> actorUserId
    );

    // Suspend (or lift the suspension of) a user's trading. Returns false
    // if nothing changed. Throws std::out_of_range for an unknown user.
    bool setTradingSuspension(
        std::uint64_t userId,
        bool suspended,
        const std::string& reason,
        std::optional<std::uint64_t> actorUserId
    );

    std::vector<TradingSuspension> loadTradingSuspensions() const;

    // user ID -> linked UPI payment account, for every user that has one.
    std::map<std::uint64_t, AccountId> loadUserPaymentAccounts() const;

    SurveillanceDashboard loadSurveillanceDashboard() const;

    // ---------------- Market integrity (Milestone 35) ----------------

    // Halt or resume one stock. Returns false for an unknown symbol.
    bool setInstrumentHalt(const std::string& symbol, bool halted, const std::string& reason,
                           std::optional<std::uint64_t> actorUserId);

    // Close or open a stock's trading window for its designated persons.
    bool setTradingWindow(const std::string& symbol, bool closed, const std::string& reason,
                          std::optional<std::uint64_t> actorUserId);

    DesignatedPersonResult addDesignatedPerson(std::uint64_t userId, const std::string& symbol,
                                               const std::string& relation,
                                               std::optional<std::uint64_t> actorUserId);
    bool removeDesignatedPerson(std::uint64_t userId, const std::string& symbol,
                                std::optional<std::uint64_t> actorUserId);
    std::vector<DesignatedPerson> loadDesignatedPersons() const;

    // Market-wide halts.
    std::uint64_t insertMarketHalt(Timestamp endsAt, const std::string& reason, int circuitLevel,
                                   std::optional<std::uint64_t> actorUserId);
    // End the running halt now. Returns false if none is running.
    bool endMarketHalt(std::optional<std::uint64_t> actorUserId, const std::string& reason);
    std::optional<MarketHalt> loadActiveMarketHalt() const;
    // Highest circuit-breaker level triggered at or after `since` (0 if none).
    int highestCircuitLevelSince(Timestamp since) const;

    // Kill switch: block the user's trading until `until`.
    void setKillSwitch(std::uint64_t userId, Timestamp until);
    // Users whose kill switch is still on: user ID -> until.
    std::map<std::uint64_t, Timestamp> loadActiveKillSwitches() const;

    // Traded quantity per stock per IST day, for trades at or after `since`.
    std::vector<DailyVolume> loadDailyVolumes(Timestamp since) const;

    // ---------------- Investor features (Milestone 36) ----------------

    // A user's trades with charges, oldest first, executed in [from, to).
    std::vector<UserTrade> loadUserTradesBetween(std::uint64_t userId, Timestamp from, Timestamp to) const;

    // GTT orders.
    std::uint64_t insertGtt(const GttOrder& gtt);
    std::vector<GttOrder> loadActiveGtts() const;
    std::vector<GttOrder> loadUserGtts(std::uint64_t userId, std::size_t limit) const;
    std::optional<GttOrder> findGtt(std::uint64_t gttId) const;
    // Moves an active GTT to `status`. Returns false if it was not active.
    bool closeGtt(std::uint64_t gttId, const std::string& status, const std::string& reason,
                  std::optional<std::uint64_t> orderId, const std::string& leg);
    // Active GTTs past their expiry become "expired"; returns their IDs.
    std::vector<std::uint64_t> expireGtts(Timestamp now);

    // SIPs.
    std::uint64_t insertSip(std::uint64_t userId, const std::string& symbol, Paise amount,
                            const std::string& frequency, Timestamp firstRun);
    std::vector<SipPlan> loadUserSips(std::uint64_t userId) const;
    std::optional<SipPlan> findSip(std::uint64_t sipId) const;
    // Pause, resume or cancel a SIP. Returns false if it was cancelled
    // already or not found. nextRunAt is set when resuming.
    bool setSipStatus(std::uint64_t sipId, const std::string& status, std::optional<Timestamp> nextRunAt);
    std::vector<SipPlan> loadDueSips(Timestamp now) const;
    void recordSipRun(std::uint64_t sipId, const std::string& status, std::optional<std::uint64_t> orderId,
                      std::int64_t quantity, const std::string& message, Timestamp nextRunAt);
    std::vector<SipRun> loadSipRuns(std::uint64_t sipId, std::size_t limit) const;

    // Corporate actions.
    std::uint64_t insertCorporateAction(const CorporateAction& action, std::optional<std::uint64_t> actorUserId);
    std::vector<CorporateAction> loadCorporateActions(const std::string& symbol, const std::string& status) const;
    std::optional<CorporateAction> findCorporateAction(std::uint64_t actionId) const;
    CorporateActionResult cancelCorporateAction(std::uint64_t actionId, std::optional<std::uint64_t> actorUserId);
    // Pays a dividend or adjusts holdings for a split or bonus, in one
    // transaction. For a split or bonus, open orders in the stock must be
    // cancelled first (no shares may be blocked).
    CorporateActionResult executeCorporateAction(std::uint64_t actionId, std::optional<std::uint64_t> actorUserId,
                                                 CorporateActionOutcome& outcome);
    std::vector<Entitlement> loadUserEntitlements(std::uint64_t userId) const;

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
