"use strict";

// =============================================
// Configuration
// =============================================

const API_BASE = "http://127.0.0.1:8080";
const AUTH_TOKEN_KEY = "finshield.sessionToken";
const DEVICE_ID_KEY = "finshield.deviceId";

let currentUser = null;
let dashboardPollingId = null;

const MAX_UINT64 = 18446744073709551615n;
const MAX_SIGNED_INT64 = 9223372036854775807n;

const sessionTransactions = [];

let dashboardRefreshInProgress = false;

// =============================================
// DOM Helpers
// =============================================

function element(id) {
    return document.getElementById(id);
}

function setText(id, value) {
    element(id).textContent = value;
}

// =============================================
// API Client
// =============================================

// A random ID for this browser, sent as X-Device-Id so the fraud engine
// can spot many accounts run from one device. It identifies nothing else.
function deviceId() {
    let id = null;
    try {
        id = localStorage.getItem(DEVICE_ID_KEY);
    }
    catch {
        // Storage can be blocked; a per-page ID still works.
    }

    if (!id || !/^[A-Za-z0-9_-]{8,64}$/.test(id)) {
        id = crypto.randomUUID ? crypto.randomUUID()
            : Array.from(crypto.getRandomValues(new Uint8Array(16)),
                (b) => b.toString(16).padStart(2, "0")).join("");
        try {
            localStorage.setItem(DEVICE_ID_KEY, id);
        }
        catch {
            // ignore
        }
    }
    return id;
}

async function apiRequest(path, options = {}) {
    const headers = {
        ...(options.body ? {
            "Content-Type": "application/json"
        } : {}),
        ...options.headers
    };

    headers["X-Device-Id"] = deviceId();

    const token = sessionStorage.getItem(AUTH_TOKEN_KEY);
    if (token && !headers.Authorization) {
        headers.Authorization = `Bearer ${token}`;
    }

    const response = await fetch(`${API_BASE}${path}`, {
        ...options,
        headers
    });

    const responseText = await response.text();

    let data = {};

    if (responseText) {
        try {
            data = JSON.parse(responseText);
        }
        catch {
            throw new Error("The API returned an invalid JSON response.");
        }
    }

    if (!response.ok) {
        const error = new Error(
            data.error || `API request failed: HTTP ${response.status}`
        );
        // Callers can tell an HTTP error (has a status) from a network failure.
        error.status = response.status;
        error.data = data;
        throw error;
    }

    return {
        status: response.status,
        data
    };
}


// =============================================
// Authentication UI and API
// =============================================

function authFeedback(message = "", type = "") {
    const feedback = element("authFeedback");
    feedback.textContent = message;
    feedback.className = type ? `auth-feedback ${type}` : "auth-feedback";
}

function setAuthView(view) {
    const isLogin = view === "login";

    element("loginForm").classList.toggle("is-hidden", !isLogin);
    element("registerForm").classList.toggle("is-hidden", isLogin);

    element("loginTab").classList.toggle("active", isLogin);
    element("registerTab").classList.toggle("active", !isLogin);

    element("loginTab").setAttribute("aria-selected", String(isLogin));
    element("registerTab").setAttribute("aria-selected", String(!isLogin));

    setText(
        "authFormTitle",
        isLogin ? "Sign in to your workspace" : "Create your FinShield account"
    );

    setText(
        "authFormSubtitle",
        isLogin
            ? "Use your registered email and password to continue."
            : "Create a customer account to access the analytics workspace."
    );

    authFeedback("");
}

function showAuthScreen(message = "", type = "info") {
    currentUser = null;
    resetPaymentsUi();

    if (dashboardPollingId !== null) {
        clearInterval(dashboardPollingId);
        dashboardPollingId = null;
    }

    element("appShell").classList.add("is-hidden");
    element("authScreen").classList.remove("is-hidden");

    if (message) {
        authFeedback(message, type);
    }
}

function showDashboard(user) {
    if (!user || !user.userId || !user.role) {
        throw new Error("The API returned an incomplete user identity.");
    }

    currentUser = user;

    const username = user.username || "FinShield user";
    const role = String(user.role).toLowerCase();

    setText("userDisplayName", username);
    setText("userRoleBadge", role.toUpperCase());
    setText("userAvatar", username.trim().charAt(0).toUpperCase() || "U");

    element("userRoleBadge").classList.toggle("admin", role === "admin");

    // Customer requests are bound to the account linked by an administrator.
    // The backend still enforces ownership; readonly fields are only a UX aid.
    const senderInput = element("senderId");
    const recipientInput = element("lookupRecipientId");
    const submitButton = element("submitTransaction");

    if (role === "customer") {
        senderInput.readOnly = true;
        recipientInput.readOnly = true;

        if (user.accountId) {
            senderInput.value = String(user.accountId);
            recipientInput.value = String(user.accountId);
            submitButton.disabled = false;
            showFeedback(
                "Transactions will be submitted from your linked payment account.",
                "info"
            );
        }
        else {
            senderInput.value = "";
            recipientInput.value = "";
            submitButton.disabled = true;
            showFeedback(
                "Your customer profile is not linked to a payment account. Contact an administrator before submitting transactions.",
                "info"
            );
        }
    }
    else {
        senderInput.readOnly = false;
        recipientInput.readOnly = false;
        submitButton.disabled = false;
        element("transactionFeedback").textContent = "";
        element("transactionFeedback").className = "form-feedback";
    }

    element("authScreen").classList.add("is-hidden");
    element("appShell").classList.remove("is-hidden");

    refreshDashboard();
    loadMyAccount();

    if (dashboardPollingId === null) {
        dashboardPollingId = setInterval(refreshDashboard, 5000);
    }
}

async function handleLogin(event) {
    event.preventDefault();

    const button = element("loginSubmit");
    const email = element("loginEmail").value.trim();
    const password = element("loginPassword").value;

    button.disabled = true;
    authFeedback("Authenticating with FinShield...", "info");

    try {
        const result = await apiRequest("/api/auth/login", {
            method: "POST",
            body: JSON.stringify({ email, password })
        });

        const token = result.data.sessionToken;
        if (typeof token !== "string" || token.length !== 64) {
            throw new Error("The API did not return a valid session token.");
        }

        // Keep the short-lived demo session in sessionStorage, not localStorage.
        sessionStorage.setItem(AUTH_TOKEN_KEY, token);

        // Confirm the token with the server before opening the dashboard.
        const identity = await apiRequest("/api/auth/me");
        showDashboard(identity.data.user);

        element("loginForm").reset();
    }
    catch (error) {
        sessionStorage.removeItem(AUTH_TOKEN_KEY);
        authFeedback(error.message || "Sign in failed. Please try again.", "error");
    }
    finally {
        button.disabled = false;
    }
}

async function handleRegistration(event) {
    event.preventDefault();

    const button = element("registerSubmit");
    const username = element("registerUsername").value.trim();
    const email = element("registerEmail").value.trim();
    const password = element("registerPassword").value;
    const passwordConfirm = element("registerPasswordConfirm").value;

    if (password !== passwordConfirm) {
        authFeedback("The passwords do not match.", "error");
        return;
    }

    if (password.length < 12) {
        authFeedback("Use a password containing at least 12 characters.", "error");
        return;
    }

    button.disabled = true;
    authFeedback("Creating your customer account...", "info");

    try {
        const result = await apiRequest("/api/auth/register", {
            method: "POST",
            body: JSON.stringify({ username, email, password })
        });

        element("loginEmail").value = email;
        element("registerForm").reset();
        setAuthView("login");
        authFeedback(
            result.data.message || "Account created. Sign in to continue.",
            "success"
        );
    }
    catch (error) {
        authFeedback(error.message || "Registration failed. Please try again.", "error");
    }
    finally {
        button.disabled = false;
    }
}

async function handleLogout() {
    const button = element("logoutButton");
    button.disabled = true;

    let message = "You have signed out.";
    let type = "success";

    try {
        await apiRequest("/api/auth/logout", { method: "POST" });
    }
    catch (error) {
        // Always clear the browser copy. The server may still have an active
        // token if it was unreachable, so report that revocation was unconfirmed.
        message = `Signed out locally. Server logout could not be confirmed: ${error.message}`;
        type = "info";
    }
    finally {
        sessionStorage.removeItem(AUTH_TOKEN_KEY);
        showAuthScreen(message, type);
        element("loginForm").reset();
        button.disabled = false;
        setAuthView("login");
    }
}

async function restoreSession() {
    const token = sessionStorage.getItem(AUTH_TOKEN_KEY);

    if (!token) {
        showAuthScreen();
        return;
    }

    try {
        const result = await apiRequest("/api/auth/me");
        showDashboard(result.data.user);
    }
    catch (error) {
        sessionStorage.removeItem(AUTH_TOKEN_KEY);
        showAuthScreen(
            "Your session has expired or is no longer valid. Please sign in again.",
            "info"
        );
    }
}

// =============================================
// Input Validation
// =============================================

function parseAccountId(value) {
    const text = String(value).trim();

    if (!/^\d+$/.test(text)) {
        throw new Error("Account and transaction IDs must be integers.");
    }

    const id = BigInt(text);

    if (id <= 0n || id > MAX_UINT64) {
        throw new Error("ID is outside the supported range.");
    }

    return id.toString();
}

// Convert an INR input string into exact integer paise.
function parseRupeesToPaise(value) {
    const text = String(value).trim();

    const match = text.match(/^(\d+)(?:\.(\d{1,2}))?$/);

    if (!match) {
        throw new Error(
            "Enter a valid amount with at most two decimal places."
        );
    }

    const wholeRupees = BigInt(match[1]);

    const fractionalPaise = BigInt(
        (match[2] || "").padEnd(2, "0")
    );

    const paise =
        wholeRupees * 100n + fractionalPaise;

    if (paise <= 0n || paise > MAX_SIGNED_INT64) {
        throw new Error("Transaction amount is outside the valid range.");
    }

    return paise.toString();
}

// =============================================
// Currency Formatting
// =============================================

// The API sends money in paise.
// This formatter keeps the conversion exact using BigInt.
function formatPaise(value) {
    if (value === null || value === undefined || value === "") {
        return "—";
    }

    const text = String(value);

    if (!/^\d+(?:\.\d+)?$/.test(text)) {
        return "—";
    }

    const parts = text.split(".");

    let paise = BigInt(parts[0]);

    // Round any fractional paisa to the nearest paisa.
    if (parts[1] && Number(parts[1][0]) >= 5) {
        paise += 1n;
    }

    const rupees = paise / 100n;
    const cents = String(paise % 100n).padStart(2, "0");

    return `₹${rupees.toLocaleString("en-IN")}.${cents}`;
}

function formatNumber(value) {
    const number = Number(value);

    if (!Number.isFinite(number)) {
        return "—";
    }

    return new Intl.NumberFormat("en-IN", {
        maximumFractionDigits: 0
    }).format(number);
}

function formatEstimate(value) {
    const number = Number(value);

    if (!Number.isFinite(number)) {
        return "—";
    }

    return `≈ ${number.toLocaleString("en-IN", {
        maximumFractionDigits: 1
    })}`;
}

// =============================================
// API Connection Status
// =============================================

function updateApiStatus(online, message = "") {
    const status = element("apiStatus");
    const sidebarStatus = element("sidebarApiStatus");

    status.className = online
        ? "api-status connected"
        : "api-status offline";

    status.innerHTML = `
        <span class="status-dot"></span>
        ${online ? "API Connected" : "API Offline"}
    `;

    sidebarStatus.textContent = online
        ? "Connected successfully"
        : (message || "Connection unavailable");
}

// =============================================
// Dashboard Summary
// =============================================

async function refreshDashboard() {
    if (!currentUser || dashboardRefreshInProgress) {
        return;
    }

    dashboardRefreshInProgress = true;

    const refreshButton = element("refreshButton");

    refreshButton.disabled = true;

    try {
        const [healthResult, summaryResult] = await Promise.all([
            apiRequest("/api/health"),
            apiRequest("/api/analytics/summary")
        ]);

        const health = healthResult.data;
        const summary = summaryResult.data;

        updateApiStatus(
            health.status === "ok",
            health.service
        );

        setText(
            "totalTransactions",
            formatNumber(summary.totalSuccessfulTransactions)
        );

        setText(
            "recentTransactions",
            formatNumber(summary.recentTransactionCount)
        );

        setText(
            "recentVolume",
            formatPaise(summary.recentAmountSumPaise)
        );

        setText(
            "lifetimeMedian",
            formatPaise(summary.lifetimeMedianAmountPaise)
        );

        setText(
            "uniqueRecipients",
            formatEstimate(summary.estimatedUniqueRecipients)
        );

        renderActivityChart();

        // Show the most recent API metrics.
        const average = formatPaise(
            summary.recentAverageAmountPaise
        );

        element("sessionTransactionCount").textContent =
            `${sessionTransactions.length} submissions`;
        setText("recentAverageLine", `Recent average: ${average}`);

        const fp = Number(
            summary.estimatedBloomFalsePositiveProbability
        );

        // Keep the current snapshot available for the page.
        document.documentElement.dataset.recentAverage = average;

        if (Number.isFinite(fp)) {
            document.documentElement.dataset.bloomFp =
                fp.toExponential(2);
        }

    }
    catch (error) {
        updateApiStatus(false, "Could not connect to API");

        console.error("Dashboard refresh failed:", error);
    }
    finally {
        dashboardRefreshInProgress = false;
        refreshButton.disabled = false;
    }
}

// =============================================
// Feedback
// =============================================

function showFeedback(message, type) {
    const feedback = element("transactionFeedback");

    feedback.textContent = message;
    feedback.className = `form-feedback ${type}`;
}

// =============================================
// Transaction Session Table
// =============================================

function addSessionTransaction(transaction) {
    sessionTransactions.unshift(transaction);

    if (sessionTransactions.length > 12) {
        sessionTransactions.pop();
    }

    renderTransactionTable();
    renderActivityChart();

    setText(
        "sessionTransactionCount",
        `${sessionTransactions.length} submissions`
    );
}

function renderTransactionTable() {
    const tbody = element("transactionRows");

    tbody.replaceChildren();

    if (sessionTransactions.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 4;
        cell.className = "empty-table";
        cell.textContent = "No submissions yet.";

        row.appendChild(cell);
        tbody.appendChild(row);

        return;
    }

    for (const transaction of sessionTransactions) {
        const row = document.createElement("tr");

        const fields = [
            transaction.transactionId,
            transaction.receiverId,
            formatPaise(transaction.amountPaise)
        ];

        for (const value of fields) {
            const cell = document.createElement("td");
            cell.textContent = value;
            row.appendChild(cell);
        }

        const resultCell = document.createElement("td");

        const badge = document.createElement("span");

        badge.className =
            `status-pill status-${transaction.result}`;

        badge.textContent = transaction.result;

        resultCell.appendChild(badge);
        row.appendChild(resultCell);

        tbody.appendChild(row);
    }
}

// =============================================
// Session Activity Chart
// =============================================

function renderActivityChart() {
    const chart = element("activityChart");

    chart.replaceChildren();

    const acceptedTransactions = sessionTransactions
        .filter(transaction => transaction.result === "recorded")
        .slice(0, 8)
        .reverse();

    if (acceptedTransactions.length === 0) {
        const empty = document.createElement("div");

        empty.className = "empty-chart";
        empty.textContent =
            "Submit a successful transaction to see activity.";

        chart.appendChild(empty);

        return;
    }

    const amounts = acceptedTransactions.map(
        transaction => Number(transaction.amountPaise)
    );

    const maximum = Math.max(...amounts, 1);

    acceptedTransactions.forEach((transaction, index) => {
        const container = document.createElement("div");
        container.className = "bar-item";

        const bar = document.createElement("div");
        bar.className = "bar";

        const height = Math.max(
            8,
            (amounts[index] / maximum) * 100
        );

        bar.style.height = `${height}%`;

        bar.title = formatPaise(transaction.amountPaise);

        const label = document.createElement("span");
        label.className = "bar-label";

        label.textContent =
            transaction.transactionId.slice(-5);

        container.appendChild(bar);
        container.appendChild(label);

        chart.appendChild(container);
    });
}

// =============================================
// Transaction Submission
// =============================================

async function submitTransaction(event) {
    event.preventDefault();

    if (currentUser?.role === "customer" && !currentUser.accountId) {
        showFeedback(
            "Your customer profile is not linked to a payment account. Contact an administrator.",
            "info"
        );
        return;
    }

    const submitButton = element("submitTransaction");

    submitButton.disabled = true;

    try {
        const transactionId = parseAccountId(
            element("transactionId").value
        );

        const senderId = parseAccountId(
            element("senderId").value
        );

        const receiverId = parseAccountId(
            element("receiverId").value
        );

        const amountPaise = parseRupeesToPaise(
            element("amount").value
        );

        // The server owns the transaction status. The client submits only
        // transaction details and never claims that a payment succeeded.
        const transaction = {
            transactionId,
            senderId,
            receiverId,
            amountPaise
        };

        const response = await apiRequest(
            "/api/analytics/transactions",
            {
                method: "POST",
                body: JSON.stringify(transaction)
            }
        );

        const result = response.data.result;

        addSessionTransaction({
            transactionId,
            receiverId,
            amountPaise,
            result,
            transactionStatus: response.data.transactionStatus || "duplicate"
        });

        if (result === "recorded") {
            const riskMessage =
                `Risk: ${response.data.riskLevel} (${response.data.riskScore}/100). ` +
                `Action: ${response.data.recommendedAction}.`;
            const ruleMessage = response.data.triggeredRules?.length
                ? ` Triggered: ${response.data.triggeredRules.map(rule =>
                    `${rule.rule} (+${rule.riskPoints})`
                ).join(", ")}.`
                : " No fraud rules were triggered.";

            showFeedback(
                `${response.data.message} ${riskMessage}${ruleMessage}`,
                response.data.riskLevel === "Low" ? "success" : "info"
            );
        }
        else if (result === "review") {
            const triggered = response.data.triggeredRules?.length
                ? response.data.triggeredRules.map(rule =>
                    `${rule.rule} (+${rule.riskPoints})`
                ).join(", ")
                : "No individual rules reported.";

            showFeedback(
                `${response.data.message} Risk: ${response.data.riskLevel} ` +
                `(${response.data.riskScore}/100). Action: ` +
                `${response.data.recommendedAction}. Triggered: ${triggered}.`,
                "warning"
            );
        }
        else if (result === "duplicate") {
            showFeedback(
                "Duplicate transaction detected. No new transaction or analytics were added.",
                "info"
            );
        }

        // Load fresh server-side metrics.
        await refreshDashboard();

        // Prepare a new transaction ID for the next submission.
        if (result !== "duplicate") {
            element("transactionId").value =
                generateTransactionId();
        }

    }
    catch (error) {
        showFeedback(error.message, "error");
        console.error("Transaction submission failed:", error);
    }
    finally {
        submitButton.disabled = false;
    }
}

// =============================================
// Transaction ID Generator
// =============================================

function generateTransactionId() {
    const timestamp = Date.now().toString();

    const suffix = Math.floor(
        Math.random() * 1000
    ).toString().padStart(3, "0");

    return timestamp + suffix;
}

// =============================================
// Recipient Lookup
// =============================================

async function lookupRecipient(event) {
    event.preventDefault();

    if (currentUser?.role === "customer" && !currentUser.accountId) {
        element("recipientResult").textContent =
            "Your customer profile is not linked to a payment account. Contact an administrator.";
        return;
    }

    const button = element("recipientForm")
        .querySelector("button[type='submit']");

    const resultBox = element("recipientResult");

    button.disabled = true;

    resultBox.textContent = "Analysing recipient...";

    try {
        const recipientId = parseAccountId(
            element("lookupRecipientId").value
        );

        const response = await apiRequest(
            `/api/analytics/recipients/${encodeURIComponent(recipientId)}`
        );

        const data = response.data;

        const card = document.createElement("div");
        card.className = "recipient-data";

        const heading = document.createElement("h4");

        heading.textContent = `Recipient #${data.recipientId}`;

        card.appendChild(heading);

        const frequencyRow = document.createElement("div");
        frequencyRow.className = "recipient-stat";

        const frequencyLabel = document.createElement("span");
        frequencyLabel.textContent = "Estimated transactions";

        const frequencyValue = document.createElement("strong");
        frequencyValue.textContent = formatNumber(
            data.estimatedTransactionCount
        );

        frequencyRow.append(
            frequencyLabel,
            frequencyValue
        );

        card.appendChild(frequencyRow);

        const membershipRow = document.createElement("div");
        membershipRow.className = "recipient-stat";

        const membershipLabel = document.createElement("span");
        membershipLabel.textContent = "Previously seen";

        const membershipValue = document.createElement("strong");
        membershipValue.textContent = data.possiblySeen
            ? "Possibly yes"
            : "Probably no";

        membershipValue.style.color = data.possiblySeen
            ? "var(--green)"
            : "var(--muted)";

        membershipRow.append(
            membershipLabel,
            membershipValue
        );

        card.appendChild(membershipRow);

        const note = document.createElement("p");
        note.className = "recipient-note";

        note.textContent =
            "These are probabilistic estimates. Count-Min Sketch may overestimate frequency and Bloom Filter may return false positives. Neither result proves fraud.";

        card.appendChild(note);

        resultBox.replaceChildren(card);

    }
    catch (error) {
        resultBox.textContent = error.message;
        console.error("Recipient lookup failed:", error);
    }
    finally {
        button.disabled = false;
    }
}

// =============================================
// UPI Payments (Milestone 31)
// =============================================

const UPI_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{2,49}@[a-z]{2,30}$/;
const UPI_LIMIT_PAISE = 10000000n; // ₹1,00,000 per payment

let myAccount = null;
let verifiedPayee = null;

// PIN state and sending limits from GET /api/accounts/me.
let accountSecurity = null;

// Name and amount from a scanned or pasted upi://pay link.
let paymentLink = null;

// The idempotency key of a payment that has not had a definite answer yet.
// Pressing Pay again after a network error reuses it, so the server can
// recognise the retry and never charge twice.
let pendingPayment = null;

function setFeedback(id, message = "", type = "") {
    const feedback = element(id);
    feedback.textContent = message;
    feedback.className = message ? `form-feedback ${type}` : "form-feedback";
}

function normalizeUpiInput(value) {
    return String(value).trim().toLowerCase();
}

function newIdempotencyKey() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
        return window.crypto.randomUUID();
    }

    const bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

function resetPaymentsUi() {
    myAccount = null;
    verifiedPayee = null;
    pendingPayment = null;
    accountSecurity = null;
    paymentLink = null;

    element("pinForm").reset();
    element("pinForm").classList.add("is-hidden");

    element("createAccountForm").reset();
    element("paymentForm").reset();
    element("payeeName").classList.add("is-hidden");
    setFeedback("accountFeedback");
    setFeedback("paymentFeedback");
    renderAccount();
    renderPaymentHistory([]);
}

function renderAccount() {
    const details = element("accountDetails");
    const form = element("createAccountForm");

    if (myAccount) {
        details.classList.remove("is-hidden");
        form.classList.add("is-hidden");

        setText("accountBalance", formatPaise(myAccount.balancePaise));
        setText("accountUpiId", myAccount.upiId || "—");
        setText("accountHolder", myAccount.fullName || "—");
        setText("accountNumber", myAccount.accountId);
        renderSecurity();
        element("receiveLink").textContent = paymentLinkFor(myAccount);
    }
    else {
        details.classList.add("is-hidden");
        form.classList.remove("is-hidden");
    }

    element("payButton").disabled =
        !myAccount || !verifiedPayee || Boolean(accountSecurity && accountSecurity.pinLocked);
}

function formatTime(epochMs) {
    return new Date(Number(epochMs)).toLocaleString("en-IN", {
        dateStyle: "medium",
        timeStyle: "short"
    });
}

// The standard UPI deep link that payment QR codes contain.
function paymentLinkFor(account) {
    const params = new URLSearchParams({
        pa: account.upiId,
        pn: account.fullName,
        cu: "INR"
    });
    // UPI links conventionally keep the @ readable.
    return `upi://pay?${params.toString().replace(/%40/g, "@")}`;
}

function renderSecurity() {
    const status = element("pinStatus");
    const toggle = element("pinToggleButton");

    if (!accountSecurity) {
        status.textContent = "—";
        return;
    }

    if (accountSecurity.pinLocked) {
        status.textContent = `Locked until ${formatTime(accountSecurity.pinLockedUntilEpochMs)}`;
        status.className = "locked";
        toggle.classList.add("is-hidden");
    }
    else if (accountSecurity.pinSet) {
        status.textContent = "Set";
        status.className = "";
        toggle.textContent = "Change PIN";
        toggle.classList.remove("is-hidden");
    }
    else {
        status.textContent = "Not set: needed to send money";
        status.className = "missing";
        toggle.textContent = "Set PIN";
        toggle.classList.remove("is-hidden");
    }

    element("currentPinGroup").classList.toggle("is-hidden", !accountSecurity.pinSet);

    const limits = accountSecurity.limits;
    if (limits) {
        const used = BigInt(limits.usedLast24HoursPaise);
        const cap = BigInt(limits.dailyAmountLimitPaise);
        const percent = cap > 0n ? Number((used * 100n) / cap) : 0;

        setText(
            "limitUsage",
            `${formatPaise(limits.usedLast24HoursPaise)} of ${formatPaise(limits.dailyAmountLimitPaise)}`
        );

        const bar = element("limitBar");
        bar.style.width = `${Math.min(percent, 100)}%`;
        bar.classList.toggle("high", percent >= 80);

        setText(
            "limitNote",
            `${limits.countLast24Hours} of ${limits.dailyCountLimit} payments used.` +
            (limits.newAccount
                ? " New accounts can send up to ₹5,000 in their first 24 hours."
                : "")
        );
    }
}

function togglePinForm() {
    const form = element("pinForm");
    form.classList.toggle("is-hidden");
    if (!form.classList.contains("is-hidden")) {
        element(accountSecurity && accountSecurity.pinSet ? "currentPin" : "newPin").focus();
    }
}

async function savePin(event) {
    event.preventDefault();

    const newPin = element("newPin").value.trim();
    const confirmPin = element("confirmPin").value.trim();
    const currentPin = element("currentPin").value.trim();

    if (!/^(\d{4}|\d{6})$/.test(newPin)) {
        setFeedback("accountFeedback", "UPI PIN must be 4 or 6 digits.", "error");
        return;
    }

    if (newPin !== confirmPin) {
        setFeedback("accountFeedback", "The two PINs do not match.", "error");
        return;
    }

    const body = { newPin };
    if (accountSecurity && accountSecurity.pinSet) {
        body.currentPin = currentPin;
    }

    const button = element("savePinButton");
    button.disabled = true;

    try {
        const result = await apiRequest("/api/accounts/me/pin", {
            method: "POST",
            body: JSON.stringify(body)
        });

        element("pinForm").reset();
        element("pinForm").classList.add("is-hidden");
        setFeedback("accountFeedback", result.data.message, "success");
        await loadMyAccount();
    }
    catch (error) {
        setFeedback("accountFeedback", error.message, "error");
        if (error.data && error.data.code === "PIN_LOCKED") {
            await loadMyAccount();
        }
    }
    finally {
        button.disabled = false;
        element("currentPin").value = "";
    }
}

async function copyPaymentLink() {
    const link = element("receiveLink").textContent;

    try {
        await navigator.clipboard.writeText(link);
        setFeedback("accountFeedback", "Payment link copied.", "success");
    }
    catch {
        setFeedback("accountFeedback", "Copy failed. Select the link and copy it manually.", "error");
    }
}

// Read pa (UPI ID), pn (payee name) and am (amount in rupees) from a
// upi://pay link. Returns null if the text is not such a link.
function parseUpiLink(text) {
    const trimmed = String(text).trim();
    if (!/^upi:\/\/pay\?/i.test(trimmed)) {
        return null;
    }

    const params = new URLSearchParams(trimmed.slice(trimmed.indexOf("?") + 1));
    const upiId = normalizeUpiInput(params.get("pa") || "");

    if (!upiId) {
        return null;
    }

    return {
        upiId,
        name: (params.get("pn") || "").trim(),
        amount: (params.get("am") || "").trim()
    };
}

function sameName(first, second) {
    const clean = value => value.toLowerCase().replace(/\s+/g, " ").trim();
    return clean(first) === clean(second);
}

// Keep the older analytics simulator in step with a newly created account.
function applyLinkedAccount(accountId) {
    if (!currentUser) {
        return;
    }

    currentUser.accountId = String(accountId);

    if (String(currentUser.role).toLowerCase() === "customer") {
        element("senderId").value = String(accountId);
        element("lookupRecipientId").value = String(accountId);
        element("submitTransaction").disabled = false;
    }
}

async function loadMyAccount() {
    try {
        const result = await apiRequest("/api/accounts/me");
        myAccount = result.data.account;
        accountSecurity = {
            pinSet: Boolean(result.data.pinSet),
            pinLocked: Boolean(result.data.pinLocked),
            pinLockedUntilEpochMs: result.data.pinLockedUntilEpochMs,
            limits: result.data.limits
        };
        renderAccount();
        await loadPaymentHistory();
    }
    catch (error) {
        myAccount = null;
        accountSecurity = null;
        renderAccount();
        renderPaymentHistory([]);

        if (error.status !== 404) {
            setFeedback("accountFeedback", `Account could not be loaded: ${error.message}`, "error");
        }
    }
}

async function createAccount(event) {
    event.preventDefault();

    const button = element("createAccountButton");
    const upiId = normalizeUpiInput(element("newUpiId").value);
    const fullName = element("newFullName").value.trim();

    if (!UPI_ID_PATTERN.test(upiId)) {
        setFeedback("accountFeedback", "UPI ID must look like yourname@bank.", "error");
        return;
    }

    if (fullName.length < 2) {
        setFeedback("accountFeedback", "Enter the account holder's full name.", "error");
        return;
    }

    button.disabled = true;

    try {
        const result = await apiRequest("/api/accounts", {
            method: "POST",
            body: JSON.stringify({ upiId, fullName })
        });

        myAccount = result.data.account;
        applyLinkedAccount(myAccount.accountId);
        await loadMyAccount();
        element("pinForm").classList.remove("is-hidden");
        setFeedback(
            "accountFeedback",
            `UPI ID ${myAccount.upiId} is ready with ${formatPaise(myAccount.balancePaise)}. ` +
            "Set a UPI PIN to start sending money.",
            "success"
        );
    }
    catch (error) {
        setFeedback("accountFeedback", error.message, "error");
    }
    finally {
        button.disabled = false;
    }
}

// Any change to the payee or amount makes this a new payment.
function invalidatePayee() {
    verifiedPayee = null;
    pendingPayment = null;
    paymentLink = null;
    element("payeeName").classList.add("is-hidden");
    renderAccount();
}

async function verifyPayee() {
    const chip = element("payeeName");
    const button = element("verifyPayeeButton");
    const input = element("payeeUpiId");

    // A pasted or scanned upi://pay link: use its UPI ID and amount, and
    // remember the name it claims so it can be checked below.
    const link = parseUpiLink(input.value);
    if (link) {
        paymentLink = link;
        input.value = link.upiId;
        if (link.amount && /^\d+(\.\d{1,2})?$/.test(link.amount)) {
            element("paymentAmount").value = link.amount;
        }
    }

    const upiId = normalizeUpiInput(input.value);

    verifiedPayee = null;
    renderAccount();

    if (!UPI_ID_PATTERN.test(upiId)) {
        chip.textContent = "Enter a UPI ID like friend@bank.";
        chip.className = "payee-chip not-found";
        return;
    }

    if (myAccount && upiId === myAccount.upiId) {
        chip.textContent = "That is your own UPI ID.";
        chip.className = "payee-chip not-found";
        return;
    }

    button.disabled = true;

    try {
        const result = await apiRequest(
            `/api/accounts/lookup?upiId=${encodeURIComponent(upiId)}`
        );

        verifiedPayee = result.data;

        // QR-swap check: a fraudster can stick their own QR code over a
        // shop's. The name in the link is chosen by whoever made the QR; the
        // registered name comes from FinShield.
        if (verifiedPayee.lookalikeOf) {
            // Milestone 32: payee imitates a verified merchant (paytrn@ vs paytm@).
            chip.textContent =
                `⚠ ${verifiedPayee.upiId} looks like the verified merchant ` +
                `${verifiedPayee.lookalikeOf}, but it is a different account ` +
                `registered to "${verifiedPayee.fullName}". Check the UPI ID letter by letter.`;
            chip.className = "payee-chip warn";
        }
        else if (paymentLink && paymentLink.name && paymentLink.upiId === verifiedPayee.upiId &&
            !sameName(paymentLink.name, verifiedPayee.fullName)) {
            chip.textContent =
                `⚠ The link says "${paymentLink.name}", but ${verifiedPayee.upiId} is ` +
                `registered to "${verifiedPayee.fullName}". This could be a swapped QR code. ` +
                "Pay only if you trust this person.";
            chip.className = "payee-chip warn";
        }
        else {
            chip.textContent = `✓ ${verifiedPayee.fullName} (${verifiedPayee.upiId})` +
                (verifiedPayee.verifiedMerchant ? " · Verified merchant" : "");
            chip.className = "payee-chip";
        }
    }
    catch (error) {
        chip.textContent = error.status === 404
            ? "No account has this UPI ID."
            : error.message;
        chip.className = "payee-chip not-found";
    }
    finally {
        button.disabled = false;
        renderAccount();
    }
}

async function sendPayment(event) {
    event.preventDefault();

    if (!myAccount || !verifiedPayee) {
        setFeedback("paymentFeedback", "Verify the payee before paying.", "error");
        return;
    }

    let amountPaise;

    try {
        amountPaise = parseRupeesToPaise(element("paymentAmount").value);
    }
    catch (error) {
        setFeedback("paymentFeedback", error.message, "error");
        return;
    }

    if (BigInt(amountPaise) > UPI_LIMIT_PAISE) {
        setFeedback("paymentFeedback", "UPI payments are limited to ₹1,00,000 each.", "error");
        return;
    }

    const pinInput = element("paymentPin");
    const upiPin = pinInput.value.trim();

    if (!/^(\d{4}|\d{6})$/.test(upiPin)) {
        setFeedback("paymentFeedback", "Enter your 4 or 6 digit UPI PIN.", "error");
        return;
    }

    // Reuse the key only when retrying exactly the same payment.
    if (!pendingPayment ||
        pendingPayment.upiId !== verifiedPayee.upiId ||
        pendingPayment.amountPaise !== amountPaise) {
        pendingPayment = {
            upiId: verifiedPayee.upiId,
            amountPaise,
            key: newIdempotencyKey()
        };
    }

    const button = element("payButton");
    button.disabled = true;
    setFeedback("paymentFeedback", "Processing payment…", "info");

    try {
        const result = await apiRequest("/api/payments", {
            method: "POST",
            body: JSON.stringify({
                receiverUpiId: pendingPayment.upiId,
                amountPaise: pendingPayment.amountPaise,
                idempotencyKey: pendingPayment.key,
                upiPin
            })
        });

        const data = result.data;
        const amountText = formatPaise(data.amountPaise);
        pendingPayment = null;

        if (data.balancePaise !== undefined) {
            myAccount.balancePaise = data.balancePaise;
        }

        if (data.result === "completed") {
            setFeedback(
                "paymentFeedback",
                `Paid ${amountText} to ${verifiedPayee.fullName}. ` +
                `Reference ${data.transactionId}.`,
                "success"
            );
            element("paymentAmount").value = "";
        }
        else if (data.result === "review") {
            const rules = (data.triggeredRules || []).map(rule => rule.rule).join(", ");
            setFeedback(
                "paymentFeedback",
                `Payment of ${amountText} is held for fraud review (${data.riskLevel} risk` +
                `${rules ? `: ${rules}` : ""}). No money has left your account.`,
                "warning"
            );
        }
        else {
            setFeedback(
                "paymentFeedback",
                `This payment was already processed (reference ${data.transactionId}). ` +
                "You were not charged again.",
                "info"
            );
        }
    }
    catch (error) {
        if (error.status === undefined) {
            // No answer from the server: the payment may or may not have gone
            // through, so keep the same key for a safe retry.
            setFeedback(
                "paymentFeedback",
                "Network problem. Press Pay again: the same payment will not be charged twice.",
                "error"
            );
        }
        else {
            pendingPayment = null;
            const code = error.data && error.data.code;

            if (code === "PIN_NOT_SET") {
                setFeedback("paymentFeedback", "Set your UPI PIN in the account panel first.", "error");
                element("pinForm").classList.remove("is-hidden");
            }
            else if (code === "PIN_LOCKED") {
                setFeedback(
                    "paymentFeedback",
                    `Your UPI PIN is locked after 3 wrong attempts. Try again after ${formatTime(error.data.lockedUntilEpochMs)}.`,
                    "error"
                );
            }
            else {
                setFeedback("paymentFeedback", error.message, "error");
            }
        }
    }
    finally {
        // Never keep a PIN on screen after it has been used.
        pinInput.value = "";
        loadMyAccount();
        button.disabled = !myAccount || !verifiedPayee;
    }
}

async function loadPaymentHistory() {
    if (!myAccount) {
        renderPaymentHistory([]);
        return;
    }

    try {
        const result = await apiRequest("/api/accounts/me/transactions?limit=10");
        renderPaymentHistory(result.data.transactions || []);
    }
    catch (error) {
        console.error("Payment history failed:", error);
    }
}

function renderPaymentHistory(transactions) {
    const list = element("paymentHistory");
    list.replaceChildren();

    if (transactions.length === 0) {
        const empty = document.createElement("li");
        empty.className = "empty-table";
        empty.textContent = "No payments yet.";
        list.appendChild(empty);
        return;
    }

    for (const item of transactions) {
        const sent = item.direction === "sent";
        const row = document.createElement("li");

        const party = document.createElement("span");
        party.className = "history-party";
        party.textContent = item.counterpartyName || item.counterpartyUpiId || "Unknown account";

        const amount = document.createElement("span");
        amount.className = `history-amount ${sent ? "sent" : "received"}`;
        amount.textContent = `${sent ? "−" : "+"}${formatPaise(item.amountPaise)}`;

        const when = new Date(Number(item.occurredAtEpochMs)).toLocaleString("en-IN", {
            dateStyle: "medium",
            timeStyle: "short"
        });

        const meta = document.createElement("span");
        meta.className = "history-meta";
        meta.textContent = `${sent ? "To" : "From"} ${item.counterpartyUpiId || "—"} · ${when}`;

        const status = document.createElement("span");
        status.className = `status-pill status-${item.status} history-status`;
        status.textContent = item.status;

        row.append(party, amount, meta, status);
        list.appendChild(row);
    }
}

// =============================================
// Event Listeners
// =============================================

element("loginTab").addEventListener("click", () => setAuthView("login"));
element("registerTab").addEventListener("click", () => setAuthView("register"));

element("loginForm").addEventListener("submit", handleLogin);
element("registerForm").addEventListener("submit", handleRegistration);
element("logoutButton").addEventListener("click", handleLogout);

element("transactionForm").addEventListener(
    "submit",
    submitTransaction
);

element("recipientForm").addEventListener(
    "submit",
    lookupRecipient
);

element("refreshButton").addEventListener(
    "click",
    refreshDashboard
);

element("refreshButton").addEventListener("click", loadMyAccount);

element("createAccountForm").addEventListener("submit", createAccount);
element("verifyPayeeButton").addEventListener("click", verifyPayee);
element("payeeUpiId").addEventListener("input", invalidatePayee);
element("paymentAmount").addEventListener("input", () => { pendingPayment = null; });
element("paymentForm").addEventListener("submit", sendPayment);
element("pinToggleButton").addEventListener("click", togglePinForm);
element("pinForm").addEventListener("submit", savePin);
element("copyLinkButton").addEventListener("click", copyPaymentLink);

// =============================================
// Milestone 32: Scam Message Checker
// =============================================

const VERDICT_STYLES = {
    safe: "safe",
    suspicious: "suspicious",
    likely_scam: "scam"
};

// Wrap the flagged parts of the message in <mark>, building DOM nodes
// (never innerHTML) so the message cannot inject markup.
function renderHighlightedMessage(container, message, data) {
    const ranges = [
        ...(data.phrases || []).map((item) => ({
            start: item.start, length: item.length,
            kind: "phrase", title: item.categoryName
        })),
        ...(data.links || []).map((item) => ({
            start: item.start, length: item.length,
            kind: item.riskPoints > 0 ? "link" : "link-ok",
            title: item.riskPoints > 0 ? item.reasons.join(" ") : "Official website"
        })),
        ...(data.upiIds || []).map((item) => ({
            start: item.start, length: item.length,
            kind: item.lookalikeOf ? "link" : "upi",
            title: item.lookalikeOf
                ? `Imitates verified merchant ${item.lookalikeOf}`
                : "UPI ID"
        }))
    ].sort((first, second) => first.start - second.start || second.length - first.length);

    container.replaceChildren();
    let position = 0;

    for (const range of ranges) {
        if (range.start < position) {
            continue; // overlaps an earlier highlight
        }
        if (range.start > position) {
            container.append(message.slice(position, range.start));
        }
        const mark = document.createElement("mark");
        mark.className = `scam-mark ${range.kind}`;
        mark.title = range.title;
        mark.textContent = message.slice(range.start, range.start + range.length);
        container.append(mark);
        position = range.start + range.length;
    }

    container.append(message.slice(position));
}

function renderScamResult(message, data) {
    const verdict = element("scamVerdict");
    verdict.textContent = `${data.verdictName} · risk ${data.riskScore}/100`;
    verdict.className = `scam-verdict ${VERDICT_STYLES[data.verdict] || "safe"}`;

    renderHighlightedMessage(element("scamHighlighted"), message, data);

    const findings = element("scamFindings");
    findings.replaceChildren();

    const categories = [...new Set((data.phrases || []).map((item) => item.categoryName))];
    for (const name of categories) {
        const item = document.createElement("li");
        item.textContent = name;
        findings.append(item);
    }

    for (const link of data.links || []) {
        if (link.riskPoints === 0) {
            continue;
        }
        const item = document.createElement("li");
        const host = document.createElement("strong");
        host.textContent = link.host;
        item.append(host, `: ${link.reasons.join(" ")}`);
        findings.append(item);
    }

    for (const upi of data.upiIds || []) {
        if (!upi.lookalikeOf) {
            continue;
        }
        const item = document.createElement("li");
        const id = document.createElement("strong");
        id.textContent = upi.upiId;
        item.append(id, ` imitates the verified merchant ${upi.lookalikeOf}.`);
        findings.append(item);
    }

    if (!findings.children.length) {
        const item = document.createElement("li");
        item.textContent = "No common scam signs found. Still never share your OTP or UPI PIN.";
        findings.append(item);
    }

    const advice = element("scamAdvice");
    advice.replaceChildren();
    for (const tip of data.advice || []) {
        const item = document.createElement("li");
        item.textContent = tip;
        advice.append(item);
    }

    element("scamResult").classList.remove("is-hidden");
}

async function checkScamMessage(event) {
    event.preventDefault();

    const message = element("scamMessage").value.trim();
    const button = element("scamCheckButton");

    setFeedback("scamFeedback");

    if (!message) {
        setFeedback("scamFeedback", "Paste a message to check.", "error");
        return;
    }

    if (new TextEncoder().encode(message).length > 2000) {
        setFeedback("scamFeedback", "Messages can be at most 2000 bytes.", "error");
        return;
    }

    button.disabled = true;

    try {
        const result = await apiRequest("/api/scam/check-message", {
            method: "POST",
            body: JSON.stringify({ message })
        });
        renderScamResult(message, result.data);
    }
    catch (error) {
        element("scamResult").classList.add("is-hidden");
        setFeedback("scamFeedback", error.message, "error");
    }
    finally {
        button.disabled = false;
    }
}

element("scamForm").addEventListener("submit", checkScamMessage);

// =============================================
// Application Startup
// =============================================

// Prepare a transaction ID; the dashboard remains hidden until
// the API validates an existing session or the user signs in.
element("transactionId").value = generateTransactionId();

setAuthView("login");
restoreSession();
