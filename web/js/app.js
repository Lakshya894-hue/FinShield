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
    element("fraud-monitoring").classList.add("is-hidden");
    element("fraudNavItem").classList.add("is-hidden");
    element("market-surveillance").classList.add("is-hidden");
    element("surveillanceNavItem").classList.add("is-hidden");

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

    // Milestone 33: fraud monitoring is for administrators only (the API
    // enforces this too).
    const isAdmin = role === "admin";
    element("fraud-monitoring").classList.toggle("is-hidden", !isAdmin);
    element("fraudNavItem").classList.toggle("is-hidden", !isAdmin);
    element("market-surveillance").classList.toggle("is-hidden", !isAdmin);
    element("surveillanceNavItem").classList.toggle("is-hidden", !isAdmin);

    refreshDashboard();
    loadMyAccount();
    loadMarkets();

    if (isAdmin) {
        loadFraudMonitoring();
        loadSurveillance();
    }

    if (dashboardPollingId === null) {
        dashboardPollingId = setInterval(() => {
            refreshDashboard();
            refreshMarkets();
        }, 5000);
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

        // Money under a lien cannot be spent, so show what is available.
        const available = accountSecurity && accountSecurity.availablePaise !== undefined
            ? accountSecurity.availablePaise
            : myAccount.balancePaise;
        setText("accountBalance", formatPaise(available));
        renderAccountAlert();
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
        !myAccount || !verifiedPayee ||
        Boolean(accountSecurity && (accountSecurity.pinLocked || accountSecurity.frozen));
}

// Milestone 33: frozen account and money on hold.
function renderAccountAlert() {
    const alert = element("accountAlert");
    const messages = [];

    if (accountSecurity && accountSecurity.frozen) {
        messages.push(
            "Your account is frozen" +
            (accountSecurity.freezeReason ? ` (${accountSecurity.freezeReason})` : "") +
            ". You cannot send or receive money until it is reviewed."
        );
    }

    if (accountSecurity && BigInt(accountSecurity.lienPaise || "0") > 0n) {
        messages.push(
            `${formatPaise(accountSecurity.lienPaise)} of your balance ` +
            `(${formatPaise(myAccount.balancePaise)}) is on hold because a payment ` +
            "you received was reported as fraud."
        );
    }

    alert.textContent = messages.join(" ");
    alert.classList.toggle("is-hidden", messages.length === 0);
    alert.classList.toggle("frozen", Boolean(accountSecurity && accountSecurity.frozen));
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
            limits: result.data.limits,
            frozen: Boolean(result.data.frozen),
            freezeReason: result.data.freezeReason || "",
            lienPaise: result.data.lienPaise || "0",
            availablePaise: result.data.availablePaise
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
                `${rules ? `: ${rules}` : ""}). No money has left your account. ` +
                "If you did not mean to make it, cancel it from your payment history.",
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

        // Milestone 33: what happened to a held payment or a complaint.
        const note = historyNote(item);
        if (note) {
            const noteElement = document.createElement("span");
            noteElement.className = "history-note";
            noteElement.textContent = note;
            row.append(noteElement);
        }

        if (sent && item.status === "pending") {
            row.append(historyAction("Cancel payment", () => cancelHeldPayment(item)));
        }
        else if (sent && item.status === "success" && !item.complaintStatus) {
            row.append(historyAction("Report fraud", () => openComplaintForm(row, item)));
        }

        list.appendChild(row);
    }
}

// =============================================
// Milestone 34: Stock Market
// =============================================

let marketQuotes = [];
let selectedSymbol = null;
let orderSide = "buy";
let selectedQuote = null;
let myWatchlist = new Set();
let watchView = "all";
let marketMovers = { gainers: [], losers: [], mostActive: [] };
const ALERTS_SEEN_KEY = "finshield.alertsSeenAt";

// Signed paise (P&L) as rupees.
function formatSignedPaise(value) {
    const text = String(value ?? "");
    if (!/^-?\d+$/.test(text)) {
        return "—";
    }
    const negative = text.startsWith("-");
    const formatted = formatPaise(negative ? text.slice(1) : text);
    return negative ? `−${formatted}` : `+${formatted}`;
}

function pnlClass(value) {
    const number = Number(value);
    return number > 0 ? "gain" : number < 0 ? "loss" : "";
}

function changeText(quote) {
    if (!quote.lastPricePaise) {
        return { text: "—", className: "" };
    }
    const last = Number(quote.lastPricePaise);
    const previous = Number(quote.previousClosePaise);
    const change = last - previous;
    const percent = previous ? (change / previous) * 100 : 0;
    const sign = change > 0 ? "+" : change < 0 ? "−" : "";
    return {
        text: `${sign}${Math.abs(percent).toFixed(2)}%`,
        className: change > 0 ? "gain" : change < 0 ? "loss" : ""
    };
}

function lastOrClose(quote) {
    return quote.lastPricePaise || quote.previousClosePaise;
}

// Charges on equity delivery, same rates as the server (estimate only).
function estimateCharges(side, valuePaise) {
    const part = (rate) => Math.round(valuePaise * rate / 10000000);
    const stt = part(10000);
    const exchange = part(307);
    const sebi = part(10);
    const stamp = side === "buy" ? part(1500) : 0;
    const gst = Math.round((exchange + sebi) * 18 / 100);
    return stt + exchange + sebi + stamp + gst;
}

function tableMessage(bodyId, columns, text) {
    const body = element(bodyId);
    body.replaceChildren();
    const row = document.createElement("tr");
    const cell = makeElement("td", "empty-table", text);
    cell.colSpan = columns;
    row.append(cell);
    body.append(row);
}

async function loadMarkets() {
    try {
        const [status, instruments] = await Promise.all([
            apiRequest("/api/market/status"),
            apiRequest("/api/market/instruments")
        ]);

        renderMarketSession(status.data);

        marketQuotes = instruments.data.instruments || [];
        fillSectorFilter();
        await loadMarketExtras();
        renderWatchlist();

        if (!selectedSymbol && marketQuotes.length) {
            selectedSymbol = marketQuotes[0].symbol;
        }

        await Promise.all([loadInstrument(), loadPortfolio()]);
    }
    catch (error) {
        setFeedback("orderFeedback", `Market data could not be loaded: ${error.message}`, "error");
    }
}

async function refreshMarkets() {
    if (element("appShell").classList.contains("is-hidden")) {
        return;
    }
    try {
        const [status, instruments] = await Promise.all([
            apiRequest("/api/market/status"),
            apiRequest("/api/market/instruments")
        ]);
        renderMarketSession(status.data);
        marketQuotes = instruments.data.instruments || [];
        await loadMarketExtras();
        renderWatchlist();
        await Promise.all([loadInstrument(), checkAlerts()]);
    }
    catch {
        // The next refresh will try again.
    }
}

async function loadMarketExtras() {
    const [indices, watchlist, movers] = await Promise.all([
        apiRequest("/api/market/indices"),
        apiRequest("/api/trading/watchlist"),
        apiRequest("/api/market/movers")
    ]);
    renderIndices(indices.data.indices || []);
    myWatchlist = new Set((watchlist.data.watchlist || []).map((quote) => quote.symbol));
    marketMovers = movers.data;
}

function fillSectorFilter() {
    const select = element("sectorFilter");
    if (select.options.length > 1) {
        return;
    }
    const sectors = [...new Set(marketQuotes.map((quote) => quote.sector).filter(Boolean))].sort();
    for (const sector of sectors) {
        const option = document.createElement("option");
        option.value = sector;
        option.textContent = sector;
        select.append(option);
    }
}

function renderIndices(indices) {
    const strip = element("indexStrip");
    strip.replaceChildren();
    for (const index of indices) {
        const chip = makeElement("div", index.sector ? "index-chip" : "index-chip main");
        const change = Number(index.changePercent);
        chip.append(
            makeElement("span", "index-name", index.name),
            makeElement("strong", "", Number(index.value).toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 })),
            makeElement("span", change > 0 ? "gain" : change < 0 ? "loss" : "",
                `${change > 0 ? "+" : change < 0 ? "−" : ""}${Math.abs(change).toFixed(2)}%`)
        );
        chip.title = `${index.constituents} stocks, equal-weighted. Previous close ${Number(index.previousClose).toFixed(2)}.`;
        strip.append(chip);
    }
}

function watchlistRows() {
    if (watchView === "gainers") return marketMovers.gainers || [];
    if (watchView === "losers") return marketMovers.losers || [];
    if (watchView === "active") return marketMovers.mostActive || [];

    const search = element("watchSearch").value.trim().toUpperCase();
    const sector = element("sectorFilter").value;
    return marketQuotes.filter((quote) =>
        (watchView !== "mine" || myWatchlist.has(quote.symbol)) &&
        (!sector || quote.sector === sector) &&
        (!search || quote.symbol.includes(search) || quote.name.toUpperCase().includes(search)));
}

function renderWatchlist() {
    const body = element("watchlistBody");
    body.replaceChildren();

    const rows = watchlistRows();
    if (!rows.length) {
        const message = watchView === "mine"
            ? "Your watchlist is empty. Pick a stock and add it with ☆."
            : watchView === "all" ? "No stocks match." : "No moves yet today.";
        tableMessage("watchlistBody", 3, message);
        return;
    }

    for (const quote of rows) {
        const row = document.createElement("tr");
        row.className = quote.symbol === selectedSymbol ? "selected" : "";
        row.tabIndex = 0;

        const change = changeText(quote);
        const symbol = makeElement("td");
        const title = makeElement("strong", "", `${myWatchlist.has(quote.symbol) ? "★ " : ""}${quote.symbol}`);
        if (quote.circuit) {
            title.append(makeElement("span", `circuit ${quote.circuit}`, quote.circuit === "upper" ? "UC" : "LC"));
        }
        if (quote.halted) {
            const badge = makeElement("span", "circuit lower", "HALT");
            badge.title = quote.haltReason || "Trading halted";
            title.append(badge);
        }
        if (quote.surveillanceStage && quote.surveillanceStage !== "none") {
            const badge = makeElement("span", "asm-badge", quote.surveillanceStage.toUpperCase());
            badge.title = `Under Additional Surveillance Measure: ${quote.surveillanceReason || "unusual activity"}`;
            title.append(badge);
        }
        symbol.append(title, makeElement("small", "watch-name", quote.name));
        row.append(
            symbol,
            makeElement("td", "", formatPaise(lastOrClose(quote))),
            makeElement("td", change.className, change.text)
        );

        const choose = () => {
            selectedSymbol = quote.symbol;
            renderWatchlist();
            prefillPrice(true);
            loadInstrument();
        };
        row.addEventListener("click", choose);
        row.addEventListener("keydown", (event) => {
            if (event.key === "Enter") {
                choose();
            }
        });
        body.append(row);
    }
}

async function toggleWatch() {
    if (!selectedSymbol) {
        return;
    }
    const symbol = selectedSymbol;
    try {
        if (myWatchlist.has(symbol)) {
            await apiRequest(`/api/trading/watchlist/${encodeURIComponent(symbol)}/remove`, { method: "POST" });
            myWatchlist.delete(symbol);
        }
        else {
            await apiRequest("/api/trading/watchlist", { method: "POST", body: JSON.stringify({ symbol }) });
            myWatchlist.add(symbol);
        }
        setFeedback("alertFeedback");
    }
    catch (error) {
        setFeedback("alertFeedback", error.message, "error");
    }
    updateWatchToggle();
    renderWatchlist();
}

function updateWatchToggle() {
    element("watchToggle").textContent = myWatchlist.has(selectedSymbol)
        ? "★ On your watchlist"
        : "☆ Add to watchlist";
}

async function submitAlert(event) {
    event.preventDefault();
    let pricePaise;
    try {
        pricePaise = parseRupeesToPaise(element("alertPrice").value);
    }
    catch (error) {
        setFeedback("alertFeedback", error.message, "error");
        return;
    }
    try {
        const result = await apiRequest("/api/trading/alerts", {
            method: "POST",
            body: JSON.stringify({
                symbol: selectedSymbol,
                direction: element("alertDirection").value,
                pricePaise
            })
        });
        setFeedback("alertFeedback", result.data.message, "success");
        element("alertPrice").value = "";
    }
    catch (error) {
        setFeedback("alertFeedback", error.message, "error");
    }
    await loadPortfolio();
}

// Show alerts that triggered since the user last saw them.
async function checkAlerts() {
    let alerts;
    try {
        alerts = (await apiRequest("/api/trading/alerts")).data.alerts || [];
    }
    catch {
        return;
    }

    renderAlerts(alerts);

    let seen = 0;
    try {
        seen = Number(localStorage.getItem(ALERTS_SEEN_KEY) || "0");
    }
    catch {
        // ignore
    }

    const fresh = alerts.filter((alert) => alert.status === "triggered" &&
        Number(alert.triggeredAtEpochMs) > seen);
    if (!fresh.length) {
        return;
    }

    const toasts = element("alertToasts");
    for (const alert of fresh) {
        const toast = makeElement("div", "alert-toast",
            `🔔 ${alert.symbol} went ${alert.direction} ${formatPaise(alert.pricePaise)} ` +
            `(traded at ${formatPaise(alert.triggeredPricePaise)}).`);
        const close = makeElement("button", "link-button", "Dismiss");
        close.type = "button";
        close.addEventListener("click", () => toast.remove());
        toast.append(close);
        toasts.append(toast);
    }

    const newest = Math.max(...fresh.map((alert) => Number(alert.triggeredAtEpochMs)));
    try {
        localStorage.setItem(ALERTS_SEEN_KEY, String(newest));
    }
    catch {
        // ignore
    }
}

function renderAlerts(alerts) {
    if (!alerts.length) {
        tableMessage("alertsBody", 5, "No alerts. Set one from a stock's page.");
        return;
    }

    const body = element("alertsBody");
    body.replaceChildren();
    for (const alert of alerts) {
        const row = document.createElement("tr");
        const status = alert.status === "triggered"
            ? `Triggered at ${formatPaise(alert.triggeredPricePaise)}`
            : "Waiting";
        const action = makeElement("td");
        if (alert.status === "active") {
            const cancel = makeElement("button", "link-button", "Cancel");
            cancel.type = "button";
            cancel.addEventListener("click", async () => {
                try {
                    await apiRequest(`/api/trading/alerts/${encodeURIComponent(alert.alertId)}/cancel`, { method: "POST" });
                }
                catch (error) {
                    setFeedback("alertFeedback", error.message, "error");
                }
                await checkAlerts();
            });
            action.append(cancel);
        }
        row.append(
            makeElement("td", "", alert.symbol),
            makeElement("td", "", `${alert.direction === "above" ? "≥" : "≤"} ${formatPaise(alert.pricePaise)}`),
            makeElement("td", alert.status === "triggered" ? "gain" : "", status),
            makeElement("td", "", new Date(Number(alert.createdAtEpochMs)).toLocaleString("en-IN",
                { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" })),
            action
        );
        body.append(row);
    }
}

async function loadInstrument() {
    if (!selectedSymbol) {
        return;
    }

    const symbol = encodeURIComponent(selectedSymbol);
    const [detail, candles, tape] = await Promise.all([
        apiRequest(`/api/market/instruments/${symbol}`),
        apiRequest(`/api/market/instruments/${symbol}/candles?count=60`),
        apiRequest(`/api/market/instruments/${symbol}/trades?limit=12`)
    ]);

    selectedQuote = detail.data;
    renderInstrument(detail.data);
    renderCandles(candles.data.candles || [], detail.data);
    renderTape(tape.data.trades || []);
    prefillPrice(false);
    updateOrderEstimate();
}

function renderInstrument(quote) {
    setText("instrumentSymbol", `${quote.symbol} · ${quote.sector || ""}`);
    setText("instrumentName", quote.name);
    updateWatchToggle();
    setText("depthTotals",
        `Total buy qty ${formatNumber(quote.totalBidQuantity)} · Total sell qty ${formatNumber(quote.totalAskQuantity)}` +
        (quote.circuit ? ` · ${quote.circuit === "upper" ? "Upper" : "Lower"} circuit hit` : ""));
    setText("instrumentLtp", formatPaise(lastOrClose(quote)));

    const change = changeText(quote);
    const changeElement = element("instrumentChange");
    changeElement.textContent = change.text;
    changeElement.className = change.className;

    const parts = [
        `Prev close ${formatPaise(quote.previousClosePaise)}`,
        quote.openPaise ? `O ${formatPaise(quote.openPaise)}` : null,
        quote.highPaise ? `H ${formatPaise(quote.highPaise)}` : null,
        quote.lowPaise ? `L ${formatPaise(quote.lowPaise)}` : null,
        `Vol ${formatNumber(quote.volume)}`,
        `Band ${formatPaise(quote.bandLowerPaise)} – ${formatPaise(quote.bandUpperPaise)}`
    ].filter(Boolean);
    setText("instrumentStats", parts.join(" · "));
    renderAsmNotice(quote);

    const body = element("depthBody");
    body.replaceChildren();
    const rows = Math.max(quote.bids.length, quote.asks.length, 1);
    for (let index = 0; index < rows; index += 1) {
        const bid = quote.bids[index];
        const ask = quote.asks[index];
        const row = document.createElement("tr");
        row.append(
            makeElement("td", "bid", bid ? formatNumber(bid.quantity) : ""),
            makeElement("td", "bid", bid ? formatPaise(bid.pricePaise) : ""),
            makeElement("td", "ask", ask ? formatPaise(ask.pricePaise) : ""),
            makeElement("td", "ask", ask ? formatNumber(ask.quantity) : "")
        );
        body.append(row);
    }
}

function renderMarketSession(status) {
    const session = element("marketSession");
    session.textContent = `${status.session} · ${status.message}`;
    session.className = `market-session ${status.open ? "open" : "closed"}`;
}

// Milestone 35: a stock under ASM has a narrower band; stage 2 allows
// limit orders only, so the market order types are switched off.
function renderAsmNotice(quote) {
    const notice = element("instrumentAsm");
    const stage = quote.surveillanceStage || "none";
    const messages = [];
    if (quote.halted) {
        messages.push(`Trading in ${quote.symbol} is halted${quote.haltReason ? `: ${quote.haltReason}` : ""}.`);
    }
    if (stage !== "none") {
        messages.push((stage === "asm2"
            ? "ASM stage 2: this stock is under additional surveillance. Price band 2%, limit orders only."
            : "ASM stage 1: this stock is under additional surveillance. Price band narrowed to 5%.") +
            (quote.surveillanceReason ? ` Reason: ${quote.surveillanceReason}.` : ""));
    }
    if (quote.tradingWindowClosed) {
        messages.push("Trading window closed: the company's designated persons (insiders) may not trade.");
    }
    notice.classList.toggle("is-hidden", messages.length === 0);
    notice.classList.toggle("frozen", quote.halted || stage === "asm2");
    notice.textContent = messages.join(" ");

    const select = element("orderType");
    let changed = false;
    for (const option of select.options) {
        const marketType = option.value === "market" || option.value === "stop_market";
        option.disabled = stage === "asm2" && marketType;
        if (option.disabled && option.selected) {
            select.value = "limit";
            changed = true;
        }
    }
    if (changed) {
        updateOrderTypeFields();
    }
}

function renderCandles(candles, quote) {
    const container = element("candleChart");
    container.replaceChildren();

    if (!candles.length) {
        container.append(makeElement("p", "empty-table", "No trades yet today. Place an order to start the tape."));
        return;
    }

    const width = 640;
    const height = 200;
    const pad = 8;
    const svgNs = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNs, "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("preserveAspectRatio", "none");

    const highs = candles.map((candle) => Number(candle.highPaise));
    const lows = candles.map((candle) => Number(candle.lowPaise));
    let top = Math.max(...highs);
    let bottom = Math.min(...lows);
    if (top === bottom) {
        top += 50;
        bottom -= 50;
    }
    const y = (price) => pad + (top - price) / (top - bottom) * (height - 2 * pad);

    // Previous close as a reference line.
    const close = Number(quote.previousClosePaise);
    if (close <= top && close >= bottom) {
        const line = document.createElementNS(svgNs, "line");
        line.setAttribute("x1", "0");
        line.setAttribute("x2", String(width));
        line.setAttribute("y1", String(y(close)));
        line.setAttribute("y2", String(y(close)));
        line.setAttribute("class", "reference-line");
        svg.append(line);
    }

    // Newest candle on the right, like a trading terminal.
    const slot = width / Math.max(candles.length, 40);
    candles.forEach((candle, index) => {
        const open = Number(candle.openPaise);
        const closeValue = Number(candle.closePaise);
        const up = closeValue >= open;
        const x = width - (candles.length - index - 0.5) * slot - 4;

        const wick = document.createElementNS(svgNs, "line");
        wick.setAttribute("x1", String(x));
        wick.setAttribute("x2", String(x));
        wick.setAttribute("y1", String(y(Number(candle.highPaise))));
        wick.setAttribute("y2", String(y(Number(candle.lowPaise))));
        wick.setAttribute("class", up ? "wick up" : "wick down");

        const body = document.createElementNS(svgNs, "rect");
        const bodyTop = y(Math.max(open, closeValue));
        body.setAttribute("x", String(x - slot * 0.32));
        body.setAttribute("width", String(slot * 0.64));
        body.setAttribute("y", String(bodyTop));
        body.setAttribute("height", String(Math.max(1.5, y(Math.min(open, closeValue)) - bodyTop)));
        body.setAttribute("class", up ? "candle up" : "candle down");

        const title = document.createElementNS(svgNs, "title");
        const time = new Date(Number(candle.startEpochMs)).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" });
        title.textContent = `${time} O ${formatPaise(candle.openPaise)} H ${formatPaise(candle.highPaise)} ` +
            `L ${formatPaise(candle.lowPaise)} C ${formatPaise(candle.closePaise)} Vol ${candle.volume}`;
        body.append(title);

        svg.append(wick, body);
    });

    container.append(svg);
}

function renderTape(trades) {
    const list = element("tapeList");
    list.replaceChildren();

    if (!trades.length) {
        list.append(makeElement("li", "empty-table", "No trades yet."));
        return;
    }

    for (const trade of trades) {
        const item = makeElement("li", trade.aggressor === "buy" ? "gain" : "loss");
        const time = new Date(Number(trade.executedAtEpochMs))
            .toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
        item.append(
            makeElement("span", "", time),
            makeElement("strong", "", formatPaise(trade.pricePaise)),
            makeElement("span", "", `× ${formatNumber(trade.quantity)}`)
        );
        list.append(item);
    }
}

// Fill the price box from the market (only when empty or when switching).
function prefillPrice(force) {
    const quote = marketQuotes.find((item) => item.symbol === selectedSymbol);
    if (!quote) {
        return;
    }
    const input = element("orderPrice");
    if (force || !input.value) {
        input.value = (Number(lastOrClose(quote)) / 100).toFixed(2);
    }
    if (force) {
        element("orderTrigger").value = "";
        setFeedback("orderFeedback");
    }
}

function orderTypeNeeds() {
    const type = element("orderType").value;
    return {
        type,
        limit: type === "limit" || type === "stop_limit",
        trigger: type === "stop_limit" || type === "stop_market"
    };
}

function setOrderSide(side) {
    orderSide = side;
    element("sideBuy").classList.toggle("active", side === "buy");
    element("sideSell").classList.toggle("active", side === "sell");
    const submit = element("orderSubmit");
    submit.textContent = side === "buy" ? "Buy" : "Sell";
    submit.classList.toggle("sell", side === "sell");
    updateOrderEstimate();
}

function updateOrderTypeFields() {
    const needs = orderTypeNeeds();
    element("limitPriceGroup").classList.toggle("is-hidden", !needs.limit);
    element("triggerGroup").classList.toggle("is-hidden", !needs.trigger);
    updateOrderEstimate();
}

function updateOrderEstimate() {
    const estimate = element("orderEstimate");
    const quantity = Number(element("orderQuantity").value);
    const needs = orderTypeNeeds();

    if (!selectedQuote || !Number.isInteger(quantity) || quantity <= 0) {
        estimate.textContent = "Enter a quantity.";
        return;
    }

    let pricePaise;
    try {
        pricePaise = needs.limit
            ? Number(parseRupeesToPaise(element("orderPrice").value))
            : Number(orderSide === "buy" ? selectedQuote.bandUpperPaise : lastOrClose(selectedQuote));
    }
    catch {
        estimate.textContent = "Enter a price in rupees, e.g. 1400.05.";
        return;
    }

    const value = pricePaise * quantity;
    const charges = estimateCharges(orderSide, value);
    const marketNote = needs.limit ? "" : (orderSide === "buy"
        ? " Market buys block funds at the upper price band; the unused part is released."
        : "");

    estimate.textContent = orderSide === "buy"
        ? `Value ${formatPaise(String(value))} + charges ≈ ${formatPaise(String(charges))}.${marketNote}`
        : `You receive ≈ ${formatPaise(String(Math.max(0, value - charges)))} after charges of ${formatPaise(String(charges))}.`;
}

async function submitOrder(event) {
    event.preventDefault();
    setFeedback("orderFeedback");

    const needs = orderTypeNeeds();
    const quantity = element("orderQuantity").value.trim();

    if (!/^\d+$/.test(quantity) || Number(quantity) <= 0) {
        setFeedback("orderFeedback", "Quantity must be a whole number of shares.", "error");
        return;
    }

    const body = {
        symbol: selectedSymbol,
        side: orderSide,
        orderType: needs.type,
        validity: element("orderValidity").value,
        quantity,
        // Lets a retried click return the same order instead of a second one.
        clientOrderId: crypto.randomUUID ? crypto.randomUUID() : `ord-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
    };

    try {
        if (needs.limit) {
            body.limitPricePaise = parseRupeesToPaise(element("orderPrice").value);
        }
        if (needs.trigger) {
            body.triggerPricePaise = parseRupeesToPaise(element("orderTrigger").value);
        }
    }
    catch (error) {
        setFeedback("orderFeedback", error.message, "error");
        return;
    }

    const button = element("orderSubmit");
    button.disabled = true;

    try {
        const result = await apiRequest("/api/trading/orders", {
            method: "POST",
            body: JSON.stringify(body)
        });
        const order = result.data.order;
        const filled = Number(order.filledQuantity);
        const detail = filled > 0
            ? ` ${filled} of ${order.quantity} filled at an average of ${formatPaise(order.averagePricePaise)}.`
            : "";
        setFeedback("orderFeedback", `${result.data.message}${detail}`,
            order.status === "cancelled" ? "warning" : "success");
    }
    catch (error) {
        setFeedback("orderFeedback", error.message, "error");
    }
    finally {
        button.disabled = false;
    }

    await Promise.all([loadInstrument(), loadPortfolio(), refreshMarkets()]);
}

async function loadPortfolio() {
    try {
        const [account, holdings, orders, trades] = await Promise.all([
            apiRequest("/api/trading/account"),
            apiRequest("/api/trading/holdings"),
            apiRequest("/api/trading/orders?status=all"),
            apiRequest("/api/trading/trades?limit=30")
        ]);

        const data = account.data;
        setText("tradeAvailable", formatPaise(data.availablePaise));
        setText("tradeBlocked", formatPaise(data.blockedPaise));
        setText("tradeInvested", formatPaise(data.investedPaise));
        setText("tradeCurrent", formatPaise(data.currentValuePaise));
        const dayPnl = element("tradeDayPnl");
        dayPnl.textContent = formatSignedPaise(data.dayPnlPaise);
        dayPnl.className = pnlClass(data.dayPnlPaise);
        const pnl = element("tradePnl");
        pnl.textContent = formatSignedPaise(data.unrealizedPnlPaise);
        pnl.className = pnlClass(data.unrealizedPnlPaise);
        const realized = element("tradeRealized");
        realized.textContent = formatSignedPaise(data.realizedPnlPaise);
        realized.className = pnlClass(data.realizedPnlPaise);
        element("tradingSuspendedNotice").classList.toggle("is-hidden", !data.suspended);
        renderKillSwitch(data.killSwitchUntilEpochMs);

        renderHoldings(holdings.data.holdings || []);
        renderOrders(orders.data.orders || []);
        renderTrades(trades.data.trades || []);
        await checkAlerts();
    }
    catch (error) {
        setFeedback("fundsFeedback", `Portfolio could not be loaded: ${error.message}`, "error");
    }
}

function renderHoldings(holdings) {
    const open = holdings.filter((holding) => Number(holding.quantity) > 0);
    renderAllocation(open);
    if (!open.length) {
        tableMessage("holdingsBody", 7, "No holdings yet. Add funds and buy your first shares.");
        return;
    }

    const body = element("holdingsBody");
    body.replaceChildren();
    for (const holding of open) {
        const row = document.createElement("tr");
        const blocked = Number(holding.blockedQuantity);
        row.append(
            makeElement("td", "", holding.symbol),
            makeElement("td", "", formatNumber(holding.quantity) + (blocked ? ` (${blocked} in sell orders)` : "")),
            makeElement("td", "", formatPaise(holding.averagePricePaise)),
            makeElement("td", "", formatPaise(holding.lastPricePaise)),
            makeElement("td", "", formatPaise(holding.currentValuePaise)),
            makeElement("td", pnlClass(holding.dayPnlPaise), formatSignedPaise(holding.dayPnlPaise)),
            makeElement("td", pnlClass(holding.unrealizedPnlPaise), formatSignedPaise(holding.unrealizedPnlPaise))
        );
        body.append(row);
    }
}

const SECTOR_COLOURS = ["#548cff", "#3ed6a0", "#f5ad62", "#b18cff", "#ff707c", "#4dd0e1",
    "#ffd166", "#8bd17c", "#f78fb3", "#a0aec0", "#ff9f43"];

// Portfolio allocation by sector (by current value).
function renderAllocation(holdings) {
    const bar = element("allocationBar");
    const legend = element("allocationLegend");
    bar.replaceChildren();
    legend.replaceChildren();

    const bySector = new Map();
    let total = 0;
    for (const holding of holdings) {
        const value = Number(holding.currentValuePaise);
        total += value;
        bySector.set(holding.sector || "Other", (bySector.get(holding.sector || "Other") || 0) + value);
    }
    if (!total) {
        return;
    }

    [...bySector.entries()].sort((a, b) => b[1] - a[1]).forEach(([sector, value], index) => {
        const colour = SECTOR_COLOURS[index % SECTOR_COLOURS.length];
        const share = (value / total) * 100;
        const part = makeElement("span");
        part.style.width = `${share}%`;
        part.style.background = colour;
        part.title = `${sector}: ${share.toFixed(1)}%`;
        bar.append(part);

        const item = makeElement("li", "", `${sector} ${share.toFixed(1)}%`);
        item.style.setProperty("--dot", colour);
        legend.append(item);
    });
}

const ORDER_STATUS = {
    trigger_pending: "Waiting for trigger",
    open: "Open",
    partially_filled: "Part filled",
    filled: "Executed",
    cancelled: "Cancelled",
    rejected: "Rejected"
};

const ORDER_TYPES = {
    limit: "Limit",
    market: "Market",
    stop_limit: "SL",
    stop_market: "SL-M"
};

function renderOrders(orders) {
    if (!orders.length) {
        tableMessage("ordersBody", 8, "No orders yet.");
        return;
    }

    const body = element("ordersBody");
    body.replaceChildren();
    for (const order of orders) {
        const row = document.createElement("tr");
        const time = new Date(Number(order.createdAtEpochMs))
            .toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
        const price = order.averagePricePaise
            ? `${formatPaise(order.averagePricePaise)} avg`
            : order.limitPricePaise ? formatPaise(order.limitPricePaise) : "Market";
        const trigger = order.triggerPricePaise ? ` · trig ${formatPaise(order.triggerPricePaise)}` : "";

        const status = makeElement("td", `order-status ${order.status}`, ORDER_STATUS[order.status] || order.status);
        if (order.statusReason) {
            status.title = order.statusReason;
        }

        const action = makeElement("td");
        if (["trigger_pending", "open", "partially_filled"].includes(order.status)) {
            const modify = makeElement("button", "link-button", "Modify");
            modify.type = "button";
            modify.addEventListener("click", () => openModifyForm(row, order));
            action.append(modify, " ");

            const cancel = makeElement("button", "link-button", "Cancel");
            cancel.type = "button";
            cancel.addEventListener("click", async () => {
                cancel.disabled = true;
                try {
                    await apiRequest(`/api/trading/orders/${encodeURIComponent(order.orderId)}/cancel`, { method: "POST" });
                    setFeedback("orderFeedback", "Order cancelled. Blocked funds or shares released.", "success");
                }
                catch (error) {
                    setFeedback("orderFeedback", error.message, "error");
                }
                await Promise.all([loadPortfolio(), loadInstrument()]);
            });
            action.append(cancel);
        }

        row.append(
            makeElement("td", "", time),
            makeElement("td", "", order.symbol),
            makeElement("td", order.side === "buy" ? "gain" : "loss", order.side.toUpperCase()),
            makeElement("td", "", `${ORDER_TYPES[order.orderType] || order.orderType} · ${order.validity.toUpperCase()}`),
            makeElement("td", "", `${order.filledQuantity}/${order.quantity}`),
            makeElement("td", "", price + trigger),
            status,
            action
        );
        body.append(row);
    }
}

function openModifyForm(row, order) {
    const existing = row.nextElementSibling;
    if (existing && existing.classList.contains("modify-row")) {
        existing.remove();
        return;
    }

    const formRow = makeElement("tr", "modify-row");
    const cell = makeElement("td");
    cell.colSpan = 8;
    const form = makeElement("form", "modify-form");

    const field = (label, value) => {
        const wrap = makeElement("label", "", label);
        const input = document.createElement("input");
        input.type = "text";
        input.value = value;
        wrap.append(input);
        form.append(wrap);
        return input;
    };

    const quantity = field("Quantity", order.quantity);
    const price = order.limitPricePaise ? field("Price (₹)", (Number(order.limitPricePaise) / 100).toFixed(2)) : null;
    const trigger = order.status === "trigger_pending" && order.triggerPricePaise
        ? field("Trigger (₹)", (Number(order.triggerPricePaise) / 100).toFixed(2)) : null;

    const save = makeElement("button", "secondary-button", "Save");
    save.type = "submit";
    form.append(save, makeElement("small", "", "Lowering only the quantity keeps your place in the queue."));

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const body = {};
        try {
            if (quantity.value.trim() !== String(order.quantity)) {
                if (!/^\d+$/.test(quantity.value.trim())) {
                    throw new Error("Quantity must be a whole number.");
                }
                body.quantity = quantity.value.trim();
            }
            if (price) {
                const paise = parseRupeesToPaise(price.value);
                if (paise !== order.limitPricePaise) body.limitPricePaise = paise;
            }
            if (trigger) {
                const paise = parseRupeesToPaise(trigger.value);
                if (paise !== order.triggerPricePaise) body.triggerPricePaise = paise;
            }
            if (!Object.keys(body).length) {
                throw new Error("Change the quantity or price first.");
            }
            const result = await apiRequest(`/api/trading/orders/${encodeURIComponent(order.orderId)}/modify`, {
                method: "POST",
                body: JSON.stringify(body)
            });
            setFeedback("orderFeedback", result.data.message, "success");
        }
        catch (error) {
            setFeedback("orderFeedback", error.message, "error");
            return;
        }
        await Promise.all([loadPortfolio(), loadInstrument()]);
    });

    cell.append(form);
    formRow.append(cell);
    row.after(formRow);
}

function renderTrades(trades) {
    if (!trades.length) {
        tableMessage("tradesBody", 7, "No trades yet.");
        return;
    }

    const body = element("tradesBody");
    body.replaceChildren();
    for (const trade of trades) {
        const row = document.createElement("tr");
        const time = new Date(Number(trade.executedAtEpochMs))
            .toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
        const charges = makeElement("td", "", formatPaise(trade.charges.totalPaise));
        charges.title =
            `STT ${formatPaise(trade.charges.sttPaise)} · Exchange ${formatPaise(trade.charges.exchangePaise)} · ` +
            `SEBI ${formatPaise(trade.charges.sebiPaise)} · Stamp ${formatPaise(trade.charges.stampDutyPaise)} · ` +
            `GST ${formatPaise(trade.charges.gstPaise)} · Brokerage ${formatPaise(trade.charges.brokeragePaise)}`;
        row.append(
            makeElement("td", "", time),
            makeElement("td", "", trade.symbol),
            makeElement("td", trade.side === "buy" ? "gain" : "loss", trade.side.toUpperCase()),
            makeElement("td", "", `${trade.quantity} × ${formatPaise(trade.pricePaise)}`),
            charges,
            makeElement("td", pnlClass(trade.netAmountPaise), formatSignedPaise(trade.netAmountPaise)),
            makeElement("td", "", trade.settlementDate)
        );
        body.append(row);
    }
}

async function submitFunds(event) {
    event.preventDefault();
    const direction = event.submitter?.dataset.direction || "add";

    let amountPaise;
    try {
        amountPaise = parseRupeesToPaise(element("fundsAmount").value);
    }
    catch (error) {
        setFeedback("fundsFeedback", error.message, "error");
        return;
    }

    const upiPin = element("fundsPin").value.trim();
    if (!/^\d{4}(\d{2})?$/.test(upiPin)) {
        setFeedback("fundsFeedback", "Enter your 4 or 6 digit UPI PIN.", "error");
        return;
    }

    try {
        const result = await apiRequest("/api/trading/funds", {
            method: "POST",
            body: JSON.stringify({ direction, amountPaise, upiPin })
        });
        setFeedback("fundsFeedback", result.data.message, "success");
        element("fundsAmount").value = "";
    }
    catch (error) {
        setFeedback("fundsFeedback", error.message, "error");
    }
    finally {
        element("fundsPin").value = "";
    }

    await Promise.all([loadPortfolio(), loadMyAccount()]);
}

function showPortfolioTab(tabId) {
    for (const button of document.querySelectorAll(".tab-button")) {
        button.classList.toggle("active", button.dataset.tab === tabId);
    }
    for (const pane of document.querySelectorAll(".portfolio-pane")) {
        pane.classList.toggle("is-hidden", pane.id !== tabId);
    }
}

// =============================================
// Milestone 33: Customer actions on payments
// =============================================

const REVIEW_NOTES = {
    approved: "Approved after a fraud check.",
    rejected: "Declined by the fraud team. No money moved.",
    expired: "Not reviewed in time, so it was declined. No money moved.",
    cancelled: "You cancelled this payment. No money moved."
};

const COMPLAINT_NOTES = {
    open: "Reported as fraud. Under investigation.",
    refunded: "Reported as fraud. Refund issued.",
    rejected: "Reported as fraud. Complaint closed after review."
};

function historyNote(item) {
    if (item.complaintStatus) {
        return COMPLAINT_NOTES[item.complaintStatus] || "";
    }
    if (item.reviewDecision) {
        return REVIEW_NOTES[item.reviewDecision] || "";
    }
    if (item.status === "pending") {
        return "Held for a fraud check. No money has moved yet.";
    }
    return "";
}

function historyAction(label, handler) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "link-button history-action";
    button.textContent = label;
    button.addEventListener("click", handler);
    return button;
}

async function cancelHeldPayment(item) {
    try {
        await apiRequest(`/api/payments/${encodeURIComponent(item.transactionId)}/cancel`, {
            method: "POST"
        });
        setFeedback("paymentFeedback", "Payment cancelled. No money moved.", "success");
    }
    catch (error) {
        setFeedback("paymentFeedback", error.message, "error");
    }
    await loadMyAccount();
}

function openComplaintForm(row, item) {
    if (row.querySelector(".complaint-form")) {
        return;
    }

    const form = document.createElement("form");
    form.className = "complaint-form";

    const label = document.createElement("label");
    label.textContent = "What happened? (Also call the cyber-crime helpline 1930 straight away.)";
    const text = document.createElement("textarea");
    text.rows = 3;
    text.maxLength = 1000;
    text.required = true;
    text.placeholder = "e.g. A caller said he was from my bank and asked me to pay to unblock my account.";
    label.append(text);

    const actions = document.createElement("div");
    actions.className = "complaint-actions";
    const submit = document.createElement("button");
    submit.type = "submit";
    submit.className = "secondary-button danger";
    submit.textContent = "Report payment";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "link-button";
    cancel.textContent = "Cancel";
    cancel.addEventListener("click", () => form.remove());
    actions.append(submit, cancel);

    form.append(label, actions);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        submit.disabled = true;
        try {
            const result = await apiRequest("/api/complaints", {
                method: "POST",
                body: JSON.stringify({
                    transactionId: item.transactionId,
                    description: text.value.trim()
                })
            });
            setFeedback("paymentFeedback", result.data.message, "success");
            await loadMyAccount();
        }
        catch (error) {
            submit.disabled = false;
            setFeedback("paymentFeedback", error.message, "error");
        }
    });

    row.append(form);
    text.focus();
}

// =============================================
// Milestone 33: Fraud Monitoring (administrators)
// =============================================

const RULE_NAMES = {
    high_value_transaction: "High value",
    transaction_velocity: "Velocity",
    repeated_payment: "Repeated payment",
    unusual_spending: "Unusual spending",
    suspicious_recipient: "Suspicious recipient",
    blacklisted_account: "Blacklisted account",
    receiver_fan_out: "Receiver fan-out",
    fraud_ring: "Fraud ring",
    pass_through: "Pass-through (mule)",
    shared_device: "Shared device",
    lookalike_payee: "Lookalike payee"
};

function ruleName(code) {
    return RULE_NAMES[code] || code;
}

function relativeHours(epochMs) {
    const minutes = Math.round((Number(epochMs) - Date.now()) / 60000);
    const absolute = Math.abs(minutes);
    if (absolute < 1) {
        return "just now";
    }
    const text = absolute < 60
        ? `${absolute} min`
        : `${Math.round(absolute / 60)} h`;
    return minutes >= 0 ? `in ${text}` : `${text} ago`;
}

function makeElement(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
        node.className = className;
    }
    if (text !== undefined) {
        node.textContent = text;
    }
    return node;
}

async function loadFraudMonitoring() {
    if (!currentUser || String(currentUser.role).toLowerCase() !== "admin") {
        return;
    }

    try {
        const [dashboard, reviews, complaints, audit] = await Promise.all([
            apiRequest("/api/admin/fraud/dashboard"),
            apiRequest("/api/admin/reviews?limit=50"),
            apiRequest("/api/admin/complaints"),
            apiRequest("/api/admin/audit?limit=20")
        ]);

        renderFraudKpis(dashboard.data);
        renderHourly(dashboard.data.hourly || []);
        renderTopRules(dashboard.data);
        renderFrozen(dashboard.data.frozenAccounts || []);
        renderReviewQueue(reviews.data);
        renderComplaints(complaints.data.complaints || []);
        renderAudit(audit.data.entries || []);
    }
    catch (error) {
        setFeedback("reviewFeedback", `Fraud monitoring could not be loaded: ${error.message}`, "error");
    }
}

function renderFraudKpis(data) {
    setText("kpiPending", formatNumber(data.pendingReviews));
    setText("kpiPendingAmount", `${formatPaise(data.pendingAmountPaise)} on hold for review`);
    setText("kpiHeld", formatNumber(data.heldLast24Hours));
    const total = Number(data.paymentsLast24Hours) || 0;
    const rate = total ? ((Number(data.heldLast24Hours) / total) * 100).toFixed(1) : "0.0";
    setText("kpiHeldRate", `${rate}% of ${formatNumber(total)} payments`);
    setText("kpiComplaints", formatNumber(data.openComplaints));
    setText("kpiLien", `${formatPaise(data.totalLienPaise)} under lien`);
    setText("kpiRefunded", formatPaise(data.refundedLast30DaysPaise));
    setText("kpiFrozen", formatNumber((data.frozenAccounts || []).length));
    setText("kpiRings", `${formatNumber(data.fraudRings)} fraud ring(s) detected`);
    setText(
        "reviewQueueNote",
        `Highest risk first. Payments not reviewed within ${data.reviewExpiryHours} hours are declined automatically.`
    );
}

function renderHourly(hourly) {
    const container = element("fraudHourly");
    container.replaceChildren();

    const maximum = Math.max(1, ...hourly.map((bucket) => Number(bucket.payments)));

    hourly.forEach((bucket, index) => {
        const column = makeElement("div", "hour-column");
        const hour = new Date(Number(bucket.hourStartEpochMs));
        column.title = `${hour.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" })}: ` +
            `${bucket.payments} payments, ${bucket.held} held`;

        const bars = makeElement("div", "hour-bars");
        const total = makeElement("span", "hour-bar total");
        total.style.height = `${(Number(bucket.payments) / maximum) * 100}%`;
        const held = makeElement("span", "hour-bar held");
        held.style.height = `${(Number(bucket.held) / maximum) * 100}%`;
        bars.append(total, held);

        const label = makeElement("small", "hour-label",
            index % 4 === 0 ? String(hour.getHours()).padStart(2, "0") : "");
        column.append(bars, label);
        container.append(column);
    });
}

function renderTopRules(data) {
    const list = element("fraudTopRules");
    list.replaceChildren();

    const rules = data.topRulesLast7Days || [];
    const maximum = Math.max(1, ...rules.map((item) => Number(item.count)));

    if (!rules.length) {
        list.append(makeElement("li", "empty-table", "No rules triggered this week."));
    }

    for (const item of rules) {
        const row = makeElement("li");
        const name = makeElement("span", "bar-name", ruleName(item.rule));
        const track = makeElement("span", "bar-track");
        const fill = makeElement("span", "bar-fill");
        fill.style.width = `${(Number(item.count) / maximum) * 100}%`;
        track.append(fill);
        const count = makeElement("span", "bar-count", formatNumber(item.count));
        row.append(name, track, count);
        list.append(row);
    }

    const decisions = (data.decisionsLast24Hours || [])
        .map((item) => `${item.count} ${item.decision}`)
        .join(" · ");
    setText("fraudDecisions", decisions
        ? `Decisions in the last 24 hours: ${decisions}`
        : "No review decisions in the last 24 hours.");
}

function renderReviewQueue(data) {
    const container = element("reviewQueue");
    container.replaceChildren();

    const payments = data.payments || [];

    if (!payments.length) {
        container.append(makeElement("p", "empty-table", "No payments are waiting for review."));
        return;
    }

    for (const payment of payments) {
        const card = makeElement("div", "case-card");

        const head = makeElement("div", "case-head");
        head.append(
            makeElement("strong", "case-amount", formatPaise(payment.amountPaise)),
            makeElement("span", `risk-badge risk-${payment.riskLevel}`,
                `${payment.riskLevel} · ${payment.riskScore}`)
        );

        const parties = makeElement("p", "case-parties",
            `${payment.senderName || "—"} (${payment.senderUpiId || payment.senderAccountId}) → ` +
            `${payment.receiverName || "—"} (${payment.receiverUpiId || payment.receiverAccountId})`);

        const rules = makeElement("div", "case-rules");
        for (const rule of payment.rules || []) {
            const chip = makeElement("span", "rule-chip", `${ruleName(rule.rule)} +${rule.riskPoints}`);
            chip.title = rule.description;
            rules.append(chip);
        }

        const timing = makeElement("small", "case-meta",
            `Held ${relativeHours(payment.heldAtEpochMs)} · declined automatically ` +
            `${relativeHours(payment.expiresAtEpochMs)} · ref ${payment.transactionId}`);

        const actions = makeElement("div", "case-actions");
        const note = document.createElement("input");
        note.type = "text";
        note.maxLength = 500;
        note.placeholder = "Note (required to reject)";
        note.setAttribute("aria-label", `Note for payment ${payment.transactionId}`);

        const approve = makeElement("button", "secondary-button approve", "Approve");
        approve.type = "button";
        const reject = makeElement("button", "secondary-button danger", "Reject");
        reject.type = "button";

        const decide = async (action) => {
            if (action === "reject" && !note.value.trim()) {
                setFeedback("reviewFeedback", "Write a note explaining the rejection.", "error");
                note.focus();
                return;
            }
            approve.disabled = true;
            reject.disabled = true;
            try {
                const result = await apiRequest(
                    `/api/admin/reviews/${encodeURIComponent(payment.transactionId)}/${action}`,
                    { method: "POST", body: JSON.stringify({ note: note.value.trim() }) }
                );
                setFeedback("reviewFeedback", result.data.message, "success");
            }
            catch (error) {
                setFeedback("reviewFeedback", error.message, "error");
            }
            await loadFraudMonitoring();
        };

        approve.addEventListener("click", () => decide("approve"));
        reject.addEventListener("click", () => decide("reject"));
        actions.append(note, approve, reject);

        card.append(head, parties, rules, timing, actions);
        container.append(card);
    }
}

function renderComplaints(complaints) {
    const container = element("complaintQueue");
    container.replaceChildren();

    if (!complaints.length) {
        container.append(makeElement("p", "empty-table", "No open complaints."));
        return;
    }

    for (const complaint of complaints) {
        const card = makeElement("div", "case-card");

        const head = makeElement("div", "case-head");
        head.append(
            makeElement("strong", "case-amount", formatPaise(complaint.amountPaise)),
            makeElement("span", "risk-badge risk-high",
                `${formatPaise(complaint.lienPaise)} on hold`)
        );

        const parties = makeElement("p", "case-parties",
            `${complaint.senderUpiId} paid ${complaint.receiverName || "—"} (${complaint.receiverUpiId})`);
        const story = makeElement("p", "case-story", `"${complaint.description}"`);
        const meta = makeElement("small", "case-meta",
            `Reported ${relativeHours(complaint.createdAtEpochMs)} · payment ref ${complaint.transactionId} · ` +
            `receiver account ${complaint.receiverAccountId}`);

        const actions = makeElement("div", "case-actions");
        const note = document.createElement("input");
        note.type = "text";
        note.maxLength = 500;
        note.placeholder = "Decision note (required)";
        note.setAttribute("aria-label", `Note for complaint ${complaint.complaintId}`);

        const refund = makeElement("button", "secondary-button approve", "Refund");
        refund.type = "button";
        const reject = makeElement("button", "secondary-button", "Reject");
        reject.type = "button";

        const resolve = async (action) => {
            if (!note.value.trim()) {
                setFeedback("complaintFeedback", "Write a note explaining the decision.", "error");
                note.focus();
                return;
            }
            refund.disabled = true;
            reject.disabled = true;
            try {
                const result = await apiRequest(
                    `/api/admin/complaints/${encodeURIComponent(complaint.complaintId)}/${action}`,
                    { method: "POST", body: JSON.stringify({ note: note.value.trim() }) }
                );
                setFeedback("complaintFeedback", result.data.message, "success");
            }
            catch (error) {
                setFeedback("complaintFeedback", error.message, "error");
            }
            await loadFraudMonitoring();
        };

        refund.addEventListener("click", () => resolve("refund"));
        reject.addEventListener("click", () => resolve("reject"));
        actions.append(note, refund, reject);

        card.append(head, parties, story, meta, actions);
        container.append(card);
    }
}

function renderFrozen(accounts) {
    const list = element("frozenList");
    list.replaceChildren();

    for (const account of accounts) {
        const item = makeElement("li");
        item.append(
            makeElement("strong", "", `${account.upiId || account.accountId}`),
            makeElement("span", "", ` · ${account.reason} · frozen ${relativeHours(account.frozenAtEpochMs)}`)
        );
        item.title = `Account ${account.accountId}`;
        list.append(item);
    }
}

function renderAudit(entries) {
    const list = element("auditList");
    list.replaceChildren();

    if (!entries.length) {
        list.append(makeElement("li", "empty-table", "No actions yet."));
    }

    for (const entry of entries) {
        const item = makeElement("li");
        item.append(
            makeElement("code", "", entry.action),
            makeElement("span", "", ` ${entry.targetType} ${entry.targetId} by ${entry.actor}`),
            makeElement("small", "", ` · ${relativeHours(entry.createdAtEpochMs)}`)
        );
        if (entry.details) {
            item.title = entry.details;
        }
        list.append(item);
    }
}

async function submitFreeze(event) {
    event.preventDefault();

    const action = event.submitter?.dataset.action || "freeze";
    const accountId = element("freezeAccountId").value.trim();
    const reason = element("freezeReason").value.trim();

    if (!/^\d{1,20}$/.test(accountId)) {
        setFeedback("freezeFeedback", "Enter an account number.", "error");
        return;
    }

    if (action === "freeze" && !reason) {
        setFeedback("freezeFeedback", "A reason is required to freeze an account.", "error");
        return;
    }

    try {
        const result = await apiRequest(
            `/api/admin/accounts/${accountId}/${action}`,
            { method: "POST", body: JSON.stringify(reason ? { reason } : {}) }
        );
        setFeedback("freezeFeedback", result.data.message, "success");
        element("freezeReason").value = "";
    }
    catch (error) {
        setFeedback("freezeFeedback", error.message, "error");
    }
    await loadFraudMonitoring();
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
element("fraudRefreshButton").addEventListener("click", loadFraudMonitoring);
element("freezeForm").addEventListener("submit", submitFreeze);
element("orderForm").addEventListener("submit", submitOrder);
element("watchToggle").addEventListener("click", toggleWatch);
element("alertForm").addEventListener("submit", submitAlert);
element("watchSearch").addEventListener("input", renderWatchlist);
element("sectorFilter").addEventListener("change", renderWatchlist);
for (const tab of document.querySelectorAll(".watch-tab:not(.surveillance-tab)")) {
    tab.addEventListener("click", () => {
        watchView = tab.dataset.view;
        for (const other of document.querySelectorAll(".watch-tab:not(.surveillance-tab)")) {
            other.classList.toggle("active", other === tab);
        }
        renderWatchlist();
    });
}
element("fundsForm").addEventListener("submit", submitFunds);
element("sideBuy").addEventListener("click", () => setOrderSide("buy"));
element("sideSell").addEventListener("click", () => setOrderSide("sell"));
element("orderType").addEventListener("change", updateOrderTypeFields);
for (const id of ["orderQuantity", "orderPrice", "orderTrigger"]) {
    element(id).addEventListener("input", updateOrderEstimate);
}
for (const button of document.querySelectorAll(".tab-button")) {
    button.addEventListener("click", () => showPortfolioTab(button.dataset.tab));
}

// =============================================
// Milestone 35: Market Surveillance (administrators)
// =============================================

const SURVEILLANCE_TYPES = {
    wash_trade: "Wash trade",
    circular_trading: "Circular trading",
    spoofing: "Spoofing / layering",
    high_order_to_trade: "High order-to-trade",
    pump_and_dump: "Pump and dump",
    client_concentration: "Client concentration",
    unusual_volume: "Unusual volume",
    insider_trading: "Insider trading"
};

let surveillanceStatus = "active";

function scoreClass(score) {
    const value = Number(score) || 0;
    return value >= 75 ? "risk-high" : value >= 55 ? "risk-medium" : "";
}

async function loadSurveillance() {
    if (!currentUser || String(currentUser.role).toLowerCase() !== "admin") {
        return;
    }

    try {
        const [dashboard, alerts] = await Promise.all([
            apiRequest("/api/admin/surveillance/dashboard"),
            apiRequest(`/api/admin/surveillance/alerts?status=${surveillanceStatus}&limit=100`)
        ]);
        renderSurveillanceDashboard(dashboard.data);
        renderMarketControls(dashboard.data);
        renderSurveillanceAlerts(alerts.data.alerts || []);
        loadInsiders();
    }
    catch (error) {
        setFeedback("surveillanceFeedback", `Market surveillance could not be loaded: ${error.message}`, "error");
    }
}

function renderSurveillanceDashboard(data) {
    setText("survOpen", formatNumber(data.open));
    setText("survLast24", `${formatNumber(data.last24Hours)} raised in the last 24 hours`);
    setText("survInvestigating", formatNumber(data.investigating));
    setText("survEscalated", formatNumber(data.escalated));
    setText("survAsm", formatNumber((data.asmStocks || []).length));
    setText("survSuspended", formatNumber((data.suspendedAccounts || []).length));
    setText("survClosed", `${formatNumber(data.closed)} alert(s) closed`);

    const bars = element("surveillanceByType");
    bars.replaceChildren();
    const byType = data.activeByType || {};
    const maximum = Math.max(1, ...Object.values(byType).map(Number));
    for (const [type, label] of Object.entries(SURVEILLANCE_TYPES)) {
        const count = Number(byType[type]) || 0;
        const row = makeElement("li");
        const track = makeElement("span", "bar-track");
        const fill = makeElement("span", "bar-fill");
        fill.style.width = `${(count / maximum) * 100}%`;
        track.append(fill);
        row.append(makeElement("span", "bar-name", label), track, makeElement("span", "bar-count", formatNumber(count)));
        bars.append(row);
    }

    const asmList = element("asmList");
    asmList.replaceChildren();
    if (!(data.asmStocks || []).length) {
        asmList.append(makeElement("li", "empty-table", "No stocks under ASM."));
    }
    for (const stock of data.asmStocks || []) {
        const item = makeElement("li");
        item.append(
            makeElement("strong", "", `${stock.symbol} `),
            makeElement("span", "asm-badge", stock.stage.toUpperCase()),
            makeElement("span", "", ` band ${formatPaise(stock.bandLowerPaise)} – ${formatPaise(stock.bandUpperPaise)}` +
                (stock.reason ? ` · ${stock.reason}` : ""))
        );
        asmList.append(item);
    }

    const suspended = element("suspendedList");
    suspended.replaceChildren();
    for (const account of data.suspendedAccounts || []) {
        const item = makeElement("li");
        item.append(
            makeElement("strong", "", `${account.username} (user ${account.userId})`),
            makeElement("span", "", ` · ${account.reason || "—"} · suspended ${relativeHours(account.sinceEpochMs)}`)
        );
        suspended.append(item);
    }
}

function renderSurveillanceAlerts(alerts) {
    const container = element("surveillanceAlerts");
    container.replaceChildren();

    if (!alerts.length) {
        container.append(makeElement("p", "empty-table",
            surveillanceStatus === "active" ? "No active alerts. Run a scan to check recent trading." : "No alerts."));
        return;
    }

    for (const alert of alerts) {
        const card = makeElement("div", "case-card");

        const head = makeElement("div", "case-head");
        head.append(
            makeElement("strong", "case-amount",
                `${SURVEILLANCE_TYPES[alert.type] || alert.type}${alert.symbol ? ` · ${alert.symbol}` : ""}`),
            makeElement("span", `risk-badge ${scoreClass(alert.score)}`, `Score ${alert.score} · ${alert.status}`)
        );

        const users = [alert.userId ? `${alert.username || "user"} (${alert.userId})` : null,
                       ...(alert.relatedUsers || []).map((id) => `user ${id}`)].filter(Boolean);
        const parties = makeElement("p", "case-parties", `Traders: ${users.join(", ") || "—"}`);
        const story = makeElement("p", "case-story", alert.details);
        const meta = makeElement("small", "case-meta",
            `Raised ${relativeHours(alert.createdAtEpochMs)} · alert ${alert.alertId}` +
            (alert.note ? ` · note: ${alert.note}` : ""));
        card.append(head, parties, story, meta);

        if (alert.status !== "closed") {
            const actions = makeElement("div", "case-actions");
            const note = document.createElement("input");
            note.type = "text";
            note.maxLength = 500;
            note.placeholder = "Note (required to escalate or close)";
            note.setAttribute("aria-label", `Note for alert ${alert.alertId}`);

            const buttons = [];
            const act = async (action) => {
                if (action !== "investigate" && !note.value.trim()) {
                    setFeedback("surveillanceFeedback", "Write a note explaining the decision.", "error");
                    note.focus();
                    return;
                }
                buttons.forEach((button) => { button.disabled = true; });
                try {
                    const result = await apiRequest(
                        `/api/admin/surveillance/alerts/${encodeURIComponent(alert.alertId)}/${action}`,
                        { method: "POST", body: JSON.stringify(note.value.trim() ? { note: note.value.trim() } : {}) }
                    );
                    setFeedback("surveillanceFeedback", result.data.message, "success");
                }
                catch (error) {
                    setFeedback("surveillanceFeedback", error.message, "error");
                }
                await loadSurveillance();
            };

            const addButton = (label, action, className) => {
                const button = makeElement("button", `secondary-button ${className}`, label);
                button.type = "button";
                button.addEventListener("click", () => act(action));
                buttons.push(button);
            };
            if (alert.status === "open") {
                addButton("Investigate", "investigate", "");
            }
            if (alert.status !== "escalated") {
                addButton("Escalate", "escalate", "danger");
            }
            addButton("Close", "close", "approve");

            if (alert.userId) {
                const suspend = makeElement("button", "secondary-button danger", "Suspend trader");
                suspend.type = "button";
                suspend.addEventListener("click", () => {
                    element("suspendUserId").value = alert.userId;
                    element("suspendReason").value =
                        `${SURVEILLANCE_TYPES[alert.type] || alert.type}${alert.symbol ? ` in ${alert.symbol}` : ""}`;
                    element("suspendUserId").scrollIntoView({ behavior: "smooth", block: "center" });
                    element("suspendReason").focus();
                });
                buttons.push(suspend);
            }

            actions.append(note, ...buttons);
            card.append(actions);
        }

        container.append(card);
    }
}

async function runSurveillanceScan() {
    const button = element("surveillanceScanButton");
    button.disabled = true;
    try {
        const result = await apiRequest("/api/admin/surveillance/scan", { method: "POST" });
        const data = result.data;
        const changes = (data.stageChanges || []).map((change) => `${change.symbol} → ${change.stage.toUpperCase()}`);
        setFeedback("surveillanceFeedback",
            `Scanned ${formatNumber(data.ordersScanned)} orders and ${formatNumber(data.tradesScanned)} trades: ` +
            `${(data.newAlerts || []).length} new alert(s)` +
            (changes.length ? `; ASM: ${changes.join(", ")}` : "") + ".",
            "success");
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
    finally {
        button.disabled = false;
    }
    await loadSurveillance();
    refreshMarkets();
}

async function submitAsm(event) {
    event.preventDefault();
    const symbol = element("asmSymbol").value.trim().toUpperCase();
    const stage = element("asmStage").value;
    const reason = element("asmReason").value.trim();

    if (!symbol) {
        setFeedback("surveillanceFeedback", "Enter a stock symbol.", "error");
        return;
    }
    if (stage !== "none" && !reason) {
        setFeedback("surveillanceFeedback", "A reason is required to put a stock under ASM.", "error");
        return;
    }

    try {
        const result = await apiRequest("/api/admin/surveillance/asm", {
            method: "POST",
            body: JSON.stringify(reason ? { symbol, stage, reason } : { symbol, stage })
        });
        setFeedback("surveillanceFeedback", result.data.message, "success");
        element("asmReason").value = "";
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
    await loadSurveillance();
    refreshMarkets();
}

async function submitSuspension(event) {
    event.preventDefault();
    const action = event.submitter?.dataset.action || "suspend";
    const userId = element("suspendUserId").value.trim();
    const reason = element("suspendReason").value.trim();

    if (!/^\d{1,20}$/.test(userId)) {
        setFeedback("surveillanceFeedback", "Enter a user ID.", "error");
        return;
    }
    if (!reason) {
        setFeedback("surveillanceFeedback", "A reason is required.", "error");
        return;
    }

    try {
        const result = await apiRequest(`/api/admin/surveillance/users/${userId}/${action}`, {
            method: "POST",
            body: JSON.stringify({ reason })
        });
        setFeedback("surveillanceFeedback", result.data.message, "success");
        element("suspendReason").value = "";
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
    await loadSurveillance();
}

element("surveillanceRefreshButton").addEventListener("click", loadSurveillance);
element("surveillanceScanButton").addEventListener("click", runSurveillanceScan);
element("asmForm").addEventListener("submit", submitAsm);
element("suspendForm").addEventListener("submit", submitSuspension);
for (const tab of document.querySelectorAll(".surveillance-tab")) {
    tab.addEventListener("click", () => {
        surveillanceStatus = tab.dataset.status;
        for (const other of document.querySelectorAll(".surveillance-tab")) {
            other.classList.toggle("active", other === tab);
        }
        loadSurveillance();
    });
}

// =============================================
// Milestone 35: kill switch (customer) and market controls (administrators)
// =============================================

function istTime(epochMs) {
    return new Date(Number(epochMs)).toLocaleString("en-IN", {
        timeZone: "Asia/Kolkata", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"
    });
}

function renderKillSwitch(untilEpochMs) {
    const active = Boolean(untilEpochMs) && Number(untilEpochMs) > Date.now();
    const notice = element("killSwitchNotice");
    notice.classList.toggle("is-hidden", !active);
    notice.classList.toggle("frozen", active);
    element("killSwitchButton").disabled = active;
    if (active) {
        notice.textContent = `Kill switch is on: you cannot place orders until ${istTime(untilEpochMs)} IST.`;
    }
}

async function activateKillSwitch() {
    if (!window.confirm("Cancel ALL your open orders and stop trading until the next trading day? This cannot be undone today.")) {
        return;
    }
    try {
        const result = await apiRequest("/api/trading/kill-switch", {
            method: "POST",
            body: JSON.stringify({ confirm: true })
        });
        setFeedback("fundsFeedback", result.data.message, "success");
        renderKillSwitch(result.data.untilEpochMs);
    }
    catch (error) {
        setFeedback("fundsFeedback", error.message, "error");
    }
    refreshMarkets();
    loadPortfolio();
}

element("killSwitchButton").addEventListener("click", activateKillSwitch);

function renderMarketControls(dashboard) {
    const banner = element("marketHaltBanner");
    banner.classList.toggle("is-hidden", !dashboard.marketHalt);
    if (dashboard.marketHalt) {
        banner.textContent = `Whole market halted until ${istTime(dashboard.marketHalt.untilEpochMs)} IST: ${dashboard.marketHalt.reason}`;
    }

    const halted = element("haltedList");
    halted.replaceChildren();
    for (const stock of dashboard.haltedStocks || []) {
        const item = makeElement("li");
        item.append(makeElement("strong", "", `${stock.symbol} `), makeElement("span", "", `halted · ${stock.reason || "—"}`));
        halted.append(item);
    }

    const windows = element("windowList");
    windows.replaceChildren();
    for (const symbol of dashboard.closedTradingWindows || []) {
        const item = makeElement("li");
        item.append(makeElement("strong", "", `${symbol} `), makeElement("span", "", "trading window closed"));
        windows.append(item);
    }
}

async function loadInsiders() {
    try {
        const result = await apiRequest("/api/admin/surveillance/insiders");
        const list = element("insiderList");
        list.replaceChildren();
        const people = result.data.designatedPersons || [];
        if (!people.length) {
            list.append(makeElement("li", "empty-table", "No designated persons."));
        }
        for (const person of people) {
            const item = makeElement("li");
            const remove = makeElement("button", "secondary-button", "Remove");
            remove.type = "button";
            remove.addEventListener("click", async () => {
                try {
                    const removed = await apiRequest("/api/admin/surveillance/insiders/remove", {
                        method: "POST",
                        body: JSON.stringify({ userId: person.userId, symbol: person.symbol })
                    });
                    setFeedback("surveillanceFeedback", removed.data.message, "success");
                }
                catch (error) {
                    setFeedback("surveillanceFeedback", error.message, "error");
                }
                loadInsiders();
            });
            item.append(
                makeElement("strong", "", `${person.symbol} `),
                makeElement("span", "", `${person.username} (user ${person.userId}) · ${person.relation} `),
                remove
            );
            list.append(item);
        }
    }
    catch (error) {
        setFeedback("surveillanceFeedback", `Designated persons could not be loaded: ${error.message}`, "error");
    }
}

async function submitHalt(event) {
    event.preventDefault();
    const action = event.submitter?.dataset.action || "halt";
    const symbol = element("haltSymbol").value.trim().toUpperCase();
    const minutes = element("haltMinutes").value.trim();
    const reason = element("haltReason").value.trim();

    if (action === "halt" && !reason) {
        setFeedback("surveillanceFeedback", "A reason is required to halt trading.", "error");
        return;
    }
    if (action === "halt" && !symbol && !/^\d{1,3}$/.test(minutes)) {
        setFeedback("surveillanceFeedback", "Enter the minutes for a market-wide halt.", "error");
        return;
    }
    if (action === "halt" && !symbol &&
        !window.confirm(`Halt trading in EVERY stock for ${minutes} minute(s)?`)) {
        return;
    }

    const body = { reason };
    if (symbol) {
        body.symbol = symbol;
    }
    else if (action === "halt") {
        body.minutes = minutes;
    }

    try {
        const result = await apiRequest(`/api/admin/surveillance/${action}`, {
            method: "POST",
            body: JSON.stringify(body)
        });
        setFeedback("surveillanceFeedback", result.data.message, "success");
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
    await loadSurveillance();
    refreshMarkets();
}

async function submitTradingWindow(event) {
    event.preventDefault();
    const closed = (event.submitter?.dataset.action || "close") === "close";
    const symbol = element("windowSymbol").value.trim().toUpperCase();
    const reason = element("windowReason").value.trim();
    if (!symbol || (closed && !reason)) {
        setFeedback("surveillanceFeedback", closed ? "Enter the symbol and a reason." : "Enter the symbol.", "error");
        return;
    }
    try {
        const result = await apiRequest("/api/admin/surveillance/trading-window", {
            method: "POST",
            body: JSON.stringify(reason ? { symbol, closed, reason } : { symbol, closed })
        });
        setFeedback("surveillanceFeedback", result.data.message, "success");
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
    await loadSurveillance();
    refreshMarkets();
}

async function submitInsider(event) {
    event.preventDefault();
    const userId = element("insiderUserId").value.trim();
    const symbol = element("insiderSymbol").value.trim().toUpperCase();
    const relation = element("insiderRelation").value.trim();
    if (!/^\d{1,20}$/.test(userId) || !symbol || !relation) {
        setFeedback("surveillanceFeedback", "Enter the user ID, symbol and relation.", "error");
        return;
    }
    try {
        const result = await apiRequest("/api/admin/surveillance/insiders", {
            method: "POST",
            body: JSON.stringify({ userId, symbol, relation })
        });
        setFeedback("surveillanceFeedback", result.data.message, "success");
        element("insiderUserId").value = "";
        element("insiderRelation").value = "";
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
    loadInsiders();
}

element("haltForm").addEventListener("submit", submitHalt);
element("windowForm").addEventListener("submit", submitTradingWindow);
element("insiderForm").addEventListener("submit", submitInsider);

// =============================================
// Application Startup
// =============================================

// Prepare a transaction ID; the dashboard remains hidden until
// the API validates an existing session or the user signs in.
element("transactionId").value = generateTransactionId();

setAuthView("login");
restoreSession();
