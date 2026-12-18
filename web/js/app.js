"use strict";

// =============================================
// Configuration
// =============================================

const API_BASE = "http://127.0.0.1:8080";
const AUTH_TOKEN_KEY = "finshield.sessionToken";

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

async function apiRequest(path, options = {}) {
    const headers = {
        ...(options.body ? {
            "Content-Type": "application/json"
        } : {}),
        ...options.headers
    };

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
        throw new Error(
            data.error || `API request failed: HTTP ${response.status}`
        );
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

// =============================================
// Application Startup
// =============================================

// Prepare a transaction ID; the dashboard remains hidden until
// the API validates an existing session or the user signs in.
element("transactionId").value = generateTransactionId();

setAuthView("login");
restoreSession();
