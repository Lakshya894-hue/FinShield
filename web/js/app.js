"use strict";

// =============================================
// Configuration
// =============================================

const API_BASE = "http://127.0.0.1:8080";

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
    const response = await fetch(`${API_BASE}${path}`, {
        ...options,
        headers: {
            ...(options.body ? {
                "Content-Type": "application/json"
            } : {}),
            ...options.headers
        }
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
    if (dashboardRefreshInProgress) {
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

        const status = element("transactionStatus").value;

        const transaction = {
            transactionId,
            senderId,
            receiverId,
            amountPaise,
            status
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
            result
        });

        if (result === "recorded") {
            showFeedback(
                "Transaction successfully recorded in FinShield analytics.",
                "success"
            );
        }
        else if (result === "duplicate") {
            showFeedback(
                "Duplicate transaction detected. No analytics were updated.",
                "info"
            );
        }
        else {
            showFeedback(
                "Transaction ignored because its status is not successful.",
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

// Set the first transaction ID automatically.
element("transactionId").value =
    generateTransactionId();

// Load the dashboard from the REST API.
refreshDashboard();

// Refresh server-side metrics every five seconds.
setInterval(refreshDashboard, 5000);