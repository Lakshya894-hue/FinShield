"use strict";

// =============================================
// FinShield operations console (admin.html)
// Needs common.js. Platform analytics, fraud monitoring, market
// surveillance, market controls and corporate actions. Staff only; the
// API checks the role on every request as well.
// =============================================

const sessionTransactions = [];
let dashboardRefreshInProgress = false;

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
// Milestone 33: Fraud Monitoring (administrators)
// =============================================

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
element("fraudRefreshButton").addEventListener("click", loadFraudMonitoring);
element("freezeForm").addEventListener("submit", submitFreeze);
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
// ---------- Administrators: corporate actions ----------

function updateCorporateForm() {
    const type = element("corporateType").value;
    for (const field of document.querySelectorAll("#corporateForm .dividend-only")) {
        field.classList.toggle("is-hidden", type !== "dividend");
    }
    for (const field of document.querySelectorAll("#corporateForm .ratio-only")) {
        field.classList.toggle("is-hidden", type === "dividend");
    }
    setText("corporateToLabel", type === "bonus" ? "Get (bonus shares)" : "Become (shares)");
}

async function loadCorporateAdmin() {
    if (!currentUser || String(currentUser.role).toLowerCase() !== "admin") {
        return;
    }
    if (!element("corporateDate").value) {
        element("corporateDate").value = todayIst();
    }
    try {
        const result = await apiRequest("/api/admin/corporate-actions");
        const list = element("corporateList");
        list.replaceChildren();
        const actions = result.data.corporateActions || [];
        if (!actions.length) {
            list.append(makeElement("li", "empty-table", "No corporate actions."));
        }
        for (const action of actions.slice(0, 20)) {
            const li = makeElement("li");
            li.append(makeElement("strong", "", `${action.symbol} `),
                      makeElement("span", "", `${actionLabel(action)} · record date ${action.recordDate} · ${action.status} `));
            if (action.status === "announced") {
                for (const [label, verb] of [["Run", "execute"], ["Cancel", "cancel"]]) {
                    const button = makeElement("button", `secondary-button ${verb === "execute" ? "approve" : ""}`, label);
                    button.type = "button";
                    button.addEventListener("click", async () => {
                        if (verb === "execute" && action.type !== "dividend" &&
                            !window.confirm(`Run the ${action.type} of ${action.symbol}? Open orders and GTTs in it will be cancelled.`)) {
                            return;
                        }
                        try {
                            const done = await apiRequest(`/api/admin/corporate-actions/${action.actionId}/${verb}`, { method: "POST" });
                            setFeedback("surveillanceFeedback", done.data.message, "success");
                        }
                        catch (error) {
                            setFeedback("surveillanceFeedback", error.message, "error");
                        }
                        loadCorporateAdmin();
                        refreshMarkets();
                    });
                    li.append(button);
                }
            }
            list.append(li);
        }
    }
    catch (error) {
        setFeedback("surveillanceFeedback", `Corporate actions could not be loaded: ${error.message}`, "error");
    }
}

async function submitCorporateAction(event) {
    event.preventDefault();
    try {
        const type = element("corporateType").value;
        const body = {
            symbol: element("corporateSymbol").value.trim().toUpperCase(),
            type,
            recordDate: element("corporateDate").value
        };
        const notes = element("corporateNotes").value.trim();
        if (notes) body.notes = notes;
        if (type === "dividend") {
            body.dividendPerSharePaise = parseRupeesToPaise(element("corporateDividend").value);
        }
        else {
            body.ratioFrom = element("corporateFrom").value.trim();
            body.ratioTo = element("corporateTo").value.trim();
        }
        const result = await apiRequest("/api/admin/corporate-actions", { method: "POST", body: JSON.stringify(body) });
        setFeedback("surveillanceFeedback", result.data.message, "success");
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
    loadCorporateAdmin();
}

element("corporateType").addEventListener("change", updateCorporateForm);
element("corporateForm").addEventListener("submit", submitCorporateAction);
element("runScheduledButton").addEventListener("click", async () => {
    try {
        const result = await apiRequest("/api/admin/investor/run-scheduled", { method: "POST" });
        setFeedback("surveillanceFeedback",
            `SIP orders placed: ${result.data.sipOrders}, skipped: ${result.data.sipSkipped}, GTTs expired: ${result.data.gttsExpired}.`,
            "success");
    }
    catch (error) {
        setFeedback("surveillanceFeedback", error.message, "error");
    }
});

// =============================================
// Market watch for staff (Milestone 37)
// =============================================

async function refreshMarkets() {
    if (!currentUser) {
        return;
    }
    try {
        const [status, instruments] = await Promise.all([
            apiRequest("/api/market/status"),
            apiRequest("/api/market/instruments")
        ]);
        const pill = element("marketSession");
        pill.textContent = `${status.data.session} · ${status.data.message}`;
        pill.className = `market-session ${status.data.open ? "open" : "closed"}`;

        const body = element("marketWatchBody");
        body.replaceChildren();
        const quotes = instruments.data.instruments || [];
        const flagged = quotes.filter((quote) => quote.halted || quote.surveillanceStage !== "none" || quote.tradingWindowClosed);
        setText("marketWatchSummary",
            `${quotes.length} stocks · ${flagged.length} under a measure (ASM, halt or closed trading window)`);
        const sorted = [...flagged, ...quotes.filter((quote) => !flagged.includes(quote))];
        for (const quote of sorted) {
            const last = quote.lastPricePaise || quote.previousClosePaise;
            const change = quote.lastPricePaise
                ? (Number(quote.lastPricePaise) / Number(quote.previousClosePaise) - 1) * 100 : 0;
            const flags = makeElement("span", "");
            if (quote.halted) flags.append(makeElement("span", "circuit lower", "HALT"));
            if (quote.surveillanceStage !== "none") flags.append(makeElement("span", "asm-badge", quote.surveillanceStage.toUpperCase()));
            if (quote.tradingWindowClosed) flags.append(makeElement("span", "asm-badge", "WINDOW"));
            body.append(tableRow([
                quote.symbol, quote.name, quote.sector || "—", formatPaise(last),
                makeElement("span", change > 0 ? "gain" : change < 0 ? "loss" : "",
                    `${change > 0 ? "+" : change < 0 ? "−" : ""}${Math.abs(change).toFixed(2)}%`),
                `${formatPaise(quote.bandLowerPaise)} – ${formatPaise(quote.bandUpperPaise)}`,
                flags
            ]));
        }
    }
    catch (error) {
        console.error("Market watch failed:", error);
    }
}

// =============================================
// Operations console start-up
// =============================================

portalHooks.onSignedIn = () => {
    refreshDashboard();
    loadFraudMonitoring();
    loadSurveillance();
    loadCorporateAdmin();
    refreshMarkets();
};
portalHooks.poll = () => {
    refreshDashboard();
    refreshMarkets();
};
portalHooks.onView = (name) => {
    if (!currentUser) return;
    if (name === "fraud") loadFraudMonitoring();
    if (name === "surveillance" || name === "controls") loadSurveillance();
    if (name === "corporate") loadCorporateAdmin();
};

element("refreshButton").addEventListener("click", () => {
    refreshDashboard();
    refreshMarkets();
    loadFraudMonitoring();
    loadSurveillance();
});

element("transactionId").value = generateTransactionId();
setupPortalChrome();
restoreSession();
