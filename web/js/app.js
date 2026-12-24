"use strict";

// =============================================
// FinShield customer portal (app.html)
// Needs common.js. Payments, markets, investments and safety tools.
// =============================================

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

// Remember the account linked to this customer.
function applyLinkedAccount(accountId) {
    if (!currentUser) {
        return;
    }

    currentUser.accountId = String(accountId);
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
        loadInvestorPane();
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
    for (const button of document.querySelectorAll("#portfolioTabs .tab-button")) {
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
element("createAccountForm").addEventListener("submit", createAccount);
element("verifyPayeeButton").addEventListener("click", verifyPayee);
element("payeeUpiId").addEventListener("input", invalidatePayee);
element("paymentAmount").addEventListener("input", () => { pendingPayment = null; });
element("paymentForm").addEventListener("submit", sendPayment);
element("pinToggleButton").addEventListener("click", togglePinForm);
element("pinForm").addEventListener("submit", savePin);
element("copyLinkButton").addEventListener("click", copyPaymentLink);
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
for (const button of document.querySelectorAll("#portfolioTabs .tab-button")) {
    button.addEventListener("click", () => showPortfolioTab(button.dataset.tab));
}

// =============================================
// Milestone 35: kill switch
// =============================================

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
// =============================================
// Milestone 36: investor tools (GTT, SIP, corporate actions, tax, contract note)
// =============================================

let investorPane = "gttPane";

function showInvestorPane(id) {
    investorPane = id;
    setFeedback("investorFeedback", "");
    for (const button of document.querySelectorAll("#investorTabs .tab-button")) {
        button.classList.toggle("active", button.dataset.tab === id);
    }
    for (const pane of document.querySelectorAll(".investor-pane")) {
        pane.classList.toggle("is-hidden", pane.id !== id);
    }
    loadInvestorPane();
}

async function loadInvestorPane() {
    if (!currentUser) {
        return;
    }
    try {
        if (investorPane === "gttPane") await loadGtts();
        else if (investorPane === "sipPane") await loadSips();
        else if (investorPane === "actionsPane") await loadEntitlements();
        else if (investorPane === "taxPane") await loadCapitalGains();
        else if (investorPane === "notePane") await loadContractNote();
    }
    catch (error) {
        setFeedback("investorFeedback", error.message, "error");
    }
}

// ---------- GTT ----------

async function loadGtts() {
    const result = await apiRequest("/api/trading/gtt");
    const body = element("gttBody");
    body.replaceChildren();
    const gtts = result.data.gtts || [];
    if (!gtts.length) {
        emptyRow(body, 7, "No GTT orders yet.");
    }
    for (const gtt of gtts) {
        const legs = gtt.type === "oco"
            ? `SL ${formatPaise(gtt.triggerPricePaise)} → ${formatPaise(gtt.limitPricePaise)} · Target ${formatPaise(gtt.targetTriggerPaise)} → ${formatPaise(gtt.targetLimitPaise)}`
            : `${formatPaise(gtt.triggerPricePaise)} → ${formatPaise(gtt.limitPricePaise)}`;
        const status = makeElement("span", `status-pill ${gtt.status}`, gtt.status + (gtt.triggeredLeg ? ` (${gtt.triggeredLeg})` : ""));
        if (gtt.statusReason) status.title = gtt.statusReason;
        let action = "";
        if (gtt.status === "active") {
            action = makeElement("button", "secondary-button", "Cancel");
            action.type = "button";
            action.addEventListener("click", async () => {
                try {
                    await apiRequest(`/api/trading/gtt/${gtt.gttId}/cancel`, { method: "POST" });
                    setFeedback("investorFeedback", "GTT cancelled.", "success");
                }
                catch (error) {
                    setFeedback("investorFeedback", error.message, "error");
                }
                loadGtts();
            });
        }
        body.append(tableRow([gtt.symbol, gtt.type === "oco" ? "OCO" : "Single",
            `${gtt.side.toUpperCase()} · ${gtt.quantity}`, legs, status,
            gtt.status === "active" ? istDate(gtt.expiresAtEpochMs) : "—", action]));
    }
}

function updateGttForm() {
    const oco = element("gttType").value === "oco";
    for (const field of document.querySelectorAll("#gttForm .oco-only")) {
        field.classList.toggle("is-hidden", !oco);
    }
    if (oco) {
        element("gttSide").value = "sell";
    }
    element("gttSide").disabled = oco;
    element("gttTriggerLabel").textContent = oco ? "Stop-loss trigger (₹)" : "Trigger (₹)";
    element("gttLimitLabel").textContent = oco ? "Stop-loss limit (₹)" : "Limit price (₹)";
}

async function submitGtt(event) {
    event.preventDefault();
    try {
        const type = element("gttType").value;
        const body = {
            symbol: element("gttSymbol").value.trim().toUpperCase(),
            type,
            side: type === "oco" ? "sell" : element("gttSide").value,
            quantity: element("gttQuantity").value.trim(),
            triggerPricePaise: parseRupeesToPaise(element("gttTrigger").value),
            limitPricePaise: parseRupeesToPaise(element("gttLimit").value)
        };
        if (type === "oco") {
            body.targetTriggerPaise = parseRupeesToPaise(element("gttTargetTrigger").value);
            body.targetLimitPaise = parseRupeesToPaise(element("gttTargetLimit").value);
        }
        const result = await apiRequest("/api/trading/gtt", { method: "POST", body: JSON.stringify(body) });
        setFeedback("investorFeedback", result.data.message, "success");
    }
    catch (error) {
        setFeedback("investorFeedback", error.message, "error");
    }
    loadGtts();
}

// ---------- SIP ----------

async function loadSips() {
    const result = await apiRequest("/api/trading/sips");
    const body = element("sipBody");
    body.replaceChildren();
    const sips = result.data.sips || [];
    if (!sips.length) {
        emptyRow(body, 8, "No SIPs yet.");
    }
    for (const sip of sips) {
        const actions = makeElement("span", "row-actions");
        const add = (label, action) => {
            const button = makeElement("button", "secondary-button", label);
            button.type = "button";
            button.addEventListener("click", async () => {
                try {
                    const changed = await apiRequest(`/api/trading/sips/${sip.sipId}/${action}`, { method: "POST" });
                    setFeedback("investorFeedback", changed.data.message, "success");
                }
                catch (error) {
                    setFeedback("investorFeedback", error.message, "error");
                }
                loadSips();
            });
            actions.append(button);
        };
        if (sip.status === "active") add("Pause", "pause");
        if (sip.status === "paused") add("Resume", "resume");
        if (sip.status !== "cancelled") add("Stop", "cancel");

        body.append(tableRow([sip.symbol, formatPaise(sip.amountPaise), sip.frequency.replace("ly", "").replace("dai", "day"),
            formatNumber(sip.instalments), formatPaise(sip.investedPaise),
            sip.status === "active" ? formatTime(sip.nextRunAtEpochMs) : "—",
            makeElement("span", `status-pill ${sip.status}`, sip.status), actions]));
    }
}

async function submitSip(event) {
    event.preventDefault();
    try {
        const result = await apiRequest("/api/trading/sips", {
            method: "POST",
            body: JSON.stringify({
                symbol: element("sipSymbol").value.trim().toUpperCase(),
                amountPaise: parseRupeesToPaise(element("sipAmount").value),
                frequency: element("sipFrequency").value
            })
        });
        setFeedback("investorFeedback", result.data.message, "success");
    }
    catch (error) {
        setFeedback("investorFeedback", error.message, "error");
    }
    loadSips();
}

// ---------- Corporate actions ----------


async function loadEntitlements() {
    const [mine, announced] = await Promise.all([
        apiRequest("/api/trading/corporate-actions"),
        apiRequest("/api/market/corporate-actions")
    ]);
    setText("dividendSummary",
        `Dividends received: ${formatPaise(mine.data.totalDividendPaise)} gross, ` +
        `${formatPaise(mine.data.totalTdsPaise)} TDS deducted (10% when a payout is over ₹5,000; claim it in your tax return).`);

    const body = element("entitlementBody");
    body.replaceChildren();
    const items = mine.data.entitlements || [];
    if (!items.length) {
        emptyRow(body, 6, "No dividends, splits or bonus shares yet.");
    }
    for (const item of items) {
        const received = item.action.type === "dividend"
            ? formatPaise(item.netPaise)
            : `+${formatNumber(item.sharesAdded)} shares`;
        body.append(tableRow([istDate(item.creditedAtEpochMs), item.action.symbol, actionLabel(item.action),
            formatNumber(item.quantityHeld), received,
            item.action.type === "dividend" ? formatPaise(item.tdsPaise) : "—"]));
    }

    const list = element("announcedList");
    list.replaceChildren();
    const upcoming = (announced.data.corporateActions || []).filter((action) => action.status === "announced");
    if (!upcoming.length) {
        list.append(makeElement("li", "empty-table", "No announced corporate actions."));
    }
    for (const action of upcoming) {
        const li = makeElement("li");
        li.append(makeElement("strong", "", `${action.symbol} `),
                  makeElement("span", "", `${actionLabel(action)} · record date ${action.recordDate}` +
                      (action.notes ? ` · ${action.notes}` : "")));
        list.append(li);
    }
}

// ---------- Tax P&L ----------

function fillTaxYears() {
    const select = element("taxYear");
    if (select.options.length) return;
    const start = currentFinancialYear();
    for (let year = start; year > start - 3; --year) {
        const label = `${year}-${String((year + 1) % 100).padStart(2, "0")}`;
        select.append(new Option(`FY ${label}`, label));
    }
}

async function loadCapitalGains() {
    fillTaxYears();
    const year = element("taxYear").value;
    const result = await apiRequest(`/api/trading/capital-gains?fy=${encodeURIComponent(year)}`);
    const data = result.data;
    setText("taxShort", signedPaise(data.shortTermGainPaise));
    setText("taxLong", signedPaise(data.longTermGainPaise));
    setText("taxExempt", formatPaise(data.longTermExemptionUsedPaise));
    setText("taxEstimate", formatPaise(data.estimatedTaxPaise));
    let note = data.note;
    if (data.shortTermLossSetOffPaise !== "0") {
        note += ` Short-term loss of ${formatPaise(data.shortTermLossSetOffPaise)} set off against long-term gains.`;
    }
    if (data.longTermLossCarriedForwardPaise !== "0") {
        note += ` Long-term loss to carry forward: ${formatPaise(data.longTermLossCarriedForwardPaise)}.`;
    }
    setText("taxNote", note);

    const body = element("taxBody");
    body.replaceChildren();
    if (!(data.lines || []).length) {
        emptyRow(body, 8, "No shares sold in this financial year.");
    }
    for (const line of data.lines || []) {
        const gain = makeElement("span", pnlClass(line.gainPaise), signedPaise(line.gainPaise));
        body.append(tableRow([line.symbol, line.quantity,
            line.unmatched ? "unknown" : line.buyDate + (line.bonus ? " (bonus)" : ""),
            line.sellDate, line.term === "long" ? "Long term" : "Short term",
            formatPaise(line.buyCostPaise), formatPaise(line.saleValuePaise), gain]));
    }
}

async function downloadCapitalGains() {
    try {
        const year = element("taxYear").value;
        const response = await fetch(`${API_BASE}/api/trading/capital-gains?fy=${encodeURIComponent(year)}&format=csv`, {
            headers: {
                Authorization: `Bearer ${sessionStorage.getItem(AUTH_TOKEN_KEY)}`,
                "X-Device-Id": deviceId()
            }
        });
        if (!response.ok) {
            throw new Error("The report could not be downloaded.");
        }
        const blob = await response.blob();
        const link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = `capital-gains-${year}.csv`;
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }
    catch (error) {
        setFeedback("investorFeedback", error.message, "error");
    }
}

// ---------- Contract note ----------

async function loadContractNote() {
    const dateInput = element("noteDate");
    if (!dateInput.value) {
        dateInput.value = todayIst();
    }
    const result = await apiRequest(`/api/trading/contract-note?date=${encodeURIComponent(dateInput.value)}`);
    const data = result.data;
    setText("noteNumber", `Contract note ${data.contractNoteNumber}`);
    setText("noteBought", formatPaise(data.boughtValuePaise));
    setText("noteSold", formatPaise(data.soldValuePaise));
    setText("noteCharges", formatPaise(data.charges.totalPaise));
    const net = String(data.netPayablePaise);
    setText("noteNet", net.startsWith("-") ? `Receive ${formatPaise(net.slice(1))}` : `Pay ${formatPaise(net)}`);
    const c = data.charges;
    setText("noteBreakdown",
        `Brokerage ${formatPaise(c.brokeragePaise)} · STT ${formatPaise(c.sttPaise)} · Exchange ${formatPaise(c.exchangeChargePaise)} · ` +
        `SEBI ${formatPaise(c.sebiFeePaise)} · Stamp duty ${formatPaise(c.stampDutyPaise)} · GST ${formatPaise(c.gstPaise)}`);

    const body = element("noteBody");
    body.replaceChildren();
    if (!(data.trades || []).length) {
        emptyRow(body, 7, "No trades on this day.");
    }
    for (const trade of data.trades || []) {
        body.append(tableRow([formatTime(trade.timeEpochMs), trade.symbol, trade.side.toUpperCase(),
            `${trade.quantity} × ${formatPaise(trade.pricePaise)}`, formatPaise(trade.valuePaise),
            formatPaise(trade.totalChargesPaise), trade.settlementDate]));
    }
}

for (const button of document.querySelectorAll("#investorTabs .tab-button")) {
    button.addEventListener("click", () => showInvestorPane(button.dataset.tab));
}
element("gttType").addEventListener("change", updateGttForm);
element("gttForm").addEventListener("submit", submitGtt);
element("sipForm").addEventListener("submit", submitSip);
element("taxYear").addEventListener("change", () => loadCapitalGains().catch((error) => setFeedback("investorFeedback", error.message, "error")));
element("taxCsvButton").addEventListener("click", downloadCapitalGains);
element("noteDate").addEventListener("change", () => loadContractNote().catch((error) => setFeedback("investorFeedback", error.message, "error")));

// =============================================
// Customer sign-in and registration
// =============================================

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
        isLogin ? "Welcome back" : "Open your FinShield account"
    );

    setText(
        "authFormSubtitle",
        isLogin
            ? "Sign in to bank, invest and stay safe."
            : "It takes a minute. You can open a UPI account right after."
    );

    authFeedback("");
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

// =============================================
// Home: a personal summary (Milestone 37)
// =============================================

async function loadHome() {
    if (!currentUser) {
        return;
    }

    const now = new Date();
    setText("homeGreeting", `${greetingFor(now)}, ${currentUser.username || "there"}`);
    setText("homeDate", now.toLocaleDateString("en-IN", {
        timeZone: "Asia/Kolkata", weekday: "long", day: "numeric", month: "long", year: "numeric"
    }));

    const [account, trading, indices, movers, history] = await Promise.allSettled([
        apiRequest("/api/accounts/me"),
        apiRequest("/api/trading/account"),
        apiRequest("/api/market/indices"),
        apiRequest("/api/market/movers"),
        apiRequest("/api/accounts/me/transactions?limit=5")
    ]);

    let balance = 0n;
    const hasAccount = account.status === "fulfilled";
    if (hasAccount) {
        const data = account.value.data;
        balance = BigInt(data.account.balancePaise || "0");
        setText("homeBalance", formatPaise(data.account.balancePaise));
        setText("homeUpi", data.account.upiId);
        const firstName = String(data.account.fullName || "").trim().split(/\s+/)[0];
        if (firstName) {
            setText("homeGreeting", `${greetingFor(new Date())}, ${firstName}`);
        }
        const checks = [
            [data.pinSet, "UPI PIN set"],
            [!data.frozen, data.frozen ? "Account frozen" : "Account active"],
            [!data.pinLocked, data.pinLocked ? "PIN locked" : "PIN not locked"]
        ];
        const list = element("homeSecurity");
        list.replaceChildren();
        for (const [ok, label] of checks) {
            const item = makeElement("li", ok ? "ok" : "warn");
            item.append(makeElement("span", "check-mark", ok ? "✓" : "!"), makeElement("span", "", label));
            list.append(item);
        }
    }
    else {
        setText("homeBalance", "No account yet");
        setText("homeUpi", "Open a UPI account in Payments");
        element("homeSecurity").replaceChildren(makeElement("li", "warn", "Open a UPI account to get started."));
    }
    element("homeOpenAccount").classList.toggle("is-hidden", hasAccount);

    let wealth = balance;
    if (trading.status === "fulfilled") {
        const data = trading.value.data;
        setText("homeCash", formatPaise(data.cashPaise));
        setText("homePortfolio", formatPaise(data.currentValuePaise));
        const day = element("homeDayPnl");
        day.textContent = `${formatSignedPaise(data.dayPnlPaise)} today`;
        day.className = pnlClass(data.dayPnlPaise);
        wealth += BigInt(data.cashPaise || "0") + BigInt(data.blockedPaise || "0") + BigInt(data.currentValuePaise || "0");
    }
    setText("homeWealth", formatPaise(wealth.toString()));

    if (indices.status === "fulfilled") {
        const list = element("homeIndices");
        list.replaceChildren();
        for (const index of (indices.value.data.indices || []).slice(0, 6)) {
            const change = Number(index.changePercent);
            const row = makeElement("li");
            row.append(
                makeElement("span", "pulse-name", index.name),
                makeElement("strong", "", Number(index.value).toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 })),
                makeElement("span", change > 0 ? "gain" : change < 0 ? "loss" : "",
                    `${change > 0 ? "▲" : change < 0 ? "▼" : "•"} ${Math.abs(change).toFixed(2)}%`)
            );
            list.append(row);
        }
    }

    if (movers.status === "fulfilled") {
        const list = element("homeMovers");
        list.replaceChildren();
        const top = [...(movers.value.data.gainers || []).slice(0, 3), ...(movers.value.data.losers || []).slice(0, 2)];
        for (const quote of top) {
            const row = makeElement("li");
            const button = makeElement("button", "mover", "");
            button.type = "button";
            button.append(
                makeElement("strong", "", quote.symbol),
                makeElement("span", "mover-name", quote.name),
                makeElement("span", changeText(quote).className, changeText(quote).text)
            );
            button.addEventListener("click", () => {
                selectedSymbol = quote.symbol;
                showView("markets");
                loadInstrument();
            });
            row.append(button);
            list.append(row);
        }
    }

    const recent = element("homeActivity");
    recent.replaceChildren();
    const items = history.status === "fulfilled" ? (history.value.data.transactions || []) : [];
    if (!items.length) {
        recent.append(makeElement("li", "empty-table", "No payments yet. Your recent activity appears here."));
    }
    for (const item of items) {
        const sent = item.direction === "sent";
        const row = makeElement("li");
        row.append(
            makeElement("span", `activity-icon ${sent ? "sent" : "received"}`, sent ? "↗" : "↙"),
            makeElement("span", "activity-party", item.counterpartyName || item.counterpartyUpiId || "Payment"),
            makeElement("span", "activity-when", formatTime(item.occurredAtEpochMs)),
            makeElement("strong", sent ? "loss" : "gain", `${sent ? "−" : "+"}${formatPaise(item.amountPaise)}`)
        );
        recent.append(row);
    }
}

// =============================================
// Customer portal start-up
// =============================================

portalHooks.onSignedIn = () => {
    checkApiHealth();
    loadHome().catch(() => {});
    loadMyAccount();
    loadMarkets();
};
portalHooks.onSignedOut = () => resetPaymentsUi();
portalHooks.poll = () => {
    checkApiHealth();
    refreshMarkets();
    const view = viewFromHash();
    if (view === "home") {
        loadHome().catch(() => {});
    }
};
portalHooks.onView = (name) => {
    if (!currentUser) return;
    if (name === "home") loadHome().catch(() => {});
    if (name === "investments") loadInvestorPane();
    if (name === "payments") loadMyAccount();
};

element("loginTab").addEventListener("click", () => setAuthView("login"));
element("registerTab").addEventListener("click", () => setAuthView("register"));
element("registerForm").addEventListener("submit", handleRegistration);
element("refreshButton").addEventListener("click", () => {
    loadMyAccount();
    refreshMarkets();
    loadHome().catch(() => {});
});
for (const link of document.querySelectorAll("[data-go]")) {
    link.addEventListener("click", () => showView(link.dataset.go));
}

setupPortalChrome();
setAuthView(new URLSearchParams(location.search).get("signup") === "1" ? "register" : "login");
restoreSession();
