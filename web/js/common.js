"use strict";

// =============================================
// FinShield shared browser code (Milestone 37)
// Used by the customer portal (app.html) and the operations console
// (admin.html). Each page sets window.FINSHIELD_PORTAL before loading it.
// =============================================

const API_BASE = "http://127.0.0.1:8080";
const PORTAL = window.FINSHIELD_PORTAL === "admin" ? "admin" : "customer";
// The two portals keep separate sessions, so a customer and a staff
// member can be signed in side by side in one browser.
const AUTH_TOKEN_KEY = PORTAL === "admin" ? "finshield.staffSession" : "finshield.sessionToken";
const DEVICE_ID_KEY = "finshield.deviceId";

let currentUser = null;
let dashboardPollingId = null;

const MAX_UINT64 = 18446744073709551615n;
const MAX_SIGNED_INT64 = 9223372036854775807n;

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
// Small shared helpers
// =============================================

function setFeedback(id, message = "", type = "") {
    const feedback = element(id);
    feedback.textContent = message;
    feedback.className = message ? `form-feedback ${type}` : "form-feedback";
}

function formatTime(epochMs) {
    return new Date(Number(epochMs)).toLocaleString("en-IN", {
        dateStyle: "medium",
        timeStyle: "short"
    });
}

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

function istTime(epochMs) {
    return new Date(Number(epochMs)).toLocaleString("en-IN", {
        timeZone: "Asia/Kolkata", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"
    });
}

function signedPaise(value) {
    const text = String(value ?? "");
    return text.startsWith("-") ? `−${formatPaise(text.slice(1))}` : formatPaise(text);
}

function istDate(epochMs) {
    return new Date(Number(epochMs)).toLocaleDateString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "medium" });
}

function todayIst() {
    return new Date(Date.now() + 330 * 60000).toISOString().slice(0, 10);
}

function currentFinancialYear() {
    const [year, month] = todayIst().split("-").map(Number);
    const start = month >= 4 ? year : year - 1;
    return start;
}

function tableRow(cells) {
    const row = document.createElement("tr");
    for (const cell of cells) {
        const td = document.createElement("td");
        if (cell instanceof Node) td.append(cell);
        else td.textContent = cell;
        row.append(td);
    }
    return row;
}

function emptyRow(body, columns, text) {
    const row = document.createElement("tr");
    const td = makeElement("td", "empty-table", text);
    td.colSpan = columns;
    row.append(td);
    body.append(row);
}

// A corporate action in a few words, e.g. "Split 1:5".
function actionLabel(action) {
    if (action.type === "dividend") return `Dividend ${formatPaise(action.dividendPerSharePaise)}/share`;
    if (action.type === "split") return `Split ${action.ratioFrom}:${action.ratioTo}`;
    return `Bonus ${action.ratioTo}:${action.ratioFrom}`;
}

// Is the API reachable? Shown in the top bar and the sidebar.
async function checkApiHealth() {
    try {
        const result = await apiRequest("/api/health");
        updateApiStatus(result.data.status === "ok", result.data.service);
    }
    catch {
        updateApiStatus(false, "Could not connect to the API");
    }
}

// =============================================
// Sign-in, sessions and views (Milestone 37)
// =============================================

// Each portal fills these in: what to load after sign-in, what to refresh
// every few seconds, and what to clear on sign-out.
const portalHooks = {
    onSignedIn: () => {},
    onSignedOut: () => {},
    onView: () => {},
    poll: () => {}
};

function authFeedback(message = "", type = "") {
    const feedback = element("authFeedback");
    feedback.textContent = message;
    feedback.className = type ? `auth-feedback ${type}` : "auth-feedback";
}

// The customer portal and the operations console accept different roles.
function roleAllowed(user) {
    const role = String(user.role).toLowerCase();
    return PORTAL === "admin" ? role === "admin" : role !== "admin";
}

function wrongPortalMessage() {
    return PORTAL === "admin"
        ? "This console is for FinShield staff. Customers sign in at the customer portal."
        : "Staff accounts sign in at the FinShield operations console.";
}

function showAuthScreen(message = "", type = "info") {
    currentUser = null;
    if (dashboardPollingId !== null) {
        clearInterval(dashboardPollingId);
        dashboardPollingId = null;
    }
    portalHooks.onSignedOut();

    element("appShell").classList.add("is-hidden");
    element("authScreen").classList.remove("is-hidden");
    document.body.classList.remove("signed-in");

    if (message) {
        authFeedback(message, type);
    }
}

function greetingFor(date = new Date()) {
    const hour = Number(date.toLocaleString("en-IN", { timeZone: "Asia/Kolkata", hour: "numeric", hour12: false }));
    return hour < 12 ? "Good morning" : hour < 17 ? "Good afternoon" : "Good evening";
}

function showPortal(user) {
    if (!user || !user.userId || !user.role) {
        throw new Error("The API returned an incomplete user identity.");
    }

    currentUser = user;
    const username = user.username || "FinShield user";
    const role = String(user.role).toLowerCase();

    setText("userDisplayName", username);
    setText("userRoleBadge", role === "admin" ? "OPERATIONS" : "CUSTOMER");
    setText("userAvatar", username.trim().charAt(0).toUpperCase() || "U");
    element("userRoleBadge").classList.toggle("admin", role === "admin");

    element("authScreen").classList.add("is-hidden");
    element("appShell").classList.remove("is-hidden");
    document.body.classList.add("signed-in");

    showView(viewFromHash(), false);
    portalHooks.onSignedIn(user);

    if (dashboardPollingId === null) {
        dashboardPollingId = setInterval(() => portalHooks.poll(), 5000);
    }
}

async function signOutOnServer() {
    try {
        await apiRequest("/api/auth/logout", { method: "POST" });
    }
    catch {
        // The browser copy is cleared either way.
    }
    sessionStorage.removeItem(AUTH_TOKEN_KEY);
}

async function handleLogin(event) {
    event.preventDefault();

    const button = element("loginSubmit");
    const email = element("loginEmail").value.trim();
    const password = element("loginPassword").value;

    button.disabled = true;
    authFeedback("Signing you in securely…", "info");

    try {
        const result = await apiRequest("/api/auth/login", {
            method: "POST",
            body: JSON.stringify({ email, password })
        });

        const token = result.data.sessionToken;
        if (typeof token !== "string" || token.length !== 64) {
            throw new Error("The API did not return a valid session token.");
        }

        // The session lives only as long as this browser tab.
        sessionStorage.setItem(AUTH_TOKEN_KEY, token);

        // Confirm the token with the server before opening the portal.
        const identity = await apiRequest("/api/auth/me");
        if (!roleAllowed(identity.data.user)) {
            await signOutOnServer();
            authFeedback(wrongPortalMessage(), "error");
            element("wrongPortalLink")?.classList.remove("is-hidden");
            return;
        }

        showPortal(identity.data.user);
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

async function handleLogout() {
    const button = element("logoutButton");
    button.disabled = true;

    let message = "You have signed out.";
    let type = "success";

    try {
        await apiRequest("/api/auth/logout", { method: "POST" });
    }
    catch (error) {
        // The server may still hold the session if it was unreachable.
        message = `Signed out on this device. The server could not confirm it: ${error.message}`;
        type = "info";
    }
    finally {
        sessionStorage.removeItem(AUTH_TOKEN_KEY);
        showAuthScreen(message, type);
        element("loginForm").reset();
        button.disabled = false;
    }
}

async function restoreSession() {
    if (!sessionStorage.getItem(AUTH_TOKEN_KEY)) {
        showAuthScreen();
        return;
    }

    try {
        const result = await apiRequest("/api/auth/me");
        if (!roleAllowed(result.data.user)) {
            await signOutOnServer();
            showAuthScreen(wrongPortalMessage(), "error");
            return;
        }
        showPortal(result.data.user);
    }
    catch {
        sessionStorage.removeItem(AUTH_TOKEN_KEY);
        showAuthScreen("Your session has expired. Please sign in again.", "info");
    }
}

// ---------- Views: one screen at a time, chosen from the sidebar ----------

function viewNames() {
    return Array.from(document.querySelectorAll("[data-view-section]"), (section) => section.dataset.viewSection);
}

function viewFromHash() {
    const name = location.hash.replace("#", "");
    const names = viewNames();
    return names.includes(name) ? name : names[0];
}

function showView(name, updateHash = true) {
    const names = viewNames();
    if (!names.includes(name)) {
        name = names[0];
    }

    for (const section of document.querySelectorAll("[data-view-section]")) {
        const active = section.dataset.viewSection === name;
        section.classList.toggle("view-hidden", !active);
        if (active) {
            section.classList.remove("view-enter");
            void section.offsetWidth;      // restart the entrance animation
            section.classList.add("view-enter");
        }
    }
    for (const link of document.querySelectorAll("[data-view]")) {
        link.classList.toggle("active", link.dataset.view === name);
    }

    const title = document.querySelector(`[data-view-section="${name}"]`)?.dataset.viewTitle;
    if (title) {
        setText("pageTitle", title);
        document.title = `${title} · FinShield`;
    }
    setText("pageEyebrow", (document.querySelector(`[data-view-section="${name}"]`)?.dataset.viewEyebrow) || "");

    if (updateHash && location.hash !== `#${name}`) {
        history.replaceState(null, "", `#${name}`);
    }
    document.body.classList.remove("menu-open");
    window.scrollTo({ top: 0, behavior: "instant" in window ? "instant" : "auto" });
    portalHooks.onView(name);
}

function setupPortalChrome() {
    for (const link of document.querySelectorAll("[data-view]")) {
        link.addEventListener("click", (event) => {
            event.preventDefault();
            showView(link.dataset.view);
        });
    }
    window.addEventListener("hashchange", () => {
        if (currentUser) {
            showView(viewFromHash(), false);
        }
    });
    element("menuToggle")?.addEventListener("click", () => document.body.classList.toggle("menu-open"));
    document.addEventListener("click", (event) => {
        if (!document.body.classList.contains("menu-open")) return;
        if (event.target.closest(".sidebar") || event.target.closest("#menuToggle")) return;
        document.body.classList.remove("menu-open");
    });
    element("loginForm").addEventListener("submit", handleLogin);
    element("logoutButton").addEventListener("click", handleLogout);

    // Show or hide a password.
    for (const toggle of document.querySelectorAll("[data-reveal]")) {
        toggle.addEventListener("click", () => {
            const input = element(toggle.dataset.reveal);
            const show = input.type === "password";
            input.type = show ? "text" : "password";
            toggle.textContent = show ? "Hide" : "Show";
            toggle.setAttribute("aria-pressed", String(show));
        });
    }
}
