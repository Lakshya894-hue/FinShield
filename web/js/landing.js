"use strict";

// =============================================
// FinShield landing page (Milestone 37): live ticker and market board
// from the public market snapshot, reveal-on-scroll, counters and the
// screenshot showcase. Needs no sign-in.
// =============================================

(function () {
    const API_BASE = "http://127.0.0.1:8080";

    const byId = (id) => document.getElementById(id);

    function rupees(paise) {
        const value = Number(paise) / 100;
        return "₹" + value.toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    }

    function changeText(percent) {
        const value = Number(percent) || 0;
        return `${value > 0 ? "▲" : value < 0 ? "▼" : "•"} ${Math.abs(value).toFixed(2)}%`;
    }

    function changeClass(percent) {
        const value = Number(percent) || 0;
        return value > 0 ? "gain" : value < 0 ? "loss" : "";
    }

    function node(tag, className, text) {
        const element = document.createElement(tag);
        if (className) element.className = className;
        if (text !== undefined) element.textContent = text;
        return element;
    }

    // ---------- Live market ----------

    async function loadMarket() {
        let data;
        try {
            const response = await fetch(`${API_BASE}/api/public/market`);
            if (!response.ok) throw new Error(String(response.status));
            data = await response.json();
        }
        catch {
            byId("tickerStatus").textContent = "OFFLINE";
            byId("boardSession").textContent = "API offline";
            return;
        }

        byId("tickerStatus").textContent = data.open ? "LIVE · SIMULATED" : data.session.toUpperCase();
        byId("boardSession").textContent = data.open ? "● Open" : data.session;
        byId("boardSession").style.color = data.open ? "" : "var(--orange)";
        byId("heroStockCount").textContent = String(data.stockCount);

        const main = (data.indices || [])[0];
        if (main) {
            byId("heroIndexValue").textContent = Number(main.value).toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
            const change = byId("heroIndexChange");
            change.textContent = changeText(main.changePercent);
            change.className = `chip-change ${changeClass(main.changePercent)}`;
        }

        const stocks = data.stocks || [];

        // Ticker: rebuilt only when its content would change noticeably.
        const track = byId("tickerTrack");
        const items = stocks.map((stock) => {
            const item = node("span", "ticker-item");
            item.append(node("b", "", stock.symbol), node("span", "", rupees(stock.lastPricePaise)),
                        node("em", changeClass(stock.changePercent), changeText(stock.changePercent)));
            item.lastChild.style.fontStyle = "normal";
            return item;
        });
        if (items.length) {
            track.replaceChildren(...items, ...items.map((item) => item.cloneNode(true)));
            track.style.setProperty("--ticker-duration", `${Math.max(40, items.length * 2.2)}s`);
        }

        // Board: the biggest moves either way.
        const movers = [...stocks].sort((a, b) => Math.abs(b.changePercent) - Math.abs(a.changePercent)).slice(0, 7);
        const list = byId("boardList");
        list.replaceChildren(...movers.map((stock) => {
            const row = node("li");
            row.append(node("b", "", stock.symbol), node("span", "company", stock.name),
                       node("span", "price", rupees(stock.lastPricePaise)),
                       node("span", `change ${changeClass(stock.changePercent)}`, changeText(stock.changePercent)));
            return row;
        }));

        const indices = byId("boardIndices");
        indices.replaceChildren(...(data.indices || []).slice(0, 6).map((index) => {
            const chip = node("span");
            chip.append(node("b", "", index.name), node("span", changeClass(index.changePercent), changeText(index.changePercent)));
            return chip;
        }));
    }

    // ---------- Reveal, counters, navigation ----------

    function setupReveal() {
        const targets = document.querySelectorAll(".reveal");
        if (!("IntersectionObserver" in window)) {
            targets.forEach((target) => target.classList.add("visible"));
            return;
        }
        const observer = new IntersectionObserver((entries) => {
            for (const entry of entries) {
                if (entry.isIntersecting) {
                    entry.target.classList.add("visible");
                    observer.unobserve(entry.target);
                    entry.target.querySelectorAll("[data-count]").forEach(countUp);
                }
            }
        }, { threshold: 0.15 });
        targets.forEach((target) => observer.observe(target));
    }

    function countUp(element) {
        const target = Number(element.dataset.count);
        const suffix = element.dataset.suffix || "";
        const start = performance.now();
        const duration = 1400;
        function step(now) {
            const progress = Math.min(1, (now - start) / duration);
            const eased = 1 - Math.pow(1 - progress, 3);
            element.textContent = Math.round(target * eased) + suffix;
            if (progress < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
    }

    function setupNav() {
        const nav = byId("siteNav");
        const onScroll = () => nav.classList.toggle("scrolled", window.scrollY > 30);
        window.addEventListener("scroll", onScroll, { passive: true });
        onScroll();

        const menu = byId("navMenu");
        menu.addEventListener("click", () => {
            const open = document.body.classList.toggle("nav-open");
            menu.setAttribute("aria-expanded", String(open));
        });
        document.querySelectorAll("#siteLinks a").forEach((link) =>
            link.addEventListener("click", () => document.body.classList.remove("nav-open")));
    }

    // ---------- Showcase ----------

    const SHOTS = {
        home: ["assets/shots/home.webp", "finshield · home", "The FinShield customer home screen"],
        markets: ["assets/shots/markets.webp", "finshield · markets", "The FinShield stock market terminal"],
        investments: ["assets/shots/investments.webp", "finshield · investments", "GTT orders, SIPs and the tax P&L"],
        console: ["assets/shots/console.webp", "finshield · operations console", "The FinShield operations console"]
    };

    function setupShowcase() {
        const image = byId("showcaseImage");
        document.querySelectorAll(".showcase-tab").forEach((tab) => {
            tab.addEventListener("click", () => {
                document.querySelectorAll(".showcase-tab").forEach((other) => other.classList.toggle("active", other === tab));
                const [src, url, alt] = SHOTS[tab.dataset.shot];
                image.classList.add("fading");
                setTimeout(() => {
                    image.src = src;
                    image.alt = alt;
                    byId("showcaseUrl").textContent = url;
                    image.onload = () => image.classList.remove("fading");
                }, 250);
            });
        });
    }

    function start() {
        setupNav();
        setupReveal();
        setupShowcase();
        loadMarket();
        setInterval(loadMarket, 15000);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", start);
    }
    else {
        start();
    }
})();
