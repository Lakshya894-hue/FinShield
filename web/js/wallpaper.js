"use strict";

// =============================================
// FinShield live wallpaper (Milestone 37)
// Slowly drifting silk threads and specks of light, drawn on a canvas
// over the still wallpaper image. Pauses when the tab is hidden and stays
// still for people who prefer reduced motion.
//   <canvas class="live-wallpaper" data-palette="gold|steel" data-density="1"></canvas>
// =============================================

(function () {
    const palettes = {
        gold: ["214,180,108", "243,222,168", "94,196,192"],
        steel: ["94,196,192", "133,168,235", "214,180,108"]
    };

    function start(canvas) {
        const context = canvas.getContext("2d");
        const colours = palettes[canvas.dataset.palette] || palettes.gold;
        const density = Number(canvas.dataset.density || 1);
        const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

        let width = 0;
        let height = 0;
        let threads = [];
        let specks = [];

        function seed() {
            const rect = canvas.getBoundingClientRect();
            width = Math.max(1, Math.round(rect.width));
            height = Math.max(1, Math.round(rect.height));
            canvas.width = width;
            canvas.height = height;

            threads = Array.from({ length: Math.round(3 * density) + 1 }, (_, index) => ({
                colour: colours[index % colours.length],
                base: 0.25 + Math.random() * 0.55,
                amplitude: 0.05 + Math.random() * 0.1,
                frequency: (1 + Math.random() * 1.5) * Math.PI,
                phase: Math.random() * Math.PI * 2,
                speed: 0.00008 + Math.random() * 0.00012,
                tilt: (Math.random() - 0.5) * 0.4,
                lines: 9 + Math.floor(Math.random() * 6)
            }));

            const count = Math.round((width * height) / 26000 * density);
            specks = Array.from({ length: count }, () => ({
                x: Math.random() * width,
                y: Math.random() * height,
                r: Math.random() < 0.85 ? 0.6 + Math.random() * 1.2 : 2 + Math.random() * 2.5,
                vx: (Math.random() - 0.5) * 0.08,
                vy: -0.03 - Math.random() * 0.12,
                twinkle: Math.random() * Math.PI * 2,
                colour: colours[Math.floor(Math.random() * colours.length)]
            }));
        }

        function draw(time) {
            context.clearRect(0, 0, width, height);

            for (const thread of threads) {
                const phase = thread.phase + time * thread.speed;
                for (let line = 0; line < thread.lines; line++) {
                    const middle = Math.abs(line - thread.lines / 2) / (thread.lines / 2);
                    context.strokeStyle = `rgba(${thread.colour},${0.03 + 0.12 * (1 - middle) ** 2})`;
                    context.lineWidth = 1;
                    context.beginPath();
                    for (let x = -20; x <= width + 20; x += 18) {
                        const u = x / width;
                        const y = height * (thread.base + thread.tilt * (u - 0.5) +
                            thread.amplitude * Math.sin(u * thread.frequency + phase + line * 0.05)) +
                            (line - thread.lines / 2) * (3 + 1.5 * Math.sin(u * 3 + phase));
                        if (x === -20) context.moveTo(x, y);
                        else context.lineTo(x, y);
                    }
                    context.stroke();
                }
            }

            for (const speck of specks) {
                speck.x += speck.vx;
                speck.y += speck.vy;
                if (speck.y < -5) { speck.y = height + 5; speck.x = Math.random() * width; }
                if (speck.x < -5) speck.x = width + 5;
                if (speck.x > width + 5) speck.x = -5;
                const glow = 0.35 + 0.35 * Math.sin(time * 0.0015 + speck.twinkle);
                context.fillStyle = `rgba(${speck.colour},${speck.r > 2 ? glow * 0.25 : glow})`;
                context.beginPath();
                context.arc(speck.x, speck.y, speck.r, 0, Math.PI * 2);
                context.fill();
            }
        }

        let last = 0;
        let running = true;
        function frame(time) {
            if (!running) return;
            // About 30 frames a second is plenty for a background.
            if (time - last > 33) {
                draw(time);
                last = time;
            }
            requestAnimationFrame(frame);
        }

        seed();
        if (still) {
            draw(0);
        }
        else {
            requestAnimationFrame(frame);
            document.addEventListener("visibilitychange", () => {
                running = !document.hidden;
                if (running) requestAnimationFrame(frame);
            });
        }

        let resizeTimer = null;
        window.addEventListener("resize", () => {
            clearTimeout(resizeTimer);
            resizeTimer = setTimeout(() => { seed(); if (still) draw(0); }, 150);
        });
    }

    function startAll() {
        document.querySelectorAll("canvas.live-wallpaper").forEach(start);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", startAll);
    }
    else {
        startAll();
    }
})();
