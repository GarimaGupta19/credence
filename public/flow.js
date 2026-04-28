/* =====================================================================
   Credence Flow — shared interactions (v2)
   - IntersectionObserver-driven scroll reveals (.reveal -> .reveal.in)
   - Smooth cursor follower (opt-in via body.cursor-on)
   - Subtle parallax on [data-parallax] elements
   - Mosaic per-tile animation stagger
   - Nav scroll-shadow
   Honours prefers-reduced-motion and (pointer:coarse) at every step.
   ===================================================================== */

(function () {
    'use strict';

    const REDUCED = matchMedia('(prefers-reduced-motion: reduce)').matches;
    const TOUCH   = matchMedia('(pointer: coarse)').matches;

    /* ---------- 1. Scroll reveals ---------------------------------------- */
    const observed = new WeakSet();
    let revealObserver = null;

    function observeReveals(root = document) {
        if (REDUCED || !('IntersectionObserver' in window)) {
            root.querySelectorAll('.reveal').forEach(el => el.classList.add('in'));
            return;
        }
        if (!revealObserver) {
            revealObserver = new IntersectionObserver(entries => {
                for (const e of entries) {
                    if (e.isIntersecting) {
                        e.target.classList.add('in');
                        revealObserver.unobserve(e.target);
                    }
                }
            }, { threshold: 0.08, rootMargin: '0px 0px -8% 0px' });
        }
        root.querySelectorAll('.reveal').forEach(el => {
            if (!observed.has(el) && !el.classList.contains('in')) {
                observed.add(el);
                revealObserver.observe(el);
            }
        });
    }

    /* ---------- 2. Cursor follower --------------------------------------- */
    function initCursor() {
        if (REDUCED || TOUCH) return;
        if (!document.body.classList.contains('cursor-on') &&
            !document.documentElement.classList.contains('cursor-on')) return;

        const dot = document.createElement('div');
        dot.className = 'cursor-dot';
        document.body.appendChild(dot);

        let x = 0, y = 0, tx = 0, ty = 0, scale = 1;
        addEventListener('mousemove', e => { tx = e.clientX; ty = e.clientY; }, { passive: true });

        // Hover state via event delegation — no per-element listeners, no leaks.
        const HOVER_SEL = 'a, button, [role=button], input, textarea, select, label, ' +
                          '.card, .feat-card, .tele-card, .stat-tile, .arch-pillar, .mosaic-tile';
        addEventListener('mouseover', e => {
            scale = e.target.closest(HOVER_SEL) ? 2.6 : 1;
        }, { passive: true });
        addEventListener('mouseleave', () => { dot.style.opacity = '0'; }, { passive: true });
        addEventListener('mouseenter', () => { dot.style.opacity = '1'; }, { passive: true });

        const tick = () => {
            x += (tx - x) * 0.18;
            y += (ty - y) * 0.18;
            dot.style.transform = `translate(${x}px, ${y}px) translate(-50%, -50%) scale(${scale.toFixed(2)})`;
            dot.style.background = scale > 1.5 ? 'rgba(16,185,129,0.16)' : 'transparent';
            requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
    }

    /* ---------- 3. Subtle scroll parallax -------------------------------- */
    function initParallax() {
        if (REDUCED) return;
        const els = document.querySelectorAll('[data-parallax]');
        if (!els.length) return;
        let ticking = false;
        const update = () => {
            const sy = window.scrollY;
            els.forEach(el => {
                const speed = parseFloat(el.dataset.parallax) || 0.15;
                el.style.transform = `translate3d(0, ${sy * speed * -1}px, 0)`;
            });
            ticking = false;
        };
        addEventListener('scroll', () => {
            if (!ticking) { requestAnimationFrame(update); ticking = true; }
        }, { passive: true });
    }

    /* ---------- 4. Mosaic per-tile stagger ------------------------------- */
    /* CSS already binds moveColumnUp/Down to nth-child(5n+k); without per-tile
       delay every tile in a column moves in lockstep. Stagger by row index.  */
    function initMosaicStagger() {
        const tiles = document.querySelectorAll('.mosaic-tile');
        if (!tiles.length) return;
        if (REDUCED) {
            tiles.forEach(t => t.style.animation = 'none');
            return;
        }
        tiles.forEach((tile, i) => {
            const row = Math.floor(i / 5);
            tile.style.animationDelay = (row * 1.4).toFixed(2) + 's';
        });
    }

    /* ---------- 5. Nav scroll-shadow ------------------------------------- */
    function initNavShadow() {
        const nav = document.querySelector('.nav');
        if (!nav) return;
        const apply = () => {
            const lifted = window.scrollY > 24;
            nav.style.background = lifted ? 'rgba(6,6,15,0.85)' : 'rgba(6,6,15,0.60)';
            nav.style.boxShadow  = lifted
                ? '0 1px 0 rgba(255,255,255,0.04), 0 12px 36px rgba(0,0,0,0.45)'
                : 'none';
        };
        addEventListener('scroll', apply, { passive: true });
        apply();
    }

    /* ---------- 6. Limited MutationObserver for late-mounted reveals ---- */
    /* Watch only the body, throttle via rAF so Firestore snapshots don't
       cause 30 reveal-scans per second.                                 */
    function initLateReveals() {
        if (typeof MutationObserver === 'undefined') return;
        let queued = false;
        const mo = new MutationObserver(() => {
            if (queued) return;
            queued = true;
            requestAnimationFrame(() => { observeReveals(); queued = false; });
        });
        mo.observe(document.body, { childList: true, subtree: true });
    }

    /* ---------- BOOT ---------------------------------------------------- */
    function boot() {
        observeReveals();
        initCursor();
        initParallax();
        initMosaicStagger();
        initNavShadow();
        initLateReveals();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot, { once: true });
    } else {
        boot();
    }
})();
