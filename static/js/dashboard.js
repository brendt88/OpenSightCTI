/* Dashboard: move panels by their title bar, resize them by the bottom-right corner. Saved after every change.
   Boxes are {x, y, w, h} in grid units (12 columns, 40 px rows), arranged like cti/dashboard.py arrange(). */
(() => {
    const grid = document.getElementById('dash-grid');
    if (!grid) return;
    const COLUMNS = 12, MIN_W = 4, MIN_H = 4, MAX_H = 40, GAP = 16, ROW = 40;   // .dash-grid in app.css: 24 px rows + 16 px gap
    const panels = new Map();
    grid.querySelectorAll('.dash-panel').forEach((el) => {
        const [x, y, w, h] = JSON.parse(el.dataset.box);
        panels.set(el.dataset.panel, { el, x, y, w, h });
    });
    const stacked = window.matchMedia('(max-width: 1000px)');   // one column: nothing to arrange
    const clamp = (n, low, high) => Math.min(Math.max(n, low), high);
    const sameColumns = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w;
    const overlap = (a, b) => sameColumns(a, b) && a.y < b.y + b.h && b.y < a.y + a.h;
    const copy = () => new Map([...panels].map(([k, p]) => [k, { x: p.x, y: p.y, w: p.w, h: p.h }]));

    /* Layout after `key` gets `box`: it takes that place, the others make room, empty rows close up. */
    function arrange(before, key, box) {
        const old = before.get(key);
        const order = [...before].filter(([k]) => k !== key).map(([k, b]) => [k, { ...b }])
            .sort((a, b) => a[1].y - b[1].y || a[1].x - b[1].x);
        const mine = { ...box };
        // Going up, the top half of a panel is enough to take its place
        let at = order.findIndex(([, b]) => (sameColumns(b, mine) && mine.y < old.y ? mine.y < b.y + b.h / 2 : mine.y <= b.y));
        if (at < 0) at = order.length;
        else if (sameColumns(order[at][1], mine)) mine.y = Math.min(mine.y, order[at][1].y);
        order.splice(at, 0, [key, mine]);
        const placed = [];
        for (const [, b] of order) {
            const hits = () => placed.some((p) => overlap(p, b));
            while (hits()) b.y += 1;
            while (b.y > 0) {
                b.y -= 1;
                if (hits()) { b.y += 1; break; }
            }
            placed.push(b);
        }
        return new Map(order);
    }

    function apply(layout) {
        layout.forEach((b, k) => {
            const p = Object.assign(panels.get(k), b);
            p.el.style.gridArea = `${b.y + 1} / ${b.x + 1} / span ${b.h} / span ${b.w}`;
        });
    }

    let saving = Promise.resolve();
    function save() {
        // Reading and tab order follow the new positions. Moving an element drops its focus, so give it back.
        const focused = document.activeElement;
        const sorted = [...panels.values()].sort((a, b) => a.y - b.y || a.x - b.x).map((p) => p.el);
        if (sorted.some((el, i) => el !== grid.children[i])) grid.append(...sorted);
        if (grid.contains(focused)) focused.focus({ preventScroll: true });
        const body = JSON.stringify(Object.fromEntries([...panels].map(([k, p]) => [k, [p.x, p.y, p.w, p.h]])));
        const status = document.getElementById('dash-status');
        saving = saving.then(async () => {   // one at a time, so the last change wins
            try {
                const resp = await fetch('/dashboard/layout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
                if (!resp.ok) throw new Error();
                status.textContent = '';
            } catch {
                status.textContent = 'Layout not saved. Is the app still running?';
            }
        });
    }

    grid.addEventListener('pointerdown', (e) => {
        const el = e.target.closest('.dash-panel');
        const resize = !!e.target.closest('.dash-resize');
        if (!el || e.button !== 0 || stacked.matches || e.target.closest('a')) return;
        if (!resize && !e.target.closest('.section-heading')) return;
        const key = el.dataset.panel, before = copy(), start = before.get(key);
        const ghost = document.createElement('div');   // where the panel will land
        ghost.className = 'dash-ghost';
        const from = el.getBoundingClientRect(), gridFrom = grid.getBoundingClientRect();
        const grab = { x: e.clientX - from.left, y: e.clientY - from.top, right: from.right - e.clientX, bottom: from.bottom - e.clientY };
        let point = e, active = false, frame = 0;

        function update() {
            const g = grid.getBoundingClientRect(), col = (g.width + GAP) / COLUMNS;
            const box = { ...start };
            const left = point.clientX - grab.x - g.left, top = point.clientY - grab.y - g.top;
            const width = point.clientX + grab.right - g.left - (from.left - gridFrom.left);
            const height = point.clientY + grab.bottom - g.top - (from.top - gridFrom.top);
            if (resize) {
                box.w = clamp(Math.round((width + GAP) / col), MIN_W, COLUMNS - start.x);
                box.h = clamp(Math.round((height + GAP) / ROW), MIN_H, MAX_H);
            } else {
                box.x = clamp(Math.round(left / col), 0, COLUMNS - start.w);
                box.y = Math.max(Math.round(top / ROW), 0);
            }
            apply(arrange(before, key, box));
            ghost.style.gridArea = el.style.gridArea;
            // The panel itself follows the pointer
            const px = resize ? { left: from.left - gridFrom.left, top: from.top - gridFrom.top, width: Math.max(width, 200), height: Math.max(height, 100) }
                              : { left, top, width: from.width, height: from.height };
            Object.entries(px).forEach(([k, v]) => { el.style[k] = `${v}px`; });
        }
        function follow() {   // scrolls while the pointer is held near the top or bottom edge
            const edge = 60, below = point.clientY - (window.innerHeight - edge), above = edge + 56 - point.clientY;
            if (below > 0) window.scrollBy(0, Math.min(below, edge) / 4);
            else if (above > 0) window.scrollBy(0, -Math.min(above, edge) / 4);
            update();
            frame = requestAnimationFrame(follow);
        }
        function move(ev) {
            point = ev;
            if (active || Math.hypot(ev.clientX - e.clientX, ev.clientY - e.clientY) < 5) return;   // a click, not a drag
            active = true;
            grid.append(ghost);
            el.classList.add('is-moving');
            document.documentElement.classList.add(resize ? 'dash-resizing' : 'dash-dragging');
            follow();
        }
        function stop(ev) {
            window.removeEventListener('pointermove', move);
            window.removeEventListener('pointerup', stop);
            window.removeEventListener('pointercancel', stop);
            window.removeEventListener('keydown', escape);
            if (!active) return;
            cancelAnimationFrame(frame);
            if (ev.type === 'pointerup') { point = ev; update(); } else apply(before);
            ghost.remove();
            el.classList.remove('is-moving');
            ['left', 'top', 'width', 'height'].forEach((k) => { el.style[k] = ''; });
            document.documentElement.classList.remove('dash-resizing', 'dash-dragging');
            if (ev.type === 'pointerup') save();
        }
        const escape = (ev) => { if (ev.key === 'Escape') stop(ev); };
        window.addEventListener('pointermove', move);
        window.addEventListener('pointerup', stop);
        window.addEventListener('pointercancel', stop);
        window.addEventListener('keydown', escape);
    });

    grid.addEventListener('keydown', (e) => {
        const grip = e.target.closest('.dash-grip');
        const [dx, dy] = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key] || [0, 0];
        if (!grip || stacked.matches || !(dx || dy)) return;
        e.preventDefault();
        const key = grip.closest('.dash-panel').dataset.panel, before = copy(), box = { ...before.get(key) };
        if (e.shiftKey) {
            box.w = clamp(box.w + dx, MIN_W, COLUMNS - box.x);
            box.h = clamp(box.h + dy, MIN_H, MAX_H);
        } else if (dx) {
            box.x = clamp(box.x + dx * box.w, 0, COLUMNS - box.w);
        } else {   // past the next panel above or below
            const others = [...before].filter(([k, b]) => k !== key && sameColumns(b, box) && (b.y - box.y) * dy > 0)
                .map(([, b]) => b.y).sort((a, b) => (a - b) * dy);
            if (!others.length) return;
            box.y = others[0] + (dy > 0 ? 1 : 0);
        }
        apply(arrange(before, key, box));
        save();
        grip.scrollIntoView({ block: 'nearest' });
    });
})();
