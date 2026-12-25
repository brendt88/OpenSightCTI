// Collapsible sections + a sticky "jump to" bar for long pages (triage, email, decoder, sources, collection).
// Each <section class="card-section"> (or section[data-fold]) inside <main class="workbench-card"> whose first heading
// is an h2.section-heading gets a clickable header bar. data-collapsed on a section = hidden by default.
// main[data-section-nav]: "after-header" puts the bar under the page summary; "none" = the page has its own jump
// buttons (.source-jump), so only the "Collapse all" button is added, beside its main button.
// Open / closed choices are remembered per page in localStorage (layout preference only, no case data).
(function () {
    const KEY = 'cti-sections:' + location.pathname;
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(KEY) || '{}'); } catch (e) { saved = {}; }
    const save = () => { try { localStorage.setItem(KEY, JSON.stringify(saved)); } catch (e) { /* private mode */ } };

    let labelAll = () => {};

    function headOf(sec) {
        const h = sec.querySelector('.section-heading');
        if (!h) return null;
        if (h.parentElement === sec) return { head: h, h };
        const bar = h.parentElement;
        if (bar.classList.contains('table-toolbar') && bar.parentElement === sec) return { head: bar, h };
        return null;
    }

    function setCollapsed(item, on) {
        item.sec.classList.toggle('collapsed', on);
        item.h.setAttribute('aria-expanded', String(!on));
        if (item.chip) item.chip.classList.toggle('is-collapsed', on);
        labelAll();
    }

    function toggle(item, on) {
        const next = on === undefined ? !item.sec.classList.contains('collapsed') : on;
        setCollapsed(item, next);
        saved[item.title] = next;
        save();
    }

    // Runs straight away: the script is at the end of the page, and a tour must not start before sections are folded
    (() => {
        const main = document.querySelector('main.workbench-card');
        if (!main) return;
        const items = [];
        main.querySelectorAll('section.card-section, section[data-fold]').forEach((sec) => {
            const r = headOf(sec);
            if (!r) return;
            const title = r.h.dataset.nav || r.h.textContent.trim();
            const item = { sec, h: r.h, title };
            sec.classList.add('collapsible');
            r.head.classList.add('section-head');
            if (!sec.id) sec.id = 'sec-' + title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
            const chev = document.createElement('span');
            chev.className = 'section-chevron';
            chev.setAttribute('aria-hidden', 'true');
            r.h.appendChild(chev);
            r.h.setAttribute('role', 'button');
            r.h.tabIndex = 0;
            r.h.title = 'Show or hide this section';
            r.h.addEventListener('click', (e) => { if (!e.target.closest('a, button')) toggle(item); });
            r.h.addEventListener('keydown', (e) => {
                if (e.target !== r.h) return;
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(item); }
            });
            items.push(item);
        });
        // One button for both: it folds everything, or opens everything once all sections are folded
        const all = Object.assign(document.createElement('button'), { type: 'button', className: 'section-nav-btn section-all' });
        const anyOpen = () => items.some((i) => !i.sec.classList.contains('collapsed'));
        all.onclick = () => { const on = anyOpen(); items.forEach((i) => toggle(i, on)); };
        labelAll = () => { all.textContent = anyOpen() ? 'Collapse all' : 'Expand all'; };
        const place = main.dataset.sectionNav;
        if (place === 'none') {
            const own = main.querySelector('.source-jump');
            if (own) own.after(all);
        } else if (items.length >= 3) {
            const nav = document.createElement('nav');
            nav.className = 'section-nav';
            nav.setAttribute('aria-label', 'Jump to section');
            const label = Object.assign(document.createElement('span'), { className: 'section-nav-label', textContent: 'Jump to' });
            nav.appendChild(label);
            for (const item of items) {
                const a = document.createElement('a');
                a.href = '#' + item.sec.id;
                a.className = 'section-chip';
                a.textContent = item.title;
                a.addEventListener('click', (e) => {
                    e.preventDefault();
                    toggle(item, false);
                    item.sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
                });
                item.chip = a;
                nav.appendChild(a);
            }
            const spacer = Object.assign(document.createElement('span'), { className: 'section-nav-spacer' });
            nav.append(spacer, all);
            // The bar can take more than one row: a section you jump to must stop below it
            const measure = () => main.style.setProperty('--jump-h', nav.offsetHeight + 'px');
            window.addEventListener('resize', measure);
            requestAnimationFrame(measure);
            const summary = place === 'after-header' && main.querySelector(':scope > .workbench-header');
            if (summary) summary.after(nav);
            else main.prepend(nav);
        }
        for (const item of items) {
            setCollapsed(item, item.title in saved ? saved[item.title] : item.sec.hasAttribute('data-collapsed'));
        }

        // Whatever leads into a folded section opens it first: jump links, "needs attention", guides, links from other pages
        window.openSection = (el, keep = true) => {
            const item = el && items.find((it) => it.sec.contains(el));
            if (item && item.sec.classList.contains('collapsed')) {
                if (keep) toggle(item, false); else setCollapsed(item, false);
            }
            const sub = el && (el.matches('[data-remember]') ? el : el.parentElement.closest('details'));
            if (sub) sub.open = true;
        };
        const target = (hash) => (hash.length > 1 ? document.getElementById(hash.slice(1)) : null);
        document.addEventListener('click', (e) => {
            const link = e.target.closest('a[href^="#"]');
            if (link) window.openSection(target(link.getAttribute('href')));
        }, true);
        const wanted = target(location.hash);
        if (wanted) { window.openSection(wanted); wanted.scrollIntoView(); }

        // Smaller lists inside a section remember whether they were open
        document.querySelectorAll('details[data-remember]').forEach((d) => {
            const key = 'list:' + d.dataset.remember;
            if (key in saved && !(wanted && d.contains(wanted))) d.open = saved[key];
            d.addEventListener('toggle', () => { saved[key] = d.open; save(); });
        });
    })();
}());
