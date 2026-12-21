// Collapsible result sections + a sticky "jump to" bar for long SOC pages (triage, email, decoder).
// Each <section class="card-section"> inside <main class="workbench-card"> whose first heading is an
// h2.section-heading gets a clickable header bar. data-collapsed on a section = hidden by default.
// Open / closed choices are remembered per page in localStorage (layout preference only, no case data).
(function () {
    const KEY = 'cti-sections:' + location.pathname;
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(KEY) || '{}'); } catch (e) { saved = {}; }
    const save = () => { try { localStorage.setItem(KEY, JSON.stringify(saved)); } catch (e) { /* private mode */ } };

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
    }

    function toggle(item, on) {
        const next = on === undefined ? !item.sec.classList.contains('collapsed') : on;
        setCollapsed(item, next);
        saved[item.title] = next;
        save();
    }

    document.addEventListener('DOMContentLoaded', () => {
        const main = document.querySelector('main.workbench-card');
        if (!main) return;
        const items = [];
        main.querySelectorAll('section.card-section').forEach((sec) => {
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
            r.h.addEventListener('click', () => toggle(item));
            r.h.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(item); }
            });
            items.push(item);
        });
        if (items.length >= 3) {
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
            const mk = (text, on) => Object.assign(document.createElement('button'), {
                type: 'button', className: 'section-nav-btn', textContent: text, onclick: () => items.forEach((i) => toggle(i, on)),
            });
            nav.append(spacer, mk('Collapse all', true), mk('Expand all', false));
            main.prepend(nav);
        }
        for (const item of items) {
            setCollapsed(item, item.title in saved ? saved[item.title] : item.sec.hasAttribute('data-collapsed'));
        }
    });
}());
