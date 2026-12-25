// The side panel that previews a page, and where links open.
//
// Links in a page's content never replace the page someone is working on: with data-inspect they open in the side
// panel, all others in a new tab. The menu, the top bar and controls that only change the current page stay in this tab.

// ---- Side panel ----
let inspectorReturnFocus = null;
let inspectorTrail = [];      // earlier pages of this visit, for Back: [{url, title, eyebrow, nodes, scroll}]
let inspectorNow = null;      // the page shown now
const panelEl = (id) => document.getElementById(id);

function inspectorHeader(page) {
    panelEl('drawer-title').textContent = page.title || '';
    panelEl('drawer-eyebrow').textContent = page.eyebrow || 'Preview';
    panelEl('drawer-open').href = page.url;
    const last = inspectorTrail[inspectorTrail.length - 1];
    panelEl('drawer-back').hidden = !last;
    panelEl('drawer-back').title = last ? `Back to ${last.title || last.eyebrow || 'the last page'}` : '';
}

async function openInspector(url, title, eyebrow) {
    const drawer = panelEl('inspector'), body = panelEl('drawer-body');
    if (drawer.classList.contains('open') && inspectorNow) {
        inspectorTrail.push({ ...inspectorNow, nodes: [...body.childNodes], scroll: body.scrollTop });
    } else {
        inspectorTrail = [];
        inspectorReturnFocus = document.activeElement;
    }
    const page = inspectorNow = { url, title, eyebrow };
    inspectorHeader(page);
    body.innerHTML = '<div class="drawer-loading"><span class="spinner"></span> Loading…</div>';
    body.scrollTop = 0;
    panelEl('drawer-scrim').hidden = false;
    drawer.classList.add('open');
    drawer.setAttribute('aria-hidden', 'false');
    (panelEl('drawer-back').hidden ? drawer.querySelector('.header-actions button') : panelEl('drawer-back')).focus({ preventScroll: true });
    let content;
    try {
        const resp = await fetch(url, { headers: { 'X-Requested-With': 'inspector' } });
        const doc = new DOMParser().parseFromString(await resp.text(), 'text/html');
        const main = doc.querySelector('main');
        if (!main) throw new Error('nothing to preview');
        // Scripts do not run in a preview, so buttons and jump links that need them are left out
        main.querySelectorAll('script, form, dialog, .section-nav, .header-actions button').forEach((el) => el.remove());
        main.querySelectorAll('[onclick]').forEach((el) => el.removeAttribute('onclick'));
        main.style.marginTop = '0';
        content = document.importNode(main, true);
    } catch (err) {
        content = Object.assign(document.createElement('p'), { className: 'query-hint', textContent: 'Could not load the preview. Use “Open full page”.' });
    }
    if (inspectorNow === page) body.replaceChildren(content);   // not if Back or another link was pressed meanwhile
}

function inspectorBack() {
    const page = inspectorTrail.pop();
    if (!page) return;
    inspectorNow = page;
    inspectorHeader(page);
    const body = panelEl('drawer-body');
    body.replaceChildren(...page.nodes);
    body.scrollTop = page.scroll;
    (inspectorTrail.length ? panelEl('drawer-back') : document.querySelector('#inspector .header-actions button')).focus({ preventScroll: true });
}

function closeInspector() {
    const drawer = panelEl('inspector');
    if (!drawer.classList.contains('open')) return;
    drawer.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
    panelEl('drawer-scrim').hidden = true;
    inspectorTrail = [];
    inspectorNow = null;
    if (inspectorReturnFocus) inspectorReturnFocus.focus({ preventScroll: true });
}

// ---- Links ----
// These only change what the current page shows: filters, page numbers, the recent lookups, the list of incidents and the dashboard's own pages
const IN_PLACE = '.kind-filter a, .tag-filter a, .page-link, .recent-table a, .page-back, #incidents a, a[href^="/dashboard"]';

document.addEventListener('click', (e) => {
    const link = e.target.closest('a[href]');
    if (!link || e.defaultPrevented || e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return;   // modified clicks open normally
    const href = link.getAttribute('href'), inPanel = Boolean(link.closest('#drawer-body'));
    if (link.dataset.inspect !== undefined) {
        e.preventDefault();
        openInspector(href, link.dataset.inspectTitle || link.textContent.trim(), link.dataset.inspect);
    } else if (inPanel && link.matches('.kind-filter a, .page-link')) {   // a filter inside the panel stays inside it
        e.preventDefault();
        openInspector(href, inspectorNow.title, inspectorNow.eyebrow);
    } else if (!href.startsWith('#') && !link.hasAttribute('download') && !link.target
               && (inPanel || (link.closest('.container') && !link.matches(IN_PLACE)))) {
        link.target = '_blank';
        link.rel = 'noopener';
    }
});
