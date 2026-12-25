// Alert Triage table: live enrichment, counts/headline refresh, copy helpers. Used by Alert Triage and the Email analyser.
const LEVELS = ['MALICIOUS', 'SUSPICIOUS', 'UNKNOWN', 'CLEAN'];

// ---- Live lookup for one row: the server returns the re-rendered row ----
async function enrichRow(btn) {
    const tr = btn.closest('tr');
    btn.disabled = true;
    btn.textContent = 'Looking up…';
    const own = document.querySelector('[name="ignore_domains"]');  // your organisation's domains: look-alike check
    const body = new URLSearchParams({ type: tr.dataset.type, value: tr.dataset.value, own: own ? own.value : '', known: tr.matches('.known-row') ? '1' : '' });
    const resp = await fetch('/soc/triage/enrich', { method: 'POST', body });
    if (resp.status === 429) {
        btn.disabled = false;
        btn.textContent = 'Enrich';
        return 'limited';
    }
    if (resp.status === 409) {   // offline mode was switched on (perhaps in another tab)
        btn.disabled = false;
        btn.textContent = 'Enrich';
        btn.title = await resp.text();
        return 'offline';
    }
    if (!resp.ok) {
        btn.disabled = false;
        btn.textContent = 'Retry';
        btn.title = await resp.text();
        return 'error';
    }
    const holder = document.createElement('tbody');
    holder.innerHTML = (await resp.text()).trim();
    const fresh = holder.querySelector('tr');
    if (fresh.matches('.known-row')) { tr.replaceWith(fresh); return 'ok'; }   // still harmless: its verdict does not count
    if (tr.matches('.known-row')) moveToIndicators(tr, fresh);
    else tr.replaceWith(fresh);
    refreshSummary();
    return 'ok';
}

// ---- A lookup found something bad about a well-known site: it becomes an indicator ----
function moveToIndicators(tr, fresh) {
    document.querySelector('#indicator-table tbody').appendChild(fresh);
    document.getElementById('indicator-table').hidden = false;
    document.getElementById('no-indicators')?.remove();
    tr.remove();
    const left = document.querySelectorAll('.known-row').length;
    document.querySelectorAll('[data-known]').forEach((el) => { el.textContent = left; });
    if (!left) document.querySelector('#known-sites .tab-about').textContent = 'Moved to Indicators, because the lookup found something bad.';
    if (window.openSection) window.openSection(document.getElementById('indicator-table'));
    fresh.scrollIntoView({ block: 'center', behavior: 'smooth' });
}

// ---- "Enrich all": one at a time, waiting out VirusTotal's 4-per-minute limit ----
let stopRequested = false;
async function enrichAll() {
    stopRequested = false;
    const status = document.getElementById('enrich-status');
    const allBtn = document.getElementById('enrich-all');
    const stopBtn = document.getElementById('enrich-stop');
    allBtn.disabled = true;
    stopBtn.hidden = false;
    const rows = [...document.querySelectorAll('tr.triage-row.triage-UNKNOWN[data-enriched="0"]')].slice(0, 20);
    let done = 0, wentOffline = false;
    for (const tr of rows) {
        if (stopRequested) break;
        const btn = tr.querySelector('.triage-enrich');
        if (!btn) continue;
        status.textContent = '';
        allBtn.innerHTML = `Looking up… <span class="count">(${done}/${rows.length})</span>`;
        let result = await enrichRow(btn);
        while (result === 'limited' && !stopRequested) {
            for (let s = 60; s > 0 && !stopRequested; s--) {
                status.textContent = `VirusTotal allows 4 lookups a minute: carrying on in ${s}s`;
                await new Promise((r) => setTimeout(r, 1000));
            }
            if (!stopRequested) result = await enrichRow(btn);
        }
        if (result === 'offline') { wentOffline = true; break; }
        if (result === 'ok') done += 1;
    }
    status.textContent = wentOffline ? `Stopped after ${done} lookup(s): offline mode is on.` : stopRequested ? `Stopped after ${done} lookup(s).` : `Done: ${done} lookup(s).`;
    stopBtn.hidden = true;
    const left = document.querySelectorAll('tr.triage-row.triage-UNKNOWN[data-enriched="0"]').length;
    allBtn.disabled = left === 0;
    allBtn.textContent = left ? `Enrich unknowns (${Math.min(left, 20)}${left > 20 ? ' of ' + left : ''})` : 'Unknowns enriched';
}
function stopEnrich() { stopRequested = true; }

// ---- Keep the headline and counts in step after live lookups, and re-sort worst first ----
function refreshSummary() {
    // keep the suggested playbook in step with enrichment (only if the analyst has not picked another one)
    if (typeof loadPlaybook === 'function' && typeof pbData !== 'undefined' && pbData && pbChosen === pbData.suggested) {
        clearTimeout(window._pbTimer);
        window._pbTimer = setTimeout(() => loadPlaybook(null), 400);
    }
    const rows = [...document.querySelectorAll('tr.triage-row')];
    const counts = Object.fromEntries(LEVELS.map((l) => [l, 0]));
    rows.forEach((tr) => {
        const lvl = LEVELS.find((l) => tr.classList.contains('triage-' + l)) || 'UNKNOWN';
        counts[lvl] += 1;
    });
    LEVELS.forEach((l) => document.querySelectorAll(`[data-count="${l}"]`).forEach((el) => {
        el.textContent = counts[l];
        const holder = el.closest('[data-n]');
        if (holder) holder.dataset.n = counts[l];   // CSS hides a count of zero
    }));
    document.querySelectorAll('[data-total]').forEach((el) => { el.textContent = rows.length; });
    let level = 'UNKNOWN', text = 'Nothing known-bad yet: enrich the unknown indicators before closing';
    if (counts.MALICIOUS) {
        level = 'MALICIOUS';
        text = `${counts.MALICIOUS} known-malicious indicator${counts.MALICIOUS > 1 ? 's' : ''}: treat as a likely true positive and escalate`;
    } else if (counts.SUSPICIOUS) {
        level = 'SUSPICIOUS'; text = 'Suspicious indicators present: investigate before closing';
    } else if (document.querySelector('.triage-headline[data-behaviour]:not([data-behaviour=""])')) {
        // A page-level finding (attacker behaviour, email red flags) keeps the alert SUSPICIOUS without a bad indicator
        level = 'SUSPICIOUS'; text = document.querySelector('.triage-headline').dataset.behaviour;
    } else if (rows.length && counts.CLEAN === rows.length) {
        level = 'CLEAN'; text = 'Every indicator is a known-good service or well-known site. Still check what the alert says happened';
    } else if (rows.length && rows.every((tr) => tr.dataset.enriched === '1' || tr.classList.contains('triage-CLEAN'))) {
        text = 'No source reports anything bad about these indicators. That is not proof they are safe: check what the alert says happened';
    }
    const head = document.querySelector('.triage-headline');
    // Some pages have a verdict of their own (e.g. email red flags): lookups can raise it, never lower it
    if (head && head.dataset.baseLevel && LEVELS.indexOf(head.dataset.baseLevel) < LEVELS.indexOf(level)) {
        level = head.dataset.baseLevel; text = head.dataset.baseText;
    }
    if (head) {
        LEVELS.forEach((l) => head.classList.remove('verdict-' + l));
        head.classList.add('verdict-' + level);
        const badge = head.querySelector('.verdict-score');
        LEVELS.forEach((l) => badge.classList.remove(l));
        badge.classList.add(level);
        document.getElementById('headline-level').textContent = level;
        document.getElementById('headline-text').textContent = text;
    }
    const tbody = document.querySelector('.triage-table tbody');
    rows.sort((a, b) => LEVELS.indexOf(levelOf(a)) - LEVELS.indexOf(levelOf(b))).forEach((tr) => tbody.appendChild(tr));
    showVerdict(shownVerdict);
}

// ---- Show one verdict at a time: the ovals above the table, and the counts in the headline ----
let shownVerdict = '';
function showVerdict(level) {
    const btns = document.querySelectorAll('.verdict-filter button');
    if (!btns.length) return;
    if (level && !document.querySelector(`tr.triage-row.triage-${level}`)) level = '';   // none left after a lookup
    shownVerdict = level;
    btns.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.filter === level)));
    document.querySelectorAll('tr.triage-row').forEach((tr) => { tr.hidden = Boolean(level) && !tr.classList.contains('triage-' + level); });
}
document.addEventListener('click', (e) => {
    const el = e.target.closest('[data-filter]');
    if (!el || !document.querySelector('.verdict-filter')) return;
    if (el.tagName === 'A') {   // a count in the headline: open the table and go there
        e.preventDefault();
        const table = document.querySelector('.verdict-filter');
        if (window.openSection) window.openSection(table);
        table.scrollIntoView({ block: 'start', behavior: 'smooth' });
    }
    showVerdict(el.dataset.filter === shownVerdict && el.tagName === 'A' ? '' : el.dataset.filter);
});
function levelOf(tr) { return LEVELS.find((l) => tr.classList.contains('triage-' + l)) || 'UNKNOWN'; }

// ---- Copy helpers ----
function flash(btn, label) {
    const orig = btn.textContent;
    btn.textContent = label;
    setTimeout(() => { btn.textContent = orig; }, 1500);
}
function copyText(btn, value) {
    navigator.clipboard.writeText(value).then(() => flash(btn, 'Copied'));
}
function copyResults(btn) {
    const lvl = document.getElementById('headline-level'), txt = document.getElementById('headline-text');
    const head = lvl && txt ? lvl.textContent.trim() + ': ' + txt.textContent.trim() : '';
    const title = document.body.dataset.copyTitle || 'Alert triage';
    // Page-specific findings (e.g. email red flags) carry data-copy-line
    const findings = [...document.querySelectorAll('[data-copy-line]')].map((el) => '- ' + el.dataset.copyLine);
    const lines = [...document.querySelectorAll('tr.triage-row')].map((tr) => tr.dataset.copy);
    const known = [...document.querySelectorAll('.known-row')].map((tr) => tr.dataset.copy);
    const behaviours = [...document.querySelectorAll('.behaviour')].map((li) =>
        '- ' + li.querySelector('.behaviour-label').textContent.trim() + ' (' + li.querySelector('.behaviour-attack a').textContent.trim() + ')');
    const text = `${title} (OpenSightCTI, ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC)\n${head}\n`
        + (findings.length ? '\nFINDINGS\n' + findings.join('\n') + '\n' : '')
        + (lines.length ? '\nVERDICT | TYPE | INDICATOR (defanged) | BASIS\n' + lines.join('\n') + '\n' : '')
        + (known.length ? '\nWELL-KNOWN SITES (not counted as indicators)\n' + known.join('\n') + '\n' : '')
        + (behaviours.length ? '\nBEHAVIOURS (MITRE ATT&CK)\n' + behaviours.join('\n') + '\n' : '');
    navigator.clipboard.writeText(text).then(() => flash(btn, 'Copied'));
}
