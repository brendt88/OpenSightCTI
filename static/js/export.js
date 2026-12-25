// Ticket & export panel: collects the page's current results and asks the server to template them.
// Shared by Alert Triage and the Email Analyser (templates/_export_panel.html).
let exportData = null;
let exportTab = 'ticket';
const EXPORT_EXT = { ticket: 'txt', kql: 'kql', spl: 'spl', sigma: 'yml', csv: 'csv', defanged: 'txt' };
const EXPORT_NOTES = {
    ticket: 'Edit freely before pasting into your ticket. Rebuilding replaces your edits.',
    kql: 'Microsoft Defender XDR advanced hunting / Microsoft Sentinel. Run each block separately.',
    spl: 'Splunk searches using CIM field names: set the index / sourcetype for your environment.',
    sigma: 'Vendor-neutral detection rules, one per log source. Convert with sigma-cli for your SIEM.',
    csv: 'Every indicator in the table, with verdict and reasons.',
    defanged: 'Safe to paste into chat or email: links are not clickable.',
    draft: 'AI-written draft from the findings only. Read it before use: it is a starting point, not a verdict.',
};
let draftInfo = null;

function parseData(el) {
    try { return JSON.parse(el.dataset.export); } catch (e) { return null; }
}

function collectExport() {
    const base = JSON.parse(document.getElementById('export-context').textContent || '{}');
    const level = document.getElementById('headline-level');
    const text = document.getElementById('headline-text');
    return {
        ...base,
        title: document.getElementById('exp-title').value.trim(),
        level: level ? level.textContent.trim() : 'UNKNOWN',
        headline: text ? text.textContent.trim() : '',
        rows: [...document.querySelectorAll('tr.triage-row[data-export]')].map(parseData).filter(Boolean),
        behaviours: [...document.querySelectorAll('.behaviour[data-export]')].map(parseData).filter(Boolean),
        findings: [...document.querySelectorAll('.finding[data-export]')].map(parseData).filter(Boolean),
        verdict: document.getElementById('exp-verdict').value,
        severity: document.getElementById('exp-severity').value,
        lookback: document.getElementById('exp-lookback').value,
        include_unknown: document.getElementById('exp-unknown').checked,
        notes: document.getElementById('exp-notes').value,
        playbook: typeof playbookState === 'function' ? playbookState() : null,
        asset: document.getElementById('exp-host') ? {
            host: document.getElementById('exp-host').value, user: document.getElementById('exp-user').value,
            ip: document.getElementById('exp-ip').value, time: document.getElementById('exp-time').value,
        } : null,
    };
}

async function buildExport() {
    const status = document.getElementById('exp-status');
    const btn = document.getElementById('exp-build');
    btn.disabled = true;
    status.textContent = 'Building…';
    try {
        const resp = await fetch('/soc/export', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(collectExport()),
        });
        if (!resp.ok) throw new Error(await resp.text());
        const keep = exportData && exportData.draft;
        exportData = await resp.json();
        if (keep) exportData.draft = keep;   // a rebuild keeps the Gemini draft
        const c = exportData.counts;
        status.textContent = `Hunting ${c.ips} IP(s), ${c.domains} domain(s), ${c.urls} URL(s), ${c.hashes} hash(es)`;
        document.getElementById('exp-output').hidden = false;
        btn.textContent = 'Rebuild';
        showExportTab(exportTab, true);
    } catch (e) {
        status.textContent = 'Could not build the export: ' + e.message;
    } finally {
        btn.disabled = false;
    }
}

function showExportTab(tab, fresh) {
    const area = document.getElementById('exp-text');
    if (exportData && !fresh) exportData[exportTab] = area.value;   // keep edits when switching tabs
    exportTab = tab;
    area.value = exportData ? exportData[tab] : '';
    document.getElementById('exp-meta').textContent = tab === 'draft' && draftInfo
        ? `${EXPORT_NOTES.draft} (${draftInfo.model}, ${draftInfo.generated_at})` : (EXPORT_NOTES[tab] || '');
    document.getElementById('exp-draft-info').hidden = tab !== 'draft';
    area.classList.toggle('export-wrap', tab === 'draft');
    document.querySelectorAll('.export-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
}

// Step 1: show exactly what would be sent (no outside call), with the privacy settings.
async function previewDraft() {
    const status = document.getElementById('exp-status');
    if (!exportData) await buildExport();
    if (!exportData) return;
    try {
        const { page, ...priv } = aiPrivacy();
        const r = await (await fetch('/soc/draft', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                                                     body: JSON.stringify({ ...collectExport(), ...priv, send: false }) })).json();
        if (!r.ok) throw new Error(r.error);
        renderAiPrivacy(document.getElementById('exp-ai-privacy'), previewDraft);
        previewToBoxes(r.preview, document.getElementById('exp-ai-findings'), null);
        document.getElementById('exp-ai-removed').textContent = 'Removed or masked: '
            + (r.removed.length ? r.removed.join('; ') : 'nothing needed masking') + '.';
        document.getElementById('exp-ai-preview').hidden = false;
        status.textContent = (r.caution ? r.caution + ' ' : '') + 'Check what will be sent, then Send to Gemini.';
    } catch (e) {
        status.textContent = 'Could not prepare the draft: ' + e.message;
    }
}

// Step 2: send the (possibly edited) preview.
async function sendDraft() {
    const status = document.getElementById('exp-status');
    const btn = document.getElementById('exp-ai-send');
    let edited;
    try { edited = boxesToEdited(document.getElementById('exp-ai-findings'), null); } catch (e) { status.textContent = e.message; return; }
    const { page, ...priv } = aiPrivacy();
    btn.disabled = true;
    const old = btn.textContent;
    btn.textContent = 'Drafting…';
    status.textContent = 'Asking Gemini (findings only, defanged)…';
    try {
        const resp = await fetch('/soc/draft', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...collectExport(), ...priv, send: true, edited }),
        });
        if (resp.status === 429) throw new Error('Draft limit reached (3 a minute, 40 a day). Try again shortly.');
        if (!resp.ok) throw new Error(await resp.text());
        const r = await resp.json();
        showDraftSent(r);
        if (!r.ok) throw new Error(r.error);
        document.getElementById('exp-ai-preview').hidden = true;
        draftInfo = r;
        if (exportData && exportTab !== 'draft') exportData[exportTab] = document.getElementById('exp-text').value;
        exportData.draft = r.draft;
        const warn = document.getElementById('exp-draft-warnings');
        warn.replaceChildren(...r.warnings.map((w) => Object.assign(document.createElement('li'), { textContent: w })));
        warn.hidden = !r.warnings.length;
        document.querySelector('.export-tab[data-tab="draft"]').hidden = false;
        status.textContent = r.warnings.length ? `Draft ready: ${r.warnings.length} item(s) to check` : 'Draft ready: the addresses and the verdict match the findings';
        showExportTab('draft', true);
    } catch (e) {
        status.textContent = e.message + ' The rule-based ticket is unchanged.';
    } finally {
        btn.disabled = false;
        btn.textContent = old;
    }
}

function fillPlaceholders(btn) {
    // Local only: the real values never went to Gemini and are put back here, in the browser.
    const val = (id) => (document.getElementById(id) || {}).value || '';
    const map = { '[affected host]': val('exp-host'), '[user]': val('exp-user'), '[internal IP]': val('exp-ip'),
        '[alert time]': val('exp-time') };
    const area = document.getElementById('exp-text');
    let text = area.value;
    let n = 0;
    for (const [ph, real] of Object.entries(map)) {
        if (!real.trim()) continue;
        const parts = text.split(ph);
        n += parts.length - 1;
        text = parts.join(real.trim());
    }
    area.value = text;
    if (exportData) exportData.draft = text;
    btn.textContent = n ? `Filled ${n}` : 'Nothing to fill';
    setTimeout(() => { btn.textContent = 'Fill in host & user'; }, 1800);
}

function showDraftSent(r) {
    if (!r.sent) return;
    document.getElementById('exp-draft-sent').textContent = JSON.stringify(r.sent, null, 2);
    document.getElementById('exp-draft-removed').textContent = r.removed && r.removed.length
        ? 'Removed or masked before sending: ' + r.removed.join('; ') + '.' : 'Nothing needed masking.';
}

function copyExport(btn) {
    navigator.clipboard.writeText(document.getElementById('exp-text').value).then(() => {
        const orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = orig; }, 1500);
    });
}

function downloadExport() {
    const text = document.getElementById('exp-text').value;
    saveFile(text, `opensightcti-${exportTab}-${new Date().toISOString().slice(0, 10)}.${EXPORT_EXT[exportTab]}`,
        exportTab === 'csv' ? 'text/csv' : 'text/plain');
}

function saveFile(text, name, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: type + ';charset=utf-8' }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
}
