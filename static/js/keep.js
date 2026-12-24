// Refreshing the page keeps ticked steps, notes and the built ticket. They are held in the app's memory (cti/keep.py),
// never on disk. Load after export.js and playbook.js: it must run before the playbook is drawn.
(() => {
    const code = document.querySelector('meta[name=kept-code]')?.content;
    if (!code || !document.getElementById('export-panel')) return;
    const fields = () => [...document.querySelectorAll('#export-panel [id^="exp-"]')]
        .filter((el) => el.matches('input, select, textarea') && el.id !== 'exp-text' && !el.closest('#exp-ai-preview'));

    function current() {
        if (exportData) exportData[exportTab] = document.getElementById('exp-text').value;
        return {
            fields: Object.fromEntries(fields().map((el) => [el.id, el.type === 'checkbox' ? el.checked : el.value])),
            ticks: Object.fromEntries(Object.entries(pbTicks).map(([id, set]) => [id, [...set]])),
            extra: pbExtra, seq: pbAiSeq,
            playbook: !pbData ? window.keptPlaybook || null : pbChosen !== pbData.suggested ? pbChosen : null,
            exportData, exportTab, draftInfo,
        };
    }

    function restore(s) {
        for (const el of fields()) {
            if (!(el.id in (s.fields || {}))) continue;
            if (el.type === 'checkbox') el.checked = Boolean(s.fields[el.id]); else el.value = s.fields[el.id];
        }
        for (const [id, list] of Object.entries(s.ticks || {})) pbTicks[id] = new Set(list);
        Object.assign(pbExtra, s.extra || {});
        pbAiSeq = s.seq || 0;
        window.keptPlaybook = s.playbook;
        if (!s.exportData) return;
        exportData = s.exportData;
        draftInfo = s.draftInfo;
        document.getElementById('exp-output').hidden = false;
        document.getElementById('exp-build').textContent = 'Rebuild';
        if (exportData.draft) {
            document.querySelector('.export-tab[data-tab="draft"]').hidden = false;
            if (draftInfo) {
                showDraftSent(draftInfo);
                const warn = document.getElementById('exp-draft-warnings');
                warn.replaceChildren(...(draftInfo.warnings || []).map((w) => Object.assign(document.createElement('li'), { textContent: w })));
                warn.hidden = !(draftInfo.warnings || []).length;
            }
        }
        showExportTab(s.exportTab || 'ticket', true);
    }

    let last = '';
    function save() {
        const body = JSON.stringify(current());
        if (body === last) return;
        last = body;
        // no "keepalive" while the page is open: browsers cap those at 64 KB
        fetch('/soc/keep/' + code, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }).catch(() => { last = ''; });
    }

    try { restore(JSON.parse(document.getElementById('kept-state')?.textContent || 'null') || {}); } catch (e) { /* start fresh */ }
    for (const kind of ['click', 'change']) document.addEventListener(kind, () => setTimeout(save, 0));   // a quick refresh keeps the last click
    setInterval(save, 1000);   // cheap: only sends when something changed
    window.addEventListener('pagehide', () => {
        const body = JSON.stringify(current());
        if (body !== last) navigator.sendBeacon('/soc/keep/' + code, new Blob([body], { type: 'application/json' }));
    });
})();
