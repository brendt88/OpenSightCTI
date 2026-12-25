// Response playbook checklist: asks the server which playbook fits the page's current results, renders it,
// and keeps the ticks in memory (per playbook) so they can go into the ticket. Needs export.js (collectExport).
let pbData = null;
let pbChosen = null;
const pbTicks = {};   // playbookId -> Set of step ids
const pbExtra = {};   // playbookId -> [{id, phase, text, ai: true}] steps the analyst accepted from Gemini
let pbAiSeq = 0;

async function loadPlaybook(chosen) {
    if (!document.getElementById('playbook-panel')) return;
    const why = document.getElementById('pb-why');
    try {
        const body = { ...collectExport(), playbook: null, playbook_id: chosen || null };
        const resp = await fetch('/soc/playbook', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        });
        if (!resp.ok) throw new Error(await resp.text());
        pbData = await resp.json();
        if (!pbData.playbook) { why.textContent = 'No playbooks found in the playbooks folder.'; return; }
        pbChosen = pbData.playbook.id;
        renderPlaybook();
    } catch (e) {
        why.textContent = 'Could not load the playbook: ' + e.message;
    }
}

function renderPlaybook() {
    const pb = pbData.playbook;
    const select = document.getElementById('pb-choice');
    select.replaceChildren(...pbData.options.map((o) => {
        const opt = document.createElement('option');
        opt.value = o.id;
        opt.textContent = o.title + (o.id === pbData.suggested ? '  (suggested)' : '');
        opt.selected = o.id === pb.id;
        return opt;
    }));
    const why = document.getElementById('pb-why');
    why.textContent = pb.summary + ' ' + (pb.why.length
        ? (pb.id === pbData.suggested ? 'Suggested because of ' : 'Matches ') + pb.why.join(', ') + '.'
        : 'Chosen by you.');

    const ticks = pbTicks[pb.id] || (pbTicks[pb.id] = new Set());
    const body = document.getElementById('pb-body');
    body.replaceChildren(...pb.phases.map((ph, pi) => {
        const sec = document.createElement('div');
        sec.className = 'pb-phase';
        const h = document.createElement('h3');
        h.textContent = `${pi + 1}. ${ph.name}`;
        sec.appendChild(h);
        const ul = document.createElement('ul');
        const extra = (pbExtra[pb.id] || []).filter((x) => x.phase === ph.name);
        for (const st of ph.steps.concat(extra)) {
            const li = document.createElement('li');
            li.className = 'pb-step' + (st.decision ? ' pb-decision' : '') + (st.critical ? ' pb-critical' : '');
            const label = document.createElement('label');
            const box = document.createElement('input');
            box.type = 'checkbox';
            box.checked = ticks.has(st.id);
            box.onchange = () => { box.checked ? ticks.add(st.id) : ticks.delete(st.id); li.classList.toggle('pb-done', box.checked); updateProgress(); };
            li.classList.toggle('pb-done', box.checked);
            const text = document.createElement('span');
            text.textContent = (st.decision ? 'Decision: ' : '') + st.text;
            label.append(box, text);
            li.appendChild(label);
            if (st.ai) li.appendChild(Object.assign(document.createElement('span'), { className: 'tag pb-ai-tag', textContent: 'AI-suggested', title: 'Based on: ' + st.evidence }));
            if (st.critical) li.appendChild(Object.assign(document.createElement('span'), { className: 'pill MALICIOUS pb-first', textContent: 'do first' }));
            if (st.query) {
                const b = document.createElement('button');
                b.type = 'button';
                b.className = 'btn-secondary pb-query';
                b.textContent = `Open ${st.query.toUpperCase()} query`;
                b.onclick = () => openExportTab(st.query);
                li.appendChild(b);
            }
            ul.appendChild(li);
        }
        sec.appendChild(ul);
        return sec;
    }));
    updateProgress();
}

function updateProgress() {
    const total = document.querySelectorAll('#pb-body .pb-step').length;
    const done = document.querySelectorAll('#pb-body .pb-step.pb-done').length;
    document.querySelector('.pb-progress-row').hidden = !total;
    document.getElementById('pb-done').textContent = `${done} of ${total} steps done`;
    document.getElementById('pb-bar').style.width = total ? `${(100 * done) / total}%` : '0';
    document.getElementById('pb-bar').title = `${done} of ${total} steps done`;
}

// What goes into the ticket: every step of the shown playbook with its tick.
function playbookState() {
    if (!pbData || !pbData.playbook) return null;
    const pb = pbData.playbook;
    const ticks = pbTicks[pb.id] || new Set();
    return {
        id: pb.id, title: pb.title,
        steps: pb.phases.flatMap((ph) => ph.steps.concat((pbExtra[pb.id] || []).filter((x) => x.phase === ph.name))
            .map((st) => ({ phase: ph.name, text: (st.decision ? 'Decision: ' : '') + st.text, done: ticks.has(st.id), ai: !!st.ai, critical: !!st.critical, query: st.query || null }))),
    };
}

// ---- Optional Gemini extra steps: preview what would be sent, then send on a second click ----
function suggestBody(send) {
    const alert = document.querySelector('textarea[name="text"]');
    const ctx = collectExport();
    const { page, ...priv } = aiPrivacy();
    return { ...ctx, ...priv, playbook: playbookState(), send,
             alert_text: ctx.kind === 'email' ? '' : ctx.kind === 'incident' ? ctx.alert_text : (alert ? alert.value : '') };
}

async function previewSuggest() {
    const status = document.getElementById('pb-ai-status');
    if (!pbData) return;
    try {
        const r = await (await fetch('/soc/playbook/suggest', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                                                               body: JSON.stringify(suggestBody(false)) })).json();
        if (!r.ok) throw new Error(r.error);
        renderAiPrivacy(document.getElementById('pb-ai-privacy'), previewSuggest);
        previewToBoxes(r.preview, document.getElementById('pb-ai-findings'), document.getElementById('pb-ai-alert'));
        document.getElementById('pb-ai-removed').textContent = 'Removed or masked: '
            + (r.removed.length ? r.removed.join('; ') : 'nothing needed masking') + '.';
        document.getElementById('pb-ai-preview').hidden = false;
        status.textContent = (r.caution ? r.caution + ' ' : '') + 'Check the preview, then Send.';
    } catch (e) {
        status.textContent = 'Could not prepare the request: ' + e.message;
    }
}

async function sendSuggest() {
    const status = document.getElementById('pb-ai-status');
    const btn = document.getElementById('pb-ai-send');
    let edited;
    try { edited = boxesToEdited(document.getElementById('pb-ai-findings'), document.getElementById('pb-ai-alert')); } catch (e) { status.textContent = e.message; return; }
    btn.disabled = true;
    status.textContent = 'Asking Gemini…';
    try {
        const resp = await fetch('/soc/playbook/suggest', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                                                            body: JSON.stringify({ ...suggestBody(true), edited }) });
        if (resp.status === 429) throw new Error('Limit reached (3 a minute, 40 a day). Try again shortly.');
        const r = await resp.json();
        if (!r.ok) throw new Error(r.error);
        document.getElementById('pb-ai-preview').hidden = true;
        renderSuggestions(r.suggestions);
        status.textContent = r.suggestions.length
            ? `${r.suggestions.length} suggestion(s) from ${r.model}. Add the ones you agree with.`
            : 'Gemini found nothing case-specific to add: the checklist already covers it.';
    } catch (e) {
        status.textContent = e.message + ' The checklist is unchanged.';
    } finally {
        btn.disabled = false;
    }
}

function fillLocal(text) {
    // put the real host / user / IP back in, in the browser only (they were never sent)
    const val = (id) => ((document.getElementById(id) || {}).value || '').trim();
    const map = { '[affected host]': val('exp-host'), '[user]': val('exp-user'), '[internal IP]': val('exp-ip'), '[alert time]': val('exp-time') };
    for (const [ph, real] of Object.entries(map)) if (real) text = text.split(ph).join(real);
    return text;
}

function renderSuggestions(list) {
    const ul = document.getElementById('pb-ai-list');
    ul.hidden = !list.length;
    ul.replaceChildren(...list.map((s) => {
        const li = document.createElement('li');
        li.className = 'pb-ai-item' + (s.warnings.length ? ' pb-ai-warn' : '');
        const text = fillLocal(s.text);
        li.append(
            Object.assign(document.createElement('span'), { className: 'tag', textContent: s.phase }),
            Object.assign(document.createElement('div'), { className: 'pb-ai-text', textContent: text }),
        );
        if (s.evidence) li.appendChild(Object.assign(document.createElement('div'), { className: 'pb-ai-evidence', textContent: 'Based on: "' + s.evidence + '"' }));
        for (const w of s.warnings) li.appendChild(Object.assign(document.createElement('div'), { className: 'pb-ai-warning', textContent: '⚠ ' + w }));
        const add = Object.assign(document.createElement('button'), { type: 'button', className: 'btn-secondary', textContent: 'Add to checklist' });
        const drop = Object.assign(document.createElement('button'), { type: 'button', className: 'btn-secondary', textContent: 'Dismiss' });
        add.onclick = () => {
            const id = pbData.playbook.id;
            (pbExtra[id] || (pbExtra[id] = [])).push({ id: 'ai-' + (++pbAiSeq), phase: s.phase, text, evidence: s.evidence, ai: true });
            li.remove();
            if (!ul.children.length) ul.hidden = true;
            renderPlaybook();
        };
        drop.onclick = () => { li.remove(); if (!ul.children.length) ul.hidden = true; };
        const actions = Object.assign(document.createElement('div'), { className: 'row-actions' });
        actions.append(add, drop);
        li.appendChild(actions);
        return li;
    }));
}

// The checklist as a file, with the ticks as they are now. Does not touch the ticket below.
async function downloadPlaybook(btn) {
    btn.disabled = true;
    try {
        const resp = await fetch('/soc/export', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(collectExport()) });
        const text = resp.ok ? (await resp.json()).playbook : '';
        if (!text) throw new Error('nothing to save');
        saveFile(text, `opensightcti-playbook-${new Date().toISOString().slice(0, 10)}.md`, 'text/markdown');
    } catch (e) {
        document.getElementById('pb-why').textContent = 'Could not save the playbook: ' + e.message;
    } finally {
        btn.disabled = false;
    }
}

async function openExportTab(tab) {
    if (!exportData) await buildExport();
    if (!exportData) return;
    showExportTab(tab);
    document.getElementById('export-panel').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

document.addEventListener('DOMContentLoaded', () => {
    loadPlaybook(window.keptPlaybook || null);
    // Changing the analyst verdict can change the best playbook (e.g. false positive).
    const verdict = document.getElementById('exp-verdict');
    if (verdict) verdict.addEventListener('change', () => { if (pbChosen === pbData?.suggested) loadPlaybook(null); });
});
