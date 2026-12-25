// Shared privacy settings for the optional Gemini buttons (ticket draft, playbook suggestions).
// Organisation domains are masked automatically ("[company domain]", "[company host]", "[company e-mail]").
// The page pre-fills what it knows (the triage "ignore" domains, the user's e-mail domain, the email's recipients);
// the analyst can add or remove. Saved in this browser only (a setting, not case data).
const AI_PRIV_KEY = 'cti-ai-privacy';
const AI_DOMAIN_RX = /^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/;   // same rule as the server

function aiPrivacySaved() {
    try { return JSON.parse(localStorage.getItem(AI_PRIV_KEY) || '{}'); } catch (e) { return {}; }
}

function aiPrivacy() {
    const saved = aiPrivacySaved();
    let page = [];
    try { page = JSON.parse(document.getElementById('export-context').textContent || '{}').org_domains || []; } catch (e) { page = []; }
    const dismissed = new Set(saved.dismissed || []);
    const domains = [...new Set([...(saved.domains || []), ...page.filter((d) => !dismissed.has(d))])];
    return { org_domains: domains, strict: saved.strictSet ? !!saved.strict : true, page };
}

function saveAiPrivacy(domains, strict) {
    const { page } = aiPrivacy();
    const list = [...new Set(domains.map((d) => d.trim().toLowerCase()).filter(Boolean))];
    const saved = { domains: list, strict, strictSet: true, dismissed: page.filter((d) => !list.includes(d)) };
    try { localStorage.setItem(AI_PRIV_KEY, JSON.stringify(saved)); } catch (e) { /* private mode */ }
}

// Renders the controls into `box`; onChange() runs after the analyst changes a setting (to refresh the preview).
function renderAiPrivacy(box, onChange) {
    const p = aiPrivacy();
    box.replaceChildren();
    const row = Object.assign(document.createElement('div'), { className: 'ai-privacy-row' });
    const lab = Object.assign(document.createElement('label'), { className: 'ai-privacy-field' });
    lab.append('Your organisation\'s domains (always masked)');
    const input = Object.assign(document.createElement('input'), {
        type: 'text', value: p.org_domains.join(', '), placeholder: 'e.g. acme.com, acme.co.uk',
    });
    lab.appendChild(input);
    const strictLab = Object.assign(document.createElement('label'), { className: 'ai-privacy-check',
        title: 'Also hide file names, long ID numbers and any host name that is not an indicator of this case. Safer, but Gemini sees less context.' });
    const strict = Object.assign(document.createElement('input'), { type: 'checkbox', checked: p.strict });
    strictLab.append(strict, ' Strict masking (also hide file names, ID numbers, other host names)');
    const status = Object.assign(document.createElement('div'), { className: 'ai-privacy-status' });
    const showStatus = () => {
        const parts = input.value.split(/[\s,;]+/).map((d) => d.trim().toLowerCase().replace(/^[@*.]+/, '')).filter(Boolean);
        const ok = parts.filter((d) => AI_DOMAIN_RX.test(d));
        const bad = parts.filter((d) => !AI_DOMAIN_RX.test(d));
        status.classList.toggle('bad', bad.length > 0);
        status.textContent = (ok.length ? `Masking: ${ok.join(', ')} and every host / e-mail under them.` : 'No organisation domain set: only the built-in masking applies.')
            + (bad.length ? `  Ignored (not a domain, use e.g. acme.com): ${bad.join(', ')}` : '');
    };
    showStatus();
    input.addEventListener('input', showStatus);
    row.append(lab, strictLab, status);
    const note = Object.assign(document.createElement('p'), { className: 'ai-privacy-note' });
    note.textContent = 'Free Gemini API keys: Google may use what you send to improve its products, and people may review it. '
        + 'Use sample data, or a paid key, for real cases. Masking follows fixed rules and can miss a name or a password: '
        + 'read the text below before you send it.';
    box.append(row, note);
    const changed = () => { saveAiPrivacy(input.value.split(/[\s,;]+/), strict.checked); if (onChange) onChange(); };
    input.addEventListener('change', changed);
    strict.addEventListener('change', changed);
}

// Editable preview helpers: findings JSON in one box, optional plain alert text in another.
function previewToBoxes(preview, findingsBox, alertBox) {
    const { alert_excerpt: excerpt, ...rest } = preview;
    findingsBox.value = JSON.stringify(rest, null, 2);
    if (alertBox) {
        alertBox.value = excerpt || '';
        alertBox.closest('.ai-edit-wrap').hidden = !excerpt;
    }
}

function boxesToEdited(findingsBox, alertBox) {
    let edited;
    try { edited = JSON.parse(findingsBox.value); } catch (e) {
        throw new Error('The findings box is no longer valid JSON: fix it, or click the button again to reset it.');
    }
    if (alertBox && alertBox.value.trim() && !alertBox.closest('.ai-edit-wrap').hidden) edited.alert_excerpt = alertBox.value;
    return edited;
}
