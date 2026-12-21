// Online / Offline control, and the greyed-out state of buttons that need the internet or a Gemini key.
// Buttons say what they need with data-needs="internet" or data-needs="internet gemini". The look comes from CSS
// (html.is-offline / html.no-gemini), so rows added later by other scripts are covered without extra work.
// Clicks are stopped here instead of using the `disabled` attribute, which other scripts switch on and off.
const connRoot = document.documentElement;

function gateReason(el) {
    const needs = (el.dataset.needs || '').split(' ');
    if (needs.includes('gemini') && connRoot.classList.contains('no-gemini')) {
        return 'Needs a free Gemini key: add GEMINI_API_KEY to .env and restart.';
    }
    if (needs.includes('internet') && connRoot.classList.contains('is-offline')) {
        return 'Needs the internet. Switch to Online at the top.';
    }
    return '';
}

let gateTimer = null;
function showGateMessage(text) {
    const box = document.getElementById('gate-toast');
    box.textContent = text;
    box.hidden = false;
    clearTimeout(gateTimer);
    gateTimer = setTimeout(() => { box.hidden = true; }, 2500);
}

// Capture phase: runs before the button's own handler. Pressing Enter in a form also "clicks" its submit button.
document.addEventListener('click', (e) => {
    const el = e.target.closest('[data-needs]');
    const why = el && gateReason(el);
    if (!why) return;
    e.preventDefault();
    e.stopPropagation();
    showGateMessage(why);
}, true);

function markGates() {
    document.querySelectorAll('[data-needs]').forEach((el) => {
        if (gateReason(el)) el.setAttribute('aria-disabled', 'true');
        else el.removeAttribute('aria-disabled');
    });
}

// Switches without reloading, so a pasted alert, notes and ticked steps stay on the page.
async function setConnection(mode) {
    const error = document.getElementById('conn-error');
    error.hidden = true;
    try {
        const resp = await fetch('/connection', { method: 'POST', body: new URLSearchParams({ mode }) });
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const offline = (await resp.json()).offline;
        connRoot.classList.toggle('is-offline', offline);
        document.getElementById('conn-label').textContent = offline ? 'Offline' : 'Online';
        document.querySelectorAll('[data-conn]').forEach((b) =>
            b.setAttribute('aria-pressed', String((b.dataset.conn === 'offline') === offline)));
        document.getElementById('conn-trouble').hidden = true;
        document.getElementById('gate-toast').hidden = true;
        markGates();
        if (offline) window.dispatchEvent(new Event('cti-offline'));   // tour.js explains it the first time
    } catch (err) {
        error.textContent = 'Could not switch: is the app still running?';
        error.hidden = false;
        document.getElementById('conn').open = true;
    }
}

// Browser says the network cable / Wi-Fi is gone: suggest the switch, never flip it silently.
function connectionLost() {
    if (!connRoot.classList.contains('is-offline')) document.getElementById('conn-trouble').hidden = false;
}
window.addEventListener('offline', connectionLost);
window.addEventListener('online', () => { document.getElementById('conn-trouble').hidden = true; });
if (!navigator.onLine) connectionLost();

document.addEventListener('click', (e) => {
    const box = document.getElementById('conn');
    if (box.open && !box.contains(e.target)) box.open = false;
});
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') document.getElementById('conn').open = false;
});
markGates();

// Pages that show running jobs reload themselves, but never while someone is typing or following a guided tour.
const autoRefresh = document.querySelector('meta[name="auto-refresh"]');
if (autoRefresh) {
    setInterval(() => {
        const el = document.activeElement;
        const typing = el && ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName);
        const filled = [...document.querySelectorAll('.source-add-form input[type="text"]')].some((i) => i.value.trim());
        if (!typing && !filled && !document.querySelector('.tour-card')) location.reload();
    }, Number(autoRefresh.content) * 1000);
}
