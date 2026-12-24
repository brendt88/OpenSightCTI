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
        if (document.querySelector('[data-live]')) { startLive(); setTimeout(liveCheck, 600); }   // running jobs stop or carry on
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

// ---- Pages that show running jobs keep themselves up to date without reloading ----
// The page is fetched again in the background and only the [data-live="..."] parts that differ are swapped, so the
// scroll position, opened sections and anything being typed stay as they are. Forms with data-quiet are sent the same way.
const liveMeta = document.querySelector('meta[name="live-update"]');
const LIVE_SECONDS = 4, LIVE_IDLE_CHECKS = 4;   // there is a short gap between two jobs: only stop after several idle answers
let liveTimer = null, liveIdle = 0;

function inUse(part) {
    return part.contains(document.activeElement) && document.activeElement !== document.body
        || [...part.querySelectorAll('input, select')].some((i) => i.tagName === 'INPUT' && i.type === 'text' && i.value !== i.defaultValue);
}

function applyLive(html) {
    const fresh = new DOMParser().parseFromString(html, 'text/html');
    document.querySelectorAll('[data-live]').forEach((old) => {
        const now = fresh.querySelector(`[data-live="${CSS.escape(old.dataset.live)}"]`);
        if (!now || inUse(old) || document.querySelector('.tour-card')) return;
        // Compare what the server sent, not the live element: markGates() adds an attribute of its own
        const sent = now.outerHTML;
        if (old._sent === undefined) old._sent = old.outerHTML.replace(/ aria-disabled="true"/g, '');
        if (old._sent === sent) return;
        const added = document.importNode(now, true);
        added._sent = sent;
        old.replaceWith(added);
    });
    markGates();
    return fresh;
}

async function liveCheck() {
    if (document.hidden) return;
    try {
        const url = new URL(location.href);
        url.searchParams.delete('notice');
        const resp = await fetch(url, { cache: 'no-store' });
        if (!resp.ok) return;
        const fresh = applyLive(await resp.text());
        liveIdle = fresh.querySelector('meta[name="live-update"]') ? 0 : liveIdle + 1;
    } catch (err) {
        return;   // the app is restarting or closed: try again next time
    }
    if (liveIdle < LIVE_IDLE_CHECKS) return;
    clearInterval(liveTimer);
    liveTimer = null;
    const note = document.querySelector('#live-notice .notice-banner');
    if (note && note.textContent.includes('updates by itself')) note.textContent = 'Finished. The results are below.';
}

function startLive() {
    liveIdle = 0;
    if (!liveTimer) liveTimer = setInterval(liveCheck, (Number(liveMeta && liveMeta.content) || LIVE_SECONDS) * 1000);
}
if (liveMeta) startLive();

document.addEventListener('submit', async (e) => {
    const form = e.target.closest('form[data-quiet]');
    if (!form || e.defaultPrevented) return;
    e.preventDefault();
    const btn = e.submitter;
    if (btn) { btn.disabled = true; btn.blur(); }
    try {
        const resp = await fetch(form.action, { method: 'POST', body: new URLSearchParams(new FormData(form)) });
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        form.querySelectorAll('input[type="text"]').forEach((i) => { i.defaultValue = i.value; });   // saved, so no longer "being typed"
        // "Run" always answers with the Collection page; on another page only its message is of use
        const fresh = applyLive(await resp.text());
        document.getElementById('live-notice').replaceChildren(...fresh.getElementById('live-notice').childNodes);
        startLive();
        if (new URL(resp.url).pathname !== location.pathname) liveCheck();
    } catch (err) {
        if (btn) btn.disabled = false;
        showGateMessage('That did not work: is the app still running?');
    }
});
