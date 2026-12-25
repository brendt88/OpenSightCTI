// Guided tours for newcomers. First visit: a welcome question, then a short tour the first time each page is opened.
// The "?" button in the header replays the current page's tour at any time. Nothing is sent anywhere: what has been
// seen is remembered in this browser only (localStorage).
//
// To add or change a tour, edit TOURS below. A tour is offered when its page matches and `when` (a CSS selector)
// is on the page; the first match wins, so result tours come before the empty-page ones. Steps whose element is
// missing or hidden are skipped, so a tour never points at nothing (`always: true` shows them centred instead).
(function () {
    const WELCOME = {
        title: 'Welcome to OpenSightCTI',
        text: 'It helps you answer two questions: "is this alert real?" and "what is known about this address, file or vulnerability?" Want a quick look around? It takes about a minute.',
    };

    const BASICS = [
        { at: '.mode-switch', title: 'Two workspaces', text: 'SOC is for checking alerts and suspicious emails. Threat Intel is for researching threats. Both use the same collected data.' },
        { at: '.rail-group', title: 'Your tools', text: 'The tools for the workspace you picked are listed here. Hover over one to see what it does.' },
        { at: '#conn', title: 'Online or offline', text: 'Click here to choose. Offline, the app sends nothing to the internet and uses the data saved on this computer.' },
        { at: '#tour-btn', title: 'Help is always here', text: 'Press ? on any page to replay its tour.' },
        { title: 'What would you like to do first?', text: 'Pick a starting point, or stay on this page.',
          links: [['Check an alert', '/soc/triage'], ['Check many alerts', '/soc/incident'], ['Check a suspicious email', '/soc/email'], ['Look up an address or file', '/']] },
    ];

    // Shown the first time someone is offline, and from "How offline mode works" in the Online/Offline panel.
    const OFFLINE = [
        { at: '#conn', title: 'You are offline', text: 'The app now sends nothing to the internet. It stays offline, even after a restart, until you switch back here.' },
        { at: '.conn-banner.only-offline', title: 'Answers come from saved data', text: 'This shows how old your blocklists are. "Unknown" means it could not be checked, not that it is safe.' },
        { at: '[data-needs~="internet"]', always: true, title: 'Greyed-out buttons', text: 'Buttons that need the internet turn grey. Click one and it tells you why. Everything else still works.' },
        { title: 'What you can still do', text: 'Check alerts and emails, decode commands, build tickets, follow playbooks and search the Library. Live lookups, new articles and AI drafts wait until you are online.' },
        { at: '#conn', title: 'Tip for next time', text: 'Leave the app online for a few minutes before going offline, so your saved data is fresh.' },
    ];

    // Walkthroughs for the forms on the Sources page: "Show me how" buttons and /sources?guide=<name>.
    const ONLINE_NOTE = 'You need to be online for this.';
    const GUIDES = {
        rss: [
            { at: '#add-rss [name="url"]', title: 'Paste the blog\'s address', text: 'Its normal web page is fine. The app looks for the site\'s feed, the list of new articles most blogs publish.' },
            { at: '#add-rss [name="label"]', title: 'Give it a name (optional)', text: 'Leave it empty to use the blog\'s own name.' },
            { at: '#add-rss [name="tags"]', title: 'Add tags (optional)', text: 'Words that help you group sources, separated by commas, such as: vendor, ransomware.' },
            { at: '#add-rss .check-label', title: 'Leave this ticked', text: 'Many feeds only contain a summary. This collects the whole article, where the indicators usually are.' },
            { at: '#add-rss .btn-primary', title: 'Press Add feed', text: `The app tests the address straight away and tells you if it has no feed. New articles then appear in the Library. ${ONLINE_NOTE}` },
        ],
        github: [
            { at: '#github [name="repo"]', title: 'Paste the GitHub link', text: 'Choose a public repository where a security team shares indicators. The short form, owner/name, also works.' },
            { at: '#github [name="path_filter"]', title: 'Only one folder? (optional)', text: 'If the indicators are in one folder, type its name so the rest is ignored.' },
            { at: '#github .source-add-form .btn-primary', title: 'Press Watch repo', text: `The app collects files changed in the last 30 days, then checks for new ones. A quiet repository can show 0 at first. ${ONLINE_NOTE}` },
        ],
        telegram: [
            { at: '#telegram [name="channel"]', title: 'Paste the channel', text: 'Use @name or a t.me link. Only public channels work, so private invite links are refused. You do not need an account.' },
            { at: '#telegram .source-add-form [name="role"]', title: 'The most important choice', text: 'Attack groups post their victims: choose "Victims / targets", so those are not marked as malicious. For channels that share bad addresses, choose "Threat indicators".' },
            { at: '#telegram .source-add-form [name="tags"]', title: 'Add tags (optional)', text: 'Handy for grouping channels by case.' },
            { at: '#telegram .source-add-form .btn-primary', title: 'Press Add channel', text: `The last 30 days of posts are collected first. ${ONLINE_NOTE}` },
            { at: '#suggestions', title: 'Need ideas?', text: 'These channels are mentioned by the ones you follow. Look at one first, then press Add.' },
        ],
        bluesky: [
            { at: '#bluesky [name="kind"]', title: 'Account or search?', text: '"Follow account" collects everything one person posts. "Save search" collects posts that match your words.' },
            { at: '#bluesky .source-add-form [name="value"]', title: 'Who or what?', text: 'For an account, type its @handle. For a search, type words or a hashtag, such as #phishing.' },
            { at: '#bluesky .source-add-form [name="role"]', title: 'What do they post?', text: 'Choose "Threat indicators" for researchers and companies, or "Victims / targets" for attack groups.' },
            { at: '#bluesky .source-add-form .btn-primary', title: 'Press Add', text: `Accounts work without a key. Searches need a free Bluesky app password in the .env file. ${ONLINE_NOTE}` },
        ],
    };

    const TOURS = [
        { id: 'triage-results', page: 'triage', when: '.triage-headline', steps: [
            { at: '.triage-headline', title: 'The answer first', text: 'This is the overall verdict for the whole alert, and why. UNKNOWN means not enough information, not safe.' },
            { at: '.triage-table tbody tr', title: 'Every indicator, worst first', text: 'Each row is one address, link or file from the alert. The Why column shows the evidence.' },
            { at: '.verdict-filter', title: 'One verdict at a time', text: 'Show only the malicious ones, for example. The counts at the top do the same.' },
            { at: '#enrich-all', title: 'Check the unknowns', text: 'This asks live sources such as VirusTotal about the unknown ones. It needs the internet and uses your daily allowance.' },
            { at: '.behaviour', title: 'What the commands do', text: 'Hidden commands are decoded and explained, with a MITRE ATT&CK reference. Click the evidence to see where it came from.' },
            { at: '#files', title: 'Files worth a look', text: 'Every file and program in the alert with its folder. Amber marks places attackers like, such as Temp or Downloads.' },
            { at: '#playbook-panel .section-heading', title: 'What to do next', text: 'A checklist chosen to fit this alert. Tick steps as you finish them.' },
            { at: '#export-panel .section-heading', title: 'Write it up', text: 'Builds a ticket with your notes and ticked steps, plus ready-made searches for Microsoft Defender, Sentinel and Splunk.' },
        ] },
        { id: 'triage', page: 'triage', steps: [
            { at: '.query-panel textarea', title: 'Paste an alert', text: 'Any format works: a security alert, log lines or a ticket. It is checked on this computer and never stored.', sample: ['/sample/alert', 'Fill in a sample alert'] },
            { at: '[name="ignore_domains"]', title: 'Your own domains (optional)', text: 'Add your company\'s domains so they are not treated as suspicious. They also help spot look-alike domains.' },
            { at: '.query-panel .btn-primary', title: 'Then press Triage', text: 'You get a verdict in a moment. The tour continues on the results.' },
        ] },
        { id: 'incident-results', page: 'incident', when: '#incident', steps: [
            { at: '#incidents .section-heading', title: 'Which alerts belong together', text: 'Each row is one incident, most serious first. Click one to open it. Alerts that fit nowhere are listed below as single alerts.' },
            { at: '#incident', title: 'The incident you opened', text: 'The verdict for all its alerts together, and why.' },
            { at: '#timeline .section-heading', title: 'What happened, in order', text: 'Every alert in this incident by time, with the computer and account involved.' },
            { at: '#why-joined .section-heading', title: 'Why they were joined', text: 'What these alerts have in common. If a reason is wrong, press Do not join by this and the incidents are worked out again.' },
            { at: '#playbook-panel .section-heading', title: 'One playbook for all of it', text: 'The checklist covers every computer and account in this incident. Each incident keeps its own ticks and notes.' },
            { at: '#export-panel .section-heading', title: 'One ticket', text: 'It includes the timeline, plus searches for all the computers and accounts at once.' },
        ] },
        { id: 'incident', page: 'incident', steps: [
            { at: '.query-panel textarea', title: 'Paste many alerts', text: 'A JSON or CSV export from your SIEM, or alerts pasted under each other. They are checked on this computer and never stored.', sample: ['/sample/incident', 'Fill in sample alerts'] },
            { at: '.query-panel .upload-btn', title: 'Or upload the export', text: 'Up to 10 MB, as JSON or CSV.' },
            { at: '.query-panel .btn-primary', title: 'Then press Find incidents', text: 'Alerts that share a computer, account or suspicious address are joined. The tour continues on the results.' },
        ] },
        { id: 'email-results', page: 'email', when: '.triage-headline', steps: [
            { at: '.triage-headline', title: 'The answer first', text: 'The overall verdict for this email, with the number of red flags.' },
            { at: '.finding-list', title: 'Red flags', text: 'Each one says what looks wrong and why it matters, most serious first.' },
            { at: '.triage-table tbody tr', title: 'Senders, links and attachments', text: 'Everything in the email that can be checked, with its own verdict.' },
            { at: '#playbook-panel .section-heading', title: 'What to do next', text: 'A phishing checklist, filled in with the details of this email.' },
            { at: '#export-panel .section-heading', title: 'Write it up', text: 'Builds a ticket, plus searches to find who else received the email.' },
        ] },
        { id: 'email', page: 'email', steps: [
            { at: '#use-example', title: 'No email to hand?', text: 'This fills in a made-up phishing email. Then press Analyse.' },
            { at: '.query-panel textarea', title: 'Paste the full email', text: 'Include the headers, the technical lines at the top. They show who really sent it.', sample: ['/sample/email', 'Fill in a sample email'] },
            { at: '.query-panel details', title: 'Where are the headers?', text: 'Open this for steps in Outlook, Gmail and others.' },
            { at: '.query-panel .upload-btn', title: 'Or upload the file', text: 'An .eml file is easiest. Attachments are never opened, and nothing is stored.' },
        ] },
        { id: 'decode-results', page: 'decode', when: 'main.workbench-card', steps: [
            { at: '.behaviour', title: 'What it does', text: 'Suspicious actions found in the commands, each with the evidence. Click the evidence to jump to it.' },
            { at: '.decode-layer', title: 'The hidden text', text: 'Attackers often hide a command inside another one. Each layer is shown separately.' },
        ] },
        { id: 'decode', page: 'decode', steps: [
            { at: '#decode-text', title: 'Paste unreadable text', text: 'For commands that look like random letters, such as "powershell -enc SQBFAFgA…". It is only read, never run.' },
            { at: '#decode-form .btn-secondary', title: 'No sample to hand?', text: 'This fills in an example and decodes it.' },
        ] },
        { id: 'cve', page: 'lookup', path: /^\/cve\//, steps: [
            { at: '.verdict-score', title: 'How severe is it?', text: 'CVSS rates the flaw itself, from 0 to 10. It does not say whether anyone is attacking it.' },
            { at: '.metrics-strip', title: 'How urgent is it?', text: 'KEV means it is already being attacked. EPSS is the chance it will be attacked in the next 30 days.' },
            { at: '#exploits', title: 'Is there attack code?', text: 'A Metasploit module means an attack is easy to carry out, so patch sooner.' },
        ] },
        { id: 'lookup-results', page: 'lookup', when: '.verdict-header', steps: [
            { at: '.verdict-header', title: 'Risk score', text: '0 is low risk, 100 is high. The line beside it shows how sure the app is and how old the result is.' },
            { at: '.coverage-bar', title: 'Who was asked', text: 'What each source said about it. "No hits" means that source has no record, which is not proof it is safe.' },
            { at: '.risk-panel', title: 'Why this score', text: 'Every point is listed with its source, so you can judge the evidence yourself.' },
            { at: '[aria-controls="sightings-tab"]', title: 'Seen before?', text: 'Sightings lists every collected report, post or list that mentioned it.' },
        ] },
        { id: 'lookup', page: 'lookup', steps: [
            { at: '#omni-input', title: 'Look something up', text: 'Type an IP address, domain, link, file hash or CVE number and press Enter.' },
            { at: '.sample-chips', title: 'Try an example', text: 'Click one of these to fill it in, then press Look up.' },
        ] },
        { id: 'dashboard-list', page: 'dashboard', path: /^\/dashboard\//, steps: [
            { at: '.workbench-header', title: 'The whole list', text: 'Everything behind that dashboard panel, found with the same sources and period.' },
            { at: '.list-period', title: 'Change the period', text: 'This only changes this page. Your dashboard keeps its own period.' },
            { at: '.list-table tbody tr', title: 'Where it came from', text: 'Click a source to see the article that named it, or use the button at the end to look it up.' },
        ] },
        { id: 'dashboard', page: 'dashboard', steps: [
            { at: '.dash-grid', title: 'What is new', text: 'New articles, much-discussed CVEs and repeated indicators from the sources you follow. It uses saved data, so it also works offline.' },
            { at: '.dash-panel .section-heading', title: 'Move and resize', text: 'Drag a panel by its title to move it. Drag its bottom-right corner to resize it. On a small screen the panels are stacked instead.' },
            { at: '.dash-settings > summary', title: 'Make it yours', text: 'Choose the panels, the sources to follow and the topics you care about.' },
        ] },
        { id: 'report', page: 'report', steps: [
            { at: '#ioc-input', title: 'What is the report about?', text: 'Enter an indicator. One you have already looked up is quickest.' },
            { at: '[name="report_mode"]', title: 'Pick a style', text: 'Choose who the report is for.' },
            { at: '#generate-btn', title: 'Draft it', text: 'Google Gemini writes a first draft from the findings. Always check it before sharing. It needs the internet and a free key.' },
        ] },
        { id: 'extract-results', page: 'extract', when: 'main.workbench-card', steps: [
            { at: '.workbench-header', title: 'What was found', text: 'Every address, link, file hash and CVE in the text, grouped by type and checked against saved blocklists.' },
            { at: '.section-nav', title: 'Go straight to one type', text: 'Click a button to jump there. A red note means something of that type is on one of your blocklists.' },
            { at: '#copy-defanged-btn', title: 'Take it with you', text: '"Defanged" changes evil.com to evil[.]com, so nobody clicks it by accident.' },
        ] },
        { id: 'extract', page: 'extract', steps: [
            { at: '#extract-text', title: 'Paste a report or article', text: 'The app pulls out every indicator for you. Use this for long reports, and Alert Triage for alerts.' },
            { at: '[name="ignore_domains"]', title: 'Skip the author\'s site (optional)', text: 'Add the website the report came from, so it is not listed as suspicious.' },
        ] },
        { id: 'document', page: 'library', path: /^\/library\/\d+/, steps: [] },
        { id: 'library', page: 'library', steps: [
            { at: '.query-panel input[name="q"]', title: 'Search what was collected', text: 'Search by word, such as ransomware, or by indicator.' },
            { at: '.kind-filter', title: 'Choose where from', text: 'Show only blogs, GitHub, Telegram or Bluesky. The number is how many results each one has.' },
            { at: '.doc-row .doc-head', title: 'Read it', text: 'Click a title for a preview with its indicators. The ↗ arrow opens the original website.' },
        ] },
        { id: 'sources-2', page: 'sources', steps: [
            { at: '.source-jump', title: 'Four kinds of source', text: 'Blogs, GitHub, Telegram and Bluesky each have their own part of this page. Jump to one here.' },
            { at: '#rss .section-heading', title: 'Hide what you do not need', text: 'Click any title to fold that part away. The app remembers it for next time.' },
            { at: '#add-rss .how-btn', title: 'Adding your own', text: 'Every kind has a "Show me how" button that walks you through its form, box by box.' },
            { at: '#rss tbody tr', title: 'What you already follow', text: 'Health shows whether it is working. If it says failing for a long time, the site has probably moved.' },
            { at: '#rss tbody tr .row-actions', title: 'Look after it', text: 'Check it now, pause it for a while or remove it. Removing keeps the articles you already collected.' },
        ] },
        { id: 'collectors-2', page: 'collectors', steps: [
            { at: '.workbench-header', title: 'Collection runs by itself', text: 'While the app is open and online, it keeps its data fresh. If your computer was off, it catches up when you start the app.' },
            { at: '#add-new .section-heading', title: 'Hide what you do not need', text: 'Click any title to fold that part away. The app remembers it for next time.' },
            { at: '#add-new .add-grid', title: 'Add something new', text: 'Pick what you want to follow. You are taken to the right form and shown what to fill in.' },
            { at: '.status-help', title: 'Is it working?', text: 'Every row below has a status. Open this to see what each one means.' },
            { at: '[aria-label="Content collectors"] tbody tr', title: 'One row per job', text: 'It shows what the job collects, when it last ran and when it runs next.' },
            { at: '[aria-label="Content collectors"] tbody tr .row-actions', title: 'Run now or pause', text: '"Run now" does not wait for the schedule. Pause stops a job until you resume it.' },
            { at: '[aria-label="Blocklist feeds"] .section-heading', title: 'Blocklists', text: 'Lists of known-bad addresses, links and files, saved on this computer. They make instant and offline checks possible.' },
            { at: '.retention-form', title: 'Keep it small', text: 'Old articles are deleted after this many days. The indicators found in them are always kept.' },
        ] },
    ];

    // ---- what this browser has seen ----
    const store = (() => { try { localStorage.setItem('cti-tour-test', '1'); localStorage.removeItem('cti-tour-test'); return localStorage; } catch (e) { return null; } })();
    const state = () => { try { return JSON.parse(store.getItem('cti-tour')) || {}; } catch (e) { return {}; } };
    const remember = (change) => { if (store) store.setItem('cti-tour', JSON.stringify({ ...state(), ...change })); };
    const markSeen = (id) => remember({ seen: [...new Set([...(state().seen || []), id])] });

    const visible = (sel) => [...document.querySelectorAll(sel)].find((el) => el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden');
    const usable = (steps) => steps.filter((s) => !s.at || s.always || visible(s.at));
    const page = document.documentElement.dataset.page;
    const tourHere = () => TOURS.find((t) => t.page === page && (!t.path || t.path.test(location.pathname)) && (!t.when || visible(t.when)));

    // ---- the card and the highlight ----
    let ui = null;
    const make = (tag, cls, text) => { const el = document.createElement(tag); if (cls) el.className = cls; if (text) el.textContent = text; return el; };
    const button = (cls, text, onclick) => { const b = make('button', cls, text); b.type = 'button'; b.addEventListener('click', onclick); return b; };

    function open() {
        const shade = make('div', 'tour-shade'), hole = make('div', 'tour-hole'), card = make('div', 'tour-card');
        card.setAttribute('role', 'dialog');
        card.setAttribute('aria-modal', 'true');
        card.setAttribute('aria-labelledby', 'tour-title');
        card.setAttribute('aria-describedby', 'tour-text');
        document.body.append(shade, hole, card);
        ui = { shade, hole, card, target: null, back: document.activeElement };
        window.addEventListener('resize', place);
        window.addEventListener('scroll', place, { passive: true });
        document.addEventListener('keydown', onKey, true);
    }
    function close() {
        if (!ui) return;
        [ui.shade, ui.hole, ui.card].forEach((el) => el.remove());
        window.removeEventListener('resize', place);
        window.removeEventListener('scroll', place);
        document.removeEventListener('keydown', onKey, true);
        const back = ui.back;
        ui = null;
        if (back && back.focus) back.focus({ preventScroll: true });
    }

    function place() {
        if (!ui) return;
        const { hole, card, target } = ui, W = document.documentElement.clientWidth, H = window.innerHeight, gap = 14;
        const w = card.offsetWidth, h = card.offsetHeight;
        ui.shade.classList.toggle('dim', !target);
        hole.hidden = !target;
        let left = (W - w) / 2, top = (H - h) / 2;
        if (target) {
            const r = target.getBoundingClientRect(), pad = 6;
            Object.assign(hole.style, { left: `${r.left - pad}px`, top: `${r.top - pad}px`, width: `${r.width + 2 * pad}px`, height: `${r.height + 2 * pad}px` });
            left = r.left;
            if (r.bottom + gap + h < H) top = r.bottom + gap;
            else if (r.top - gap - h > 0) top = r.top - gap - h;
            else if (r.right + gap + w < W) { left = r.right + gap; top = r.top; }
            else { left = W - w - gap; top = H - h - gap; }   // very large element: sit in the corner on top of it
        }
        card.style.left = `${Math.max(gap, Math.min(left, W - w - gap))}px`;
        card.style.top = `${Math.max(gap, Math.min(top, H - h - gap))}px`;
    }

    function reveal(el) {
        const r = el.getBoundingClientRect(), H = window.innerHeight;
        if (getComputedStyle(el).position === 'sticky' || el.closest('.topbar, .rail')) { el.scrollIntoView({ block: 'nearest' }); return; }
        if (r.top >= 70 && r.bottom <= H - 40) return;
        window.scrollBy(0, r.height > H * 0.5 ? r.top - 90 : r.top - (H - r.height) / 3);
    }

    let onEnd = null, moves = null;
    function onKey(e) {
        if (e.key === 'Tab') {   // keep the keyboard inside the card
            const all = [...ui.card.querySelectorAll('button, a')], i = all.indexOf(document.activeElement);
            e.preventDefault();
            all[(i + (e.shiftKey ? -1 : 1) + all.length) % all.length].focus();
        } else if (e.key === 'Escape') { e.preventDefault(); moves.skip(); }
        else if (e.key === 'ArrowRight' && moves.next) moves.next();
        else if (e.key === 'ArrowLeft' && moves.prev) moves.prev();
        else if (e.key === 'Enter' || e.key === ' ') { e.stopPropagation(); return; }   // let the focused button work
        e.stopPropagation();
    }

    function show(step, count, actions, footer) {
        if (!ui) open();
        const { card } = ui;
        ui.target = step.at ? visible(step.at) : null;
        if (ui.target) reveal(ui.target);
        const title = make('h2', 'tour-title', step.title), text = make('p', 'tour-text', step.text);
        title.id = 'tour-title';
        text.id = 'tour-text';
        card.replaceChildren(...(count ? [make('div', 'tour-count', count)] : []), title, text);
        if (step.links) {
            const box = make('div', 'tour-links');
            step.links.forEach(([label, href]) => {
                const a = make('a', 'btn-secondary', label);
                a.href = href;
                a.addEventListener('click', (e) => { if (href === location.pathname) { e.preventDefault(); onEnd(true); } });
                box.append(a);
            });
            card.append(box);
        }
        const area = step.sample && ui.target;
        if (area && !area.value.trim()) card.append(sampleButton(step.sample, area));
        const row = make('div', 'tour-actions');
        row.append(...actions);
        card.append(row);
        if (footer) card.append(footer);
        place();
        (actions[actions.length - 1]).focus({ preventScroll: true });
    }

    function sampleButton([url, label], area) {
        const b = button('btn-secondary tour-sample', label, async () => {
            try {
                const resp = await fetch(url);
                if (!resp.ok) throw new Error();
                area.value = await resp.text();
                b.textContent = 'Filled in (made-up example)';
            } catch (e) { b.textContent = 'The sample file is missing'; }
            b.disabled = true;
            ui.card.querySelector('.tour-actions .btn-primary').focus({ preventScroll: true });
        });
        return b;
    }

    function run(steps, lastLabel, done) {
        // A step inside a folded section would be skipped as hidden (js/sections.js; the user's choice is kept)
        if (window.openSection) steps.forEach((s) => s.at && window.openSection(document.querySelector(s.at), false));
        steps = usable(steps);
        if (!steps.length) { done(false); return; }
        let i = 0;
        const finish = (completed) => { close(); done(completed); };
        onEnd = finish;
        const go = (n) => {
            i = n;
            const last = i === steps.length - 1;
            const next = () => (last ? finish(true) : go(i + 1));
            const prev = i ? () => go(i - 1) : null;
            moves = { next: last ? null : next, prev, skip: () => finish(false) };
            const actions = [];
            if (!last) actions.push(button('btn-link tour-skip', 'Skip', () => finish(false)));
            if (prev) actions.push(button('btn-secondary', 'Back', prev));
            actions.push(button('btn-primary', last ? lastLabel : 'Next', next));
            show(steps[i], steps.length > 1 ? `${i + 1} of ${steps.length}` : '', actions);
        };
        go(0);
    }

    function pageTour() {
        const t = tourHere();
        if (t && t.steps.length) run(t.steps, 'Got it', () => markSeen(t.id));
        return Boolean(t && t.steps.length);
    }

    function welcome() {
        const no = () => { close(); remember({ auto: false }); };
        const yes = () => {
            remember({ auto: true });
            run(BASICS, 'Stay on this page', (completed) => {
                if (completed) pageTour();
                else remember({ auto: false });   // skipped the introduction: don't keep offering tours
            });
        };
        moves = { skip: no };
        const note = make('p', 'tour-note', 'If you say no, tours stay off. The ? button at the top starts them any time.');
        show(WELCOME, '', [button('btn-secondary', 'No thanks', no), button('btn-primary', 'Show me around', yes)], note);
    }

    function offlineTour() {
        document.getElementById('conn').open = false;   // the panel would cover what is being explained
        run(OFFLINE, 'Got it', () => markSeen('offline'));
    }
    const isOffline = () => document.documentElement.classList.contains('is-offline');
    const offlineDue = () => { const s = state(); return isOffline() && s.auto && !(s.seen || []).includes('offline'); };

    window.startOfflineTour = () => { if (!ui) offlineTour(); };
    window.addEventListener('cti-offline', () => { if (!ui && store && offlineDue()) offlineTour(); });

    window.startGuide = (name) => { if (!ui && Object.hasOwn(GUIDES, name)) run(GUIDES[name], 'Got it', () => {}); };

    window.startTour = () => {
        if (ui) return;
        if (!pageTour()) run(BASICS, 'Stay on this page', () => {});
    };

    // Opened from a "Show me how" card on another page: start that walkthrough, and forget the request on reload
    const guide = page === 'sources' && new URLSearchParams(location.search).get('guide');
    if (guide && Object.hasOwn(GUIDES, guide)) {
        history.replaceState(null, '', location.pathname);
        window.startGuide(guide);
        return;
    }

    // ---- automatic start ----
    if (!store) return;                                             // cannot remember: never nag on every page
    const s = state(), here = tourHere();
    if (s.auto === undefined) welcome();
    else if (s.auto && here && !(s.seen || []).includes(here.id) && here.steps.length) pageTour();
    else if (offlineDue()) offlineTour();
}());
