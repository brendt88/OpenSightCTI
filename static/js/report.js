// The Export button (templates/_export_button.html): saves the result on this page as a PDF or a Markdown file.
// 1. readPage() turns what the page shows into simple blocks (headings, tables, lists, text), folded parts included.
// 2. /export/page makes links and addresses safe, hides internal details if asked, and writes the Markdown (cti/pagereport.py).
// 3. PDF: the same blocks go into a light page that only the printer sees (static/css/report.css), then the browser prints it.
(function () {
    const dialog = document.getElementById('export-dialog');
    const button = document.getElementById('export-page');
    if (!dialog || !button) return;
    const LONG_LIST = 25;   // CVE pages can list hundreds of unverified exploit repositories
    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

    const SKIP = 'script, style, button, input, select, textarea, form, nav, svg, .tab-bar, .header-actions, .row-actions, '
        + '.section-chevron, .jump-cue, .tab-about, .score-scale, .verdict-header, .ai-check, .ai-sent, .report-empty, '
        + '.ai-error-msg, .conn-banner, #playbook-panel, #export-panel, [data-no-export], [hidden]';
    const BLOCKY = 'div, p, li, ul, ol, table, dl, dt, dd, section, pre, h1, h2, h3, h4, details, tr';

    const capital = (t) => t.charAt(0).toUpperCase() + t.slice(1);

    // ---- Text of one element, a new line for each block inside it ----
    function words(node) {
        if (node.nodeType === 3) return node.data.replace(/\s+/g, ' ');
        if (node.nodeType !== 1 || node.matches(SKIP)) return '';
        if (node.matches('pre')) return node.textContent;
        if (node.matches('br')) return '\n';
        if (node.matches('.tag-cloud, .triage-roles')) return '\n' + [...node.children].map(text).filter(Boolean).join(', ') + '\n';
        if (node.matches('.found-line') || (node.matches('td') && node.children.length > 1 && [...node.children].every((c) => c.matches('.tag')))) {
            return [...node.children].map(text).filter(Boolean).join(', ');
        }
        let t = [...node.childNodes].map(words).join('');
        if (node.matches('.pill, .kev-badge') && t === t.toUpperCase() && t.trim() !== 'KEV') t = capital(t.trim().toLowerCase().replace(/^kev/, 'KEV'));
        if (node.matches('.heading-count, h3 > span:not([class])')) t = ` (${t.trim()})`;
        if (node.matches('.exploit-desc')) t = ': ' + t.trim();
        return node.matches(BLOCKY) ? `\n${t}\n` : t;
    }
    const text = (node) => (node ? words(node).replace(/[ \t]*[↗→]\s*$/gm, '').replace(/ *\n\s*/g, '\n').replace(/ {2,}/g, ' ').trim() : '');

    // Links are kept only where the page cites an article or post, never for an indicator
    function cell(node) {
        const cites = node.closest('#sightings-tab, .doc-row') && $$('a[href^="http"]', node);
        return cites && cites.length === 1 ? { t: text(node), u: cites[0].href } : text(node);
    }

    function tableBlocks(table) {
        const headRow = $('thead tr', table);
        const head = headRow ? [...headRow.children].map(text) : (table.dataset.exportHead || '').split('|').filter(Boolean);
        let rows = $$('tbody tr', table).filter((r) => r.closest('table') === table);
        const drop = head.map((h, i) => (!h || h === 'Actions') && rows.every((r) => !r.children[i] || !text(r.children[i]) || $('a, button', r.children[i])));
        const keep = (_, i) => !drop[i];
        const total = rows.length;
        if (table.matches('.exploit-table')) rows = rows.slice(0, LONG_LIST);
        const out = [{ k: 'table', head: head.filter(keep), rows: rows.map((r) => [...r.children].filter(keep).map(cell)) }];
        if (rows.length < total) out.push({ k: 'p', t: `The first ${rows.length} of ${total}. The page in the app has them all.` });
        return out;
    }

    const pairs = (rows) => ({ k: 'table', head: [], rows: rows.filter((r) => r.some(Boolean)) });

    let last = [];   // long lists that matter least go to the end of the file
    function read(node, out) {
        if (node.nodeType !== 1 || node.matches(SKIP)) return;
        if (node.matches('[data-export-last]') && out !== last) return void read(node, last);
        const add = (b) => out.push(b);
        const label = (t, l = 3) => t && add({ k: 'h', l, t: t.replace(/ +: /g, ': ') });
        if (node.matches('.section-heading, h1, h2')) return void label(text(node), 2);
        if (node.matches('.report-bar')) return void label(text($('.report-name', node)), 2);
        if (node.matches('.feed-head')) return void label([...node.children].map(text).filter(Boolean).join(': '));
        if (node.matches('h3, h4, summary, .metric-label')) return void label(text(node).replace(/\n/g, ' '), node.closest('[data-export-last]') ? 2 : 3);
        if (node.matches('table')) return void tableBlocks(node).forEach(add);
        if (node.matches('.metrics-strip')) {
            label('Key figures', 2);
            return void add(pairs($$('.metric-cell', node).map((c) => [text($('.metric-label', c)),
                [...c.children].filter((x) => !x.matches('.metric-label')).map(text).filter(Boolean).join(', ')])));
        }
        if (node.matches('dl')) {
            if (node.matches('.source-groups')) label('What the sources said', 2);
            return void add(pairs([...node.children].map((d) => [text($('dt', d)), text($('dd', d)).replace(/\n/g, ' ')])));
        }
        if (node.matches('.correlation-list')) {
            return void add(pairs($$('.sync-row', node).map((r) => [text(r.children[0]), [...r.children].slice(1).map(text).join(' ')]).filter((r) => r[0] !== 'Reference')));
        }
        if (node.matches('.factor-list')) {
            return void add({ k: 'table', head: ['Points', 'Source', 'Reason'], rows: [...node.children].map((li) => [...li.children].map(text)) });
        }
        if (node.matches('.finding-list')) {
            return void add({ k: 'table', head: ['Level', 'Red flag', 'Details'],
                rows: $$('.finding', node).map((f) => [capital(text($('.pill', f))), text($('.finding-title', f)), text($('.finding-detail', f))]) });
        }
        if (node.matches('.behaviour-list')) {
            return void add({ k: 'table', head: ['Level', 'What it does', 'ATT&CK', 'Evidence'],
                rows: $$('.behaviour', node).map((b) => [capital(text($('.pill', b))), text($('.behaviour-label', b)),
                    text($('.behaviour-attack', b)).replace(/^MITRE ATT&CK\s*/, ''),
                    [...$('.behaviour-evidence', b).childNodes].filter((n) => n.nodeType === 3).map((n) => n.data).join('').trim()]) });
        }
        if (node.matches('.decode-layer')) {
            label([...$('.decode-layer-head', node).children].map(text).filter(Boolean).join(': '));
            add({ k: 'p', t: 'Encoded: ' + text($('.decode-encoded', node)) });
            return void add({ k: 'pre', t: $('.decode-output', node).textContent });
        }
        if (node.matches('.doc-row')) {
            const item = { t: [text($('.doc-title', node)), text($('.doc-meta', node)).replace(/\s*Original\s*$/, '').replace(/\n/g, ' ')].join('\n'),
                           u: ($('.doc-meta a[href^="http"]', node) || {}).href || '' };
            const before = out[out.length - 1];
            return void (before && before.docs ? before.items.push(item) : add({ k: 'list', docs: true, items: [item] }));
        }
        if (node.matches('ul, ol')) return void add({ k: 'list', items: [...node.children].map(cell).filter((c) => c.t || c) });
        if (node.matches('pre')) return void add({ k: 'pre', t: node.textContent });
        if (node.matches('.tab-content')) label(text($(`[aria-controls="${node.id}"] span`) && $(`[aria-controls="${node.id}"]`).firstElementChild));
        if (node.matches('.tab-content') || $(BLOCKY, node)) return void [...node.children].forEach((c) => read(c, out));
        const t = text(node);
        if (t && t !== '.') add({ k: 'p', t });
    }

    // ---- The facts at the top ----
    function readFacts() {
        const facts = [], value = (id) => { const el = document.getElementById(id); return el ? el.value.trim() : ''; };
        const chosen = (id) => { const el = document.getElementById(id); return el ? el.options[el.selectedIndex].text : ''; };
        const head = $('.verdict-header'), level = $('#headline-level');
        if (level) {
            const names = { MALICIOUS: 'malicious', SUSPICIOUS: 'suspicious', UNKNOWN: 'unknown', CLEAN: 'clean' };
            facts.push(['Verdict', level.textContent.trim().charAt(0) + level.textContent.trim().slice(1).toLowerCase()],
                ['Summary', text($('#headline-text'))],
                ['Indicators', Object.keys(names).map((k) => [($(`.verdict-pills [data-count="${k}"]`) || {}).textContent, names[k]])
                    .filter(([n]) => Number(n)).map((x) => x.join(' ')).join(', ')],
                ['Analyst verdict', chosen('exp-verdict')], ['Severity', chosen('exp-severity')], ['Host', value('exp-host')],
                ['User', value('exp-user')], ['Internal IP', value('exp-ip')], ['Alert time', value('exp-time')], ['Analyst notes', value('exp-notes')]);
        } else if (head) {
            const num = text($('.verdict-num', head)), cve = button.dataset.page === 'CVE';
            facts.push([cve ? 'Severity' : 'Risk', text($('.verdict-label', head)) + (num && num !== '—' ? ` (${num}${cve ? ' out of 10' : '/100'})` : '')],
                ['Name', text($('.cve-name', head))], ['Details', $$('.verdict-meta > span', head).map(text).join(', ')]);
        } else {
            facts.push(['Result', $$('.workbench-header .doc-page-title, .workbench-header .collector-desc').map(text).join('. ')]);
        }
        return facts.filter((f) => f[1]);
    }

    function readPage() {
        const main = $('main.workbench-card'), blocks = [];
        last = [];
        [...main.children].forEach((c) => { if (!c.matches('.workbench-header')) read(c, blocks); });
        const pb = typeof playbookState === 'function' && $('#playbook-panel') ? playbookState() : null;
        if (pb && dialog.querySelector('#export-playbook').checked) {
            blocks.push({ k: 'h', l: 2, t: `Response playbook: ${pb.title}` },
                { k: 'p', t: `${pb.steps.filter((s) => s.done).length} of ${pb.steps.length} steps done.` });
            [...new Set(pb.steps.map((s) => s.phase))].forEach((phase) => blocks.push({ k: 'h', l: 3, t: phase },
                { k: 'table', head: ['Done', 'Step'], rows: pb.steps.filter((s) => s.phase === phase)
                    .map((s) => [s.done ? 'Yes' : 'No', s.text + (s.critical ? ' (do first)' : '') + (s.ai ? ' (suggested by AI)' : '')]) }));
        }
        return blocks.concat(last);
    }

    async function prepare() {
        const ctx = document.getElementById('export-context');
        const asset = { host: 'exp-host', user: 'exp-user', ip: 'exp-ip', time: 'exp-time' };
        Object.keys(asset).forEach((k) => { asset[k] = (document.getElementById(asset[k]) || {}).value || ''; });
        const title = document.getElementById('exp-title');
        const resp = await fetch('/export/page', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ page: button.dataset.page, subject: title ? title.value.trim() : button.dataset.subject, facts: readFacts(),
                blocks: readPage(), hide: Boolean((document.getElementById('export-hide') || {}).checked),
                ctx: { ...(ctx ? JSON.parse(ctx.textContent) : {}), asset } }),
        });
        if (!resp.ok) throw new Error((await resp.text()).slice(0, 200));
        return resp.json();
    }

    // ---- PDF ----
    const make = (tag, cls, t) => Object.assign(document.createElement(tag), cls ? { className: cls } : {}, t === undefined ? {} : { textContent: t });
    function fill(el, c) {
        el.textContent = c.t;
        if (c.u) el.append(document.createElement('br'), Object.assign(make('a', '', 'source'), { href: c.u }));
        return el;
    }
    const RISK = { malicious: 'bad', high: 'bad', critical: 'bad', suspicious: 'warn', medium: 'warn', clean: 'good' };
    function drawTable(b) {
        const table = make('table', b.head.length || b.rows.some((r) => r.length > 2) ? '' : 'pairs');
        if (b.head.length) table.appendChild(make('thead')).appendChild(make('tr')).append(...b.head.map((h) => make('th', '', h)));
        table.appendChild(make('tbody')).append(...b.rows.map((r) => {
            const tr = make('tr');
            // Short values such as dates stay on one line
            tr.append(...r.map((c, i) => fill(make('td', ((i ? '' : RISK[c.t.split(/[\s(]/)[0].toLowerCase()] || '') + (c.t.length < 17 ? ' short' : '')).trim()), c)));
            return tr;
        }));
        return table;
    }
    function draw(doc) {
        const root = make('div');
        root.id = 'print-report';
        root.append(make('div', 'brand', 'OpenSightCTI'), make('h1', '', doc.title),
            drawTable({ head: [], rows: doc.facts.map(([k, v]) => [{ t: k }, { t: v }]) }));
        doc.blocks.forEach((b) => {
            if (b.k === 'h') root.append(make(b.l === 2 ? 'h2' : 'h3', '', b.t));
            else if (b.k === 'p') root.append(make('p', '', b.t));
            else if (b.k === 'pre') root.append(make('pre', '', b.t));
            else if (b.k === 'list') root.appendChild(make('ul')).append(...b.items.map((i) => fill(make('li'), i)));
            else root.append(drawTable(b));
        });
        return root;
    }
    async function printIt(doc) {
        const old = document.title, root = draw(doc);
        const done = () => {
            root.remove();
            document.documentElement.classList.remove('printing-report');
            document.title = old;
            window.removeEventListener('afterprint', done);
        };
        document.body.appendChild(root);
        document.documentElement.classList.add('printing-report');
        document.title = doc.file;   // browsers suggest the page title as the file name
        window.addEventListener('afterprint', done);
        await document.fonts.ready;
        window.print();
    }

    function save(doc) {
        const url = URL.createObjectURL(new Blob([doc.markdown], { type: 'text/markdown;charset=utf-8' }));
        const a = Object.assign(document.createElement('a'), { href: url, download: doc.file + '.md' });
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    // ---- The dialog ----
    const status = document.getElementById('export-status');
    button.addEventListener('click', () => { status.textContent = ''; dialog.showModal(); });
    $$('[data-export-as]', dialog).forEach((b) => b.addEventListener('click', async () => {
        const buttons = $$('button', dialog);
        buttons.forEach((x) => { x.disabled = true; });
        status.textContent = 'Preparing…';
        try {
            const doc = await prepare();
            dialog.close();
            if (b.dataset.exportAs === 'pdf') await printIt(doc); else save(doc);
        } catch (e) {
            status.textContent = 'Could not export: ' + (e instanceof TypeError ? 'is the app still running?' : e.message);
        } finally {
            buttons.forEach((x) => { x.disabled = false; });
        }
    }));
}());
