// "Are you sure?" inside the app instead of the browser's own "localhost says" box.
// Put data-confirm="question" on a form, or on one button of a form; data-confirm-yes is the text of the red button.
(function () {
    const dialog = document.getElementById('ask');
    const agreed = new WeakSet();
    let waiting = null;

    document.addEventListener('submit', (e) => {
        const form = e.target;
        const source = e.submitter && e.submitter.dataset.confirm ? e.submitter : form;
        if (!source.dataset.confirm) return;
        if (agreed.delete(form)) return;   // asked and answered: let it through once
        e.preventDefault();
        e.stopImmediatePropagation();
        waiting = { form, action: form.getAttribute('action'), button: e.submitter };
        document.getElementById('ask-text').textContent = source.dataset.confirm;
        document.getElementById('ask-yes').textContent = source.dataset.confirmYes || 'Yes';
        dialog.showModal();
        document.getElementById('ask-no').focus();   // Enter must not delete anything by accident
    }, true);

    document.getElementById('ask-yes').addEventListener('click', () => {
        const w = waiting;
        dialog.close();
        if (!w) return;
        // The Sources page refreshes its rows by itself, so the form may have been replaced while the question was open
        const form = w.form.isConnected ? w.form
            : [...document.querySelectorAll('form')].find((f) => f.getAttribute('action') === w.action);
        if (!form) return;
        const button = w.button && w.button.isConnected ? w.button : form.querySelector('button[type="submit"]');
        agreed.add(form);
        form.requestSubmit(button);
    });
    dialog.addEventListener('close', () => { waiting = null; });
}());

// Every dialog: a click outside it closes it, like Cancel
document.querySelectorAll('dialog.app-dialog').forEach((d) => {
    d.addEventListener('mousedown', (e) => { if (e.target === d) d.close(); });
    d.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => d.close()));
});
