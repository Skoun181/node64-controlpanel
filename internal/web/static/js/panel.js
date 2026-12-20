(function () {
    'use strict';
    const bar = document.getElementById('panel-switch');
    const edit = document.querySelector('[data-panel-dirty]');
    let dirty = false;
    document.addEventListener('input', e => {
        if (bar || edit?.contains(e.target)) dirty = true;
    });
    document.addEventListener('submit', e => {
        if (e.submitter?.dataset.panelConfirm && !confirm(e.submitter.dataset.panelConfirm)) {
            e.preventDefault();
            return;
        }
        if (bar || edit === e.target) dirty = false;
    });
    document.addEventListener('click', e => {
        const a = e.target.closest('a');
        if (!a || !dirty || (bar && !a.closest('#panel-switch, [data-panel-link]'))) return;
        if (!confirm(bar ? bar.dataset.warning : edit.dataset.panelDirty)) e.preventDefault();
    });
    if (!bar) return;
    const header = bar.closest('header');
    const main = document.querySelector('main');
    if (header && main) {
        const parent = bar.parentNode;
        const narrow = matchMedia('(max-width: 767.98px)');
        const layout = () => {
            (narrow.matches ? main : parent).prepend(bar);
            bar.classList.toggle('mb-3', narrow.matches);
            bar.querySelector('button').style.maxWidth = narrow.matches ? '100%' : '28vw';
            bar.querySelector('ul').classList.toggle('dropdown-menu-end', !narrow.matches);
        };
        narrow.addEventListener('change', layout);
        layout();
    }
    const name = bar.querySelector('button').title;
    document.title = name + ' · ' + document.title;
    document.addEventListener('show.bs.modal', e => {
        const title = e.target.querySelector('.modal-title');
        if (title && !title.querySelector('[data-panel-name]')) {
            const badge = document.createElement('span');
            badge.dataset.panelName = '1';
            badge.className = 'badge text-bg-secondary ms-2';
            badge.textContent = name;
            title.append(badge);
        }
    });
    const tabs = document.querySelector('.nav-tabs a[href="/settings"]')?.closest('ul');
    if (tabs) {
        const item = bar.querySelector('li:last-child').cloneNode(true);
        item.dataset.panelLink = '1';
        item.className = 'nav-item';
        item.querySelector('a').className = 'nav-link';
        tabs.append(item);
    }
    window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
})();
