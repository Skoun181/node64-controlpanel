// Absolute Node64-Pfade an die Umgebung dieses Dokuments binden.
(function () {
    'use strict';
    const base = new URL(document.currentScript.src).pathname.slice(0, -'/_scope.js'.length);
    const cookiePrefix = '__Secure-n64-' + base.split('/').pop() + '-';
    function scoped(input) {
        const u = new URL(input, location.href);
        if (u.host !== location.host || !['https:', 'wss:'].includes(u.protocol)) return input;
        if (!u.pathname.startsWith(base + '/')) u.pathname = base + u.pathname;
        return u.href;
    }
    window.node64ScopedURL = scoped;
    const original = window.fetch;
    window.fetch = function (input, init) {
        if (input instanceof Request) {
            const url = scoped(input.url);
            if (url !== input.url) input = new Request(url, input);
        } else input = scoped(input);
        return original.call(this, input, init);
    };
    const open = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url, ...args) {
        return open.call(this, method, scoped(url), ...args);
    };
    for (const key of ['EventSource', 'WebSocket']) {
        if (window[key]) window[key] = new Proxy(window[key], {
            construct(Target, args) {
                args[0] = scoped(args[0]);
                return Reflect.construct(Target, args);
            }
        });
    }
    function bind(el, attr) {
        if (!el || el.closest('#panel-switch, [data-panel-link]')) return;
        const value = el.getAttribute(attr);
        if (value) el.setAttribute(attr, scoped(value));
    }
    for (const event of ['click', 'auxclick', 'contextmenu']) {
        document.addEventListener(event, e => {
            bind(e.target.closest('a[href]'), 'href');
            bind(e.target.closest('[formaction]'), 'formaction');
        }, true);
    }
    document.addEventListener('submit', e => bind(e.target, 'action'), true);
    const submit = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = function () {
        bind(this, 'action');
        return submit.call(this);
    };
    const cookies = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    if (cookies) Object.defineProperty(document, 'cookie', {
        get() {
            return cookies.get.call(document).split(/;\s*/).filter(c => c.startsWith(cookiePrefix))
                .map(c => c.slice(cookiePrefix.length)).join('; ');
        },
        set(value) {
            const rest = value.replace(/;\s*(path|domain)=[^;]*/gi, '');
            cookies.set.call(document, cookiePrefix + rest + '; path=' + base + '/; secure');
        }
    });
    for (const method of ['getItem', 'setItem', 'removeItem']) {
        const fn = Storage.prototype[method];
        Storage.prototype[method] = function (key, ...args) {
            return fn.call(this, base + ':' + key, ...args);
        };
    }
})();
