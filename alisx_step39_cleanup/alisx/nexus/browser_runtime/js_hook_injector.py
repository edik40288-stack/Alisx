from __future__ import annotations

import hashlib
import textwrap
from typing import Any

HOOK_VERSION = "1.0"


def build_runtime_hook_script() -> str:
    """Return a passive browser-runtime hook script.

    The script only observes frontend runtime events and stores compact records in
    window.__ALISX_RUNTIME__. It does not trigger navigation, submit forms, send
    requests, or bypass browser controls. Browser ownership stays with existing
    Playwright/CDP modules; this package owns instrumentation schema only.
    """
    return textwrap.dedent(r'''
    (() => {
      if (window.__ALISX_RUNTIME__ && window.__ALISX_RUNTIME__.installed) return;
      const rt = window.__ALISX_RUNTIME__ = window.__ALISX_RUNTIME__ || {installed:true, version:"1.0", events:[], routes:[], storage:[], dom:[], errors:[]};
      const now = () => Date.now();
      const safe = (v) => { try { return JSON.parse(JSON.stringify(v)); } catch(e) { return String(v); } };
      const push = (type, data) => { try { rt.events.push({type, ts:now(), url:location.href, data:safe(data)}); } catch(e) { rt.errors.push(String(e)); } };

      const originalFetch = window.fetch;
      if (originalFetch && !originalFetch.__alisx_hooked) {
        const hookedFetch = function(input, init) {
          const url = typeof input === 'string' ? input : (input && input.url) || '';
          const method = (init && init.method) || (input && input.method) || 'GET';
          push('fetch', {url, method, credentials:init && init.credentials, mode:init && init.mode});
          return originalFetch.apply(this, arguments).then((r) => { push('fetch_response', {url:r.url || url, status:r.status, type:r.type, redirected:r.redirected}); return r; });
        };
        hookedFetch.__alisx_hooked = true;
        window.fetch = hookedFetch;
      }

      const XHR = window.XMLHttpRequest;
      if (XHR && XHR.prototype && !XHR.prototype.__alisx_hooked) {
        const open = XHR.prototype.open;
        XHR.prototype.open = function(method, url) { this.__alisx = {method, url}; push('xhr_open', {method, url}); return open.apply(this, arguments); };
        const send = XHR.prototype.send;
        XHR.prototype.send = function() { const meta = this.__alisx || {}; this.addEventListener('loadend', () => push('xhr_response', {url:meta.url, method:meta.method, status:this.status, responseURL:this.responseURL})); return send.apply(this, arguments); };
        XHR.prototype.__alisx_hooked = true;
      }

      const WS = window.WebSocket;
      if (WS && !WS.__alisx_hooked) {
        const HookedWS = function(url, protocols) { push('websocket_open', {url:String(url), protocols}); const ws = protocols ? new WS(url, protocols) : new WS(url); ws.addEventListener('message', (e) => push('websocket_message', {url:String(url), size:(e.data && e.data.length) || 0})); return ws; };
        HookedWS.prototype = WS.prototype; HookedWS.__alisx_hooked = true; window.WebSocket = HookedWS;
      }

      const pm = window.postMessage;
      if (pm && !pm.__alisx_hooked) {
        window.postMessage = function(message, targetOrigin, transfer) { push('postmessage_send', {targetOrigin, preview:String(message).slice(0,500)}); return pm.apply(this, arguments); };
        window.postMessage.__alisx_hooked = true;
      }
      window.addEventListener('message', (e) => push('postmessage_receive', {origin:e.origin, source:!!e.source, preview:String(e.data).slice(0,500)}));

      const wrapStorage = (name, obj) => { if (!obj || obj.__alisx_hooked) return; const set = obj.setItem; const rem = obj.removeItem; obj.setItem = function(k,v){ push('storage_set', {store:name, key:String(k), valuePreview:String(v).slice(0,120)}); return set.apply(this, arguments); }; obj.removeItem = function(k){ push('storage_remove', {store:name, key:String(k)}); return rem.apply(this, arguments); }; obj.__alisx_hooked = true; };
      wrapStorage('localStorage', window.localStorage); wrapStorage('sessionStorage', window.sessionStorage);

      try { if (navigator.serviceWorker) { navigator.serviceWorker.getRegistrations().then(rs => push('service_workers', rs.map(r => ({scope:r.scope, active:!!r.active, installing:!!r.installing, waiting:!!r.waiting})))); } } catch(e) {}

      try { const obs = new MutationObserver((muts) => { const sample = muts.slice(0,20).map(m => ({type:m.type, target:m.target && m.target.nodeName, added:m.addedNodes && m.addedNodes.length, attr:m.attributeName})); rt.dom.push({ts:now(), url:location.href, sample}); }); obs.observe(document.documentElement, {subtree:true, childList:true, attributes:true}); } catch(e) {}

      const routePush = () => { rt.routes.push({ts:now(), href:location.href, path:location.pathname, hash:location.hash}); push('route', {href:location.href, path:location.pathname, hash:location.hash}); };
      ['pushState','replaceState'].forEach(fn => { const orig = history[fn]; history[fn] = function(){ const res = orig.apply(this, arguments); routePush(); return res; }; });
      window.addEventListener('popstate', routePush); routePush();
    })();
    ''').strip()


def build_hook_bundle() -> dict[str, Any]:
    script = build_runtime_hook_script()
    return {
        "version": HOOK_VERSION,
        "script_sha256": hashlib.sha256(script.encode("utf-8")).hexdigest(),
        "script": script,
        "install_points": ["page.add_init_script", "context.add_init_script", "manual devtools snippet"],
        "ownership": "alisx.nexus.browser_runtime.js_hook_injector",
        "guarantees": [
            "passive observation only",
            "does not send network requests",
            "does not click, submit, navigate, or bypass browser controls",
            "stores observations in window.__ALISX_RUNTIME__ for existing browser capture layers to export",
        ],
    }
