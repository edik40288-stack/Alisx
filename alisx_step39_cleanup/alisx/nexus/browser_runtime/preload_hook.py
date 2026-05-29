from __future__ import annotations

import hashlib
import textwrap
from dataclasses import asdict, dataclass

from .js_hook_injector import build_runtime_hook_script

PRELOAD_HOOK_VERSION = "2.0"


@dataclass(frozen=True)
class PreloadHook:
    """Canonical pre-load hook artifact for Browser Runtime Live Mode.

    The hook is designed for existing browser owners to install with
    page/context.add_init_script before any application JavaScript runs. This
    module does not launch browsers and does not execute navigation.
    """

    version: str
    script: str
    script_sha256: str
    install_timing: str
    export_expression: str
    guarantees: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def build_preload_hook() -> PreloadHook:
    base = build_runtime_hook_script()
    live_patch = textwrap.dedent(r'''
    (() => {
      const rt = window.__ALISX_RUNTIME__ = window.__ALISX_RUNTIME__ || {installed:true, version:"2.0", events:[], routes:[], storage:[], dom:[], errors:[]};
      rt.liveMode = true;
      rt.installedAt = Date.now();
      rt.installLocation = location.href;
      const safe = (v) => { try { return JSON.parse(JSON.stringify(v)); } catch(e) { return String(v); } };
      const push = (type, data) => { try { rt.events.push({type, ts:Date.now(), url:location.href, data:safe(data)}); } catch(e) { rt.errors.push(String(e)); } };

      try {
        const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie') || Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie');
        if (desc && desc.set && desc.get && !document.__alisx_cookie_hooked) {
          Object.defineProperty(document, 'cookie', {
            configurable: true,
            get: function(){ const value = desc.get.call(document); push('cookie_read', {length:String(value || '').length}); return value; },
            set: function(value){ push('cookie_write', {preview:String(value).slice(0,160)}); return desc.set.call(document, value); }
          });
          document.__alisx_cookie_hooked = true;
        }
      } catch(e) { try { rt.errors.push('cookie_hook:' + String(e)); } catch(_) {} }

      try {
        const add = EventTarget.prototype.addEventListener;
        if (add && !EventTarget.prototype.__alisx_listener_hooked) {
          EventTarget.prototype.addEventListener = function(type, listener, options) {
            if (String(type).toLowerCase() === 'message') push('postmessage_listener', {target:(this && this.constructor && this.constructor.name) || 'unknown'});
            return add.apply(this, arguments);
          };
          EventTarget.prototype.__alisx_listener_hooked = true;
        }
      } catch(e) { try { rt.errors.push('listener_hook:' + String(e)); } catch(_) {} }

      try {
        const origReg = navigator.serviceWorker && navigator.serviceWorker.register;
        if (origReg && !origReg.__alisx_hooked) {
          navigator.serviceWorker.register = function(scriptURL, options) {
            push('service_worker_register', {scriptURL:String(scriptURL), scope:options && options.scope});
            return origReg.apply(this, arguments);
          };
          navigator.serviceWorker.register.__alisx_hooked = true;
        }
      } catch(e) { try { rt.errors.push('service_worker_register_hook:' + String(e)); } catch(_) {} }

      try {
        const hasRouterWords = () => !!document.querySelector('[data-router], [ng-version], [data-reactroot], [id="root"], [id="app"]');
        push('frontend_runtime_ready', {href:location.href, path:location.pathname, hasRouterRoot:hasRouterWords()});
      } catch(e) {}
    })();
    ''').strip()
    script = base + "\n\n" + live_patch
    return PreloadHook(
        version=PRELOAD_HOOK_VERSION,
        script=script,
        script_sha256=hashlib.sha256(script.encode("utf-8")).hexdigest(),
        install_timing="before_document_script_execution",
        export_expression="JSON.stringify(window.__ALISX_RUNTIME__ || {})",
        guarantees=(
            "passive observation only",
            "intended for add_init_script/preload installation before page JavaScript",
            "does not click, submit, navigate, bypass browser controls, or initiate new network requests",
            "stores observations under window.__ALISX_RUNTIME__ for existing capture layers to export",
        ),
    )
