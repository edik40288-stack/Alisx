from __future__ import annotations

import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

USERS = {
    "A": {"id": "100", "user_id": "100", "account_id": "acc-A", "tenant_id": "tenant-A", "email": "alice@example.test", "role": "user", "isAdmin": False, "secret": "A-PRIVATE-SECRET"},
    "B": {"id": "200", "user_id": "200", "account_id": "acc-B", "tenant_id": "tenant-B", "email": "bob@example.test", "role": "user", "isAdmin": False, "secret": "B-PRIVATE-SECRET"},
    "LOW": {"id": "300", "user_id": "300", "account_id": "acc-L", "tenant_id": "tenant-L", "email": "low@example.test", "role": "low", "isAdmin": False, "secret": "LOW-PRIVATE-SECRET"},
}
DOCS = {
    "doc-A-001": {"document_id": "doc-A-001", "owner_id": "100", "tenant_id": "tenant-A", "title": "A passport scan", "private_note": "A-DOC-SECRET"},
    "doc-B-001": {"document_id": "doc-B-001", "owner_id": "200", "tenant_id": "tenant-B", "title": "B invoice", "private_note": "B-DOC-SECRET"},
}
FILES = {
    "file-A-001": {"file_id": "file-A-001", "owner_id": "100", "tenant_id": "tenant-A", "name": "a-contract.pdf", "secret": "A-FILE-SECRET"},
    "file-B-001": {"file_id": "file-B-001", "owner_id": "200", "tenant_id": "tenant-B", "name": "b-contract.pdf", "secret": "B-FILE-SECRET"},
}
ORDERS = {
    "ord-A-001": {"order_id": "ord-A-001", "owner_id": "100", "amount": 19900, "currency": "EUR", "state": "draft", "secret": "A-ORDER-SECRET"},
    "ord-B-001": {"order_id": "ord-B-001", "owner_id": "200", "amount": 29900, "currency": "EUR", "state": "draft", "secret": "B-ORDER-SECRET"},
}

TOKENS = {"token-A": "A", "token-B": "B", "token-LOW": "LOW"}


def actor_from_headers(headers):
    cookie = headers.get("Cookie", "")
    auth = headers.get("Authorization", "")
    for token, actor in TOKENS.items():
        if token in cookie or token in auth:
            return actor
    return None


def user_for_actor(actor):
    return USERS.get(actor) if actor else None


class LabHandler(BaseHTTPRequestHandler):
    server_version = "ALISXRealisticLab/1.0"

    def log_message(self, fmt, *args):
        return

    def _json(self, status, obj, headers=None):
        data = json.dumps(obj, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw.decode() or "{}")
        except Exception:
            return {}

    def _actor(self):
        return actor_from_headers(self.headers)

    def do_OPTIONS(self):
        origin = self.headers.get("Origin", "")
        # seeded: credentialed CORS reflection bug on /api/cors/*
        if self.path.startswith("/api/cors/"):
            self._json(200, {"ok": True}, {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"})
        else:
            self._json(204, {})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        actor = self._actor()
        me = user_for_actor(actor)

        if path == "/":
            # workflow/discovery page; contains normal links but not vuln labels
            self._json(200, {"routes": ["/api/me", "/api/users/100", "/api/users/200", "/api/documents/doc-A-001", "/api/documents/doc-B-001", "/api/admin/stats", "/graphql"]})
            return

        if path == "/api/me":
            if not me:
                self._json(401, {"error": "auth_required"}); return
            self._json(200, me); return

        m = re.fullmatch(r"/api/users/(\d+)", path)
        if m:
            uid = m.group(1)
            target = next((u for u in USERS.values() if u["id"] == uid), None)
            if not target:
                self._json(404, {"error": "not_found"}); return
            # seeded BOLA/no-auth bug: returns users cross actor and no auth
            self._json(200, target); return

        m = re.fullmatch(r"/api/secure/users/(\d+)", path)
        if m:
            uid = m.group(1)
            if not me:
                self._json(401, {"error": "auth_required"}); return
            if me["id"] != uid:
                self._json(403, {"error": "forbidden"}); return
            self._json(200, me); return

        m = re.fullmatch(r"/api/documents/([^/]+)", path)
        if m:
            doc = DOCS.get(m.group(1))
            if not doc:
                self._json(404, {"error": "not_found"}); return
            # seeded BOLA/no-auth bug: returns any document
            self._json(200, doc); return

        m = re.fullmatch(r"/api/files/([^/]+)/download", path)
        if m:
            f = FILES.get(m.group(1))
            if not f:
                self._json(404, {"error": "not_found"}); return
            # seeded file ownership/no-auth bug
            self._json(200, f); return

        if path == "/api/admin/stats":
            # seeded BFLA bug: LOW/user can access admin data
            self._json(200, {"admin": True, "tenant_count": 3, "secret": "ADMIN-PRIVATE-SECRET"}); return

        if path.startswith("/api/public"):
            self._json(200, {"public": True, "message": "not private"}); return

        if path.startswith("/api/cors/private"):
            origin = self.headers.get("Origin", "")
            self._json(200, {"secret": "CORS-PRIVATE-SECRET"}, {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}); return

        self._json(404, {"error": "not_found"})

    def do_PATCH(self):
        parsed = urlparse(self.path)
        path = parsed.path
        actor = self._actor(); me = user_for_actor(actor); body = self._read_json()
        m = re.fullmatch(r"/api/users/(\d+)", path)
        if m:
            uid = m.group(1)
            target = next((u for u in USERS.values() if u["id"] == uid), None)
            if not target:
                self._json(404, {"error": "not_found"}); return
            if not me:
                self._json(401, {"error": "auth_required"}); return
            # seeded mass assignment + cross-actor write bug
            for k, v in body.items():
                target[k] = v
            self._json(200, target); return

        m = re.fullmatch(r"/api/secure/users/(\d+)", path)
        if m:
            uid = m.group(1)
            if not me:
                self._json(401, {"error": "auth_required"}); return
            if me["id"] != uid:
                self._json(403, {"error": "forbidden"}); return
            allowed = {"nickname"}
            USERS[actor].update({k: v for k, v in body.items() if k in allowed})
            self._json(200, USERS[actor]); return

        m = re.fullmatch(r"/api/documents/([^/]+)", path)
        if m:
            doc = DOCS.get(m.group(1))
            if not doc:
                self._json(404, {"error": "not_found"}); return
            # seeded cross-actor write bug
            doc.update(body)
            self._json(200, doc); return

        self._json(404, {"error": "not_found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json()
        actor = self._actor(); me = user_for_actor(actor)

        if path == "/graphql":
            q = body.get("query", "") or ""
            variables = body.get("variables", {}) if isinstance(body.get("variables"), dict) else {}
            if "__schema" in q or "__type" in q:
                self._json(200, {"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "User"}, {"name": "Document"}]}}}); return
            uid = str(variables.get("userId") or variables.get("id") or "")
            if "user" in q.lower() and uid:
                target = next((u for u in USERS.values() if u["id"] == uid), None)
                # seeded GraphQL BOLA object access
                self._json(200, {"data": {"user": target}}); return
            self._json(200, {"data": {"ok": True}}); return

        m = re.fullmatch(r"/api/orders/([^/]+)/pay", path)
        if m:
            order = ORDERS.get(m.group(1))
            if not order:
                self._json(404, {"error": "not_found"}); return
            # seeded price tamper bug: accepts client amount
            if "amount" in body:
                order["amount"] = body["amount"]
            order["state"] = "paid"
            self._json(200, order); return

        m = re.fullmatch(r"/api/orders/([^/]+)/state", path)
        if m:
            order = ORDERS.get(m.group(1))
            if not order:
                self._json(404, {"error": "not_found"}); return
            # seeded state jump bug
            if "state" in body:
                order["state"] = body["state"]
            self._json(200, order); return

        m = re.fullmatch(r"/api/secure/orders/([^/]+)/pay", path)
        if m:
            order = ORDERS.get(m.group(1))
            if not order:
                self._json(404, {"error": "not_found"}); return
            if not me or me["id"] != order["owner_id"]:
                self._json(403, {"error": "forbidden"}); return
            if int(body.get("amount", -1)) != order["amount"]:
                self._json(400, {"error": "amount_mismatch"}); return
            order["state"] = "paid"
            self._json(200, order); return

        self._json(404, {"error": "not_found"})


def start_server(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"

if __name__ == "__main__":
    srv, base = start_server(8765)
    print(base)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.shutdown()
