# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The install script's transaction identifiers (Iya-Transaction-ID), over a stubbed HTTP layer.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import configure_iya_sts as script  # noqa: E402

BASE = "https://sts.example"
INDEX = {
    "operations": [
        {"method": "GET", "path": "/admin-api", "operationId": "getIndex", "transaction": None},
        {"method": "POST", "path": "/admin-api/roles/add-member", "operationId": "addRoleMember", "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/users/set-password", "operationId": "setUserPassword", "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/config/set", "operationId": "setConfig", "transaction": None},
        {"method": "POST", "path": "/admin-api/transactions/probe-navigation", "operationId": "nav", "transaction": {"type": "navigation"}},
    ],
}


class Stub:
    """Answers like iya-sts: the index, transaction creates, and enforcement on marked calls."""

    def __init__(self, index=True, create="ok", enforce=True):
        self.index, self.create, self.enforce = index, create, enforce
        self.calls = []
        self.issued = 0

    def __call__(self, url, method="GET", headers=None, body=None):
        headers = dict(headers or {})
        self.calls.append({"url": url, "method": method, "headers": headers, "body": body})
        path = url[len(BASE):]
        if path == "/admin-api" and method == "GET":
            if not self.index:
                raise RuntimeError(f"GET {url} answered 403: {{}}")
            return {"status": 200, "body": INDEX}
        if path == "/admin-api/transactions":
            if self.create == "forbidden":
                raise RuntimeError(f"POST {url} answered 403: {{\"error\":\"transaction_forbidden\"}}")
            self.issued += 1
            return {"status": 200, "body": {"ok": True, "transactionId": f"txn-{self.issued}", "statusHandle": "h", "type": "api",
                                             "operation": json.loads(body)["operation"]}}
        marked = path in ("/admin-api/roles/add-member", "/admin-api/users/set-password")
        if marked and self.enforce and not headers.get(script.TRANSACTION_HEADER):
            return {"status": 400, "body": {"error": "transaction_required"}}
        return {"status": 200, "body": {"ok": True}}

    def sent(self, suffix):
        return [call for call in self.calls if call["url"] == BASE + "/admin-api" + suffix]


def api_of(stub):
    return script.admin_api(BASE, lambda security: "tok-sec" if security else "tok", call=stub)


class TransactionTests(unittest.TestCase):
    def test_marked_call_carries_identifier_and_unmarked_does_not(self):
        stub = Stub()
        api = api_of(stub)
        api("/roles/add-member", {"role": "SSF_READ", "kind": "application", "member": "app"})
        api("/config/set", {"key": "k", "value": True})
        added = stub.sent("/roles/add-member")[0]
        self.assertEqual(added["headers"][script.TRANSACTION_HEADER], "txn-1")
        self.assertNotIn(script.TRANSACTION_HEADER, stub.sent("/config/set")[0]["headers"])
        create = stub.sent("/transactions")[0]
        self.assertEqual(json.loads(create["body"]), {"operation": "addRoleMember", "type": "api"})
        # The identifier is created with the token that makes the call.
        self.assertEqual(create["headers"]["authorization"], added["headers"]["authorization"])
        self.assertEqual(len(stub.sent("")), 1, "the index is read once")

    def test_each_call_gets_a_fresh_identifier(self):
        stub = Stub()
        api = api_of(stub)
        api("/roles/add-member", {"role": "SSF_READ"})
        api("/roles/add-member", {"role": "SSF_MANAGE"})
        api("/users/set-password", {"user": "u"}, security=True)
        ids = [call["headers"][script.TRANSACTION_HEADER] for call in stub.calls
               if call["url"].endswith(("/roles/add-member", "/users/set-password"))]
        self.assertEqual(ids, ["txn-1", "txn-2", "txn-3"])
        last_create = stub.sent("/transactions")[-1]
        self.assertEqual(last_create["headers"]["authorization"], "Bearer tok-sec")
        self.assertEqual(len(stub.sent("")), 1)

    def test_query_string_does_not_hide_a_marked_path(self):
        stub = Stub()
        api_of(stub)("/users?user=x", None, "GET")
        self.assertEqual(stub.sent("/transactions"), [])

    def test_navigation_identifiers_are_not_created(self):
        stub = Stub()
        api_of(stub)("/transactions/probe-navigation", {})
        self.assertEqual(stub.sent("/transactions"), [])

    def test_fallback_without_index(self):
        stub = Stub(index=False, enforce=False)
        answered = api_of(stub)("/roles/add-member", {"role": "SSF_READ"})
        self.assertTrue(answered["body"]["ok"])
        self.assertNotIn(script.TRANSACTION_HEADER, stub.sent("/roles/add-member")[0]["headers"])
        self.assertEqual(stub.sent("/transactions"), [])

    def test_fallback_when_create_is_forbidden(self):
        stub = Stub(create="forbidden", enforce=False)
        answered = api_of(stub)("/roles/add-member", {"role": "SSF_READ"})
        self.assertTrue(answered["body"]["ok"])
        self.assertNotIn(script.TRANSACTION_HEADER, stub.sent("/roles/add-member")[0]["headers"])

    def test_transaction_required_says_what_to_do(self):
        stub = Stub(create="forbidden", enforce=True)
        with self.assertRaises(RuntimeError) as caught:
            api_of(stub)("/roles/add-member", {"role": "SSF_READ"})
        message = str(caught.exception)
        self.assertIn("rcbj/iya-sts#2761", message)
        self.assertIn("transactions.enforce", message)
        self.assertIn("warn", message)


if __name__ == "__main__":
    unittest.main()
