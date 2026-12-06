import copy
import hashlib
import json
import unittest
from unittest.mock import patch

import auto_audit as audit
import verify_public


def data(value):
    return json.dumps(value).encode()


def tree():
    config = {"categories": {"ai": {"policy": "AI"}, "internal": {"policy": "Internal"},
                              "global": {"policy": "Global"}}, "managed_outputs": []}
    manifest = {"rules": [], "dns": {"default": "overseas", "rules": [
        {"path": "Surge/domains/ai.list", "resolver": "overseas", "rules": 1},
        {"path": "Surge/dns/mainland.list", "resolver": "domestic", "rules": 1},
        {"path": "Surge/domains/global.list", "resolver": "overseas", "rules": 1}]}}
    lock = {"schema": 1, "repositories": {"test": {"repository": "owner/repo", "branch": "main", "commit": "a" * 40}},
            "files": {"vendor/test/rules": {"url": "https://raw.githubusercontent.com/owner/repo/" + "a" * 40 + "/rules",
                                            "sha256": "b" * 64, "bytes": 20}}}
    return {".github/sources.json": data(config), ".github/sources.lock.json": data(lock),
            ".github/routing-order.json": data(manifest), "README.md": b"protected docs\n",
            "Surge/domains/ai.list": b"DOMAIN-SUFFIX,ai.example\n",
            "Surge/domains/internal.list": b"DOMAIN-SUFFIX,internal.example\n",
            "Surge/domains/global.list": b"DOMAIN-SUFFIX,global.example\n",
            "Surge/dns/mainland.list": b"DOMAIN-SUFFIX,china.example\n",
            "Surge/ip/ai.list": b"IP-CIDR,203.0.113.0/24,no-resolve\n"}


class AutomaticAudit(unittest.TestCase):
    def check_change(self, transform):
        old = tree()
        new = copy.deepcopy(old)
        transform(new)
        return audit.audit(old, new)

    def test_small_new_business_domain_can_publish(self):
        result = self.check_change(lambda t: t.update({"Surge/domains/ai.list": t["Surge/domains/ai.list"] + b"DOMAIN,new-product.example\n"}))
        self.assertTrue(result["eligible"], result)

    def test_new_unknown_mainland_domain_can_publish(self):
        result = self.check_change(lambda t: t.update({"Surge/dns/mainland.list": t["Surge/dns/mainland.list"] + b"DOMAIN,new-china.example\n"}))
        self.assertTrue(result["eligible"], result)

    def test_equal_count_mass_replacement_cannot_publish(self):
        old = {f"DOMAIN,old-{i}.example" for i in range(100)}
        new = {f"DOMAIN,new-{i}.example" for i in range(100)}
        self.assertTrue(audit.budget_reasons("list", old, new))

    def test_ordinary_small_append_is_within_budget(self):
        old = {str(i) for i in range(100)}
        self.assertEqual(audit.budget_reasons("list", old, old | {"new"}), [])

    def test_empty_and_large_removal_cannot_publish(self):
        self.assertTrue(audit.budget_reasons("list", {str(i) for i in range(100)}, set()))

    def test_sources_workflows_and_manual_outputs_require_manual_review(self):
        for path in ("README.md", ".github/workflows/check.yml", "Source/ai.list", "Surge/custom/ai.list", "Scripts/test.js", "Modules/test.sgmodule"):
            with self.subTest(path=path):
                result = self.check_change(lambda t: t.update({path: b"DOMAIN,manual.example\n"}))
                self.assertFalse(result["eligible"])
                self.assertTrue(any("outside existing" in x for x in result["reasons"]))

    def test_new_upstream_endpoint_is_blocked(self):
        old = json.loads(tree()[".github/sources.lock.json"])
        new = copy.deepcopy(old)
        new["files"]["vendor/test/rules"]["url"] = "https://other.example/rules"
        self.assertNotEqual(audit.lock_identity(old), audit.lock_identity(new))

    def test_only_pin_hash_and_size_changes_are_allowed(self):
        old = json.loads(tree()[".github/sources.lock.json"])
        new = copy.deepcopy(old)
        new["repositories"]["test"]["commit"] = "c" * 40
        spec = new["files"]["vendor/test/rules"]
        spec.update(url=spec["url"].replace("a" * 40, "c" * 40), sha256="d" * 64, bytes=100)
        self.assertEqual(audit.lock_identity(old), audit.lock_identity(new))

    def test_inline_snapshots_and_codeload_pins_keep_source_identity(self):
        old = json.loads(tree()[".github/sources.lock.json"])
        old["files"]["inline"] = {"url": "https://official.example/ranges", "content": "old",
                                    "sha256": hashlib.sha256(b"old").hexdigest(), "bytes": 3}
        old["files"]["archive"] = {"url": "https://codeload.github.com/owner/repo/tar.gz/" + "a" * 40,
                                     "sha256": "b" * 64, "archive_sha256": "c" * 64, "bytes": 123}
        new = copy.deepcopy(old)
        new["files"]["inline"].update(content="new", sha256=hashlib.sha256(b"new").hexdigest())
        new["files"]["archive"]["url"] = new["files"]["archive"]["url"].replace("a" * 40, "d" * 40)
        self.assertEqual(audit.lock_identity(old), audit.lock_identity(new))
        new["files"]["inline"]["content"] = "tampered"
        with self.assertRaises(ValueError): audit.lock_identity(new)

    def test_different_policy_parent_suffix_is_blocked(self):
        result = self.check_change(lambda t: t.update({"Surge/domains/internal.list": t["Surge/domains/internal.list"] + b"DOMAIN,api.ai.example\n"}))
        self.assertFalse(result["eligible"])
        self.assertTrue(any("other policies" in x for x in result["reasons"]))

    def test_new_parent_intercepting_an_existing_child_is_blocked(self):
        result = self.check_change(lambda t: t.update({"Surge/domains/internal.list": t["Surge/domains/internal.list"] + b"DOMAIN-SUFFIX,example\n"}))
        self.assertTrue(any("other policies" in x for x in result["reasons"]))

    def test_lost_domain_ownership_is_blocked(self):
        result = self.check_change(lambda t: t.update({"Surge/domains/ai.list": b"DOMAIN-SUFFIX,replacement.example\n"}))
        self.assertTrue(any("ownership is lost" in x for x in result["reasons"]))

    def test_complex_new_rule_is_blocked(self):
        result = self.check_change(lambda t: t.update({"Surge/domains/ai.list": t["Surge/domains/ai.list"] + b"DOMAIN-WILDCARD,*.new.example\n"}))
        self.assertTrue(any("complex / new rule" in x for x in result["reasons"]))

    def test_ip_expansion_and_shrinkage_are_blocked(self):
        for net in ("203.0.112.0/23", "203.0.113.0/25"):
            with self.subTest(net=net):
                result = self.check_change(lambda t: t.update({"Surge/ip/ai.list": f"IP-CIDR,{net},no-resolve\n".encode()}))
                self.assertTrue(any("IP coverage" in x for x in result["reasons"]))

    def test_equivalent_ip_splitting_is_allowed(self):
        result = self.check_change(lambda t: t.update({"Surge/ip/ai.list": b"IP-CIDR,203.0.113.0/25,no-resolve\nIP-CIDR,203.0.113.128/25,no-resolve\n"}))
        self.assertTrue(result["eligible"], result)

    def test_known_overseas_domain_cannot_silently_switch_dns(self):
        result = self.check_change(lambda t: t.update({"Surge/dns/mainland.list": t["Surge/dns/mainland.list"] + b"DOMAIN,api.global.example\n"}))
        self.assertIn("api.global.example", result["dns_changes"])
        self.assertFalse(result["eligible"])

    def test_known_mainland_domain_cannot_silently_fall_back_overseas(self):
        result = self.check_change(lambda t: t.update({"Surge/dns/mainland.list": b"DOMAIN,another-china.example\n"}))
        self.assertIn("china.example", result["dns_changes"])

    def test_dns_binding_order_changes_require_manual_review(self):
        def change(t):
            order = json.loads(t[".github/routing-order.json"])
            order["dns"]["rules"].reverse()
            t[".github/routing-order.json"] = data(order)
        result = self.check_change(change)
        self.assertTrue(any("order, binding" in x for x in result["reasons"]))

    def test_counter_only_manifest_change_is_allowed(self):
        def change(t):
            order = json.loads(t[".github/routing-order.json"])
            order["dns"]["rules"][0]["rules"] += 1
            t[".github/routing-order.json"] = data(order)
        self.assertTrue(self.check_change(change)["eligible"])

    def test_domain_boundaries_and_priority(self):
        index = audit.Domains()
        index.add("DOMAIN-SUFFIX", "example.org", "overseas", 1)
        index.add("DOMAIN", "api.example.org", "domestic", 0)
        index.finish()
        self.assertEqual(index.match("api.example.org"), "domestic")
        self.assertEqual(index.match("other.example.org"), "overseas")
        self.assertIsNone(index.match("notexample.org"))
        self.assertIsNone(index.match("example.org.evil.example"))

    def test_public_verification_uses_public_url_without_credentials(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return b"expected"
        with patch.object(verify_public.urllib.request, "urlopen", return_value=Response()) as fetch:
            self.assertEqual(verify_public.check(("Surge/domains/ai.list", b"expected")), ("Surge/domains/ai.list", True))
            request = fetch.call_args.args[0]
            self.assertEqual(request.full_url, verify_public.BASE + "Surge/domains/ai.list")
            self.assertFalse(request.has_header("Authorization"))

    def test_public_verification_rejects_wrong_bytes_and_network_errors(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return b"outdated"
        with patch.object(verify_public.urllib.request, "urlopen", return_value=Response()):
            self.assertFalse(verify_public.check(("Surge/domains/ai.list", b"expected"))[1])
        with patch.object(verify_public.urllib.request, "urlopen", side_effect=OSError("offline")):
            self.assertFalse(verify_public.check(("Surge/domains/ai.list", b"expected"))[1])

    def test_publication_guard_rejects_changed_refs_forks_and_drafts(self):
        valid = {"state": "open", "draft": False,
                 "head": {"repo": {"full_name": "owner/repo"}, "ref": "automation/upstream", "sha": "head"},
                 "base": {"ref": "main", "sha": "base"}}
        audit.validate_candidate(valid, "base", "head", "owner/repo")
        for field in ("state", "draft", "head_sha", "head_repo", "head_ref", "base_sha", "base_ref"):
            candidate = copy.deepcopy(valid)
            if field == "state": candidate["state"] = "closed"
            elif field == "draft": candidate["draft"] = True
            elif field == "head_repo": candidate["head"]["repo"]["full_name"] = "fork/repo"
            else:
                side, key = field.split("_")
                candidate[side][key] = "changed"
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.validate_candidate(candidate, "base", "head", "owner/repo")


if __name__ == "__main__":
    unittest.main()
