#!/usr/bin/env python3
"""Conservative automatic review of data-only upstream updates. Never execute head code."""
import argparse
import bisect
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path

import review

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX"}
IP_TYPES = {"IP-CIDR", "IP-CIDR6"}


class Domains:
    """Index literal domain rules; matching respects labels and first-match order."""
    def __init__(self):
        self.exact, self.suffix, self.wildcards = {}, {}, []
        self.labels = {}
        self.keys = []

    def add(self, kind, value, label, priority=0):
        value = value.lower().rstrip(".")
        item = (priority, label)
        if kind == "DOMAIN-WILDCARD":
            self.wildcards.append((value, item))
            return
        if kind not in DOMAIN_TYPES:
            return
        mapping = self.exact if kind == "DOMAIN" else self.suffix
        mapping.setdefault(value, []).append(item)
        self.labels.setdefault(self.reverse(value), set()).add(label)

    @staticmethod
    def reverse(value):
        return ".".join(reversed(value.split("."))) + "."

    def finish(self):
        self.keys = sorted(self.labels)
        return self

    def match(self, host):
        host = host.lower().rstrip(".")
        candidates = list(self.exact.get(host, []))
        parts = host.split(".")
        for i in range(len(parts)):
            candidates.extend(self.suffix.get(".".join(parts[i:]), []))
        candidates.extend(item for pattern, item in self.wildcards if fnmatch.fnmatchcase(host, pattern))
        return min(candidates)[1] if candidates else None

    def overlaps(self, kind, value):
        labels = set()
        for i in range(len(value.split("."))):
            parent = ".".join(value.split(".")[i:])
            labels.update(label for _, label in self.suffix.get(parent, []))
        labels.update(label for _, label in self.exact.get(value, []))
        if kind == "DOMAIN-SUFFIX":
            prefix = self.reverse(value)
            start = bisect.bisect_left(self.keys, prefix)
            for key in self.keys[start:]:
                if not key.startswith(prefix):
                    break
                labels.update(self.labels[key])
        for pattern, (_, label) in self.wildcards:
            # A bounded wildcard might overlap a new parent suffix; ambiguity is manual.
            fixed = pattern.split("*")[-1].split("?")[-1].lstrip(".")
            if fnmatch.fnmatchcase(value, pattern) or (kind == "DOMAIN-SUFFIX" and
                    (fixed.endswith("." + value) or value.endswith("." + fixed) or fixed == value)):
                labels.add(label)
        return labels

    def covers(self, kind, value, label):
        if kind == "DOMAIN" and any(x[1] == label for x in self.exact.get(value, [])):
            return True
        parts = value.split(".")
        return any(item[1] == label for i in range(len(parts))
                   for item in self.suffix.get(".".join(parts[i:]), []))


def rows(path, content):
    if "/dns/" in path and path.endswith(".list"):
        return {line.strip() for line in content.decode().splitlines() if line.strip() and not line.lstrip().startswith("#")}
    return review.rule_lines(path, content) if content else set()


def strip_counts(value):
    if isinstance(value, dict):
        return {k: strip_counts(v) for k, v in value.items() if not (k == "rules" and isinstance(v, int))}
    if isinstance(value, list):
        return [strip_counts(v) for v in value]
    return value


def lock_identity(lock):
    """Only pins, hashes and sizes may change, never source endpoints or file membership."""
    result = json.loads(json.dumps(lock))
    for repo in result["repositories"].values():
        if not re.fullmatch(r"[0-9a-f]{40}", repo["commit"]):
            raise ValueError("Invalid upstream commit")
        repo.pop("commit")
    for spec in result["files"].values():
        required = {"url", "sha256", "bytes"}
        if not required <= set(spec) or set(spec) - required - {"content", "archive_sha256"} or not re.fullmatch(r"[0-9a-f]{64}", spec["sha256"]):
            raise ValueError("Invalid snapshot metadata")
        if type(spec["bytes"]) is not int or spec["bytes"] <= 0:
            raise ValueError("Empty upstream snapshot")
        if "content" in spec:
            content = spec.pop("content").encode()
            if len(content) != spec["bytes"] or hashlib.sha256(content).hexdigest() != spec["sha256"]:
                raise ValueError("Inline snapshot hash/size mismatch")
        if "archive_sha256" in spec:
            if not re.fullmatch(r"[0-9a-f]{64}", spec.pop("archive_sha256")):
                raise ValueError("Invalid archive checksum")
        spec["url"] = re.sub(r"(?<=/)[0-9a-f]{40}(?=/|$)", "PIN", spec["url"])
        spec.pop("sha256")
        spec.pop("bytes")
    return result


def automatic_path(path, before, after):
    if path not in before or path not in after:
        return False
    return path in {".github/sources.lock.json", ".github/routing-order.json", "Surge/dns/mainland.list"} or bool(
        re.fullmatch(r"(?:Surge|Egern)/(?:domains|ip|services)/[a-z0-9-]+\.(?:list|yaml|txt)", path))


def budget_reasons(path, previous, current):
    added, removed = current - previous, previous - current
    churn = len(added) + len(removed)
    reasons = []
    if previous and not current:
        reasons.append(f"{path}: ruleset became empty")
    if churn > max(5, len(previous) * .20) or churn > 1000:
        reasons.append(f"{path}: additions + removals exceed 20% / 1000 (small-list allowance 5)")
    if len(removed) > max(2, len(previous) * .10):
        reasons.append(f"{path}: removals exceed 10% (small-list allowance 2)")
    return reasons


def networks(lines):
    return [ipaddress.ip_network(line.split(",")[1]) for line in lines if line.split(",")[0] in IP_TYPES]


def covered(network, others):
    return any(network.subnet_of(other) for other in ipaddress.collapse_addresses(
        item for item in others if item.version == network.version))


def audit(before, after):
    reasons = []
    changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    for path in changed:
        if not automatic_path(path, before, after):
            reasons.append(f"{path}: outside existing automatic data outputs")
    old_config = json.loads(before[".github/sources.json"])
    new_config = json.loads(after[".github/sources.json"])
    if lock_identity(json.loads(before[".github/sources.lock.json"])) != lock_identity(json.loads(after[".github/sources.lock.json"])):
        reasons.append("Upstream identity, snapshot membership or endpoint changed")
    old_order = json.loads(before[".github/routing-order.json"])
    new_order = json.loads(after[".github/routing-order.json"])
    if strip_counts(old_order) != strip_counts(new_order):
        reasons.append("Routing / DNS order, binding, policy or upstream changed")
    old_rules = {p: rows(p, data) for p, data in before.items() if p.startswith(("Surge/", "Egern/")) and p.endswith((".list", ".yaml", ".txt")) and "/dns/" not in p and "/macos-process/" not in p}
    new_rules = {p: rows(p, data) for p, data in after.items() if p.startswith(("Surge/", "Egern/")) and p.endswith((".list", ".yaml", ".txt")) and "/dns/" not in p and "/macos-process/" not in p}
    catalogs = {}
    for side, rules, config in (("old", old_rules, old_config), ("new", new_rules, new_config)):
        for client in ("Surge", "Egern"):
            index = Domains()
            for path, lines in rules.items():
                if path.startswith(client + "/"):
                    for line in lines:
                        kind, value, *_ = line.split(",")
                        index.add(kind, value, review.label_policy(path, config))
            catalogs[side, client] = index.finish()
    for path in changed:
        previous, current = old_rules.get(path, set()), new_rules.get(path, set())
        if path == "Surge/dns/mainland.list":
            previous = rows(path, before[path])
            current = rows(path, after[path])
        elif path not in old_rules and path not in new_rules:
            continue
        reasons.extend(budget_reasons(path, previous, current))
        old_nets, new_nets = networks(previous), networks(current)
        for line in sorted(previous ^ current):
            kind, value, *_ = line.split(",")
            if kind not in DOMAIN_TYPES | IP_TYPES:
                reasons.append(f"{path}: complex / new rule requires review: {line}")
            if kind in IP_TYPES:
                net = ipaddress.ip_network(value)
                other = old_nets if line in current else new_nets
                if not covered(net, other):
                    reasons.append(f"{path}: IP coverage changes: {line}")
            if kind not in DOMAIN_TYPES or path == "Surge/dns/mainland.list":
                continue
            client = path.split("/")[0]
            policy = review.label_policy(path, old_config)
            if line in previous and not catalogs["new", client].covers(kind, value, policy):
                reasons.append(f"{path}: previous domain ownership is lost: {line}")
            if line in current:
                other = catalogs["old", client].overlaps(kind, value) - {policy}
                if other:
                    reasons.append(f"{path}: domain overlaps previous other policies {sorted(other)}: {line}")
    # Compare DNS decisions for old known namespaces and witnesses from both revisions.
    indexes, probes = {}, set()
    for side, tree, manifest in (("old", before, old_order), ("new", after, new_order)):
        index = Domains()
        for priority, entry in enumerate(manifest["dns"]["rules"]):
            for line in rows(entry["path"], tree[entry["path"]]):
                kind, value, *_ = line.split(",")
                index.add(kind, value, entry["resolver"], priority)
                if kind in DOMAIN_TYPES | {"DOMAIN-WILDCARD"}:
                    sample = value.replace("*", "sample").replace("?", "x")
                    probes.add(sample)
                    if kind == "DOMAIN-SUFFIX":
                        probes.add("routekit-audit-probe." + sample)
        indexes[side] = index.finish()
    dns_moves = []
    for host in sorted(probes):
        old = indexes["old"].match(host)
        new = indexes["new"].match(host)
        if (old is not None or catalogs["old", "Surge"].match(host) is not None) and (old or old_order["dns"]["default"]) != (new or new_order["dns"]["default"]):
            dns_moves.append(host)
    if dns_moves:
        reasons.append(f"Existing domain DNS direction changes: {len(dns_moves)} witnesses; e.g. {', '.join(dns_moves[:5])}")
    report = review.compare({p: v for p, v in before.items() if p.startswith(("Surge/", "Egern/"))},
                            {p: v for p, v in after.items() if p.startswith(("Surge/", "Egern/"))}, old_config, new_config)
    if report["policy_changes"]:
        reasons.append(f"Explicit policy ownership changes: {len(report['policy_changes'])}")
    reasons = sorted(set(reasons))
    return {"eligible": not reasons, "changed_files": changed, "reasons": reasons, "dns_changes": dns_moves,
            "limits": {"per_file_churn_ratio": .20, "per_file_churn_max": 1000, "per_file_removal_ratio": .10,
                       "small_list_churn_allowance": 5, "small_list_removal_allowance": 2}}


def snapshot(ref):
    # Read Git objects only. Even an untrusted candidate cannot replace this running code.
    paths = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", ref], cwd=ROOT).decode().splitlines()
    return {p: subprocess.check_output(["git", "show", ref + ":" + p], cwd=ROOT) for p in paths}


def validate_candidate(pr, base, head, repository):
    if (pr["state"] != "open" or pr["draft"] or pr["head"]["repo"]["full_name"] != repository
            or pr["head"]["ref"] != "automation/upstream" or pr["head"]["sha"] != head
            or pr["base"]["ref"] != "main" or pr["base"]["sha"] != base):
        raise ValueError("PR or main changed since the audited data commit; publication stopped")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-ref", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--manual-only", action="store_true")
    args = parser.parse_args()
    base, head = [subprocess.check_output(["git", "rev-parse", "--verify", ref + "^{commit}"], cwd=ROOT).decode().strip() for ref in (args.base_ref, args.head)]
    parents = subprocess.check_output(["git", "show", "-s", "--format=%P", head], cwd=ROOT).decode().split()
    result = audit(snapshot(base), snapshot(head))
    if parents != [base]:
        result["eligible"] = False
        result["reasons"].append("Candidate must be exactly one data commit on the audited main base")
    if args.manual_only:
        result["eligible"] = False
        result["reasons"].append("Large-change override was requested; automatic publication is disabled")
    result.update(base=base, head=head)
    output = ROOT / ".cache/reports/auto-audit.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    summary = ["## 自动发布审核", "", "结果：" + ("通过，可自动发布。" if result["eligible"] else "转人工审核，本次不自动发布。"), "",
               f"比较 `{base[:7]}` → `{head[:7]}`；校验仅覆盖规则，不代表设备连通性实测。", ""]
    # review.py limits the base body to 60000 chars; keep this appended section
    # below 5000 so a large blocked update still fits GitHub's PR body limit.
    summary.extend("- " + reason[:180] for reason in result["reasons"][:20])
    if len(result["reasons"]) > 20:
        summary.append(f"- 另有 {len(result['reasons']) - 20} 项拦截原因；完整规则差异见 Files changed。")
    (ROOT / ".cache/auto-audit.md").write_text("\n".join(summary) + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write("eligible=" + str(result["eligible"]).lower() + "\n")
    print(f"Automatic audit: eligible={result['eligible']}; {len(result['reasons'])} reasons")


if __name__ == "__main__":
    main()
