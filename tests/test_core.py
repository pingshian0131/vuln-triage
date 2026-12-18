"""Offline tests: version logic, exposure, inventory and the triage rules. No network."""
import json
import tomllib
import unittest
from pathlib import Path

from vuln_triage import cvss, dpkgver, versions
from vuln_triage.context import exposure, inventory
from vuln_triage.models import Asset, Component, Finding
from vuln_triage.triage import rules

ROOT = Path(__file__).resolve().parent.parent
CFG = tomllib.loads((ROOT / "config" / "triage.toml").read_text())
TH = CFG["thresholds"]
CTX = json.loads((ROOT / "tests" / "fixtures" / "sample-context.json").read_text())


class Versions(unittest.TestCase):
    def test_node_ranges(self):
        self.assertTrue(versions.satisfies("26.15.0", "22.x || 24.x || 26.x"))
        self.assertFalse(versions.satisfies("26.15.1", ">=26.0.0 <26.15.1"))
        self.assertTrue(versions.satisfies("24.22.1", "^24.22.1"))
        self.assertFalse(versions.satisfies("25.0.0", "^24.22.1"))

    def test_cve_affected(self):
        e = {"version": "26.0.0", "lessThan": "26.15.1", "status": "affected"}
        self.assertTrue(versions.in_cve_affected("26.15.0", e))
        self.assertFalse(versions.in_cve_affected("26.15.1", e))
        self.assertFalse(versions.in_cve_affected("24.11.0", e))

    def test_prerelease(self):
        self.assertLess(versions.compare("27.0.0-alpha.0.3.0", "27.0.0-alpha.0.4.0"), 0)
        self.assertLess(versions.compare("27.0.0-alpha.0.4.0", "27.0.0"), 0)

    def test_dpkg(self):
        self.assertLess(dpkgver.compare("6.8.0-151.151", "6.8.0-155.155"), 0)
        self.assertLess(dpkgver.compare("1.2~rc1", "1.2"), 0)
        self.assertGreater(dpkgver.compare("1:1.0", "2.0"), 0)
        self.assertLess(dpkgver.compare("3.0.13-0ubuntu3.5", "3.0.13-0ubuntu3.10"), 0)

    def test_cvss(self):
        self.assertEqual(cvss.base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"), 7.2)
        self.assertEqual(cvss.base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 5.5)


class Exposure(unittest.TestCase):
    TN = CFG["network"]["tailnet"]

    def test_levels(self):
        self.assertEqual(exposure.classify("0.0.0.0", self.TN, True), "public")
        self.assertEqual(exposure.classify("0.0.0.0", self.TN, False), "lan")
        self.assertEqual(exposure.classify("100.84.251.94", self.TN, True), "tailnet")
        self.assertEqual(exposure.classify("127.0.0.1", self.TN, True), "loopback")
        self.assertEqual(exposure.classify("192.168.50.34", self.TN, True), "lan")
        self.assertEqual(exposure.classify("fd7a:115c:a1e0::1", self.TN, True), "tailnet")


class Inventory(unittest.TestCase):
    def setUp(self):
        self.assets, self.comps, self.notes = inventory.build(CTX, CFG)
        self.by = {(c.asset, c.name, c.layer): c for c in self.comps}

    def test_container(self):
        web = self.assets["web"]
        self.assertEqual(web.exposure, "tailnet")
        self.assertIn(("web", "node", "runtime"), self.by)
        self.assertIn(("web", "tar", "tooling"), self.by)
        self.assertIn(("web", "eslint", "app-dev"), self.by)
        self.assertEqual(self.by[("web", "busybox", "os")].ecosystem, "Alpine:v3.25")
        self.assertEqual(self.assets["db"].exposure, "internal")

    def test_host(self):
        self.assertEqual(self.assets["demo-host:openssh"].exposure, "public")
        self.assertFalse(self.assets["demo-host:not-running"].running)        # nodejs installed, not running
        self.assertIn(("demo-host:not-running", "nodejs", "os"), self.by)
        self.assertIn(("demo-host:firmware", "intel-microcode", "vm-firmware"), self.by)
        self.assertIn(("demo-host", "libxml2", "os-unmapped"), self.by)

    def test_kernel(self):
        k = self.by[("demo-host:kernel", "linux", "kernel")]
        self.assertEqual(k.version, "6.8.0-151.151")                              # running, not newest
        self.assertEqual(self.assets["demo-host:kernel"].pending_kernel, "6.8.0-155.155")

    def test_coverage_notes(self):
        self.assertTrue(any("db" in n and "no package inventory" in n for n in self.notes))


class Rules(unittest.TestCase):
    def setUp(self):
        self.assets, self.comps, _ = inventory.build(CTX, CFG)
        self.by = {(c.asset, c.name, c.layer): c for c in self.comps}

    def finding(self, key, **kw):
        c = self.by[key]
        f = Finding(vuln_id=kw.pop("vuln_id", "CVE-2026-0001"), aliases=[], component=c, asset=self.assets[c.asset], **kw)
        rules.decide(f, TH)
        return f

    def test_cve_2026_143945_on_tailnet_is_p2(self):
        f = self.finding(("web", "node", "runtime"), cvss=9.8, cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                         fixed_version="26.15.1")
        self.assertEqual(f.priority, "P2")
        self.assertIn("downgraded from P1", f.reasons[0])
        self.assertIn("Rebuild the image", f.action)
        rules.flag_reviews([f], CFG)
        self.assertTrue(f.review)                                                # critical, no EPSS yet

    def test_kev_running_is_p0(self):
        f = self.finding(("demo-host:openssh", "openssh", "os"), cvss=8.1, kev={"dueDate": "2027-01-01"})
        self.assertEqual(f.priority, "P0")

    def test_public_high_epss_is_p1(self):
        f = self.finding(("demo-host:openssh", "openssh", "os"), cvss=7.5, epss=0.7, epss_percentile=0.99,
                         cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        self.assertEqual(f.priority, "P1")

    def test_local_attack_vector_is_not_p1(self):
        f = self.finding(("demo-host:openssh", "openssh", "os"), cvss=9.3,
                         cvss_vector="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(f.priority, "P2")

    def test_tooling_and_dev_filtered(self):
        self.assertEqual(self.finding(("web", "tar", "tooling"), cvss=7.5).priority, "Filtered")
        self.assertEqual(self.finding(("web", "eslint", "app-dev"), cvss=9.8).priority, "Filtered")

    def test_kev_in_tooling_needs_review(self):
        self.assertEqual(self.finding(("web", "tar", "tooling"), cvss=7.5, kev={}).priority, "NeedsReview")

    def test_not_running_and_vm_firmware_filtered(self):
        self.assertEqual(self.finding(("demo-host:not-running", "nodejs", "os"), cvss=9.8).priority, "Filtered")
        self.assertEqual(self.finding(("demo-host:firmware", "intel-microcode", "vm-firmware"), cvss=8.2).priority, "Filtered")

    def test_no_data_needs_review(self):
        self.assertEqual(self.finding(("web", "express", "app")).priority, "NeedsReview")

    def test_kernel_reboot_and_module(self):
        k = ("demo-host:kernel", "linux", "kernel")
        f = self.finding(k, cvss=7.8, fixed_version="6.8.0-153.153",
                         cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        self.assertIn("Reboot into the installed kernel 6.8.0-155.155", f.action)
        f = self.finding(k, cvss=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                         summary="In the Linux kernel, the following vulnerability has been resolved: block/rnbd-srv: fix x")
        self.assertEqual(f.priority, "P3")
        self.assertTrue(any("rnbd_server is not loaded" in r for r in f.reasons))
        f = self.finding(k, cvss=9.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
                         summary="In the Linux kernel, the following vulnerability has been resolved: netfilter: nf_conntrack: x")
        self.assertEqual(f.priority, "P1")                                       # loaded and host is public

    def test_distro_rating_caps_nvd_score(self):
        f = self.finding(("demo-host:openssh", "openssh", "os"), cvss=9.8, distro_priority="medium",
                         cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(f.priority, "P2")


if __name__ == "__main__":
    unittest.main()


class ArtexPlan(unittest.TestCase):
    def test_only_scoped_items_become_tasks(self):
        from vuln_triage.integrations import artex
        review = [
            {"vuln_id": "CVE-2026-143945", "priority": "P2", "asset": "web", "component": "node 26.15.0 (runtime)",
             "verification_target": "http://100.84.0.5:8095", "verification_allowed": True},
            {"vuln_id": "CVE-2026-139281", "priority": "P1", "asset": "demo-host:kernel", "component": "linux",
             "verification_target": None, "verification_allowed": False},
        ]
        tasks = artex.plan(review, {"CVE-2026-143945": {"hint": "check X", "max_requests": 5}}, 600)
        self.assertEqual(len(tasks), 1)
        body = tasks[0]["body"]
        self.assertTrue(body["target_gate"])
        self.assertFalse(body["coverage_enabled"])
        self.assertIn("http://100.84.0.5:8095", body["goal"])
        self.assertIn("at most 5 requests", body["goal"])
        self.assertIn("Do not download, build or run third-party exploit", body["goal"])
        self.assertEqual(tasks[0]["host"], "100.84.0.5")
        self.assertTrue(any("port other than 8095" in d for d in tasks[0]["deny"]))
        self.assertTrue(any("Do not develop an exploit" in d for d in tasks[0]["deny"]))


class RuntimeRecords(unittest.TestCase):
    def test_vendor_na_matches_on_product(self):
        from vuln_triage.triage.matcher import _product_match
        prods = {("postgresql", "postgresql")}
        self.assertTrue(_product_match({"vendor": "n/a", "product": "PostgreSQL"}, prods))
        self.assertTrue(_product_match({"vendor": "PostgreSQL", "product": "PostgreSQL"}, prods))
        self.assertFalse(_product_match({"vendor": "PostgreSQL", "product": "psqlODBC"}, prods))
        self.assertFalse(_product_match({"vendor": "DALIBO", "product": "PostgreSQL Anonymizer"}, prods))

    def test_postgres_minor_ranges(self):
        e = {"version": "17", "lessThan": "17.12", "status": "affected"}
        self.assertFalse(versions.in_cve_affected("17.12", e))
        self.assertTrue(versions.in_cve_affected("17.6", e))
        self.assertFalse(versions.in_cve_affected("16.9", e))


class Verifications(unittest.TestCase):
    def setUp(self):
        self.assets, comps, _ = inventory.build(CTX, CFG)
        self.node = next(c for c in comps if c.name == "node")

    def make(self):
        f = Finding(vuln_id="CVE-2026-143945", aliases=[], component=self.node, asset=self.assets["web"],
                    cvss=9.8, cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        rules.decide(f, TH)
        rules.flag_reviews([f], CFG)
        return f

    def test_not_reachable_clears_review(self):
        f = self.make()
        rules.apply_verifications([f], [{"vuln_id": "CVE-2026-143945", "asset": "web", "task_id": "25",
                                         "verdict": "affected but not reachable", "finished_at": "2026-12-18T04:11:00Z"}])
        self.assertEqual(f.priority, "P2")
        self.assertFalse(f.review)
        self.assertIn("affected but not reachable", f.reasons[0])
        self.assertIn("artex:25", f.sources)

    def test_reachable_raises_to_p1(self):
        f = self.make()
        rules.apply_verifications([f], [{"vuln_id": "CVE-2026-143945", "asset": "web", "task_id": "26",
                                         "verdict": "affected and reachable", "finished_at": "2026-12-18T05:00:00Z"}])
        self.assertEqual(f.priority, "P1")
        self.assertTrue(f.review)

    def test_parse_verdict(self):
        from vuln_triage.integrations.artex import parse_verdict
        self.assertEqual(parse_verdict("## VERDICT: affected but not reachable\n..."), "affected but not reachable")
        self.assertEqual(parse_verdict("Verdict: **not affected**"), "not affected")
        self.assertIsNone(parse_verdict("no conclusion here"))


class Diff(unittest.TestCase):
    def test_resolved_and_new(self):
        from vuln_triage.cli import diff
        assets, comps, _ = inventory.build(CTX, CFG)
        node = next(c for c in comps if c.name == "node")
        f = Finding(vuln_id="CVE-2026-9999", aliases=[], component=node, asset=assets["web"], priority="P1")
        prev = {"meta": {"triaged_at": "t0"}, "findings": [
            {"vuln_id": "CVE-2026-143945", "priority": "P2", "asset": {"name": "web"},
             "component": {"name": "node", "version": "26.15.0"}}]}
        d = diff(prev, [f])
        self.assertEqual([r["vuln_id"] for r in d["resolved"]], ["CVE-2026-143945"])
        self.assertEqual([r["vuln_id"] for r in d["new"]], ["CVE-2026-9999"])
