"""Comprehensive positive and negative unit tests for v0.2.0 features:
- Full ACL/filter analyzer (shadowed, redundant, unused, outside permit-any)
- Cisco ASA & Palo Alto PAN-OS set-format parsers and auto-detection
- CIS Benchmark control mapping, --fix remediation diffs, SARIF 2.1.0 fixes
- Post-Quantum Cryptography (PQC) SSH and IKEv2/IPsec readiness checks
- Baselines, ignore files, and --changed-since git diff mode
"""

from __future__ import annotations

import io
import json
import socket
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from remmap_netconfig_audit.audit import audit_text
from remmap_netconfig_audit.cli import main
from remmap_netconfig_audit.engine import audit_config_text, audit_paths
from remmap_netconfig_audit.parser import detect_vendor
from remmap_netconfig_audit.report import to_sarif

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(args)
        except SystemExit as exc:
            code = int(exc.code) if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _ids(text: str, vendor: str = "auto") -> list[str]:
    return sorted({f.rule_id for f in audit_text(text, "test.cfg", vendor)[1]})


class _OfflineCase(unittest.TestCase):
    def setUp(self) -> None:
        self._p = mock.patch.object(socket, "socket", side_effect=AssertionError("network call attempted"))
        self._p.start()

    def tearDown(self) -> None:
        self._p.stop()


class TestAclAnalyzer(_OfflineCase):
    def test_shadowed_ace_positive_cidr_and_wildcard(self) -> None:
        cfg = """
hostname r1
interface GigabitEthernet0/1
 ip access-group EDGE-IN in
ip access-list extended EDGE-IN
 10 deny ip 10.0.0.0 0.255.255.255 any
 20 permit tcp 10.1.2.0 0.0.0.255 any eq 443
"""
        self.assertIn("NET021", _ids(cfg, "cisco-ios"))

    def test_shadowed_ace_negative_disjoint_or_more_specific_first(self) -> None:
        cfg = """
hostname r1
interface GigabitEthernet0/1
 ip access-group EDGE-IN in
ip access-list extended EDGE-IN
 10 permit tcp 10.1.2.0 0.0.0.255 any eq 443
 20 deny ip 10.0.0.0 0.255.255.255 any
 30 permit udp 192.0.2.0 0.0.0.255 any eq 53
"""
        got = _ids(cfg, "cisco-ios")
        self.assertNotIn("NET021", got)
        self.assertNotIn("NET022", got)

    def test_shadowed_ace_negative_established_narrowing(self) -> None:
        cfg = """
hostname r1
interface GigabitEthernet0/1
 ip access-group EDGE-IN in
ip access-list extended EDGE-IN
 10 permit tcp any any established
 20 deny tcp any host 192.0.2.10 eq 22
"""
        self.assertNotIn("NET021", _ids(cfg, "cisco-ios"))

    def test_redundant_ace_positive(self) -> None:
        cfg = """
hostname r1
interface GigabitEthernet0/1
 ip access-group CORP-IN in
ip access-list extended CORP-IN
 10 permit tcp 10.0.0.0 0.255.255.255 any range 80 443
 20 permit tcp 10.5.0.0 0.0.255.255 any eq 443
"""
        got = _ids(cfg, "cisco-ios")
        self.assertIn("NET022", got)
        self.assertNotIn("NET021", got)

    def test_unused_acl_positive_and_negative(self) -> None:
        cfg = """
hostname r1
ip access-list standard BOUND-ACL
 permit 192.0.2.0 0.0.0.255
ip access-list standard STALE-ACL
 permit 10.0.0.0 0.255.255.255
line vty 0 4
 access-class BOUND-ACL in
 transport input ssh
"""
        findings = audit_text(cfg, "t.cfg", "cisco-ios")[1]
        unused = [f for f in findings if f.rule_id == "NET023"]
        self.assertEqual(len(unused), 1)
        self.assertIn("STALE-ACL", unused[0].message)

    def test_acl_referenced_by_nat_or_snmp_not_unused(self) -> None:
        cfg = """
hostname r1
access-list 10 permit 192.0.2.0 0.0.0.255
access-list 20 permit 10.0.0.0 0.255.255.255
ip nat inside source list 20 interface GigabitEthernet0/0 overload
snmp-server group MONITOR v3 priv access 10
"""
        self.assertNotIn("NET023", _ids(cfg, "cisco-ios"))

    def test_outside_permit_any_positive_and_negative(self) -> None:
        vuln = """
hostname r1
interface GigabitEthernet0/0
 description outside internet uplink
 ip access-group WAN-IN in
ip access-list extended WAN-IN
 permit ip any any
"""
        self.assertIn("NET024", _ids(vuln, "cisco-ios"))

        safe = """
hostname r1
interface GigabitEthernet0/0
 description outside internet uplink
 ip access-group WAN-IN in
ip access-list extended WAN-IN
 permit tcp any host 192.0.2.50 eq 443
 deny ip any any log
"""
        self.assertNotIn("NET024", _ids(safe, "cisco-ios"))

    def test_junos_filter_shadowing_and_unused(self) -> None:
        cfg = """
set firewall filter UNUSED-FILT term t1 then accept
set firewall filter EDGE-IN term block-all from source-address 10.0.0.0/8
set firewall filter EDGE-IN term block-all then discard
set firewall filter EDGE-IN term allow-web from source-address 10.1.0.0/16
set firewall filter EDGE-IN term allow-web from protocol tcp
set firewall filter EDGE-IN term allow-web from destination-port 443
set firewall filter EDGE-IN term allow-web then accept
set interfaces ge-0/0/0 description outside
set interfaces ge-0/0/0 unit 0 family inet filter input EDGE-IN
"""
        got = _ids(cfg, "juniper-junos")
        self.assertIn("NET021", got)
        self.assertIn("NET023", got)


class TestAsaAndPanos(_OfflineCase):
    def test_asa_detection_and_examples(self) -> None:
        safe_txt = (EX / "cisco-asa-safe.cfg").read_text()
        vuln_txt = (EX / "cisco-asa-vulnerable.cfg").read_text()
        self.assertEqual(detect_vendor(safe_txt), "cisco-asa")
        self.assertEqual(detect_vendor(vuln_txt), "cisco-asa")
        self.assertEqual(audit_text(safe_txt, "asa-safe.cfg")[1], [])
        got = set(_ids(vuln_txt))
        for expected in ("NET001", "NET003", "NET004", "NET011", "NET012", "NET013",
                         "NET016", "NET017", "NET021", "NET023", "NET024", "NET025", "NET026", "NET027"):
            self.assertIn(expected, got)

    def test_asa_object_network_shadowing(self) -> None:
        cfg = """
ASA Version 9.20(2)
interface GigabitEthernet0/0
 nameif outside
 security-level 0
object network CORP
 subnet 10.0.0.0 255.0.0.0
object network APP
 host 10.1.2.3
access-list OUTSIDE-IN extended deny ip any object CORP
access-list OUTSIDE-IN extended permit tcp any object APP eq 443
access-group OUTSIDE-IN in interface outside
"""
        self.assertIn("NET021", _ids(cfg, "cisco-asa"))

    def test_panos_detection_and_examples(self) -> None:
        safe_txt = (EX / "paloalto-panos-safe.conf").read_text()
        vuln_txt = (EX / "paloalto-panos-vulnerable.conf").read_text()
        self.assertEqual(detect_vendor(safe_txt), "paloalto-panos")
        self.assertEqual(detect_vendor(vuln_txt), "paloalto-panos")
        self.assertEqual(audit_text(safe_txt, "pa-safe.conf")[1], [])
        got = set(_ids(vuln_txt))
        for expected in ("NET001", "NET002", "NET003", "NET004", "NET011", "NET012",
                         "NET013", "NET016", "NET021", "NET024", "NET026", "NET027", "NET028"):
            self.assertIn(expected, got)

    def test_panos_redundant_rule(self) -> None:
        cfg = """
set deviceconfig system hostname fw1
set rulebase security rules R1 from trust
set rulebase security rules R1 to dmz
set rulebase security rules R1 source 10.0.0.0/8
set rulebase security rules R1 destination any
set rulebase security rules R1 application any
set rulebase security rules R1 service any
set rulebase security rules R1 action allow
set rulebase security rules R2 from trust
set rulebase security rules R2 to dmz
set rulebase security rules R2 source 10.10.0.0/16
set rulebase security rules R2 destination 192.0.2.10/32
set rulebase security rules R2 application ssl
set rulebase security rules R2 service application-default
set rulebase security rules R2 action allow
"""
        self.assertIn("NET022", _ids(cfg, "paloalto-panos"))


class TestPqcChecks(_OfflineCase):
    def test_ssh_pqc_positive_weak_kex_and_rsa_2048(self) -> None:
        cfg = """
hostname r1
ip ssh version 2
ip ssh server algorithm kex diffie-hellman-group14-sha1
crypto key generate rsa general-keys modulus 2048
"""
        got = _ids(cfg, "cisco-ios")
        self.assertIn("NET025", got)
        self.assertIn("NET026", got)

    def test_ssh_pqc_negative_hybrid_kex_and_rsa_4096(self) -> None:
        cfg = """
hostname r1
ip ssh version 2
ip ssh server algorithm kex mlkem768x25519-sha256 ecdh-sha2-nistp384
crypto key generate rsa general-keys modulus 4096
"""
        got = _ids(cfg, "cisco-ios")
        self.assertNotIn("NET025", got)
        self.assertNotIn("NET026", got)

    def test_ikev2_pqc_positive_and_negative(self) -> None:
        weak_vpn = """
hostname vpn1
crypto isakmp policy 10
 group 2
crypto ikev2 proposal LEGACY
 encryption aes-cbc-128
 integrity sha1
 group 14
"""
        got = _ids(weak_vpn, "cisco-ios")
        self.assertIn("NET027", got)
        self.assertIn("NET028", got)

        pqc_vpn = """
hostname vpn1
crypto ikev2 proposal PQC-PROP
 encryption aes-gcm-256
 prf sha384
 group 20
crypto ikev2 profile PQC-PROF
 ppk id site-a-ppk
"""
        got_safe = _ids(pqc_vpn, "cisco-ios")
        self.assertNotIn("NET027", got_safe)
        self.assertNotIn("NET028", got_safe)

    def test_pqc_standards_in_json_and_sarif(self) -> None:
        cfg = """
hostname r1
ip ssh server algorithm kex diffie-hellman-group1-sha1
"""
        rep = audit_config_text(cfg, "cisco-ios", "r1.cfg")
        pqc_findings = [f for f in rep["findings"] if f["rule_id"] in ("NET025", "NET026")]
        self.assertTrue(all("NIST FIPS 203" in f.get("standards", []) for f in pqc_findings))
        sarif = to_sarif(rep)
        res = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "NET025"][0]
        self.assertIn("NIST FIPS 203", res["properties"]["standards"])


class TestCisMappingAndFix(_OfflineCase):
    def test_cis_controls_and_sarif_fixes(self) -> None:
        cfg = "hostname r1\nip http server\nip ssh version 1\n"
        rep = audit_config_text(cfg, "cisco-ios", "r1.cfg", fix=True)
        http_f = [f for f in rep["findings"] if f["rule_id"] == "NET002"][0]
        self.assertTrue(any("CIS Cisco IOS" in c for c in http_f["cis_controls"]))
        self.assertIn("no ip http server", http_f["remediation"])
        self.assertIn("r1.cfg", rep["remediation_diffs"])
        self.assertIn("+no ip http server", rep["remediation_diffs"]["r1.cfg"])

        sarif = to_sarif(rep)
        http_r = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "NET002"][0]
        self.assertIn("cisControls", http_r["properties"])
        self.assertTrue(http_r["fixes"])
        self.assertIn("no ip http server",
                      http_r["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"])

    def test_cli_fix_flag(self) -> None:
        code, out, err = _run_cli(["audit", str(EX / "cisco-ios-vulnerable.cfg"), "--fix"])
        self.assertEqual(code, 0, err)
        self.assertIn("Proposed Vendor Remediation Diffs", out)
        self.assertIn("+no ip http server", out)


class TestBaselinesIgnoresAndChangedSince(_OfflineCase):
    def test_write_and_apply_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base_file = str(Path(td) / "baseline.json")
            cfg_file = Path(td) / "router.cfg"
            cfg_file.write_text((EX / "cisco-ios-vulnerable.cfg").read_text(), encoding="utf-8")

            code1, _, err1 = _run_cli(["audit", str(cfg_file), "--write-baseline", base_file])
            self.assertEqual(code1, 0, err1)
            self.assertTrue(Path(base_file).exists())

            # Re-auditing with baseline suppresses all existing findings
            code2, out2, err2 = _run_cli(["audit", str(cfg_file), "--baseline", base_file, "--fail-on", "warning", "--format", "json"])
            self.assertEqual(code2, 0, err2)
            rep2 = json.loads(out2)
            self.assertEqual(rep2["summary"]["findings"], 0)
            self.assertGreater(rep2["summary"]["suppressed_baseline"], 0)

            # Adding a new issue is NOT suppressed
            cfg_file.write_text(cfg_file.read_text(encoding="utf-8") + "\nip ssh server algorithm kex diffie-hellman-group1-sha1\n", encoding="utf-8")
            code3, out3, _ = _run_cli(["audit", str(cfg_file), "--baseline", base_file, "--fail-on", "warning", "--format", "json"])
            self.assertEqual(code3, 2)
            rep3 = json.loads(out3)
            self.assertTrue(any(f["rule_id"] == "NET025" for f in rep3["findings"]))

    def test_ignore_file_global_scoped_and_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_file = Path(td) / "edge.cfg"
            cfg_file.write_text("hostname r1\nip http server\nip ssh version 1\n", encoding="utf-8")
            rep_full = audit_paths([str(cfg_file)])
            ssh_fp = [f["fingerprint"] for f in rep_full["findings"] if f["rule_id"] == "NET017"][0]

            ign = Path(td) / ".remmap-netconfig-ignore"
            ign.write_text(
                f"# ignore comments work\nNET002:edge.cfg\nNET015\nfp:{ssh_fp}\n",
                encoding="utf-8",
            )
            rep = audit_paths([str(cfg_file)], ignore_file=str(ign))
            rids = {f["rule_id"] for f in rep["findings"]}
            self.assertNotIn("NET002", rids)
            self.assertNotIn("NET015", rids)
            self.assertNotIn("NET017", rids)
            self.assertGreaterEqual(rep["summary"]["suppressed_ignore"], 3)

    def test_changed_since_git_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            def git(*args: str) -> None:
                subprocess.run(["git", *args], cwd=td, check=True, capture_output=True)

            git("init")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.com")
            unchanged = Path(td) / "unchanged.cfg"
            changed = Path(td) / "changed.cfg"
            unchanged.write_text((EX / "cisco-ios-vulnerable.cfg").read_text(), encoding="utf-8")
            changed.write_text((EX / "cisco-ios-safe.cfg").read_text(), encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "init")

            # Modify only changed.cfg
            changed.write_text(changed.read_text(encoding="utf-8") + "\nip http server\n", encoding="utf-8")

            import os
            old_cwd = os.getcwd()
            try:
                os.chdir(td)
                code, out, err = _run_cli(["audit", td, "--changed-since", "HEAD", "--format", "json"])
            finally:
                os.chdir(old_cwd)
            self.assertEqual(code, 0, err)
            rep = json.loads(out)
            self.assertEqual(rep["summary"]["files"], 1)
            self.assertTrue(rep["files"][0]["path"].endswith("changed.cfg"))
            self.assertTrue(any(f["rule_id"] == "NET002" for f in rep["findings"]))


if __name__ == "__main__":
    unittest.main()
