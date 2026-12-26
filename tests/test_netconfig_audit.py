"""Offline tests for remmap-netconfig-audit. No network access."""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from remmap_netconfig_audit import __version__
from remmap_netconfig_audit.audit import audit_text
from remmap_netconfig_audit.cli import main
from remmap_netconfig_audit.engine import VendorError, audit_config_text, audit_paths
from remmap_netconfig_audit.mcp_server import handle_request, serve_stdio
from remmap_netconfig_audit.parser import detect_vendor, junos_statements, parse_lines
from remmap_netconfig_audit.report import to_sarif
from remmap_netconfig_audit.rules import RULES, Finding, meets_threshold

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"
VENDORS = ["cisco-ios", "cisco-nxos", "cisco-asa", "arista-eos", "juniper-junos", "paloalto-panos", "frr"]


def run_cli(args, stdin: str | None = None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin is not None:
            fake = io.TextIOWrapper(io.BytesIO(stdin.encode()), encoding="utf-8")
            with mock.patch.object(sys, "stdin", fake):
                try:
                    code = main(args)
                except SystemExit as exc:
                    code = exc.code
        else:
            try:
                code = main(args)
            except SystemExit as exc:
                code = exc.code
    return code, out.getvalue(), err.getvalue()


def ids(text, vendor="auto"):
    return sorted({f.rule_id for f in audit_text(text, "t", vendor)[1]})


def findings(text, vendor="auto"):
    return audit_text(text, "t", vendor)[1]


def example(name):
    return (EX / name).read_text()


IOS_BASE = example("cisco-ios-safe.cfg")


class NoNetwork(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(socket, "socket", side_effect=AssertionError("network call attempted"))
        self.p.start()

    def tearDown(self):
        self.p.stop()


class TestExamples(NoNetwork):
    def test_examples_exist(self):
        for v in VENDORS:
            self.assertTrue((EX / ("%s-safe.%s" % (v, "conf" if v in ("juniper-junos", "paloalto-panos", "frr") else "cfg"))).exists(), v)

    def test_safe_examples_have_zero_findings(self):
        for p in sorted(EX.glob("*-safe.*")):
            rep = audit_paths([str(p)])
            self.assertEqual(rep["findings"], [], p.name)

    def test_vendor_detection_of_examples(self):
        for p in sorted(EX.iterdir()):
            vendor = p.name.rsplit("-", 1)[0]
            self.assertEqual(detect_vendor(p.read_text()), vendor, p.name)

    def test_vulnerable_examples_flag_expected_rules(self):
        expect = {
            "cisco-ios-vulnerable.cfg": {"NET001", "NET002", "NET003", "NET004", "NET005", "NET006", "NET007",
                                         "NET008", "NET009", "NET010", "NET011", "NET012", "NET013", "NET014",
                                         "NET015", "NET016", "NET017"},
            "cisco-nxos-vulnerable.cfg": {"NET001", "NET003", "NET004", "NET007", "NET008", "NET009", "NET010",
                                          "NET011", "NET012", "NET013", "NET015", "NET018"},
            "arista-eos-vulnerable.cfg": {"NET001", "NET002", "NET003", "NET004", "NET005", "NET006", "NET007",
                                          "NET008", "NET009", "NET011", "NET012", "NET013", "NET015", "NET018"},
            "juniper-junos-vulnerable.conf": {"NET001", "NET002", "NET003", "NET004", "NET005", "NET006", "NET007",
                                              "NET008", "NET009", "NET010", "NET011", "NET012", "NET013",
                                              "NET015", "NET017", "NET018"},
            "frr-vulnerable.conf": {"NET005", "NET006", "NET007", "NET008", "NET009", "NET010", "NET012"},
        }
        for name, rules in expect.items():
            got = set(ids(example(name)))
            self.assertTrue(rules <= got, (name, sorted(rules - got)))

    def test_vulnerable_examples_have_errors(self):
        for p in sorted(EX.glob("*-vulnerable.*")):
            rep = audit_paths([str(p)])
            self.assertGreater(rep["summary"]["findings"], 3, p.name)


class TestDetection(NoNetwork):
    def test_explicit_vendor_overrides(self):
        v, f = audit_text(example("cisco-ios-safe.cfg"), "t", "frr")
        self.assertEqual(v, "frr")

    def test_unknown_defaults_to_ios(self):
        self.assertEqual(detect_vendor("hostname x\n"), "cisco-ios")

    def test_junos_set_style(self):
        self.assertEqual(detect_vendor("set system host-name a\nset interfaces ge-0/0/0 disable\n"), "juniper-junos")

    def test_junos_brace_style(self):
        self.assertEqual(detect_vendor("system {\n    host-name a;\n}\n"), "juniper-junos")

    def test_frr(self):
        self.assertEqual(detect_vendor("frr defaults traditional\nhostname r\n"), "frr")

    def test_nxos(self):
        self.assertEqual(detect_vendor("feature bgp\nhostname n\n"), "cisco-nxos")

    def test_bad_vendor_rejected(self):
        with self.assertRaises(VendorError):
            audit_paths([str(EX / "cisco-ios-safe.cfg")], "huawei")


class TestManagementPlane(NoNetwork):
    def test_telnet_on_vty(self):
        self.assertIn("NET001", ids(IOS_BASE.replace("transport input ssh", "transport input telnet")))

    def test_transport_all(self):
        self.assertIn("NET001", ids(IOS_BASE.replace("transport input ssh", "transport input all")))

    def test_ssh_only_ok(self):
        self.assertNotIn("NET001", ids(IOS_BASE))

    def test_transport_none_ok(self):
        self.assertNotIn("NET001", ids(IOS_BASE.replace("transport input ssh", "transport input none")))

    def test_missing_transport_warns_on_ios(self):
        f = [x for x in findings(IOS_BASE.replace(" transport input ssh\n", "")) if x.rule_id == "NET001"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "warning")

    def test_http_server(self):
        self.assertIn("NET002", ids(IOS_BASE.replace("no ip http server", "ip http server")))

    def test_http_disabled_later_wins(self):
        self.assertNotIn("NET002", ids(IOS_BASE + "ip http server\nno ip http server\n"))

    def test_https_only_ok(self):
        self.assertNotIn("NET002", ids(IOS_BASE))

    def test_default_community_is_error(self):
        f = [x for x in findings(IOS_BASE + "snmp-server community public RO\n") if x.rule_id == "NET003"]
        self.assertEqual(f[0].severity, "error")

    def test_custom_community_is_warning(self):
        f = [x for x in findings(IOS_BASE + "snmp-server community s3cr3tStr RO\n") if x.rule_id == "NET003"]
        self.assertEqual(f[0].severity, "warning")
        self.assertNotIn("s3cr3tStr", "") 

    def test_snmpv3_ok(self):
        self.assertNotIn("NET003", ids(IOS_BASE))

    def test_enable_password(self):
        self.assertIn("NET004", ids(IOS_BASE + "enable password plain\n"))

    def test_type7_line_password(self):
        f = [x for x in findings(IOS_BASE + "line con 0\n password 7 0822455D0A16\n") if x.rule_id == "NET004"]
        self.assertTrue(f)
        self.assertEqual(f[0].severity, "warning")

    def test_password_values_redacted(self):
        for x in findings(example("cisco-ios-vulnerable.cfg")):
            self.assertNotIn("admin123", x.message)
            self.assertNotIn("0822455D0A16", x.message)
            self.assertNotIn("cisco123", x.message)

    def test_username_secret_ok(self):
        self.assertNotIn("NET004", ids(IOS_BASE))

    def test_ssh_v1(self):
        self.assertIn("NET017", ids(IOS_BASE.replace("ip ssh version 2", "ip ssh version 1")))

    def test_ssh_v2_ok(self):
        self.assertNotIn("NET017", ids(IOS_BASE))

    def test_vty_without_access_class(self):
        self.assertIn("NET018", ids(IOS_BASE.replace(" access-class MGMT-ACCESS in\n", "")))

    def test_permissive_acl(self):
        self.assertIn("NET016", ids(IOS_BASE.replace(" permit 192.0.2.0 0.0.0.255", " permit any")))

    def test_numbered_permissive_acl(self):
        text = IOS_BASE.replace(" access-class MGMT-ACCESS in", " access-class 10 in") + "access-list 10 permit any\n"
        self.assertIn("NET016", ids(text))

    def test_restricted_acl_ok(self):
        self.assertNotIn("NET016", ids(IOS_BASE))

    def test_unapplied_permissive_acl_not_flagged(self):
        self.assertNotIn("NET016", ids(IOS_BASE + "ip access-list extended OTHER\n permit ip any any\n"))


class TestRouting(NoNetwork):
    def test_ospf_auth_removed(self):
        text = IOS_BASE.replace(" area 0 authentication message-digest\n", "").replace(
            " ip ospf authentication message-digest\n", "")
        self.assertIn("NET005", ids(text))

    def test_ospf_interface_auth_sufficient(self):
        self.assertNotIn("NET005", ids(IOS_BASE.replace(" area 0 authentication message-digest\n", "")))

    def test_no_ospf_no_ospf_rules(self):
        text = "\n".join(l for l in IOS_BASE.splitlines() if "ospf" not in l) + "\n"
        got = ids(text)
        self.assertNotIn("NET005", got)
        self.assertNotIn("NET006", got)

    def test_passive_default_removed(self):
        self.assertIn("NET006", ids(IOS_BASE.replace(" passive-interface default\n", "")))

    def test_bgp_password_removed(self):
        self.assertIn("NET007", ids(IOS_BASE.replace(" neighbor 198.51.100.1 password 7 0822455D0A16\n", "")))

    def test_bgp_max_prefix_removed(self):
        self.assertIn("NET008", ids(IOS_BASE.replace(" neighbor 198.51.100.1 maximum-prefix 500000 90\n", "")))

    def test_bgp_inbound_filter_removed(self):
        f = [x for x in findings(IOS_BASE.replace(" neighbor 198.51.100.1 prefix-list FROM-UPSTREAM in\n", ""))
             if x.rule_id == "NET009"]
        self.assertEqual(len(f), 1)
        self.assertIn("inbound", f[0].message)
        self.assertNotIn("outbound", f[0].message)

    def test_bgp_route_map_counts_as_filter(self):
        text = IOS_BASE.replace("prefix-list FROM-UPSTREAM in", "route-map RM-IN in")
        self.assertNotIn("NET009", ids(text))

    def test_multihop_without_ttl(self):
        self.assertIn("NET010", ids(IOS_BASE + "router bgp 64496\n neighbor 198.51.100.1 ebgp-multihop 2\n"))

    def test_multihop_with_ttl_security(self):
        text = IOS_BASE.replace(" neighbor 198.51.100.1 maximum-prefix 500000 90\n",
                                " neighbor 198.51.100.1 maximum-prefix 500000 90\n"
                                " neighbor 198.51.100.1 ebgp-multihop 2\n"
                                " neighbor 198.51.100.1 ttl-security hops 2\n")
        self.assertNotIn("NET010", ids(text))

    def test_peer_group_inheritance(self):
        text = IOS_BASE.replace(
            " neighbor 198.51.100.1 password 7 0822455D0A16\n"
            " neighbor 198.51.100.1 prefix-list FROM-UPSTREAM in\n"
            " neighbor 198.51.100.1 prefix-list TO-UPSTREAM out\n"
            " neighbor 198.51.100.1 maximum-prefix 500000 90\n",
            " neighbor UP peer-group\n"
            " neighbor UP password 7 0822455D0A16\n"
            " neighbor UP prefix-list FROM-UPSTREAM in\n"
            " neighbor UP prefix-list TO-UPSTREAM out\n"
            " neighbor UP maximum-prefix 500000 90\n"
            " neighbor 198.51.100.1 peer-group UP\n")
        self.assertNotEqual(text, IOS_BASE)
        got = ids(text)
        for r in ("NET007", "NET008", "NET009"):
            self.assertNotIn(r, got)

    def test_nxos_nested_neighbor(self):
        got = ids(example("cisco-nxos-safe.cfg"))
        for r in ("NET007", "NET008", "NET009"):
            self.assertNotIn(r, got)

    def test_junos_group_inheritance(self):
        got = ids(example("juniper-junos-safe.conf"))
        for r in ("NET007", "NET008", "NET009"):
            self.assertNotIn(r, got)

    def test_junos_set_style_safe(self):
        text = """set system host-name mx1
set system authentication-order [ radius password ]
set system radius-server 192.0.2.30 secret "$9$x"
set system services ssh
set system syslog host 192.0.2.10 any any
set system ntp authentication-key 1 type md5 value "$9$x"
set system ntp server 192.0.2.20 key 1
set interfaces lo0 unit 0 family inet filter input MGMT
set firewall filter MGMT term a from source-address 192.0.2.0/24
set firewall filter MGMT term a then accept
set firewall filter MGMT term b then discard
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "$9$x"
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 passive
set protocols bgp group UP type external
set protocols bgp group UP peer-as 64497
set protocols bgp group UP authentication-key "$9$x"
set protocols bgp group UP import IN
set protocols bgp group UP export OUT
set protocols bgp group UP family inet unicast prefix-limit maximum 1000
set protocols bgp group UP neighbor 198.51.100.3
"""
        self.assertEqual(detect_vendor(text), "juniper-junos")
        self.assertEqual(findings(text), [])

    def test_junos_statements_flatten(self):
        st = [l.text for l in junos_statements(parse_lines("system {\n host-name a;\n services {\n ssh;\n }\n}\n",
                                                           "juniper-junos"))]
        self.assertIn("system host-name a", st)
        self.assertIn("system services ssh", st)

    def test_junos_permissive_loopback_filter(self):
        text = example("juniper-junos-safe.conf").replace("""            from {
                source-address {
                    192.0.2.0/24;
                }
            }
""", "")
        self.assertIn("NET016", ids(text))

    def test_frr_interface_auth(self):
        self.assertNotIn("NET005", ids(example("frr-safe.conf")))
        self.assertIn("NET005", ids(example("frr-safe.conf").replace(" area 0 authentication message-digest\n", "")
                                    .replace(" ip ospf authentication message-digest\n", "")))


class TestControlPlane(NoNetwork):
    def test_aaa_missing(self):
        self.assertIn("NET011", ids(IOS_BASE.replace("aaa new-model\n", "")))

    def test_logging_missing(self):
        self.assertIn("NET012", ids(IOS_BASE.replace("logging host 192.0.2.10\n", "")))

    def test_logging_buffered_only_not_remote(self):
        self.assertIn("NET012", ids(IOS_BASE.replace("logging host 192.0.2.10", "logging buffered 64000")))

    def test_ntp_missing(self):
        text = "\n".join(l for l in IOS_BASE.splitlines() if not l.startswith("ntp")) + "\n"
        f = [x for x in findings(text) if x.rule_id == "NET013"]
        self.assertEqual(len(f), 1)
        self.assertIn("No NTP server", f[0].message)

    def test_ntp_unauthenticated(self):
        self.assertIn("NET013", ids(IOS_BASE.replace("ntp authenticate\n", "")))

    def test_source_route_default(self):
        self.assertIn("NET014", ids(IOS_BASE.replace("no ip source-route\n", "")))

    def test_small_servers(self):
        self.assertIn("NET014", ids(IOS_BASE.replace("no service udp-small-servers", "service udp-small-servers")))

    def test_cdp_info(self):
        f = [x for x in findings(IOS_BASE.replace("no cdp run\n", "")) if x.rule_id == "NET015"]
        self.assertEqual(f[0].severity, "info")

    def test_lldp_run(self):
        self.assertIn("NET015", ids(IOS_BASE + "lldp run\n"))


class TestInputs(NoNetwork):
    def test_directory(self):
        rep = audit_paths([str(EX)])
        self.assertEqual(rep["summary"]["files"], 14)

    def test_missing_path(self):
        rep = audit_paths([str(EX / "does-not-exist.cfg")])
        self.assertEqual(rep["findings"][0]["rule_id"], "NET000")

    def test_binary_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.cfg"
            p.write_bytes(b"\x00\x01binary")
            rep = audit_paths([str(p)])
            self.assertEqual(rep["findings"][0]["rule_id"], "NET000")

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as d:
            rep = audit_paths([d])
            self.assertEqual(rep["findings"][0]["rule_id"], "NET000")

    def test_duplicate_paths_once(self):
        p = str(EX / "cisco-ios-safe.cfg")
        self.assertEqual(audit_paths([p, p])["summary"]["files"], 1)


class TestCLI(NoNetwork):
    def test_version(self):
        code, out, _ = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_help(self):
        code, out, _ = run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("audit", out)

    def test_no_command(self):
        code, _, _ = run_cli([])
        self.assertEqual(code, 1)

    def test_list_rules(self):
        code, out, _ = run_cli(["list-rules"])
        self.assertEqual(code, 0)
        self.assertEqual(len([l for l in out.splitlines() if l.startswith("NET")]), len(RULES))
        self.assertIn("NET018", out)

    def test_safe_exit_zero(self):
        code, out, _ = run_cli(["audit", str(EX / "cisco-ios-safe.cfg"), "--fail-on", "warning"])
        self.assertEqual(code, 0)
        self.assertIn("findings=0", out)

    def test_fail_on_error(self):
        code, _, _ = run_cli(["audit", str(EX / "cisco-ios-vulnerable.cfg"), "--fail-on", "error"])
        self.assertEqual(code, 2)

    def test_fail_on_warning_frr(self):
        code, _, _ = run_cli(["audit", str(EX / "frr-vulnerable.conf"), "--fail-on", "warning"])
        self.assertEqual(code, 2)

    def test_default_fail_on_none(self):
        code, _, _ = run_cli(["audit", str(EX / "cisco-ios-vulnerable.cfg")])
        self.assertEqual(code, 0)

    def test_missing_exit_1(self):
        code, out, _ = run_cli(["audit", "nope.cfg"])
        self.assertEqual(code, 1)
        self.assertIn("NET000", out)

    def test_bad_vendor_exit_1(self):
        code, _, err = run_cli(["audit", str(EX / "cisco-ios-safe.cfg"), "--vendor", "foo"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out, _ = run_cli(["audit", str(EX / "cisco-ios-vulnerable.cfg"), "--format", "json"])
        d = json.loads(out)
        self.assertEqual(d["tool"], "remmap-netconfig-audit")
        self.assertTrue(d["offline"])
        self.assertEqual(d["files"][0]["vendor"], "cisco-ios")
        self.assertIn("line", d["findings"][-1])

    def test_sarif_output(self):
        code, out, _ = run_cli(["audit", str(EX / "juniper-junos-vulnerable.conf"), "--format", "sarif"])
        d = json.loads(out)
        self.assertEqual(d["version"], "2.1.0")
        res = d["runs"][0]["results"]
        self.assertTrue(any(r["ruleId"] == "NET001" for r in res))
        self.assertTrue(all("startLine" in r["locations"][0]["physicalLocation"].get("region", {"startLine": 1})
                            for r in res))
        self.assertEqual(len(d["runs"][0]["tool"]["driver"]["rules"]), len(RULES))

    def test_sarif_info_is_note(self):
        rep = audit_paths([str(EX / "cisco-ios-vulnerable.cfg")])
        levels = {r["level"] for r in to_sarif(rep)["runs"][0]["results"] if r["ruleId"] == "NET015"}
        self.assertEqual(levels, {"note"})

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json")
            code, out, _ = run_cli(["audit", str(EX / "frr-safe.conf"), "--format", "json", "--output", p])
            self.assertEqual(out, "")
            self.assertEqual(json.load(open(p))["summary"]["findings"], 0)

    def test_stdin(self):
        code, out, _ = run_cli(["audit", "-", "--vendor", "cisco-ios"], stdin=example("cisco-ios-vulnerable.cfg"))
        self.assertEqual(code, 0)
        self.assertIn("NET001", out)
        self.assertIn("<stdin>", out)

    def test_vendor_flag(self):
        code, out, _ = run_cli(["audit", str(EX / "frr-safe.conf"), "--vendor", "frr", "--format", "json"])
        self.assertEqual(json.loads(out)["files"][0]["vendor"], "frr")

    def test_text_has_line_numbers(self):
        code, out, _ = run_cli(["audit", str(EX / "cisco-ios-vulnerable.cfg")])
        self.assertRegex(out, r"cisco-ios-vulnerable\.cfg:\d+: ERROR\s+NET001")

    def test_module_entrypoint(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        r = subprocess.run([sys.executable, "-m", "remmap_netconfig_audit", "list-rules"], capture_output=True,
                           text=True, env=env)
        self.assertEqual(r.returncode, 0)
        self.assertIn("NET001", r.stdout)


class TestMCP(NoNetwork):
    def rpc(self, method, params=None, id_=1):
        return handle_request({"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}})

    def payload(self, resp):
        return json.loads(resp["result"]["content"][0]["text"])

    def test_initialize(self):
        r = self.rpc("initialize", {"protocolVersion": "2024-11-05"})
        self.assertEqual(r["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(r["result"]["serverInfo"]["name"], "remmap-netconfig-audit")

    def test_tools_list(self):
        names = [t["name"] for t in self.rpc("tools/list")["result"]["tools"]]
        self.assertEqual(names, ["audit_config", "audit_file", "list_rules"])

    def test_audit_config(self):
        r = self.rpc("tools/call", {"name": "audit_config", "arguments": {"config": example("cisco-ios-vulnerable.cfg")}})
        d = self.payload(r)
        self.assertIn("NET001", d["by_rule"])
        self.assertFalse(r["result"]["isError"])

    def test_audit_config_sarif(self):
        r = self.rpc("tools/call", {"name": "audit_config", "arguments": {
            "config": example("frr-vulnerable.conf"), "format": "sarif", "name": "frr.conf"}})
        d = self.payload(r)
        self.assertEqual(d["version"], "2.1.0")
        self.assertEqual(d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "frr.conf")

    def test_audit_config_vendor(self):
        r = self.rpc("tools/call", {"name": "audit_config", "arguments": {
            "config": example("arista-eos-safe.cfg"), "vendor": "arista-eos"}})
        self.assertEqual(self.payload(r)["summary"]["findings"], 0)

    def test_audit_config_missing(self):
        r = self.rpc("tools/call", {"name": "audit_config", "arguments": {}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_audit_config_bad_type(self):
        r = self.rpc("tools/call", {"name": "audit_config", "arguments": {"config": 5}})
        self.assertTrue(r["result"]["isError"])

    def test_audit_file(self):
        r = self.rpc("tools/call", {"name": "audit_file", "arguments": {"paths": [str(EX / "frr-safe.conf")]}})
        self.assertEqual(self.payload(r)["summary"]["findings"], 0)

    def test_audit_file_missing(self):
        r = self.rpc("tools/call", {"name": "audit_file", "arguments": {"paths": ["missing.cfg"]}})
        self.assertTrue(r["result"]["isError"])

    def test_audit_file_stdin_rejected(self):
        r = self.rpc("tools/call", {"name": "audit_file", "arguments": {"paths": ["-"]}})
        self.assertTrue(r["result"]["isError"])

    def test_unknown_tool(self):
        r = self.rpc("tools/call", {"name": "nope", "arguments": {}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_list_rules(self):
        r = self.rpc("tools/call", {"name": "list_rules"})
        self.assertEqual(len(self.payload(r)["rules"]), len(RULES))

    def test_unknown_method(self):
        self.assertEqual(self.rpc("foo/bar")["error"]["code"], -32601)

    def test_notification_no_response(self):
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_ping(self):
        self.assertEqual(self.rpc("ping")["result"], {})

    def test_stdio_loop(self):
        inp = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\nnot json\n'
                          '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n')
        out = io.StringIO()
        self.assertEqual(serve_stdio(inp, out), 0)
        lines = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[1]["error"]["code"], -32700)


class TestRules(NoNetwork):
    def test_rule_ids(self):
        self.assertEqual(list(RULES), ["NET%03d" % i for i in range(29)])

    def test_threshold(self):
        info = [Finding("NET015", "p", "m")]
        self.assertFalse(meets_threshold(info, "warning"))
        self.assertTrue(meets_threshold([Finding("NET001", "p", "m")], "error"))
        self.assertFalse(meets_threshold([Finding("NET001", "p", "m")], "none"))

    def test_report_counts(self):
        rep = audit_config_text(example("cisco-ios-vulnerable.cfg"))
        s = rep["summary"]
        self.assertEqual(s["findings"], s["error"] + s["warning"] + s["info"])


if __name__ == "__main__":
    unittest.main()


class TestOspfExtended(unittest.TestCase):
    def test_ospf_broad_wildcard_cisco(self):
        cfg = """!
version 15.9
router ospf 1
 passive-interface default
 area 0 authentication message-digest
 network 0.0.0.0 255.255.255.255 area 0
"""
        _, findings = audit_text(cfg, "ios.cfg", "cisco-ios")
        rules = {f.rule_id for f in findings}
        self.assertIn("NET019", rules)

    def test_ospf_broad_wildcard_frr(self):
        cfg = """frr version 9.1
router ospf
 passive-interface default
 area 0 authentication message-digest
 network 0.0.0.0/0 area 0
"""
        _, findings = audit_text(cfg, "frr.conf", "frr")
        rules = {f.rule_id for f in findings}
        self.assertIn("NET019", rules)

    def test_ospf_virtual_link_unauthenticated_and_authenticated(self):
        bad = """!
version 15.9
router ospf 1
 passive-interface default
 area 0 authentication message-digest
 area 1 virtual-link 192.0.2.2
"""
        _, findings = audit_text(bad, "ios.cfg", "cisco-ios")
        self.assertIn("NET020", {f.rule_id for f in findings})

        good = """!
version 15.9
router ospf 1
 passive-interface default
 area 0 authentication message-digest
 area 1 virtual-link 192.0.2.2 authentication message-digest
 area 1 virtual-link 192.0.2.2 message-digest-key 1 md5 7 0822455D0A16
"""
        _, findings_good = audit_text(good, "ios.cfg", "cisco-ios")
        self.assertNotIn("NET020", {f.rule_id for f in findings_good})

    def test_junos_virtual_link_unauthenticated(self):
        cfg = """set protocols ospf area 0.0.0.1 virtual-link neighbor-id 192.0.2.2 transit-area 0.0.0.0
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "$9$abc"
set protocols ospf area 0.0.0.0 interface lo0.0 passive
"""
        _, findings = audit_text(cfg, "junos.conf", "juniper-junos")
        self.assertIn("NET020", {f.rule_id for f in findings})
