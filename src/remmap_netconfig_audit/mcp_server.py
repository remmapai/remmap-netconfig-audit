"""Stdio JSON-RPC 2.0 MCP server for remmap-netconfig-audit. Offline: never makes network calls."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .engine import VendorError, audit_config_text, audit_paths
from .parser import VENDOR_CHOICES
from .report import to_sarif
from .rules import rules_list

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
_ANNOT = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}
_FORMAT = {"type": "string", "enum": ["json", "sarif"], "description": "Result format (default: json)."}
_VENDOR = {"type": "string", "enum": VENDOR_CHOICES, "description": "Configuration syntax (default: auto)."}

TOOLS = [
    {
        "name": "audit_config",
        "description": "Offline security audit of router, switch, or firewall configuration text (Cisco IOS/NX-OS/ASA, Arista EOS, "
                       "Juniper JunOS, Palo Alto PAN-OS, FRRouting) with ACL, CIS, and PQC checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config": {"type": "string", "description": "Configuration text to audit."},
                "vendor": _VENDOR,
                "name": {"type": "string", "description": "Optional label used as the file path in results."},
                "format": _FORMAT,
                "fix": {"type": "boolean", "description": "Include vendor remediation diffs (default: false)."},
            },
            "required": ["config"],
        },
        "annotations": _ANNOT,
    },
    {
        "name": "audit_file",
        "description": "Offline security audit of local configuration files or directories on this machine. "
                       "Reads files only; never sends data anywhere.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"},
                          "description": "Configuration file or directory paths."},
                "vendor": _VENDOR,
                "format": _FORMAT,
            },
            "required": ["paths"],
        },
        "annotations": _ANNOT,
    },
    {
        "name": "list_rules",
        "description": "List the remmap-netconfig-audit rule catalog.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": _ANNOT,
    },
]


def _result(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(payload: Any, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}], "isError": is_error}


def _fmt(rep: dict, fmt: Any) -> Any:
    return to_sarif(rep) if fmt == "sarif" else rep


def _rejected(rep: dict) -> bool:
    return any(f["rule_id"] == "NET000" for f in rep["findings"])


def call_tool(name: str, args: dict) -> tuple[Any, bool]:
    fmt = args.get("format", "json")
    vendor = args.get("vendor", "auto")
    if not isinstance(vendor, str):
        raise ValueError("vendor must be a string")
    if name == "list_rules":
        return {"rules": rules_list()}, False
    if name == "audit_config":
        if "config" not in args:
            raise KeyError("config")
        if not isinstance(args["config"], str):
            raise ValueError("config must be a string")
        label = args.get("name", "<config>")
        if not isinstance(label, str):
            raise ValueError("name must be a string")
        rep = audit_config_text(args["config"], vendor, label or "<config>", fix=bool(args.get("fix", False)))
        return _fmt(rep, fmt), False
    if name == "audit_file":
        if "paths" not in args:
            raise KeyError("paths")
        paths = args["paths"]
        if isinstance(paths, str):
            paths = [paths]
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
            raise ValueError("paths must be a non-empty array of strings")
        if any(p == "-" for p in paths):
            raise ValueError("stdin ('-') is not supported over MCP; pass file paths")
        rep = audit_paths(paths, vendor, fix=bool(args.get("fix", False)))
        return _fmt(rep, fmt), _rejected(rep)
    raise LookupError(name)


def handle_request(msg: Any) -> dict | None:
    if not isinstance(msg, dict):
        return _error(None, -32600, "Invalid request")
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        version = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return _result(req_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "remmap-netconfig-audit", "version": __version__},
        })
    if isinstance(method, str) and method.startswith("notifications/"):
        return None
    if req_id is None:
        return None
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        if not isinstance(params, dict):
            return _error(req_id, -32602, "params must be an object")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _error(req_id, -32602, "arguments must be an object")
        try:
            payload, is_error = call_tool(str(params.get("name")), args)
        except KeyError as exc:
            return _error(req_id, -32602, "Missing required argument: " + str(exc.args[0]))
        except LookupError:
            return _error(req_id, -32602, "Unknown tool: " + str(params.get("name")))
        except (ValueError, TypeError, VendorError) as exc:
            return _result(req_id, _tool_result({"error": str(exc)}, True))
        return _result(req_id, _tool_result(payload, is_error))
    return _error(req_id, -32601, "Method not found: " + str(method))


def serve_stdio(in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> int:
    stdin = in_stream or sys.stdin
    stdout = out_stream or sys.stdout
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp: dict | None = _error(None, -32700, "Parse error")
        else:
            if isinstance(msg, list):
                resp = _error(None, -32600, "Batch requests are not supported")
            else:
                resp = handle_request(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
