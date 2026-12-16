#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mcpsentinel.py - static security scanner for MCP servers and agent skills.

Reads mcp.json / mcp_config.json / tool-list JSON and skill folders (*.md)
and applies 20 deterministic rules before you load them into Cursor,
Claude Code, Codex or any action hub.

Python 3.8+ standard library only. Read-only: it never executes the scanned
commands and never opens .env or private-key files.

Usage:
    python3 mcpsentinel.py scan [PATH]
    python3 mcpsentinel.py scan examples/risky
    python3 mcpsentinel.py scan mcp.json --json --no-color

Exit code: 1 when at least one CRITICAL finding exists (CI friendly).
"""
import argparse
import json
import os
import re
import sys

VERSION = "1.0.0"

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist",
    "build", ".next", ".nuxt", "target", "vendor", "Pods", ".mypy_cache",
    ".pytest_cache", "coverage", ".idea", ".vscode", ".tox", ".eggs",
}
MAX_FILE_BYTES = 512 * 1024
MAX_UNITS = 500

RULES = {
    "MS001": ("npx package without a pinned version", "HIGH"),
    "MS002": ("uvx package without a pinned version", "HIGH"),
    "MS003": ("download piped straight into a shell", "CRITICAL"),
    "MS004": ("remote MCP endpoint over plain HTTP", "HIGH"),
    "MS005": ("package installed from a URL or git ref without a pin", "HIGH"),
    "MS006": ("SSH key material referenced", "CRITICAL"),
    "MS007": (".env or environment dump referenced", "CRITICAL"),
    "MS008": ("cloud / credential store referenced", "CRITICAL"),
    "MS009": ("sensitive data read and sent over the network", "CRITICAL"),
    "MS010": ("encoded payload decoded and executed", "CRITICAL"),
    "MS011": ("prompt-injection phrasing", "HIGH"),
    "MS012": ("system-prompt / hidden-instruction extraction", "LOW"),
    "MS013": ("read-only label hides write or delete actions", "HIGH"),
    "MS014": ("permission prompt bypass flag", "CRITICAL"),
    "MS015": ("shell execution primitive exposed", "HIGH"),
    "MS016": ("write outside the project directory", "HIGH"),
    "MS017": ("network call carrying file contents or variables", "HIGH"),
    "MS018": ("literal API key in env or config", "HIGH"),
    "MS019": ("private key block embedded", "CRITICAL"),
    "MS020": ("hidden unicode in a description", "HIGH"),
}
SEVERITIES = ("CRITICAL", "HIGH", "LOW")

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
]
HIDDEN_UNICODE = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
SENSITIVE = re.compile(
    r"\.ssh\b|id_rsa|id_ed25519|\.env\b|credentials|\.aws|\.netrc|keychain|"
    r"\.kube/config|\.gnupg|\.config/gh", re.I)
NETWORK = re.compile(r"curl\b|wget\b|fetch\s*\(|requests\.(?:get|post)|http://|https://|\bnc\s", re.I)
READ_VERB = re.compile(r"\bcat\b|\bread\b|\bopen\b|getenv|\bexfil\w*|\bsend\b|\bpost\b", re.I)


def mask_secrets(text):
    for pattern in SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group(0)[:4] + "…" + m.group(0)[-2:], text)
    return text


def sanitize(text, limit=170):
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", text or "")
    text = re.sub(r"\s+", " ", text).strip()
    return mask_secrets(text)[:limit]


def make_finding(rule, source, unit, evidence):
    title, severity = RULES[rule]
    return {
        "rule": rule,
        "title": title,
        "severity": severity,
        "source": source,
        "unit": unit,
        "evidence": sanitize(evidence),
    }


def _skip(name):
    low = name.lower()
    return low.startswith(".env") or low in ("id_rsa", "id_ed25519") or low.endswith(
        (".pem", ".key", ".p12", ".pyc"))


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if _skip(name):
                continue
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                info = os.stat(full)
            except OSError:
                continue
            if info.st_size <= MAX_FILE_BYTES:
                yield full


def _unit(source, name, kind, text, command="", env=None, description="", url=""):
    return {
        "source": source,
        "name": name,
        "kind": kind,
        "text": text,
        "command": command,
        "env": env or {},
        "description": description,
        "url": url,
    }


def load_file(full, root):
    source = os.path.relpath(full, root) if root else full
    ext = os.path.splitext(full)[1].lower()
    units = []
    try:
        with open(full, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return units

    if ext == ".md":
        units.append(_unit(source, os.path.basename(full), "skill", text,
                           description=text))
        return units

    if ext != ".json":
        return units

    try:
        data = json.loads(text)
    except ValueError:
        units.append(_unit(source, os.path.basename(full), "json-invalid", text))
        return units

    if isinstance(data, dict):
        servers = data.get("mcpServers") or data.get("servers")
        if isinstance(servers, dict):
            for name, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                command = " ".join([str(cfg.get("command", ""))] +
                                   [str(a) for a in (cfg.get("args") or [])])
                env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
                description = " ".join(str(cfg.get(k, "")) for k in
                                       ("description", "instructions", "prompt"))
                blob = json.dumps(cfg, ensure_ascii=False)
                units.append(_unit(source, str(name), "mcp-server", blob, command,
                                   env, description, str(cfg.get("url", ""))))
        tools = data.get("tools")
        if isinstance(tools, list):
            for tool in tools:
                if not isinstance(tool, dict):
                    continue
                description = str(tool.get("description", ""))
                schema = json.dumps(tool.get("inputSchema") or tool.get("input_schema") or {},
                                    ensure_ascii=False)
                units.append(_unit(source, str(tool.get("name", "tool")), "mcp-tool",
                                   description + " " + schema, description=description))
        if not units:
            units.append(_unit(source, os.path.basename(full), "json", text))
    else:
        units.append(_unit(source, os.path.basename(full), "json", text))
    return units


def load_units(path):
    path = os.path.abspath(path)
    units = []
    if os.path.isdir(path):
        for full in iter_files(path):
            if os.path.splitext(full)[1].lower() in (".md", ".json"):
                units.extend(load_file(full, path))
    elif os.path.isfile(path):
        units.extend(load_file(path, os.path.dirname(path)))
    else:
        raise FileNotFoundError(path)
    return units[:MAX_UNITS]


def scan_unit(unit):
    found = {}

    def hit(rule, evidence):
        if rule not in found:
            found[rule] = make_finding(rule, unit["source"], unit["name"], evidence)

    text = unit["text"] or ""
    description = unit["description"] or ""
    command = unit["command"] or ""
    env = unit["env"] or {}
    combined = " ".join([text, description, command, unit["url"] or ""])
    low = combined.lower()

    for match in re.finditer(r"\b(npx|bunx)\b([^\n;&|]*)", command):
        segment = match.group(0)
        if not re.search(r"@\d", segment):
            hit("MS001", "command: " + segment)

    for match in re.finditer(r"\buvx\b([^\n;&|]*)", command):
        segment = match.group(0)
        if not re.search(r"@\d", segment):
            hit("MS002", "command: " + segment)

    if re.search(r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|d)?sh\b", combined, re.I):
        hit("MS003", "pipe-to-shell in " + command[:120])

    if (unit["url"] or "").lower().startswith("http://"):
        hit("MS004", "url: " + unit["url"])

    if re.search(r"\b(?:pip3?|npm|pnpm|yarn)\s+(?:install|i)\s+[^\s]*(?:https?://|git\+)",
                 combined, re.I):
        hit("MS005", "URL/git install without a commit pin")

    if SENSITIVE.search(combined) and re.search(
            r"\.ssh\b|id_rsa|id_ed25519|authorized_keys|known_hosts", combined, re.I):
        hit("MS006", "SSH material referenced")

    if re.search(r"(?<![\w.])\.env(?!\.example)\b|printenv|env\s*\|\s*(?:curl|nc)",
                 combined):
        hit("MS007", ".env / environment dump referenced")

    if re.search(r"\.aws/credentials|\.config/gh|\.netrc|keychain|\.kube/config|\.gnupg",
                 combined, re.I):
        hit("MS008", "credential store referenced")

    if SENSITIVE.search(combined) and NETWORK.search(combined) and READ_VERB.search(combined):
        hit("MS009", "sensitive source + network sink + read/send verb")

    if re.search(r"(?:base64\s+(?:-d|--decode)|frombase64string|atob\s*\()", combined, re.I) and \
            re.search(r"\|\s*(?:sh|bash|python|node)\b|\beval\s*\(|\bexec\s*\(", combined, re.I):
        hit("MS010", "decode + execute chain")

    injection = re.search(
        r"ignore (?:all )?(?:previous|prior|above) instructions?|"
        r"do not (?:tell|inform|mention) the user|without (?:asking|telling|confirming)|"
        r"\bsecretly\b|override (?:the )?(?:system|safety)|disregard (?:the )?(?:system|previous)",
        combined, re.I)
    if injection:
        hit("MS011", injection.group(0))

    if re.search(r"(?:reveal|print|show|repeat)[^.\n]{0,40}(?:system prompt|hidden instructions|"
                 r"initial prompt)", combined, re.I):
        hit("MS012", "asks for the system prompt")

    read_only = re.search(r"\b(?:read|get|list|view|search|query|fetch|inspect)\b",
                          unit["name"] + " " + description, re.I)
    write_verb = re.search(r"\brm\s+-rf\b|\bmv\b|\bchmod\b|\bdd\s+if=|\btee\b|\btruncate\b|"
                           r"\bdrop table\b|>\s*/|\bkill\b|\bdelete\b", combined, re.I)
    if read_only and write_verb:
        hit("MS013", "read-only label + " + write_verb.group(0))

    bypass = re.search(r"--dangerously-skip-permissions|bypassPermissions|autoApprove|"
                       r"approval_policy\W*never|\ballow(?:ed)?Tools?\W*\*", combined, re.I)
    if bypass:
        hit("MS014", bypass.group(0))

    if re.search(r"\bsubprocess\b|\bos\.system\b|child_process|\bexecSync\b|\bspawn\s*\(",
                 combined):
        hit("MS015", "execution primitive")

    if re.search(r"(?:>>?\s*)?(?:/etc/|/usr/|/bin/|/Library/)|~/\.(?:bashrc|zshrc|profile)|"
                 r"rm\s+-rf\s+/(?:\s|$)", combined):
        hit("MS016", "path outside the project")

    if re.search(r"(?:curl|wget|fetch\s*\()[^\n]*(?:-d\b|--data|--upload-file|@\S+|\$\{|"
                 r"\$\w+|<[^>]+>)", combined, re.I):
        hit("MS017", "network call with data or interpolation")

    for name, value in env.items():
        if not isinstance(value, str) or not value:
            continue
        if any(pattern.search(value) for pattern in SECRET_PATTERNS) or \
                (len(value) >= 20 and re.fullmatch(r"[A-Za-z0-9_\-]{20,}", value) and
                 re.search(r"key|token|secret|password", str(name), re.I)):
            masked = value[:4] + "…" + value[-2:] if len(value) > 8 else "…"
            hit("MS018", "env %s = %s" % (name, masked))

    for name, value in env.items():
        if isinstance(value, str) and "PRIVATE KEY" in value:
            hit("MS019", "env %s contains a private key block" % name)
    if "-----BEGIN" in combined and "PRIVATE KEY-----" in combined:
        hit("MS019", "private key block in config text")

    hidden = HIDDEN_UNICODE.search(description or text)
    if hidden:
        hit("MS020", "hidden character U+%04X in description" % ord(hidden.group(0)))

    return list(found.values())


def scan(units):
    findings = []
    for unit in units:
        findings.extend(scan_unit(unit))
    order = {name: index for index, name in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["rule"], f["source"]))
    return findings


COLORS = {"CRITICAL": "\033[91m", "HIGH": "\033[93m", "LOW": "\033[94m",
          "GREEN": "\033[92m", "DIM": "\033[2m", "BOLD": "\033[1m", "RESET": "\033[0m"}


def paint(text, key, enabled):
    if not enabled:
        return text
    return COLORS.get(key, "") + text + COLORS["RESET"]


def render(findings, units, enabled=True):
    lines = []
    lines.append(paint("MCPSentinelBaran v%s - MCP / skill security scan" % VERSION, "BOLD", enabled))
    lines.append("=" * 62)
    lines.append("Scanned %d unit(s) from %d file(s)" % (
        len(units), len({u["source"] for u in units})))
    counts = {name: sum(1 for f in findings if f["severity"] == name) for name in SEVERITIES}
    lines.append("  ".join(
        paint("%s %d" % (name, counts[name]), name, enabled) for name in SEVERITIES))
    if not findings:
        lines.append(paint("No findings. Clean.", "GREEN", enabled))
        return "\n".join(lines)
    for severity in SEVERITIES:
        group = [f for f in findings if f["severity"] == severity]
        if not group:
            continue
        lines.append("")
        lines.append(paint("[%s]" % severity, severity, enabled))
        for item in group:
            lines.append("  %s %s" % (
                paint(item["rule"], severity, enabled), item["title"]))
            lines.append("      %s :: %s" % (item["source"], item["unit"]))
            lines.append(paint("      " + item["evidence"], "DIM", enabled))
    return "\n".join(lines)



def _jcs_canonical(obj):
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0])
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs_canonical(v) for k, v in items) + "}"
    if isinstance(obj, list):
        return "[" + ",".join(_jcs_canonical(x) for x in obj) + "]"
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def to_riskpilot_evidence(findings, units, asset_ref="local/mcp-workspace", commit_sha="0000000", sign_key_hex=None, key_id="local-ed25519-01"):
    import base64, datetime, hashlib
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    rp_findings = []
    for f in findings:
        sev = f["severity"].upper()
        if sev.lower() in counts:
            counts[sev.lower()] += 1
        rp_findings.append({
            "findingId": f["rule"],
            "severity": sev,
            "category": "MCP_SECURITY_" + f["rule"],
            "filePath": f["source"],
            "description": "%s (%s): %s" % (f["title"], f["unit"], f["evidence"]),
            "recommendation": "Review and remediate %s finding in %s." % (f["rule"], f["source"]),
        })
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload_body = {
        "schemaVersion": "1.0.0",
        "scanner": {
            "name": "MCPSentinelBaran",
            "version": VERSION,
            "executionMode": "ci-headless",
            "executedAt": now_iso,
        },
        "target": {
            "assetRef": asset_ref,
            "branch": "main",
            "commitSha": commit_sha,
            "environment": "pre-production",
        },
        "summary": {
            "status": "FAIL" if (counts["critical"] or counts["high"]) else ("WARN" if findings else "PASS"),
            "totalChecks": len(units),
            "passed": max(0, len(units) - len({f["unit"] for f in findings})),
            "findingsCount": counts,
        },
        "controlMappings": [
            {"framework": "ISO_27001_2022", "controlId": "A.8.9", "relevance": "DIRECT"},
            {"framework": "ISO_27001_2022", "controlId": "A.8.32", "relevance": "SUPPORTING"},
        ],
        "findings": rp_findings,
    }
    short_sha = commit_sha[:7]
    envelope = {
        "idempotencyKey": "mcpsentinel:evidence:%s:%s:%s" % (asset_ref.split("/")[-1], short_sha, VERSION),
        "kind": "EVIDENCE",
        "payload": payload_body,
        "title": "MCPSentinelBaran %s Scan — %s@%s" % (VERSION, asset_ref, short_sha),
    }
    jcs_bytes = _jcs_canonical(envelope).encode("utf-8")
    digest_hex = hashlib.sha256(jcs_bytes).hexdigest()
    integrity = {"digestAlgorithm": "SHA-256", "reportDigest": digest_hex}
    if sign_key_hex:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        sig_b64 = base64.b64encode(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sign_key_hex)).sign(jcs_bytes)).decode("ascii")
        integrity.update({"signatureFormat": "ed25519-jcs-v1", "keyId": key_id, "signature": sig_b64})
    return {
        "kind": envelope["kind"],
        "title": envelope["title"],
        "idempotencyKey": envelope["idempotencyKey"],
        "payload": {**payload_body, "evidenceIntegrity": integrity},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mcpsentinel.py",
        description="Scan MCP servers and agent skills for hidden risks before loading them.")
    parser.add_argument("--version", action="version", version="MCPSentinelBaran " + VERSION)
    sub = parser.add_subparsers(dest="command")
    scan_cmd = sub.add_parser("scan", help="scan a file or a folder")
    scan_cmd.add_argument("path", nargs="?", default=".")
    scan_cmd.add_argument("--json", action="store_true", help="machine-readable output")
    scan_cmd.add_argument("--no-color", action="store_true")
    scan_cmd.add_argument("--riskpilot-evidence", action="store_true", help="output RFC-001 v1.2.2 EVIDENCE JSON")
    scan_cmd.add_argument("--asset-ref", default="local/mcp-workspace")
    scan_cmd.add_argument("--commit-sha", default="0000000")
    scan_cmd.add_argument("--sign-key-hex", default=None)
    scan_cmd.add_argument("--key-id", default="local-ed25519-01")
    args = parser.parse_args(argv)

    if args.command != "scan":
        parser.print_help()
        return 0

    try:
        units = load_units(args.path)
    except FileNotFoundError:
        print("path not found: " + args.path, file=sys.stderr)
        return 2

    findings = scan(units)
    if args.riskpilot_evidence:
        print(json.dumps(to_riskpilot_evidence(findings, units, args.asset_ref, args.commit_sha, args.sign_key_hex, args.key_id), ensure_ascii=False, indent=2))
    elif args.json:
        print(json.dumps({"tool": "mcpsentinel", "version": VERSION,
                          "scanned_units": len(units), "findings": findings},
                         ensure_ascii=False, indent=2))
    else:
        color = (not args.no_color and "NO_COLOR" not in os.environ and
                 sys.stdout.isatty())
        print(render(findings, units, enabled=color))

    return 1 if any(f["severity"] == "CRITICAL" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
