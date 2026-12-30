#!/usr/bin/env python3
"""Validate bhote registry entries against registry/schema.json shape.

Stdlib-only structural check (no jsonschema dependency) mirroring every
constraint in registry/schema.json: required/additional properties,
types, enums, patterns, lengths, ranges, date-time/uri formats, the
per-indicator-type required fields, and forbidden secret-like fields.
Cryptographic signature/id verification belongs to the host (ed25519
bridge), as documented in docs/REGISTRY.md. One check is stricter
than the schema: source/source_class consistency (the schema enum
cannot express the pairing without 60 branches).

Usage: validate-registry.py [FILE|DIR ...]
  A directory is expanded recursively to its *.json entries (a file
  named schema.json is skipped: it is the schema, not an entry), so
  `validate-registry.py /etc/bhote/registry` works as the systemd unit
  invokes it. With no arguments, validates the sample bundle.
  registry/examples/invalid/*.json are one-constraint-per-file fixtures;
  scripts/test_validate_registry.py pins validator/schema sync.
"""
import json, re, sys, pathlib
from datetime import datetime

FORBIDDEN = {"canary_value", "secret", "password", "token", "payload"}
STATUSES = ("active", "disputed", "retracted", "superseded")
INDICATOR_REQUIRED = {"file_hash": "sha256", "canary_hit": "decoy_kind",
                      "egress_attempt": "host", "finding_kind": "kind"}
# fingerprint_api requires `source` (canonical kind, below) or legacy
# `api` (path/API/env identifier). Source kinds mirror the Wave 1
# Linux + Wave 7 web fingerprint-source table ids (docs/COVERAGE.md,
# docs/WEB-FINGERPRINT.md); the test pins this dict to the `source`
# enum in registry/schema.json.
FINGERPRINT_SOURCES = {
    # stable_id: stable hardware identifiers
    "machine_id": "stable_id", "dmi": "stable_id", "tpm": "stable_id",
    "gpu_uuid": "stable_id", "display_edid": "stable_id",
    "mac_address": "stable_id", "battery": "stable_id",
    "luks_uuid": "stable_id",
    # posture_probe: security posture / containment probing
    "boot_id": "posture_probe", "efivars": "posture_probe",
    "acpi_tables": "posture_probe", "block_device": "posture_probe",
    "pci_devices": "posture_probe", "bluetooth": "posture_probe",
    "keyring": "posture_probe", "anti_debug": "posture_probe",
    "proc_maps": "posture_probe", "input_activity": "posture_probe",
    "container_probe": "posture_probe", "cgroup_probe": "posture_probe",
    "hypervisor_probe": "posture_probe", "net_tcp": "posture_probe",
    "net_arp": "posture_probe", "hosts_file": "posture_probe",
    "ssh_env": "posture_probe", "devtools_probe": "posture_probe",
    "kernel_lockdown": "posture_probe", "kernel_taint": "posture_probe",
    # category: low-entropy fields, meaningful mainly in a sweep
    "username": "category", "os_release": "category",
    "kernel_release": "category", "uptime": "category",
    "cpuinfo": "category", "meminfo": "category",
    "hostname": "category", "resolv_conf": "category",
    "localtime": "category", "session_env": "category",
    "locale_env": "category", "proxy_env": "category",
    "gpu_driver": "category", "wsl_probe": "category",
    # Wave 7 web sources (docs/WEB-FINGERPRINT.md): stable_id is
    # stable-ish rendering identity, posture_probe is probing /
    # enumeration / beacon construction, category is low-entropy.
    "web_canvas": "stable_id", "web_webgl": "stable_id",
    "web_audio": "stable_id", "web_fonts": "stable_id",
    "web_automation": "posture_probe",
    "web_private_browsing": "posture_probe",
    "web_adblock": "posture_probe", "web_client_hints": "posture_probe",
    "web_webrtc": "posture_probe", "web_speech_voices": "posture_probe",
    "web_media_devices": "posture_probe", "web_beacon": "posture_probe",
    "web_device_check": "posture_probe",
    "web_pre_login_telemetry": "posture_probe",
    "web_screen": "category", "web_battery": "category",
    "web_timezone_language": "category",
    "web_input_capability": "category",
}
SOURCE_CLASSES = ("stable_id", "posture_probe", "category")
# api is an identifier (path, env name, API symbol), never free text:
# no spaces means no "Vendor X tracker"-style attribution can ride in
# as an indicator. Behavior and sources only (docs/REGISTRY.md).
API_PATTERN = r"[A-Za-z0-9_./][A-Za-z0-9_./*+:-]*"
TOP_FIELDS = {"schema", "id", "created_at", "status", "summary", "indicators",
              "evidence", "reporter", "signature", "history"}
INDICATOR_FIELDS = {"type", "sha256", "size", "path_hint", "decoy_kind", "host",
                    "port", "protocol", "api", "source", "source_class",
                    "kind", "severity"}
EVIDENCE_FIELDS = {"bhote_version", "command", "findings_sha256", "observed_at",
                   "os", "arch", "archive_url", "archive_sha256"}
REPORTER_FIELDS = {"pseudonym", "public_key"}
HISTORY_FIELDS = {"at", "to", "reason"}
HEX64 = r"[0-9a-f]{64}"


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def check_str(errs, obj, key, where, max_len=None, pattern=None):
    if key not in obj:
        return
    v = obj[key]
    if not isinstance(v, str):
        errs.append(f"{where}.{key} not a string")
        return
    if max_len is not None and len(v) > max_len:
        errs.append(f"{where}.{key} longer than {max_len}")
    if pattern is not None and not re.fullmatch(pattern, v):
        errs.append(f"{where}.{key} format")


def check_datetime(errs, obj, key, where):
    if key not in obj:
        return
    v = obj[key]
    if not isinstance(v, str):
        errs.append(f"{where}.{key} not a string")
        return
    try:
        # RFC 3339 date-time; fromisoformat in 3.11+ accepts trailing Z.
        datetime.fromisoformat(v.replace("Z", "+00:00"))
        if "T" not in v:
            raise ValueError("no time part")
    except ValueError:
        errs.append(f"{where}.{key} not a date-time")


def check_object(errs, obj, where, required, allowed):
    if not isinstance(obj, dict):
        errs.append(f"{where} not an object")
        return False
    for k in required:
        if k not in obj:
            errs.append(f"{where}.{k} missing")
    for k in obj:
        if k not in allowed:
            errs.append(f"{where}.{k} unknown field")
    return True


def check(entry):
    errs = []
    if not check_object(errs, entry, "entry",
                        ("schema", "id", "created_at", "status", "indicators",
                         "evidence", "reporter", "signature"), TOP_FIELDS):
        return errs
    if entry.get("schema") != "bhote.registry_entry.v1":
        errs.append("schema")
    check_str(errs, entry, "id", "entry", pattern=r"bhote-[0-9a-f]{16}")
    check_datetime(errs, entry, "created_at", "entry")
    if entry.get("status") not in STATUSES:
        errs.append("status")
    check_str(errs, entry, "summary", "entry", max_len=280)
    check_str(errs, entry, "signature", "entry", pattern=r"[0-9a-f]{128}")

    inds = entry.get("indicators")
    if not isinstance(inds, list) or not inds:
        errs.append("indicators empty")
        inds = inds if isinstance(inds, list) else []
    for n, i in enumerate(inds):
        where = f"indicators[{n}]"
        if not check_object(errs, i, where, ("type",), INDICATOR_FIELDS):
            continue
        req = INDICATOR_REQUIRED.get(i.get("type"))
        if i.get("type") == "fingerprint_api":
            if "source" not in i and "api" not in i:
                errs.append(f"{where} fingerprint_api missing source or api")
        elif req is None:
            errs.append(f"{where}.type {i.get('type')!r}")
        elif req not in i:
            errs.append(f"{where} {i['type']} missing {req}")
        if i.get("type") != "fingerprint_api":
            for k in ("source", "source_class", "api"):
                if k in i:
                    errs.append(f"{where}.{k} only on fingerprint_api")
        check_str(errs, i, "sha256", where, pattern=HEX64)
        if "size" in i and (not is_int(i["size"]) or i["size"] < 0):
            errs.append(f"{where}.size")
        check_str(errs, i, "path_hint", where, max_len=256)
        check_str(errs, i, "decoy_kind", where, max_len=64)
        check_str(errs, i, "host", where, max_len=253)
        if "port" in i and (not is_int(i["port"]) or not 1 <= i["port"] <= 65535):
            errs.append(f"{where}.port")
        if "protocol" in i and i["protocol"] not in (
                "tcp", "udp", "http", "https", "dns", "other"):
            errs.append(f"{where}.protocol")
        check_str(errs, i, "api", where, max_len=128, pattern=API_PATTERN)
        if ("source" in i) != ("source_class" in i):
            errs.append(f"{where}.source and source_class must be paired")
        if "source" in i and i["source"] not in FINGERPRINT_SOURCES:
            errs.append(f"{where}.source {i['source']!r}")
        if "source_class" in i:
            if i["source_class"] not in SOURCE_CLASSES:
                errs.append(f"{where}.source_class {i['source_class']!r}")
            elif FINGERPRINT_SOURCES.get(i.get("source")) not in (
                    None, i["source_class"]):
                errs.append(f"{where}.source_class does not match source")
        check_str(errs, i, "kind", where, max_len=64)
        if "severity" in i and i["severity"] not in ("low", "medium", "high", "critical"):
            errs.append(f"{where}.severity")

    ev = entry.get("evidence")
    if check_object(errs, ev, "evidence",
                    ("bhote_version", "command", "findings_sha256", "observed_at"),
                    EVIDENCE_FIELDS):
        check_str(errs, ev, "bhote_version", "evidence")
        check_str(errs, ev, "command", "evidence", max_len=512)
        check_str(errs, ev, "findings_sha256", "evidence", pattern=HEX64)
        check_datetime(errs, ev, "observed_at", "evidence")
        check_str(errs, ev, "os", "evidence")
        check_str(errs, ev, "arch", "evidence")
        check_str(errs, ev, "archive_sha256", "evidence", pattern=HEX64)
        if "archive_url" in ev:
            url = ev["archive_url"]
            if not isinstance(url, str) or not re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://\S+$", url):
                errs.append("evidence.archive_url not a uri")

    rep = entry.get("reporter")
    if check_object(errs, rep, "reporter", ("pseudonym", "public_key"), REPORTER_FIELDS):
        check_str(errs, rep, "pseudonym", "reporter", max_len=64)
        check_str(errs, rep, "public_key", "reporter", pattern=HEX64)

    history = entry.get("history", [])
    if not isinstance(history, list):
        errs.append("history not an array")
    else:
        for n, h in enumerate(history):
            where = f"history[{n}]"
            if not check_object(errs, h, where, ("at", "to", "reason"), HISTORY_FIELDS):
                continue
            check_datetime(errs, h, "at", where)
            if h.get("to") not in STATUSES:
                errs.append(f"{where}.to")
            check_str(errs, h, "reason", where, max_len=512)

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in FORBIDDEN:
                    errs.append(f"forbidden field {k}")
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(entry)
    return errs


def expand(paths):
    """Files pass through; directories expand to sorted *.json entries."""
    files, errs = [], []
    for p in paths:
        path = pathlib.Path(p)
        if path.is_dir():
            found = sorted(q for q in path.rglob("*.json") if q.name != "schema.json")
            if not found:
                errs.append((p, ["directory contains no registry entries (*.json)"]))
            files.extend(str(q) for q in found)
        elif path.is_file():
            files.append(p)
        else:
            errs.append((p, ["no such file or directory"]))
    return files, errs


def main(paths):
    files, bad = expand(paths)
    for p, errs in bad:
        print(f"FAIL {p}: " + ", ".join(errs))
    failures = len(bad)
    for p in files:
        try:
            entry = json.loads(pathlib.Path(p).read_text())
        except (OSError, json.JSONDecodeError) as e:
            print(f"FAIL {p}: unreadable JSON ({e})")
            failures += 1
            continue
        errs = check(entry)
        print(("OK " if not errs else "FAIL ") + p +
              ("" if not errs else ": " + ", ".join(errs)))
        failures += bool(errs)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["registry/examples/sample-bundle.json"]))
