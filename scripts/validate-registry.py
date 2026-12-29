#!/usr/bin/env python3
"""Validate bhote registry entries against registry/schema.json shape.

Stdlib-only structural check (no jsonschema dependency): required fields,
indicator typing, hash/signature formats, forbidden secret-like fields.
Signature/id cryptographic verification belongs to the host (ed25519 bridge).
"""
import json, re, sys, pathlib
FORBIDDEN = {"canary_value", "secret", "password", "token", "payload"}
TYPES = {"file_hash": "sha256", "canary_hit": "decoy_kind",
         "egress_attempt": "host", "fingerprint_api": "api", "finding_kind": "kind"}
def check(entry):
    errs = []
    if entry.get("schema") != "bhote.registry_entry.v1": errs.append("schema")
    if not re.fullmatch(r"bhote-[0-9a-f]{16}", entry.get("id", "")): errs.append("id")
    if entry.get("status") not in ("active","disputed","retracted","superseded"): errs.append("status")
    inds = entry.get("indicators") or []
    if not inds: errs.append("indicators empty")
    for i in inds:
        req = TYPES.get(i.get("type"))
        if req is None: errs.append(f"indicator type {i.get('type')}")
        elif req not in i: errs.append(f"{i['type']} missing {req}")
        if i.get("type") == "file_hash" and not re.fullmatch(r"[0-9a-f]{64}", i.get("sha256","")):
            errs.append("sha256 format")
    ev = entry.get("evidence") or {}
    for k in ("bhote_version","command","findings_sha256","observed_at"):
        if k not in ev: errs.append(f"evidence.{k}")
    rep = entry.get("reporter") or {}
    if not re.fullmatch(r"[0-9a-f]{64}", rep.get("public_key","")): errs.append("reporter.public_key")
    if not re.fullmatch(r"[0-9a-f]{128}", entry.get("signature","")): errs.append("signature")
    def walk(o):
        if isinstance(o, dict):
            for k,v in o.items():
                if k in FORBIDDEN: errs.append(f"forbidden field {k}")
                walk(v)
        elif isinstance(o, list):
            for v in o: walk(v)
    walk(entry)
    return errs
def main(paths):
    bad = 0
    for p in paths:
        errs = check(json.loads(pathlib.Path(p).read_text()))
        print(("OK " if not errs else "FAIL ") + p + ("" if not errs else ": " + ", ".join(errs)))
        bad += bool(errs)
    return 1 if bad else 0
if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["registry/examples/sample-bundle.json"]))
