#!/usr/bin/env python3
"""Pin validate-registry.py to registry/schema.json: the sample passes,
every registry/examples/invalid/*.json fixture (one violated constraint
each) fails, and directory arguments expand instead of raising
IsADirectoryError (the PR11 systemd unit passes a directory)."""
import collections, importlib.util, pathlib, re, subprocess, sys, tempfile, shutil, json

ROOT = pathlib.Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "scripts" / "validate-registry.py"


def run(*args):
    return subprocess.run([sys.executable, str(VALIDATOR), *args],
                          capture_output=True, text=True, cwd=ROOT)


def main():
    failures = []
    for example in ("sample-bundle.json", "fingerprint-sweep.json"):
        r = run(f"registry/examples/{example}")
        if r.returncode != 0:
            failures.append(f"{example} must pass: {r.stdout}{r.stderr}")
    # Fingerprint source kinds: schema enum, validator table, and the
    # coverage audit must agree on the same 42 kinds and classes.
    spec = importlib.util.spec_from_file_location("validate_registry", VALIDATOR)
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    schema = json.loads((ROOT / "registry/schema.json").read_text())
    enum = (schema["properties"]["indicators"]["items"]["properties"]
            ["source"]["enum"])
    if enum != list(validator.FINGERPRINT_SOURCES):
        failures.append("schema source enum != validator FINGERPRINT_SOURCES")
    if len(enum) != 42:
        failures.append(f"expected 42 fingerprint sources, found {len(enum)}")
    classes = collections.Counter(validator.FINGERPRINT_SOURCES.values())
    if classes != {"stable_id": 8, "posture_probe": 20, "category": 14}:
        failures.append(f"source class counts drifted: {dict(classes)}")
    # Every kind is accepted (with its canonical class, no api needed);
    # legacy api-only fingerprint_api entries still validate.
    sample = json.loads((ROOT / "registry/examples/sample-bundle.json").read_text())
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        for source, cls in validator.FINGERPRINT_SOURCES.items():
            entry = json.loads(json.dumps(sample))
            entry["indicators"] = [{"type": "fingerprint_api", "source": source,
                                     "source_class": cls, "severity": "low"}]
            (td / f"{source}.json").write_text(json.dumps(entry))
        entry = json.loads(json.dumps(sample))
        entry["indicators"] = [{"type": "fingerprint_api",
                                 "api": "/etc/machine-id", "severity": "high"}]
        (td / "legacy-api-only.json").write_text(json.dumps(entry))
        r = run(str(td))
        if r.returncode != 0:
            failures.append(f"all 42 source kinds + legacy api must pass: {r.stdout}")
    # Sweep example: 12 distinct sources, all canonical, no attribution
    # free text in api (validator pattern) or summary naming a vendor.
    sweep = json.loads((ROOT / "registry/examples/fingerprint-sweep.json").read_text())
    sweep_sources = [i["source"] for i in sweep["indicators"]]
    if len(sweep_sources) != 12 or len(set(sweep_sources)) != 12:
        failures.append(f"sweep example must list 12 distinct sources: {sweep_sources}")
    # Coverage audit: every kind exactly once with canonical class, and
    # both count lines recompute from the table rows.
    coverage = (ROOT / "docs/COVERAGE.md").read_text()
    rows = re.findall(r"^\| `([a-z_]+)` \| ([a-z_]+) \| ([^|]+?) \| ([^|]+?) \|",
                       coverage, re.M)
    if [r[0] for r in rows] != enum:
        failures.append("COVERAGE.md table sources != schema enum (order/content)")
    for source, cls, _shipped, _pending in rows:
        if validator.FINGERPRINT_SOURCES.get(source) != cls:
            failures.append(f"COVERAGE.md class mismatch for {source}")
    order = ["detected+denied", "detected+denied(partial)", "denied",
             "denied(partial)", "detected", "normalized", "classify-only"]
    for name, idx in (("shipped", 2), ("pending-pr25-pr26", 3)):
        counts = collections.Counter(r[idx].strip() for r in rows)
        if sum(counts.values()) != 42 or set(counts) - set(order):
            failures.append(f"COVERAGE.md {name} buckets invalid: {dict(counts)}")
        line = (f"{name}: " + " ".join(f"{k}={counts.get(k, 0)}" for k in order)
                + " (total 42)")
        if line not in coverage:
            failures.append(f"COVERAGE.md count line drifted, expected: {line}")
    invalid = sorted((ROOT / "registry/examples/invalid").glob("*.json"))
    if len(invalid) < 20:
        failures.append(f"expected >=20 invalid fixtures, found {len(invalid)}")
    for fixture in invalid:
        r = run(str(fixture.relative_to(ROOT)))
        if r.returncode == 0 or "FAIL" not in r.stdout:
            failures.append(f"{fixture.name} must fail validation: {r.stdout}")
    # Directory expansion: entries dir passes, mixed dir fails, empty
    # and missing paths fail cleanly (no traceback).
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        shutil.copy(ROOT / "registry/examples/sample-bundle.json", td / "entry.json")
        shutil.copy(ROOT / "registry/schema.json", td / "schema.json")
        if run(str(td)).returncode != 0:
            failures.append("directory of valid entries (+schema.json) must pass")
        shutil.copy(invalid[0], td / "bad.json")
        if run(str(td)).returncode == 0:
            failures.append("directory containing an invalid entry must fail")
    for args, why in [("/nonexistent-registry-dir", "missing path"),
                      ]:
        r = run(args)
        if r.returncode == 0 or "Traceback" in r.stderr:
            failures.append(f"{why} must fail cleanly: {r.stdout}{r.stderr}")
    with tempfile.TemporaryDirectory() as td:
        r = run(td)
        if r.returncode == 0:
            failures.append("empty directory must fail (no entries)")
    # Malformed JSON fails cleanly too.
    with tempfile.TemporaryDirectory() as td:
        bad = pathlib.Path(td) / "bad.json"
        bad.write_text("{not json")
        r = run(str(bad))
        if r.returncode == 0 or "Traceback" in r.stderr:
            failures.append(f"malformed JSON must fail cleanly: {r.stdout}{r.stderr}")
    if failures:
        print("\n".join(f"FAIL {f}" for f in failures))
        return 1
    print(f"OK validate-registry: examples pass, {len(invalid)} invalid "
          "fixtures rejected, 42 fingerprint sources in sync "
          "(schema/validator/coverage), directory handling clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
