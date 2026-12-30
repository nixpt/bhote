#!/usr/bin/env python3
"""Pin validate-registry.py to registry/schema.json: the sample passes,
every registry/examples/invalid/*.json fixture (one violated constraint
each) fails, and directory arguments expand instead of raising
IsADirectoryError (the PR11 systemd unit passes a directory)."""
import pathlib, subprocess, sys, tempfile, shutil, json

ROOT = pathlib.Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "scripts" / "validate-registry.py"


def run(*args):
    return subprocess.run([sys.executable, str(VALIDATOR), *args],
                          capture_output=True, text=True, cwd=ROOT)


def main():
    failures = []
    r = run("registry/examples/sample-bundle.json")
    if r.returncode != 0:
        failures.append(f"sample must pass: {r.stdout}{r.stderr}")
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
    print(f"OK validate-registry: sample passes, {len(invalid)} invalid "
          "fixtures rejected, directory handling clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
