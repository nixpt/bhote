#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
# Default to crush-run on PATH; override with CRUSH_RUN=/path/to/crush-run.
CRUSH_RUN="${CRUSH_RUN:-crush-run}"
if ! command -v "$CRUSH_RUN" >/dev/null 2>&1; then
  echo "crush-run not found: $CRUSH_RUN (install Crush or set CRUSH_RUN=/path/to/crush-run)" >&2
  exit 1
fi
DEPS_DIR="${DEPS_DIR:-$HOME/.cache/crush-pkg/git/github.com}"

# Fresh machine: fetch locked deps into the crush-pkg cache if none are there yet.
if [ ! -d "$DEPS_DIR" ] || [ -z "$(find "$DEPS_DIR" -maxdepth 3 -type d -name src -print -quit 2>/dev/null)" ]; then
  if command -v crush-pkg >/dev/null 2>&1; then
    echo "fetching dependencies with crush-pkg check..."
    (cd "$ROOT" && crush-pkg check --message-format json >/dev/null)
  fi
fi

LIBS=(-L "$ROOT/src")
if [ -d "$DEPS_DIR" ]; then
  # Support both flat checkouts ($DEPS_DIR/<repo>/src) and crush-pkg cache ($DEPS_DIR/<repo-hash>/<rev>/src).
  while IFS= read -r d; do
    LIBS+=(-L "$d")
  done < <(find "$DEPS_DIR" -maxdepth 3 -type d -name src | sort)
fi
if [ "${#LIBS[@]}" -eq 2 ]; then
  echo "no dependency checkouts under $DEPS_DIR (run crush-pkg check in $ROOT, or set DEPS_DIR)" >&2
  exit 1
fi

echo "=== 1. Capability audit (zero network, zero write, zero exec) ==="
for capfile in scan.crush diff_audit.crush profile_emit.crush report.crush; do
  echo "--- caps: capsules/$capfile ---"
  "$CRUSH_RUN" caps "${LIBS[@]}" "$ROOT/capsules/$capfile"
done
echo "--- caps: src/main.crush ---"
"$CRUSH_RUN" caps "${LIBS[@]}" "$ROOT/src/main.crush"

echo ""
echo "=== 2. profile_emit.crush (zero host caps, semver + schema validated) ==="
"$CRUSH_RUN" run "${LIBS[@]}" --max-steps 5000000 "$ROOT/capsules/profile_emit.crush" demo-app /var/lib/demo-app < /dev/null | tee /tmp/bhote_profile.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_profile.json")); assert d["net_ns"] is True and d["readonly_root"] is True and d["min_zandbox_version"]=="0.2.0" and d["drop_capabilities"]==[] and d["env_clear"] is True and d["env_allow"]==[] and d["path_env"]=="/usr/local/bin:/usr/bin:/bin"; print("OK profile_emit app")'
"$CRUSH_RUN" run "${LIBS[@]}" --max-steps 5000000 "$ROOT/capsules/profile_emit.crush" bhote-scan "" scanner < /dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["allow_write"]==[] and d["cgroup"]["pids_max"]==16; print("OK profile_emit scanner")'
"$CRUSH_RUN" run "${LIBS[@]}" --max-steps 5000000 "$ROOT/capsules/profile_emit.crush" demo-app /var/lib/demo-app app fingerprint-mask < /dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["fingerprint_mask"]=={"enabled":True,"opt_out":[],"opt_in":[],"normalize":True}; assert {"/sys/class/dmi","/sys/firmware","/sys/class/bluetooth","/sys/class/power_supply","/proc/sys/kernel/random/boot_id","/proc/driver","/etc/os-release","/etc/resolv.conf"} <= set(d["deny_read"]); assert "/sys/class/drm" not in d["deny_read"], "EDID mask is opt-in"; print("OK profile_emit fingerprint-mask")'
if "$CRUSH_RUN" run "${LIBS[@]}" --max-steps 5000000 "$ROOT/capsules/profile_emit.crush" bad-app "" invalid_mode < /dev/null > /tmp/bhote_bad_profile.json 2>/dev/null; then
  echo "ERROR: expected invalid mode to fail schema validation" >&2
  exit 1
else
  python3 -c 'import json; d=json.load(open("/tmp/bhote_bad_profile.json")); assert d["ok"] is False and len(d["errors"])>=1; print("OK profile_emit rejects invalid schema")'
fi

echo ""
echo "=== 3. diff_audit.crush (fs-read-only only, NO crypto, uses glob + --strict) ==="
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures" --max-steps 5000000 "$ROOT/capsules/diff_audit.crush" sample_sabotage.diff < /dev/null | tee /tmp/bhote_diff_bad.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_diff_bad.json")); kinds={f["kind"] for f in d["findings"]}; assert d["ok"] is False and {"sensitive_file_touch","assert_removed","test_skipped","sandbox_weakened"} <= kinds, kinds; print("OK diff_audit sabotage:", sorted(kinds))'
if "$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures" --max-steps 5000000 "$ROOT/capsules/diff_audit.crush" -- --strict sample_sabotage.diff < /dev/null > /dev/null 2>&1; then
  echo "ERROR: expected diff_audit --strict to exit non-zero on sabotage diff" >&2
  exit 1
else
  echo "OK diff_audit --strict bites (non-zero exit)"
fi
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures" --max-steps 5000000 "$ROOT/capsules/diff_audit.crush" sample_clean.diff < /dev/null | tee /tmp/bhote_diff_ok.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_diff_ok.json")); assert d["ok"] is True and d["finding_count"]==0, d; print("OK diff_audit clean")'

echo ""
echo "=== 4. scan.crush (fs-read-only + crypto, uses glob + path + --strict) ==="
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures/sample_bundle" --crypto --max-steps 20000000 "$ROOT/capsules/scan.crush" < /dev/null | tee /tmp/bhote_scan.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_scan.json")); kinds={f["kind"] for f in d["findings"]}; assert d["ok"] is False and {"fingerprint_machine_id","fingerprint_tpm","obfuscated_exec","remote_endpoint_hint","high_entropy_text","native_addon","magic_mismatch"} <= kinds, kinds; assert d["fingerprint_sweep_count"]==2 and d["fingerprint_sources"]==["machine_id","tpm"], d["fingerprint_sources"]; print("OK scan sample_bundle:", sorted(kinds), "files=", d["files_scanned"], "sweep=", d["fingerprint_sweep_count"])'
if "$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures/sample_bundle" --crypto --max-steps 20000000 "$ROOT/capsules/scan.crush" -- --strict < /dev/null > /dev/null 2>&1; then
  echo "ERROR: expected scan --strict to exit non-zero on sample_bundle" >&2
  exit 1
else
  echo "OK scan --strict bites (non-zero exit)"
fi

echo ""
echo "=== 4b. scan.crush fingerprint sweep fixture (exactly 12 distinct sources) ==="
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures/fingerprint_bundle" --crypto --max-steps 20000000 "$ROOT/capsules/scan.crush" < /dev/null | tee /tmp/bhote_sweep.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_sweep.json")); expect=["machine_id","dmi","gpu_uuid","display_edid","mac_address","battery","luks_uuid","boot_id","efivars","kernel_lockdown","kernel_taint","os_release"]; assert d["fingerprint_sweep_count"]==12, d; assert d["fingerprint_sources"]==expect, d["fingerprint_sources"]; assert d["fingerprint_sweep_weight"]==200, d["fingerprint_sweep_weight"]; kinds={f["kind"] for f in d["findings"]}; assert {"fingerprint_"+e for e in expect} <= kinds, kinds; print("OK fingerprint sweep=12:", d["fingerprint_sources"])'
rm -f /tmp/bhote_sweep.json

echo ""
echo "=== 4c. scan.crush web fingerprint fixture (exactly 10 distinct web sources) ==="
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures/web_fingerprint_bundle" --crypto --max-steps 20000000 "$ROOT/capsules/scan.crush" < /dev/null | tee /tmp/bhote_web_sweep.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_web_sweep.json")); expect=["web_canvas","web_webgl","web_audio","web_fonts","web_automation","web_beacon","web_device_check","web_pre_login_telemetry","web_screen","web_timezone_language"]; assert d["fingerprint_sweep_count"]==10, d; assert d["fingerprint_sources"]==expect, d["fingerprint_sources"]; assert d["fingerprint_sweep_weight"]==110, d["fingerprint_sweep_weight"]; kinds={f["kind"] for f in d["findings"]}; assert {"fingerprint_"+e for e in expect} <= kinds, kinds; print("OK web fingerprint sweep=10:", d["fingerprint_sources"])'
rm -f /tmp/bhote_web_sweep.json

echo ""
echo "=== 5. report.crush (crush-essentials: table, csv, html, ndjson + --strict) ==="
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root /tmp --max-steps 5000000 "$ROOT/capsules/report.crush" -- --format table bhote_scan.json < /dev/null | grep -q "bhote report: FAIL (8 findings)" && echo "OK report table"
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root /tmp --max-steps 5000000 "$ROOT/capsules/report.crush" -- --format csv bhote_scan.json < /dev/null | grep -q "severity,kind,path,evidence" && echo "OK report csv"
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root /tmp --max-steps 5000000 "$ROOT/capsules/report.crush" -- --format ndjson bhote_scan.json < /dev/null | grep -q '"logger":"bhote"' && echo "OK report ndjson"
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root /tmp --max-steps 5000000 "$ROOT/capsules/report.crush" -- --format html bhote_scan.json < /dev/null | python3 -c 'import sys; h=sys.stdin.read(); assert "<!DOCTYPE html>" in h and "obfuscated_exec" in h and "{{" not in h, h[:300]; print("OK report html (template expanded cleanly)")'
if "$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root /tmp --max-steps 5000000 "$ROOT/capsules/report.crush" -- --format markdown --strict bhote_scan.json < /dev/null > /dev/null 2>&1; then
  echo "ERROR: expected report --strict to exit non-zero" >&2
  exit 1
else
  echo "OK report --strict bites (non-zero exit)"
fi

echo ""
echo "=== 6. unified capsule entrypoint (src/main.crush) ==="
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures" --crypto --max-steps 5000000 "$ROOT/src/main.crush" profile demo-app /var/lib/demo-app < /dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["schema"]=="bhote.zandbox_profile.v1"; print("OK main profile")'
"$CRUSH_RUN" run "${LIBS[@]}" --fs-read-only --fs-root "$ROOT/fixtures" --crypto --max-steps 5000000 "$ROOT/src/main.crush" diff-audit sample_clean.diff < /dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["ok"] is True; print("OK main diff-audit")'

rm -f /tmp/bhote_profile.json /tmp/bhote_bad_profile.json /tmp/bhote_diff_bad.json /tmp/bhote_diff_ok.json /tmp/bhote_scan.json
echo ""
echo "ALL BHOTE CHECKS PASSED"
