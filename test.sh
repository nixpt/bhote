#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
CRUSH_RUN="${CRUSH_RUN:-/home/antigravity/nixpt/crush-ast/target/release/crush-run}"

echo "=== 1. Capability audit (zero network, zero write, zero exec) ==="
for capfile in scan.crush diff_audit.crush profile_emit.crush; do
  echo "--- caps: $capfile ---"
  "$CRUSH_RUN" caps "$ROOT/capsules/$capfile"
done

echo ""
echo "=== 2. profile_emit.crush (zero host caps) ==="
"$CRUSH_RUN" run "$ROOT/capsules/profile_emit.crush" demo-app /var/lib/demo-app < /dev/null | tee /tmp/bhote_profile.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_profile.json")); assert d["net_ns"] is True and d["readonly_root"] is True and d["min_zandbox_version"]=="0.2.0" and d["drop_capabilities"]==[]; print("OK profile_emit app")'
"$CRUSH_RUN" run "$ROOT/capsules/profile_emit.crush" bhote-scan "" scanner < /dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["allow_write"]==[] and d["cgroup"]["pids_max"]==16; print("OK profile_emit scanner")'

echo ""
echo "=== 3. diff_audit.crush (sabotage vs clean) ==="
"$CRUSH_RUN" run --fs-read-only --fs-root "$ROOT/fixtures" --max-steps 5000000 "$ROOT/capsules/diff_audit.crush" sample_sabotage.diff < /dev/null | tee /tmp/bhote_diff_bad.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_diff_bad.json")); kinds={f["kind"] for f in d["findings"]}; assert d["ok"] is False and {"sensitive_file_touch","assert_removed","test_skipped","sandbox_weakened"} <= kinds, kinds; print("OK diff_audit sabotage:", sorted(kinds))'
"$CRUSH_RUN" run --fs-read-only --fs-root "$ROOT/fixtures" --max-steps 5000000 "$ROOT/capsules/diff_audit.crush" sample_clean.diff < /dev/null | tee /tmp/bhote_diff_ok.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_diff_ok.json")); assert d["ok"] is True and d["finding_count"]==0, d; print("OK diff_audit clean")'

echo ""
echo "=== 4. scan.crush (sample_bundle) ==="
"$CRUSH_RUN" run --fs-read-only --fs-root "$ROOT/fixtures/sample_bundle" --crypto --max-steps 20000000 "$ROOT/capsules/scan.crush" < /dev/null | tee /tmp/bhote_scan.json
python3 -c 'import json; d=json.load(open("/tmp/bhote_scan.json")); kinds={f["kind"] for f in d["findings"]}; assert d["ok"] is False and {"fingerprint_machine_id","fingerprint_tpm","obfuscated_exec","remote_endpoint_hint","high_entropy_text","native_addon","magic_mismatch"} <= kinds, kinds; print("OK scan sample_bundle:", sorted(kinds), "files=", d["files_scanned"])'

rm -f /tmp/bhote_profile.json /tmp/bhote_diff_bad.json /tmp/bhote_diff_ok.json /tmp/bhote_scan.json
echo ""
echo "ALL BHOTE CHECKS PASSED"
