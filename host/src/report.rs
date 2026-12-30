//! Report generation using `noonoo` (HTML/CSS -> layout -> SVG) plus CSV/text.

use anyhow::{Context, Result};
use noonoo::engine::Engine;
use noonoo::geometry::Size;
use noonoo::layout::MetricShaper;
use noonoo::svg::{WriteOptions, to_svg};
use noonoo::ttf::{Font, FontSet, FontSetShaper, OutlineGlyphs};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn report_ok(val: &Value) -> bool {
    if let Some(ok) = val.get("ok").and_then(Value::as_bool) {
        return ok;
    }
    !val.get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|f| {
                matches!(
                    f.get("severity").and_then(Value::as_str),
                    Some("high" | "critical")
                )
            })
        })
}

fn findings(val: &Value) -> &[Value] {
    val.get("findings")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Fingerprint sweep summary from a scanner/gate report, when the
/// producer emitted one: `(count, sources, weight)`. Weight is
/// absent on older reports.
fn fingerprint_sweep(val: &Value) -> Option<(u64, Vec<String>, Option<u64>)> {
    let count = val.get("fingerprint_sweep_count")?.as_u64()?;
    let sources = val
        .get("fingerprint_sources")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let weight = val.get("fingerprint_sweep_weight").and_then(Value::as_u64);
    Some((count, sources, weight))
}

pub fn render_text(val: &Value) -> String {
    let ok = report_ok(val);
    let list = findings(val);
    let status = if ok { "PASS" } else { "FAIL" };
    let mut out = format!("bhote report: {status} ({} findings)\n", list.len());
    if let Some((count, sources, weight)) = fingerprint_sweep(val)
        && count > 0
    {
        out.push_str(&format!(
            "  fingerprint sweep: {count} distinct source{} ({}{})\n",
            if count == 1 { "" } else { "s" },
            sources.join(", "),
            weight.map(|w| format!(", weight {w}")).unwrap_or_default()
        ));
    }
    for f in list {
        out.push_str(&format!(
            "  [{}] {}  {}  — {}\n",
            str_field(f, "severity").to_uppercase(),
            str_field(f, "kind"),
            str_field(f, "path"),
            str_field(f, "evidence")
        ));
    }
    let suppressed = val
        .get("suppressed")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if !suppressed.is_empty() {
        out.push_str(&format!(
            "Suppressed by signed exceptions ({}):\n",
            suppressed.len()
        ));
        for f in suppressed {
            out.push_str(&format!(
                "  [SUPPRESSED] {}  {}  — {} (exception {}, expires {})\n",
                str_field(f, "kind"),
                str_field(f, "path"),
                str_field(f, "evidence"),
                str_field(f, "exception_id"),
                str_field(f, "exception_expires_at")
            ));
        }
    }
    out
}

pub fn render_csv(val: &Value) -> String {
    let mut out = String::from("severity,kind,path,evidence\n");
    for f in findings(val) {
        out.push_str(&format!(
            "{},{},{},{}\n",
            csv_escape(str_field(f, "severity")),
            csv_escape(str_field(f, "kind")),
            csv_escape(str_field(f, "path")),
            csv_escape(str_field(f, "evidence"))
        ));
    }
    out
}


fn sarif_level(severity: &str) -> &'static str {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" => "warning",
        "low" | "info" => "note",
        _ => "warning",
    }
}

fn uri_escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~' | b':') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn finding_fingerprint(f: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(str_field(f, "kind").as_bytes());
    hasher.update(b"\0");
    hasher.update(str_field(f, "path").as_bytes());
    hasher.update(b"\0");
    hasher.update(str_field(f, "evidence").as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Render a bhote report as SARIF 2.1.0 for GitHub code scanning and other
/// SARIF consumers. Rules are deduplicated by finding kind; every finding
/// carries a stable fingerprint derived from kind/path/evidence.
pub fn render_sarif(val: &Value) -> String {
    let ok = report_ok(val);
    let list = findings(val);
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(list.len());
    for f in list {
        let raw_kind = str_field(f, "kind").trim();
        let rule_id = if raw_kind.is_empty() {
            "bhote.finding"
        } else {
            raw_kind
        };
        let severity = str_field(f, "severity");
        let evidence = str_field(f, "evidence");
        let path = str_field(f, "path");
        let message = if evidence.is_empty() {
            format!("{rule_id}: {path}")
        } else if path.is_empty() {
            evidence.to_string()
        } else {
            format!("{evidence} ({path})")
        };
        rules.entry(rule_id.to_string()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": { "text": rule_id },
                "defaultConfiguration": { "level": sarif_level(severity) },
                "properties": { "severity": severity }
            })
        });
        let mut result = json!({
            "ruleId": rule_id,
            "level": sarif_level(severity),
            "message": { "text": message },
            "partialFingerprints": { "bhote/v1": finding_fingerprint(f) },
            "properties": {
                "severity": severity,
                "kind": raw_kind,
                "path": path
            }
        });
        if !path.is_empty() {
            let mut location = json!({
                "physicalLocation": {
                    "artifactLocation": { "uri": uri_escape(path) }
                }
            });
            if let Some(line) = f.get("line").and_then(Value::as_u64).filter(|n| *n > 0) {
                location["physicalLocation"]["region"] = json!({ "startLine": line });
            }
            result["locations"] = json!([location]);
        }
        results.push(result);
    }
    let rules: Vec<Value> = rules.into_values().collect();
    let mut run = json!({
        "tool": {
            "driver": {
                "name": "bhote",
                "informationUri": "https://github.com/nixpt/bhote",
                "rules": rules
            }
        },
        "invocations": [{
            "executionSuccessful": ok,
            "exitCode": if ok { 0 } else { 1 }
        }],
        "results": results
    });
    // Per-source findings already become SARIF rules above; the sweep
    // summary rides as run properties so code-scanning consumers see
    // the distinct-source count without recounting findings.
    if let Some((count, sources, weight)) = fingerprint_sweep(val) {
        let mut properties = json!({
            "fingerprint_sweep_count": count,
            "fingerprint_sources": sources
        });
        if let Some(weight) = weight {
            properties["fingerprint_sweep_weight"] = json!(weight);
        }
        run["properties"] = properties;
    }
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

pub fn render_html(val: &Value) -> String {
    let ok = report_ok(val);
    let list = findings(val);
    let status = if ok { "PASS" } else { "FAIL" };
    let badge_bg = if ok { "#10b981" } else { "#ef4444" };
    let files_scanned = val
        .get("files_scanned")
        .and_then(Value::as_u64)
        .or_else(|| val.get("checked").and_then(Value::as_u64))
        .or_else(|| {
            val.get("inventory")
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
        })
        .unwrap_or(0);

    let mut rows = String::new();
    for f in list {
        let sev = str_field(f, "severity");
        let sev_color = match sev {
            "critical" => "#f43f5e",
            "high" => "#fb923c",
            "medium" => "#facc15",
            _ => "#38bdf8",
        };
        rows.push_str(&format!(
            "<tr><td style=\"color:{sev_color};font-weight:bold;\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(sev),
            html_escape(str_field(f, "kind")),
            html_escape(str_field(f, "path")),
            html_escape(str_field(f, "evidence")),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"4\">No findings reported.</td></tr>");
    }

    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>bhote report — {status}</title><style>\
body{{font-family:sans-serif;background:#0b1021;color:#e2e8f0;margin:0;padding:24px;}}\
h1{{color:#14b8a6;font-size:24px;margin:0 0 10px 0;}}\
.summary{{background:#111827;border:1px solid #1e293b;padding:12px 16px;margin-bottom:16px;}}\
.badge{{display:inline-block;padding:4px 10px;background:{badge_bg};color:#0b1021;font-weight:bold;margin-right:12px;}}\
table{{width:100%;border-collapse:collapse;background:#0f172a;}}\
th,td{{border:1px solid #334155;padding:8px 10px;text-align:left;font-size:12px;}}\
th{{background:#1e293b;color:#99f6e4;}}\
</style></head><body>\
<h1>bhote security report</h1>\
<div class=\"summary\"><span class=\"badge\">{status}</span><span>findings: {}</span> &nbsp;|&nbsp; <span>items scanned: {files_scanned}</span></div>\
<table><thead><tr><th>Severity</th><th>Kind</th><th>Path</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table>\
</body></html>",
        list.len()
    )
}

/// Render an HTML report string into an SVG picture via `noonoo`.
pub fn render_svg_from_html(html: &str, font_path: Option<&Path>) -> Result<String> {
    let engine = Engine::from_html(html);
    let viewport = Size::new(960.0, 2000.0);

    let (list, layout) = if let Some(fp) = font_path {
        let bytes = fs::read(fp).with_context(|| format!("read font {}", fp.display()))?;
        let font = Font::parse(&bytes).map_err(|e| anyhow::anyhow!("parse font: {e}"))?;
        let mut set = FontSet::new();
        set.add("sans-serif".to_string(), 400, false, &font);
        let shaper = FontSetShaper::new(&set);
        let glyphs = OutlineGlyphs::new(&set);
        (
            engine.paint_with(viewport, &shaper, &glyphs),
            engine.layout(viewport, &shaper),
        )
    } else {
        let shaper = MetricShaper;
        (
            engine.paint(viewport, &shaper),
            engine.layout(viewport, &shaper),
        )
    };

    let outer: Vec<_> = ["html", "body"]
        .iter()
        .flat_map(|name| engine.dom().get_elements_by_tag_name(name))
        .collect();
    let content_h = layout
        .boxes()
        .iter()
        .filter(|b| !b.node.is_some_and(|node| outer.contains(&node)))
        .map(|b| b.rect.y + b.rect.height + b.margin.bottom)
        .fold(160.0_f32, f32::max);

    let size = Size::new(960.0, (content_h + 24.0).ceil());
    let opts = WriteOptions::default();
    Ok(to_svg(&list, size, &opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_dedups_rules_and_maps_severity() {
        let val = json!({
            "ok": false,
            "findings": [
                {"severity": "critical", "kind": "hidden_elf", "path": "/tmp/a.so", "evidence": "ELF", "line": 3},
                {"severity": "high", "kind": "hidden_elf", "path": "/tmp/b.so", "evidence": "ELF"},
                {"severity": "medium", "kind": "obfuscated_exec", "path": "space name.js", "evidence": "eval("}
            ]
        });
        let doc: Value = serde_json::from_str(&render_sarif(&val)).unwrap();
        assert_eq!(doc["version"], "2.1.0");
        let run = &doc["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "bhote");
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[2]["level"], "warning");
        assert_eq!(results[2]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "space%20name.js");
        assert_eq!(results[0]["partialFingerprints"]["bhote/v1"].as_str().unwrap().len(), 64);
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    }

    #[test]
    fn sarif_empty_findings_is_success() {
        let doc: Value = serde_json::from_str(&render_sarif(&json!({"ok": true, "findings": []}))).unwrap();
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
        assert_eq!(doc["runs"][0]["invocations"][0]["executionSuccessful"], true);
    }

    #[test]
    fn sarif_and_text_carry_fingerprint_sweep() {
        let val = json!({
            "ok": false,
            "fingerprint_sweep_count": 2,
            "fingerprint_sources": ["machine_id", "display_edid"],
            "fingerprint_sweep_weight": 45,
            "findings": [
                {"severity": "high", "kind": "fingerprint_machine_id", "path": "a.js", "evidence": "machine ID"},
                {"severity": "high", "kind": "fingerprint_display_edid", "path": "a.js", "evidence": "EDID"}
            ]
        });
        let doc: Value = serde_json::from_str(&render_sarif(&val)).unwrap();
        let run = &doc["runs"][0];
        assert_eq!(run["properties"]["fingerprint_sweep_count"], 2);
        assert_eq!(run["properties"]["fingerprint_sources"][1], "display_edid");
        assert_eq!(run["properties"]["fingerprint_sweep_weight"], 45);
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        let text = render_text(&val);
        assert!(text.contains("fingerprint sweep: 2 distinct sources (machine_id, display_edid, weight 45)"), "{text}");
        // Older reports without the fields render unchanged.
        let bare = json!({"ok": true, "findings": []});
        let doc: Value = serde_json::from_str(&render_sarif(&bare)).unwrap();
        assert!(doc["runs"][0].get("properties").is_none());
        assert!(!render_text(&bare).contains("fingerprint sweep"));
    }
}
