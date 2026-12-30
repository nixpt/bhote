//! Report generation using `noonoo` (HTML/CSS -> layout -> SVG) plus CSV/text.

use anyhow::{Context, Result};
use noonoo::engine::Engine;
use noonoo::geometry::Size;
use noonoo::layout::MetricShaper;
use noonoo::svg::{WriteOptions, to_svg};
use noonoo::ttf::{Font, FontSet, FontSetShaper, OutlineGlyphs};
use serde_json::Value;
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

pub fn render_text(val: &Value) -> String {
    let ok = report_ok(val);
    let list = findings(val);
    let status = if ok { "PASS" } else { "FAIL" };
    let mut out = format!("bhote report: {status} ({} findings)\n", list.len());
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
