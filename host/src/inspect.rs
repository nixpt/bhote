//! Native object-file analysis via the `object` crate (`bhote inspect`).
//!
//! The Crush scanner (`src/scanner.crush`) can only sniff magic bytes: it
//! flags `hidden_elf` / `magic_mismatch` from a 4-byte header and cannot tell
//! a real ELF from a truncated or spoofed one. This module is the host-side
//! counterpart: it fully parses ELF/PE/Mach-O/COFF with `object`, reports
//! format/architecture/imports/sections/symbols, and emits findings in the
//! same `{kind, severity, path, evidence}` shape as the scanner so reports
//! merge cleanly (`bhote report` renders them unchanged).

use anyhow::{Context, Result};
use object::{FileKind, NameOrOrdinal, Object, ObjectSection, ObjectSymbol};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const MAX_IMPORTS: usize = 512;
const MAX_SYMBOL_NAMES: usize = 256;
const MAX_SECTIONS: usize = 512;

/// Text-like extensions, mirroring `is_text_ext` in `src/scanner.crush`.
const TEXT_EXTS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "json", "toml", "yaml", "yml", "txt", "md", "cfg", "ini", "py", "rs",
    "sh", "crush", "html", "css", "xml",
];

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub kind: String,
    pub severity: String,
    pub path: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub address: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportInfo {
    pub name: String,
    pub library: Option<String>,
    pub weak: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SymbolSummary {
    pub count: usize,
    pub defined_count: usize,
    pub names: Vec<String>,
    pub names_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub ok: bool,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// Parsed binary format (`elf`, `pe`, `macho`, `coff`, `archive`), or
    /// `null` when the bytes are not a recognised object file.
    pub format: Option<String>,
    /// `object::FileKind` from the header (`elf64`, `pe64`, `macho64`, ...).
    pub file_kind: Option<String>,
    pub architecture: Option<String>,
    /// `executable`, `dynamic`, `relocatable`, `core`, or `unknown`.
    pub object_kind: Option<String>,
    pub is_64: Option<bool>,
    pub little_endian: Option<bool>,
    pub entry: Option<String>,
    pub import_libraries: Vec<String>,
    pub imports: Vec<ImportInfo>,
    pub import_count: usize,
    pub imports_truncated: bool,
    pub sections: Vec<SectionInfo>,
    pub section_count: usize,
    pub symbols: SymbolSummary,
    pub dynamic_symbols: SymbolSummary,
    pub finding_count: usize,
    pub findings: Vec<Finding>,
    /// Set when the header claims a native format but the full parse fails.
    pub parse_error: Option<String>,
    pub warnings: Vec<String>,
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn extension(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
}

fn file_kind_name(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Archive => "archive",
        FileKind::Coff => "coff",
        FileKind::CoffBig => "coff_big",
        FileKind::CoffImport => "coff_import",
        FileKind::DyldCache => "dyld_cache",
        FileKind::Elf32 => "elf32",
        FileKind::Elf64 => "elf64",
        FileKind::MachO32 => "macho32",
        FileKind::MachO64 => "macho64",
        FileKind::MachOFat32 => "macho_fat32",
        FileKind::MachOFat64 => "macho_fat64",
        FileKind::Pe32 => "pe32",
        FileKind::Pe64 => "pe64",
        _ => "other",
    }
}

/// Format family implied by the header alone, before the full parse.
fn kind_family(kind: FileKind) -> Option<&'static str> {
    match kind {
        FileKind::Elf32 | FileKind::Elf64 => Some("elf"),
        FileKind::Pe32 | FileKind::Pe64 => Some("pe"),
        FileKind::MachO32
        | FileKind::MachO64
        | FileKind::MachOFat32
        | FileKind::MachOFat64
        | FileKind::DyldCache => Some("macho"),
        FileKind::Coff | FileKind::CoffBig | FileKind::CoffImport => Some("coff"),
        FileKind::Archive => Some("archive"),
        _ => None,
    }
}

/// Extensions under which a parsed format is expected, not hidden.
/// Extensionless executables are always expected (e.g. `/bin/true`).
fn expected_exts(format: &str) -> &'static [&'static str] {
    match format {
        "elf" => &["so", "node", "o", "ko", "elf"],
        "pe" => &["exe", "dll", "sys", "ocx", "scr", "cpl", "efi"],
        "macho" => &["dylib", "bundle", "o"],
        "coff" => &["obj", "o", "lib"],
        "archive" => &["a", "lib"],
        _ => &[],
    }
}

/// Format implied by a versioned shared-library name, whose final
/// extension is just a version number: `libfoo.so.1` / `libfoo.so.1.2`
/// imply ELF, `libfoo.dylib.2` implies Mach-O.
///
/// Only the actual suffix shape counts — `lib` prefix, then `.so.` /
/// `.dylib.`, then a dotted-digit version running to the end of the name.
/// A name merely containing `.so.` somewhere (`evil.so.png`,
/// `libfoo.so.1a`) is not a versioned library and gets no bypass.
fn versioned_library_format(path: &Path) -> Option<&'static str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let rest = name.strip_prefix("lib")?;
    for (marker, format) in [(".so.", "elf"), (".dylib.", "macho")] {
        if let Some((stem, version)) = rest.split_once(marker) {
            let version_shape = !version.is_empty()
                && version
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
            if !stem.is_empty() && version_shape {
                return Some(format);
            }
        }
    }
    None
}

fn summarize_symbols<'data>(
    symbols: impl Iterator<Item = impl ObjectSymbol<'data>>,
) -> SymbolSummary {
    let mut summary = SymbolSummary::default();
    for sym in symbols {
        summary.count += 1;
        if sym.is_definition() {
            summary.defined_count += 1;
        }
        if let Ok(name) = sym.name()
            && !name.is_empty()
        {
            if summary.names.len() < MAX_SYMBOL_NAMES {
                summary.names.push(name.to_string());
            } else {
                summary.names_truncated = true;
            }
        }
    }
    summary
}

pub fn inspect_bytes(path: &Path, data: &[u8]) -> InspectReport {
    let path_str = path.display().to_string();
    let ext = extension(path);
    let mut findings: Vec<Finding> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut add_finding = |kind: &str, severity: &str, evidence: String| {
        findings.push(Finding {
            kind: kind.to_string(),
            severity: severity.to_string(),
            path: path_str.clone(),
            evidence,
        });
    };

    let kind = FileKind::parse(data).ok();
    let header_family = kind.and_then(kind_family);

    let mut report = InspectReport {
        ok: true,
        path: path_str.clone(),
        size: data.len() as u64,
        sha256: sha256_hex(data),
        format: None,
        file_kind: kind.map(|k| file_kind_name(k).to_string()),
        architecture: None,
        object_kind: None,
        is_64: None,
        little_endian: None,
        entry: None,
        import_libraries: Vec::new(),
        imports: Vec::new(),
        import_count: 0,
        imports_truncated: false,
        sections: Vec::new(),
        section_count: 0,
        symbols: SymbolSummary::default(),
        dynamic_symbols: SymbolSummary::default(),
        finding_count: 0,
        findings: Vec::new(),
        parse_error: None,
        warnings: Vec::new(),
    };

    // Archives are containers, not single objects: `object::File::parse`
    // rejects them by design, so report the family without a parse error.
    let parsed = match header_family {
        Some("archive") => {
            report.format = Some("archive".to_string());
            None
        }
        _ => match object::File::parse(data) {
            Ok(file) => Some(file),
            Err(err) => {
                if header_family.is_some() {
                    // Header claims a native format the full parse rejects:
                    // truncated/spoofed binary, not merely unknown bytes.
                    report.parse_error = Some(err.to_string());
                    report.format = header_family.map(str::to_string);
                    add_finding(
                        "malformed_object",
                        "high",
                        format!(
                            "{} header but full parse failed: {err}",
                            header_family.unwrap_or("native")
                        ),
                    );
                }
                None
            }
        },
    };

    if let Some(file) = &parsed {
        report.format = Some(format!("{:?}", file.format()).to_ascii_lowercase());
        report.architecture = Some(format!("{:?}", file.architecture()).to_ascii_lowercase());
        report.object_kind = Some(format!("{:?}", file.kind()).to_ascii_lowercase());
        report.is_64 = Some(file.is_64());
        report.little_endian = Some(file.is_little_endian());
        report.entry = Some(format!("0x{:x}", file.entry()));

        match file.import_libraries() {
            Ok(libs) => {
                for lib in libs {
                    match lib {
                        Ok(lib) => report.import_libraries.push(lossy(lib.name())),
                        Err(err) => warnings.push(format!("import library: {err}")),
                    }
                }
            }
            Err(err) => warnings.push(format!("import libraries: {err}")),
        }

        match file.imports() {
            Ok(imports) => {
                for import in imports {
                    match import {
                        Ok(import) => {
                            report.import_count += 1;
                            if report.imports.len() < MAX_IMPORTS {
                                let name = match import.name() {
                                    NameOrOrdinal::Name(name) => lossy(name),
                                    NameOrOrdinal::Ordinal(n) => format!("#{n}"),
                                };
                                let library = import.library();
                                report.imports.push(ImportInfo {
                                    name,
                                    library: (!library.is_empty()).then(|| lossy(library)),
                                    weak: import.is_weak(),
                                });
                            } else {
                                report.imports_truncated = true;
                            }
                        }
                        Err(err) => warnings.push(format!("import: {err}")),
                    }
                }
            }
            Err(err) => warnings.push(format!("imports: {err}")),
        }

        for section in file.sections() {
            report.section_count += 1;
            if report.sections.len() < MAX_SECTIONS {
                report.sections.push(SectionInfo {
                    name: section.name().map(str::to_string).unwrap_or_default(),
                    kind: format!("{:?}", section.kind()).to_ascii_lowercase(),
                    size: section.size(),
                    address: format!("0x{:x}", section.address()),
                });
            }
        }

        report.symbols = summarize_symbols(file.symbols());
        report.dynamic_symbols = summarize_symbols(file.dynamic_symbols());
    }

    // A header-only spoof can parse as an empty object (zeroed/truncated
    // ELF): no sections means there is no real program here to trust.
    if parsed.is_some()
        && matches!(report.format.as_deref(), Some("elf" | "pe"))
        && report.section_count == 0
    {
        let format = report.format.clone().unwrap_or_default();
        report.parse_error = Some(format!("{format} object has no sections"));
        add_finding(
            "malformed_object",
            "high",
            format!("{format} header parses but the object has no sections (truncated or spoofed)"),
        );
    }

    // Disguise checks, driven by the parsed (or header-claimed) format.
    if let Some(format) = report.format.clone() {
        let arch = report.architecture.as_deref().unwrap_or("unknown arch");
        let described = if parsed.is_some() {
            format!(
                "parsed {format} ({arch}, {} sections, {} imports)",
                report.section_count, report.import_count
            )
        } else {
            format!("{format} header")
        };
        if let Some(ext) = &ext
            && TEXT_EXTS.contains(&ext.as_str())
        {
            add_finding(
                "magic_mismatch",
                "high",
                format!("{described} inside text-like extension .{ext}"),
            );
        }
        let hidden_kind = match format.as_str() {
            "elf" => Some("hidden_elf"),
            "pe" => Some("hidden_pe"),
            "macho" => Some("hidden_macho"),
            _ => None,
        };
        // A versioned-library name only excuses the missing native
        // extension when the parsed format is the one the name implies:
        // a PE/Mach-O hiding as `libfoo.so.1` is still hidden.
        if let (Some(hidden_kind), Some(ext)) = (hidden_kind, &ext)
            && !expected_exts(&format).contains(&ext.as_str())
            && versioned_library_format(path) != Some(format.as_str())
        {
            add_finding(
                hidden_kind,
                "high",
                format!("{described} without native extension (.{ext})"),
            );
        }
    }

    // A native extension (or versioned-library suffix, whose final
    // extension is only a version number) whose bytes are not that
    // native format — e.g. a text script named `libdemo.so.1`.
    if let Some(ext) = &ext {
        let expected_family = match ext.as_str() {
            "so" | "node" | "ko" => Some("elf"),
            "dll" | "exe" | "sys" => Some("pe"),
            "dylib" => Some("macho"),
            _ => versioned_library_format(path),
        };
        if let Some(expected) = expected_family
            && report.format.as_deref() != Some(expected)
        {
            add_finding(
                "native_extension_mismatch",
                "high",
                format!(
                    "name implies {expected} but contents are {}",
                    report
                        .format
                        .as_deref()
                        .unwrap_or("not a recognised object file")
                ),
            );
        }
    }

    report.ok = !findings
        .iter()
        .any(|f| matches!(f.severity.as_str(), "high" | "critical"));
    report.finding_count = findings.len();
    report.findings = findings;
    report.warnings = warnings;
    report
}

pub fn inspect_file(path: &Path) -> Result<InspectReport> {
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(inspect_bytes(path, &data))
}

pub fn render_text(report: &InspectReport) -> String {
    let mut out = format!(
        "bhote inspect: {} ({} bytes, sha256 {})\n",
        report.path, report.size, report.sha256
    );
    match &report.format {
        Some(format) => {
            out.push_str(&format!(
                "  format: {format} ({}) arch: {} kind: {} {}-bit {}-endian entry: {}\n",
                report.file_kind.as_deref().unwrap_or("?"),
                report.architecture.as_deref().unwrap_or("unknown"),
                report.object_kind.as_deref().unwrap_or("unknown"),
                if report.is_64 == Some(true) { 64 } else { 32 },
                if report.little_endian == Some(true) {
                    "little"
                } else {
                    "big"
                },
                report.entry.as_deref().unwrap_or("?"),
            ));
            if !report.import_libraries.is_empty() {
                out.push_str(&format!(
                    "  libraries: {}\n",
                    report.import_libraries.join(", ")
                ));
            }
            out.push_str(&format!(
                "  imports: {} sections: {} symbols: {} dynamic symbols: {}\n",
                report.import_count,
                report.section_count,
                report.symbols.count,
                report.dynamic_symbols.count
            ));
            for section in &report.sections {
                out.push_str(&format!(
                    "    section {:<24} {:<16} {} bytes @ {}\n",
                    section.name, section.kind, section.size, section.address
                ));
            }
        }
        None => out.push_str("  format: not a recognised object file\n"),
    }
    if let Some(err) = &report.parse_error {
        out.push_str(&format!("  parse error: {err}\n"));
    }
    for warning in &report.warnings {
        out.push_str(&format!("  warning: {warning}\n"));
    }
    for finding in &report.findings {
        out.push_str(&format!(
            "  [{}] {} — {}\n",
            finding.severity.to_uppercase(),
            finding.kind,
            finding.evidence
        ));
    }
    out.push_str(if report.ok {
        "  result: PASS\n"
    } else {
        "  result: FAIL\n"
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A real ELF fixture: `/bin/true` when present, else the test binary
    /// itself (also ELF on the Linux hosts bhote targets).
    fn elf_fixture_bytes() -> Vec<u8> {
        for candidate in [PathBuf::from("/bin/true"), std::env::current_exe().unwrap()] {
            if let Ok(data) = fs::read(&candidate)
                && data.starts_with(b"\x7fELF")
            {
                return data;
            }
        }
        panic!("no ELF fixture available (/bin/true and current_exe both non-ELF)");
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bhote-inspect-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn finding_kinds(report: &InspectReport) -> Vec<&str> {
        report.findings.iter().map(|f| f.kind.as_str()).collect()
    }

    #[test]
    fn inspects_real_elf_fixture() {
        let dir = temp_dir("elf");
        let prog = dir.join("prog");
        fs::write(&prog, elf_fixture_bytes()).unwrap();

        let report = inspect_file(&prog).unwrap();
        assert!(report.ok, "findings: {:?}", report.findings);
        assert_eq!(report.format.as_deref(), Some("elf"));
        assert_eq!(report.file_kind.as_deref(), Some("elf64"));
        assert_ne!(report.architecture.as_deref(), Some("unknown"));
        assert_eq!(report.is_64, Some(true));
        assert!(report.parse_error.is_none());
        assert!(report.section_count > 0);
        assert!(
            report.sections.iter().any(|s| s.name == ".text"),
            "sections: {:?}",
            report.sections
        );
        // Dynamically linked fixture: libraries + imports are parsed, and a
        // stripped binary still exposes dynamic symbols.
        assert!(!report.import_libraries.is_empty());
        assert!(report.import_count > 0);
        assert!(report.dynamic_symbols.count > 0);
        assert_eq!(report.sha256.len(), 64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flags_disguised_elf_as_hidden_and_mismatched() {
        let dir = temp_dir("disguised");
        let evil = dir.join("evil.js");
        fs::write(&evil, elf_fixture_bytes()).unwrap();

        let report = inspect_file(&evil).unwrap();
        assert!(!report.ok);
        assert_eq!(report.format.as_deref(), Some("elf"));
        let kinds = finding_kinds(&report);
        assert!(kinds.contains(&"hidden_elf"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"magic_mismatch"), "kinds: {kinds:?}");
        // Evidence carries the real parse, not just the magic bytes.
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.evidence.contains("parsed elf"))
        );
        assert!(report.findings.iter().all(|f| f.path.ends_with("evil.js")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_text_is_not_an_object_and_passes() {
        let report = inspect_bytes(Path::new("notes.txt"), b"hello bhote\n");
        assert!(report.ok);
        assert_eq!(report.format, None);
        assert!(report.findings.is_empty());
        assert!(render_text(&report).contains("not a recognised object file"));
    }

    #[test]
    fn truncated_elf_header_is_malformed_not_trusted() {
        // Real ELF header, body cut off: magic sniffing alone would call
        // this a hidden ELF; the real parse must not trust it.
        let data = elf_fixture_bytes()[..64].to_vec();
        let report = inspect_bytes(Path::new("payload.txt"), &data);
        assert!(!report.ok);
        assert_eq!(report.format.as_deref(), Some("elf"));
        assert!(report.parse_error.is_some());
        let kinds = finding_kinds(&report);
        assert!(kinds.contains(&"malformed_object"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"magic_mismatch"), "kinds: {kinds:?}");
    }

    #[test]
    fn native_extension_with_text_contents_is_flagged() {
        let report = inspect_bytes(Path::new("fake.so"), b"#!/bin/sh\necho hi\n");
        assert!(!report.ok);
        assert_eq!(report.format, None);
        assert_eq!(finding_kinds(&report), ["native_extension_mismatch"]);
    }

    #[test]
    fn expected_native_extension_passes() {
        let report = inspect_bytes(Path::new("libdemo.so"), &elf_fixture_bytes());
        assert!(report.ok, "findings: {:?}", report.findings);
        let versioned = inspect_bytes(Path::new("libdemo.so.1"), &elf_fixture_bytes());
        assert!(versioned.ok, "findings: {:?}", versioned.findings);
        let dotted = inspect_bytes(Path::new("libdemo.so.1.2.3"), &elf_fixture_bytes());
        assert!(dotted.ok, "findings: {:?}", dotted.findings);
    }

    #[test]
    fn versioned_library_shape_is_suffix_only() {
        for (name, expected) in [
            ("libdemo.so.1", Some("elf")),
            ("libdemo.so.1.2", Some("elf")),
            ("libdemo.dylib.2", Some("macho")),
            ("evil.so.png", None),
            ("libdemo.so.1a", None),
            ("libdemo.so.", None),
            ("libdemo.so.1.", None),
            ("lib.so.1", None),
            ("demo.so.1", None),
            ("libdemo.png", None),
        ] {
            assert_eq!(
                versioned_library_format(Path::new(name)),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn elf_behind_so_infix_is_still_hidden() {
        // `.so.` anywhere in the name must not suppress the disguise
        // checks: only a real versioned-library suffix does.
        let report = inspect_bytes(Path::new("evil.so.png"), &elf_fixture_bytes());
        assert!(!report.ok);
        assert!(
            finding_kinds(&report).contains(&"hidden_elf"),
            "kinds: {:?}",
            finding_kinds(&report)
        );
    }

    #[test]
    fn text_behind_versioned_library_name_is_flagged() {
        for name in ["libdemo.so.1", "libdemo.dylib.2"] {
            let report = inspect_bytes(Path::new(name), b"#!/bin/sh\necho hi\n");
            assert!(!report.ok, "{name}");
            assert_eq!(
                finding_kinds(&report),
                ["native_extension_mismatch"],
                "{name}"
            );
        }
    }
}
