//! Safe, non-extracting archive scanner for tar, tar.gz, and zip files.
//!
//! Walks archive metadata without unpacking anything to disk and flags path
//! traversal / absolute paths, symlink and hardlink escapes, special files,
//! setuid/setgid bits, suspicious executables (ELF/scripts), nested archives,
//! duplicate entries, and decompression bombs (entry totals, archive totals,
//! and compression ratios).

use anyhow::{Context, Result};
use flate2::read::{DeflateDecoder, MultiGzDecoder};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub max_entries: usize,
    pub max_uncompressed: u64,
    pub max_entry_size: u64,
    pub max_ratio: u64,
    pub ratio_min: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_uncompressed: 512 * 1024 * 1024,
            max_entry_size: 256 * 1024 * 1024,
            max_ratio: 200,
            ratio_min: 1024 * 1024,
        }
    }
}

struct ScanState<'a> {
    archive: &'a str,
    cfg: &'a ScanConfig,
    findings: Vec<Value>,
    entries: u64,
    total_uncompressed: u64,
    seen_paths: HashSet<String>,
    aborted: bool,
}

impl<'a> ScanState<'a> {
    fn new(archive: &'a str, cfg: &'a ScanConfig) -> Self {
        Self {
            archive,
            cfg,
            findings: Vec::new(),
            entries: 0,
            total_uncompressed: 0,
            seen_paths: HashSet::new(),
            aborted: false,
        }
    }

    fn finding(&mut self, severity: &str, kind: &str, entry: &str, evidence: impl Into<String>) {
        let path = if entry.is_empty() {
            self.archive.to_string()
        } else {
            format!("{}:{entry}", self.archive)
        };
        self.findings.push(json!({
            "severity": severity,
            "kind": kind,
            "path": path,
            "evidence": evidence.into(),
        }));
    }

    fn check_entry(&mut self, name: &str) -> bool {
        if self.entries >= self.cfg.max_entries as u64 {
            self.finding(
                "critical",
                "archive_quota_exceeded",
                name,
                format!("more than {} entries", self.cfg.max_entries),
            );
            self.aborted = true;
            return false;
        }
        self.entries += 1;
        if name.is_empty() {
            self.finding(
                "medium",
                "empty_entry_name",
                name,
                "entry has an empty path",
            );
            return true;
        }
        if name.contains('\0') {
            self.finding("high", "nul_in_path", name, "entry path contains NUL byte");
        }
        let bytes = name.as_bytes();
        let absolute = name.starts_with('/')
            || name.starts_with('\\')
            || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
        if absolute {
            self.finding(
                "critical",
                "absolute_path",
                name,
                "entry uses an absolute path",
            );
        }
        let has_parent = name.split(['/', '\\']).any(|component| component == "..");
        if has_parent {
            self.finding(
                "critical",
                "path_traversal",
                name,
                "entry path contains a `..` component",
            );
        }
        let norm = normalize_name(name);
        if !norm.is_empty() && !self.seen_paths.insert(norm) {
            self.finding(
                "medium",
                "duplicate_entry",
                name,
                "duplicate normalized path",
            );
        }
        true
    }

    fn add_uncompressed(&mut self, name: &str, size: u64) -> bool {
        if size > self.cfg.max_entry_size {
            self.finding(
                "critical",
                "entry_too_large",
                name,
                format!(
                    "entry expands to {size} bytes (limit {} bytes)",
                    self.cfg.max_entry_size
                ),
            );
        }
        self.total_uncompressed = self.total_uncompressed.saturating_add(size);
        if self.total_uncompressed > self.cfg.max_uncompressed {
            self.finding(
                "critical",
                "archive_quota_exceeded",
                name,
                format!(
                    "total uncompressed size exceeds {} bytes",
                    self.cfg.max_uncompressed
                ),
            );
            self.aborted = true;
            return false;
        }
        true
    }

    fn check_ratio(&mut self, name: &str, uncompressed: u64, compressed: u64) {
        if uncompressed >= self.cfg.ratio_min && compressed > 0 {
            let ratio = uncompressed / compressed;
            if ratio > self.cfg.max_ratio {
                self.finding(
                    "critical",
                    "compression_ratio_bomb",
                    name,
                    format!(
                        "ratio {ratio}:1 ({uncompressed} bytes from {compressed} bytes, limit {}:1)",
                        self.cfg.max_ratio
                    ),
                );
            }
        }
    }

    fn report(&self, format: &str) -> Value {
        let has_severe = self.findings.iter().any(|f| {
            matches!(
                f.get("severity").and_then(Value::as_str),
                Some("high" | "critical")
            )
        });
        json!({
            "ok": !has_severe,
            "format": format,
            "archive": self.archive,
            "entries": self.entries,
            "total_uncompressed": self.total_uncompressed,
            "findings": self.findings,
        })
    }
}

fn normalize_name(name: &str) -> String {
    let replaced = name.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in replaced.split('/') {
        match part {
            "" | "." => {}
            ".." => parts.push(".."),
            p => parts.push(p),
        }
    }
    parts.join("/")
}

/// True when `target` resolved relative to `base` (components relative to the
/// archive root) escapes the archive root.
fn target_escapes(base: &[String], target: &str) -> bool {
    let target = target.replace('\\', "/");
    if target.starts_with('/') || target.starts_with("//") {
        return true;
    }
    let bytes = target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let mut stack: Vec<String> = base.to_vec();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return true;
                }
            }
            p => stack.push(p.to_string()),
        }
    }
    false
}

fn parent_components(name: &str) -> Vec<String> {
    let normalized = normalize_name(name);
    let mut parts: Vec<String> = normalized
        .split('/')
        .filter(|p| !p.is_empty() && *p != "..")
        .map(str::to_string)
        .collect();
    parts.pop();
    parts
}

fn inspect_payload(st: &mut ScanState<'_>, name: &str, mode: u32, data: &[u8]) {
    let exec = mode & 0o111 != 0;
    if mode & 0o6000 != 0 {
        st.finding(
            "high",
            "setuid_file",
            name,
            format!("special mode bits set: {:04o}", mode & 0o7777),
        );
    }
    if data.starts_with(b"\x7fELF") {
        st.finding(
            "high",
            "elf_binary",
            name,
            "ELF executable embedded in archive",
        );
    } else if data.starts_with(b"#!") {
        let first_line = data.split(|b| *b == b'\n').next().unwrap_or(data);
        let shebang = String::from_utf8_lossy(first_line).trim().to_string();
        if exec {
            st.finding("medium", "script_executable", name, shebang);
        } else {
            st.finding("low", "script_payload", name, shebang);
        }
    } else if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x06\x06")
    {
        st.finding("medium", "nested_archive", name, "embedded zip archive");
    } else if data.starts_with(b"\x1f\x8b") {
        st.finding("medium", "nested_archive", name, "embedded gzip stream");
    } else if exec {
        st.finding(
            "low",
            "executable_entry",
            name,
            format!("executable mode {:04o}", mode & 0o7777),
        );
    }
}

fn read_some<R: Read>(reader: &mut R, limit: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::with_capacity(limit.min(512));
    let mut buf = [0u8; 512];
    let mut eof = false;
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            eof = true;
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok((out, eof))
}

fn skip_exact<R: Read>(reader: &mut R, mut bytes: u64) -> std::io::Result<bool> {
    let mut buf = [0u8; 8192];
    while bytes > 0 {
        let want = bytes.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            return Ok(false);
        }
        bytes -= n as u64;
    }
    Ok(true)
}

fn tar_field(block: &[u8], start: usize, len: usize) -> String {
    let slice = &block[start..start + len];
    let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end])
        .trim_end_matches([' ', '\0'])
        .to_string()
}

fn tar_number(block: &[u8], start: usize, len: usize) -> Option<u64> {
    let field = &block[start..start + len];
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut value = (field[0] & 0x7f) as u64;
        for byte in &field[1..] {
            value = value.checked_shl(8)? | (*byte as u64);
        }
        return Some(value);
    }
    let s = String::from_utf8_lossy(field);
    let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
    if trimmed.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(trimmed, 8).ok()
}

fn tar_checksum_ok(block: &[u8]) -> bool {
    let Some(stored) = tar_number(block, 148, 8) else {
        return false;
    };
    let sum: u64 = block
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                b' ' as u64
            } else {
                *b as u64
            }
        })
        .sum();
    stored == sum
}

fn is_tar_block(block: &[u8]) -> bool {
    block.len() == 512
        && !block.iter().all(|b| *b == 0)
        && (&block[257..262] == b"ustar" || tar_checksum_ok(block))
}

fn read_tar_block<R: Read>(reader: &mut R) -> std::io::Result<Option<[u8; 512]>> {
    let mut block = [0u8; 512];
    let mut filled = 0;
    while filled < 512 {
        let n = reader.read(&mut block[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated tar header",
            ));
        }
        filled += n;
    }
    Ok(Some(block))
}

fn parse_pax(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(space) = data[pos..].iter().position(|b| *b == b' ') else {
            break;
        };
        let len_str = String::from_utf8_lossy(&data[pos..pos + space]);
        let Ok(len) = len_str.parse::<usize>() else {
            break;
        };
        if len == 0 || pos + len > data.len() || len <= space + 1 {
            break;
        }
        let rec = &data[pos + space + 1..pos + len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|b| *b == b'=') {
            out.push((
                String::from_utf8_lossy(&rec[..eq]).to_string(),
                String::from_utf8_lossy(&rec[eq + 1..]).to_string(),
            ));
        }
        pos += len;
    }
    out
}

fn read_meta_payload<R: Read>(reader: &mut R, size: u64) -> std::io::Result<Vec<u8>> {
    let want = size.min(1024 * 1024) as usize;
    let (data, _) = read_some(reader, want)?;
    if size > want as u64 {
        let remaining = size - want as u64;
        let _ = skip_exact(reader, remaining);
    }
    let pad = (512 - (size % 512)) % 512;
    let _ = skip_exact(reader, pad);
    Ok(data)
}

fn scan_tar<R: Read>(reader: &mut R, st: &mut ScanState<'_>, compressed_size: Option<u64>) {
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    loop {
        if st.aborted {
            break;
        }
        let block = match read_tar_block(reader) {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(e) => {
                st.finding(
                    "medium",
                    "truncated_archive",
                    "",
                    format!("tar read error: {e}"),
                );
                break;
            }
        };
        if block.iter().all(|b| *b == 0) {
            break;
        }
        if !tar_checksum_ok(&block) {
            st.finding(
                "high",
                "invalid_tar_checksum",
                "",
                "tar header checksum mismatch; archive corrupted or crafted",
            );
            break;
        }
        let raw_name = tar_field(&block, 0, 100);
        let prefix = tar_field(&block, 345, 155);
        let header_name = if prefix.is_empty() {
            raw_name
        } else {
            format!("{prefix}/{raw_name}")
        };
        let header_link = tar_field(&block, 157, 100);
        let mode = tar_number(&block, 100, 8).unwrap_or(0) as u32;
        let Some(header_size) = tar_number(&block, 124, 12) else {
            st.finding(
                "high",
                "invalid_tar_header",
                &header_name,
                "invalid size field",
            );
            break;
        };
        let typeflag = block[156] as char;

        match typeflag {
            'L' | 'K' => {
                if header_size > 1024 * 1024 {
                    st.finding(
                        "high",
                        "invalid_tar_header",
                        &header_name,
                        "oversized GNU longname payload",
                    );
                    break;
                }
                match read_meta_payload(reader, header_size) {
                    Ok(data) => {
                        let s = String::from_utf8_lossy(&data)
                            .trim_end_matches('\0')
                            .to_string();
                        if typeflag == 'L' {
                            long_name = Some(s);
                        } else {
                            long_link = Some(s);
                        }
                    }
                    Err(e) => {
                        st.finding("medium", "truncated_archive", "", e.to_string());
                        break;
                    }
                }
                continue;
            }
            'x' => {
                if header_size > 1024 * 1024 {
                    st.finding(
                        "high",
                        "invalid_tar_header",
                        &header_name,
                        "oversized PAX header payload",
                    );
                    break;
                }
                match read_meta_payload(reader, header_size) {
                    Ok(data) => {
                        for (key, value) in parse_pax(&data) {
                            match key.as_str() {
                                "path" => pax_path = Some(value),
                                "linkpath" => pax_link = Some(value),
                                "size" => pax_size = value.parse::<u64>().ok(),
                                _ => {}
                            }
                        }
                    }
                    Err(e) => {
                        st.finding("medium", "truncated_archive", "", e.to_string());
                        break;
                    }
                }
                continue;
            }
            'g' => {
                let _ = read_meta_payload(reader, header_size);
                continue;
            }
            _ => {}
        }

        let name = pax_path
            .take()
            .or_else(|| long_name.take())
            .unwrap_or(header_name);
        let link = pax_link
            .take()
            .or_else(|| long_link.take())
            .unwrap_or(header_link);
        let size = pax_size.take().unwrap_or(header_size);

        if !st.check_entry(&name) {
            break;
        }
        if !st.add_uncompressed(&name, size) {
            break;
        }

        match typeflag {
            '0' | '\0' | '7' => {
                let first_want = size.min(512) as usize;
                let (data, eof) = match read_some(reader, first_want) {
                    Ok(v) => v,
                    Err(e) => {
                        st.finding("medium", "truncated_archive", &name, e.to_string());
                        break;
                    }
                };
                if eof && (data.len() as u64) < size {
                    st.finding("medium", "truncated_entry", &name, "entry data ends early");
                    break;
                }
                inspect_payload(st, &name, mode, &data);
                let remaining = size.saturating_sub(data.len() as u64);
                if !skip_exact(reader, remaining).unwrap_or(false) {
                    st.finding("medium", "truncated_entry", &name, "entry data ends early");
                    break;
                }
            }
            '5' => {}
            '2' => {
                st.finding(
                    "medium",
                    "symlink_entry",
                    &name,
                    format!("symlink -> {link}"),
                );
                if target_escapes(&parent_components(&name), &link) {
                    st.finding(
                        "critical",
                        "link_escape",
                        &name,
                        format!("symlink target escapes archive root: {link}"),
                    );
                }
            }
            '1' => {
                st.finding(
                    "medium",
                    "hardlink_entry",
                    &name,
                    format!("hardlink -> {link}"),
                );
                if target_escapes(&[], &link) {
                    st.finding(
                        "critical",
                        "link_escape",
                        &name,
                        format!("hardlink target escapes archive root: {link}"),
                    );
                }
            }
            '3' | '4' | '6' => {
                let kind = match typeflag {
                    '3' => "character device",
                    '4' => "block device",
                    _ => "FIFO",
                };
                st.finding("critical", "special_file", &name, kind);
            }
            'S' => {
                st.finding(
                    "high",
                    "sparse_entry",
                    &name,
                    "GNU sparse entry may expand beyond declared size",
                );
            }
            other => {
                st.finding(
                    "medium",
                    "unknown_entry_type",
                    &name,
                    format!("tar typeflag `{other}`"),
                );
            }
        }
        // Consume payload for non-regular types too if a broken writer stored
        // data with them, then the 512-byte padding.
        if !matches!(typeflag, '0' | '\0' | '7') && size > 0 {
            if !skip_exact(reader, size).unwrap_or(false) {
                st.finding("medium", "truncated_entry", &name, "entry data ends early");
                break;
            }
        }
        let pad = (512 - (size % 512)) % 512;
        if !skip_exact(reader, pad).unwrap_or(false) {
            st.finding("medium", "truncated_archive", &name, "missing padding");
            break;
        }
    }
    if let Some(compressed) = compressed_size {
        if st.total_uncompressed >= st.cfg.ratio_min && compressed > 0 {
            let ratio = st.total_uncompressed / compressed;
            if ratio > st.cfg.max_ratio {
                st.finding(
                    "critical",
                    "compression_ratio_bomb",
                    "",
                    format!(
                        "archive ratio {ratio}:1 ({} bytes from {compressed} bytes, limit {}:1)",
                        st.total_uncompressed, st.cfg.max_ratio
                    ),
                );
            }
        }
    }
}

fn le16(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn le32(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn le64(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

struct ZipEntry {
    name: String,
    method: u16,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
}

fn parse_zip64_extra(extra: &[u8], uncomp: u64, comp: u64, offset: u64) -> (u64, u64, u64) {
    let mut pos = 0usize;
    let mut u = uncomp;
    let mut c = comp;
    let mut o = offset;
    while pos + 4 <= extra.len() {
        let id = le16(extra, pos).unwrap_or(0);
        let size = le16(extra, pos + 2).unwrap_or(0) as usize;
        let data_start = pos + 4;
        if data_start + size > extra.len() {
            break;
        }
        if id == 0x0001 {
            let data = &extra[data_start..data_start + size];
            let mut p = 0usize;
            if uncomp == 0xffff_ffff || uncomp == 0xffff_ffff_ffff_ffff {
                if let Some(v) = le64(data, p) {
                    u = v;
                    p += 8;
                }
            }
            if comp == 0xffff_ffff || comp == 0xffff_ffff_ffff_ffff {
                if let Some(v) = le64(data, p) {
                    c = v;
                    p += 8;
                }
            }
            if offset == 0xffff_ffff || offset == 0xffff_ffff_ffff_ffff {
                if let Some(v) = le64(data, p) {
                    o = v;
                    let _ = p;
                }
            }
            break;
        }
        pos = data_start + size;
    }
    (u, c, o)
}

fn read_zip_entry_data(
    file: &mut File,
    entry: &ZipEntry,
    limit: usize,
    st: &mut ScanState<'_>,
) -> Vec<u8> {
    let mut local = [0u8; 30];
    if file.seek(SeekFrom::Start(entry.local_offset)).is_err()
        || file.read_exact(&mut local).is_err()
    {
        st.finding(
            "high",
            "invalid_zip",
            &entry.name,
            "cannot read local header",
        );
        return Vec::new();
    }
    if &local[0..4] != b"PK\x03\x04" {
        st.finding(
            "high",
            "invalid_zip",
            &entry.name,
            "local file header signature mismatch",
        );
        return Vec::new();
    }
    let name_len = le16(&local, 26).unwrap_or(0) as u64;
    let extra_len = le16(&local, 28).unwrap_or(0) as u64;
    let data_offset = entry.local_offset + 30 + name_len + extra_len;
    if file.seek(SeekFrom::Start(data_offset)).is_err() {
        st.finding(
            "high",
            "invalid_zip",
            &entry.name,
            "cannot seek to entry data",
        );
        return Vec::new();
    }
    let want = (entry.uncomp_size.min(limit as u64)) as usize;
    match entry.method {
        0 => {
            let mut buf = vec![0u8; want];
            if file.read_exact(&mut buf).is_err() {
                st.finding(
                    "medium",
                    "truncated_entry",
                    &entry.name,
                    "stored entry shorter than declared",
                );
                return Vec::new();
            }
            buf
        }
        8 => {
            let limited = (&mut *file).take(entry.comp_size);
            let decoder = DeflateDecoder::new(limited);
            let mut buf = Vec::new();
            if decoder.take(want as u64).read_to_end(&mut buf).is_err() {
                st.finding(
                    "medium",
                    "corrupt_entry",
                    &entry.name,
                    "deflate stream failed",
                );
                return Vec::new();
            }
            buf
        }
        _ => Vec::new(),
    }
}

fn scan_zip(file: &mut File, st: &mut ScanState<'_>) -> Result<()> {
    let file_len = file.metadata().context("stat archive")?.len();
    if file_len < 22 {
        st.finding(
            "high",
            "invalid_zip",
            "",
            "file too short to be a zip archive",
        );
        return Ok(());
    }
    let tail_len = file_len.min(22 + 65535);
    let tail_start = file_len - tail_len;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail)?;
    let mut eocd_rel = None;
    let mut pos = tail.len().saturating_sub(22);
    loop {
        if &tail[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = le16(&tail, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len <= tail.len() {
                eocd_rel = Some(pos);
                break;
            }
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }
    let Some(eocd_rel) = eocd_rel else {
        st.finding(
            "high",
            "invalid_zip",
            "",
            "end of central directory not found",
        );
        return Ok(());
    };
    let eocd = &tail[eocd_rel..];
    let disk = le16(eocd, 4).unwrap_or(0);
    let cd_disk = le16(eocd, 6).unwrap_or(0);
    let mut entries_total = le16(eocd, 10).unwrap_or(0) as u64;
    let mut cd_size = le32(eocd, 12).unwrap_or(0) as u64;
    let mut cd_offset = le32(eocd, 16).unwrap_or(0) as u64;
    if disk != 0 || cd_disk != 0 {
        st.finding(
            "high",
            "multi_disk_zip",
            "",
            "multi-disk zip archives are not supported",
        );
        return Ok(());
    }
    if entries_total == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        let eocd_abs = tail_start + eocd_rel as u64;
        if eocd_abs < 20 {
            st.finding("high", "invalid_zip", "", "zip64 locator missing");
            return Ok(());
        }
        let mut loc = [0u8; 20];
        file.seek(SeekFrom::Start(eocd_abs - 20))?;
        file.read_exact(&mut loc)?;
        if &loc[0..4] != b"PK\x06\x07" {
            st.finding(
                "high",
                "invalid_zip",
                "",
                "zip64 locator signature mismatch",
            );
            return Ok(());
        }
        let Some(eocd64_off) = le64(&loc, 8) else {
            st.finding("high", "invalid_zip", "", "zip64 locator truncated");
            return Ok(());
        };
        let mut eocd64 = [0u8; 56];
        file.seek(SeekFrom::Start(eocd64_off))?;
        if file.read_exact(&mut eocd64).is_err() || &eocd64[0..4] != b"PK\x06\x06" {
            st.finding(
                "high",
                "invalid_zip",
                "",
                "zip64 end of central directory invalid",
            );
            return Ok(());
        }
        entries_total = le64(&eocd64, 32).unwrap_or(entries_total);
        cd_size = le64(&eocd64, 40).unwrap_or(cd_size);
        cd_offset = le64(&eocd64, 48).unwrap_or(cd_offset);
    }
    if entries_total > st.cfg.max_entries as u64 {
        st.finding(
            "critical",
            "archive_quota_exceeded",
            "",
            format!(
                "central directory declares {entries_total} entries (limit {})",
                st.cfg.max_entries
            ),
        );
    }
    if cd_size > 64 * 1024 * 1024 {
        st.finding(
            "critical",
            "archive_quota_exceeded",
            "",
            format!("central directory is {cd_size} bytes (limit 64 MiB)"),
        );
        return Ok(());
    }
    if cd_offset.saturating_add(cd_size) > file_len {
        st.finding(
            "high",
            "invalid_zip",
            "",
            "central directory extends past EOF",
        );
        return Ok(());
    }
    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)?;
    let mut pos = 0usize;
    let mut scanned = 0u64;
    while pos + 46 <= cd.len() && scanned < st.cfg.max_entries as u64 {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            st.finding(
                "high",
                "invalid_zip",
                "",
                "central directory entry signature mismatch",
            );
            break;
        }
        let flags = le16(&cd, pos + 8).unwrap_or(0);
        let method = le16(&cd, pos + 10).unwrap_or(0);
        let comp32 = le32(&cd, pos + 20).unwrap_or(0) as u64;
        let uncomp32 = le32(&cd, pos + 24).unwrap_or(0) as u64;
        let name_len = le16(&cd, pos + 28).unwrap_or(0) as usize;
        let extra_len = le16(&cd, pos + 30).unwrap_or(0) as usize;
        let comment_len = le16(&cd, pos + 32).unwrap_or(0) as usize;
        let external = le32(&cd, pos + 38).unwrap_or(0);
        let offset32 = le32(&cd, pos + 42).unwrap_or(0) as u64;
        let entry_end = pos + 46 + name_len + extra_len + comment_len;
        if entry_end > cd.len() {
            st.finding(
                "high",
                "invalid_zip",
                "",
                "central directory entry truncated",
            );
            break;
        }
        let name_bytes = &cd[pos + 46..pos + 46 + name_len];
        let name = String::from_utf8_lossy(name_bytes).to_string();
        let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        let (uncomp_size, comp_size, local_offset) =
            parse_zip64_extra(extra, uncomp32, comp32, offset32);
        let mode = if (external >> 16) != 0 {
            (external >> 16) & 0xffff
        } else {
            0
        };
        let entry = ZipEntry {
            name: name.clone(),
            method,
            comp_size,
            uncomp_size,
            local_offset,
        };
        pos = entry_end;
        scanned += 1;

        if !st.check_entry(&name) {
            break;
        }
        if !st.add_uncompressed(&name, uncomp_size) {
            break;
        }
        st.check_ratio(&name, uncomp_size, comp_size);

        // Unix mode bits extracted from external attributes.
        let file_type = mode & 0o170000;
        let is_symlink = file_type == 0o120000;
        let is_dir = file_type == 0o040000 || name.ends_with('/');
        let is_special = matches!(file_type, 0o020000 | 0o060000 | 0o010000);
        if mode & 0o6000 != 0 {
            st.finding(
                "high",
                "setuid_file",
                &name,
                format!("special mode bits set: {:04o}", mode & 0o7777),
            );
        }
        if is_special {
            st.finding(
                "critical",
                "special_file",
                &name,
                format!("Unix special file type {:06o}", file_type),
            );
        }
        if is_symlink {
            let data = read_zip_entry_data(file, &entry, 4096, st);
            let target = String::from_utf8_lossy(&data)
                .trim_end_matches('\0')
                .to_string();
            st.finding(
                "medium",
                "symlink_entry",
                &name,
                format!("symlink -> {target}"),
            );
            if target_escapes(&parent_components(&name), &target) {
                st.finding(
                    "critical",
                    "link_escape",
                    &name,
                    format!("symlink target escapes archive root: {target}"),
                );
            }
            continue;
        }
        if is_dir {
            continue;
        }
        if flags & 0x0001 != 0 {
            st.finding(
                "high",
                "encrypted_entry",
                &name,
                "entry is encrypted; payload cannot be inspected",
            );
            continue;
        }
        if method != 0 && method != 8 {
            st.finding(
                "high",
                "unsupported_compression",
                &name,
                format!("unsupported zip compression method {method}"),
            );
            continue;
        }
        if uncomp_size > 0 && !st.aborted {
            let data = read_zip_entry_data(file, &entry, 512, st);
            inspect_payload(st, &name, mode & 0o7777, &data);
        }
        if st.aborted {
            break;
        }
    }
    if scanned < entries_total {
        st.finding(
            "medium",
            "zip_entry_count_mismatch",
            "",
            format!("central directory declares {entries_total} entries, scanned {scanned}"),
        );
    }
    Ok(())
}

pub fn scan_path(path: &Path, cfg: &ScanConfig) -> Result<Value> {
    let archive = path.display().to_string();
    let mut file = File::open(path).with_context(|| format!("open archive {}", path.display()))?;
    let mut magic = [0u8; 8];
    let n = file.read(&mut magic)?;
    file.seek(SeekFrom::Start(0))?;
    let archive_size = file.metadata().context("stat archive")?.len();
    let mut st = ScanState::new(&archive, cfg);

    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        let decoder = MultiGzDecoder::new(BufReader::new(file));
        let mut reader = BufReader::new(decoder);
        scan_tar(&mut reader, &mut st, Some(archive_size));
        Ok(st.report("tar.gz"))
    } else if n >= 4
        && (&magic[0..4] == b"PK\x03\x04"
            || &magic[0..4] == b"PK\x05\x06"
            || &magic[0..4] == b"PK\x06\x06")
    {
        scan_zip(&mut file, &mut st)?;
        Ok(st.report("zip"))
    } else {
        let mut header = [0u8; 512];
        file.seek(SeekFrom::Start(0))?;
        let got = file.read(&mut header).unwrap_or(0);
        if got >= 512 && is_tar_block(&header[..512]) {
            file.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::new(file);
            scan_tar(&mut reader, &mut st, None);
            Ok(st.report("tar"))
        } else {
            let hex: String = magic[..n]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            st.finding(
                "high",
                "unknown_archive_format",
                "",
                format!("unrecognized archive magic: {hex}"),
            );
            Ok(st.report("unknown"))
        }
    }
}

pub fn render_text(report: &Value) -> String {
    let archive = report.get("archive").and_then(Value::as_str).unwrap_or("");
    let format = report
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let entries = report.get("entries").and_then(Value::as_u64).unwrap_or(0);
    let total = report
        .get("total_uncompressed")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut out = format!(
        "bhote archive: {archive} ({format}, {entries} entries, {total} bytes uncompressed)\n"
    );
    out.push_str(&crate::report::render_text(report));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder};
    use std::io::Write;
    use std::path::PathBuf;

    fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("bhote-archive-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn tar_header(name: &str, mode: u32, size: u64, typeflag: u8, link: &str) -> [u8; 512] {
        let mut b = [0u8; 512];
        let nb = name.as_bytes();
        b[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        let mode_s = format!("{:07o}\0", mode & 0o7777);
        b[100..108].copy_from_slice(&mode_s.as_bytes()[..8]);
        b[108..116].copy_from_slice(b"0000000\0");
        b[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", size);
        b[124..136].copy_from_slice(&size_s.as_bytes()[..12]);
        b[136..148].copy_from_slice(b"00000000000\0");
        b[148..156].copy_from_slice(b"        ");
        b[156] = typeflag;
        let lb = link.as_bytes();
        b[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        b[257..263].copy_from_slice(b"ustar\0");
        b[263..265].copy_from_slice(b"00");
        let sum: u64 = b.iter().map(|x| *x as u64).sum();
        let ck = format!("{:06o}\0 ", sum);
        b[148..156].copy_from_slice(&ck.as_bytes()[..8]);
        b
    }

    fn tar_entry(out: &mut Vec<u8>, name: &str, mode: u32, typeflag: u8, link: &str, data: &[u8]) {
        out.extend_from_slice(&tar_header(name, mode, data.len() as u64, typeflag, link));
        if typeflag == b'0' {
            out.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
    }

    fn make_tar(entries: &[(&str, u32, u8, &str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, mode, tf, link, data) in entries {
            tar_entry(&mut out, name, *mode, *tf, link, data);
        }
        out.extend(std::iter::repeat_n(0u8, 1024));
        out
    }

    fn make_stored_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut central: Vec<u8> = Vec::new();
        for (name, data, mode) in entries {
            let name_b = name.as_bytes();
            let crc = crc32(data);
            let local_start = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // time/date
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(data);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&0x031eu16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&(*mode << 16).to_le_bytes());
            central.extend_from_slice(&local_start.to_le_bytes());
            central.extend_from_slice(name_b);
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        let cd_size = central.len() as u32;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn make_deflated_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(data).unwrap();
        let comp = enc.finish().unwrap();
        let name_b = name.as_bytes();
        let crc = crc32(data);
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(&comp);
        let mut central = Vec::new();
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&0x031eu16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&8u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(name_b);
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn tar_flags_traversal_absolute_links_and_special_files() {
        let bytes = make_tar(&[
            ("../../etc/evil", 0o644, b'0', "", b"x"),
            ("/etc/passwd", 0o644, b'0', "", b"x"),
            ("safe/link", 0o777, b'2', "../../outside", b""),
            ("inside/link", 0o777, b'2', "../safe/file", b""),
            ("dev/null", 0o666, b'3', "", b""),
            ("setuid", 0o4755, b'0', "", b"#!/bin/sh\n"),
        ]);
        let path = temp_file("bad.tar", &bytes);
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        assert_eq!(report["ok"], false);
        let findings = report["findings"].as_array().unwrap();
        let kinds: HashSet<&str> = findings.iter().filter_map(|f| f["kind"].as_str()).collect();
        for expect in [
            "path_traversal",
            "absolute_path",
            "symlink_entry",
            "link_escape",
            "special_file",
            "setuid_file",
        ] {
            assert!(kinds.contains(expect), "missing {expect}: {findings:?}");
        }
        let escape_count = findings
            .iter()
            .filter(|f| f["kind"] == "link_escape")
            .count();
        assert_eq!(
            escape_count, 1,
            "only escaping symlink should be link_escape"
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn tar_flags_elf_script_and_duplicates_but_safe_is_ok() {
        let bytes = make_tar(&[
            ("bin/app", 0o755, b'0', "", b"\x7fELF\x02\x01\x01\x00"),
            ("run.sh", 0o755, b'0', "", b"#!/bin/sh\necho hi\n"),
            ("run.sh", 0o644, b'0', "", b"hello"),
        ]);
        let path = temp_file("dupe.tar", &bytes);
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        let kinds: HashSet<&str> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["kind"].as_str())
            .collect();
        assert!(kinds.contains("elf_binary"));
        assert!(kinds.contains("script_executable"));
        assert!(kinds.contains("duplicate_entry"));
        assert!(!kinds.contains("path_traversal"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        let safe = make_tar(&[("dir/file.txt", 0o644, b'0', "", b"hello")]);
        let path = temp_file("safe.tar", &safe);
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["entries"], 1);
        assert!(report["findings"].as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn tar_gz_is_scanned_and_quota_aborts() {
        let tar = make_tar(&[("bin/elf", 0o755, b'0', "", b"\x7fELFpayload")]);
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&tar).unwrap();
        let compressed = gz.finish().unwrap();
        let path = temp_file("demo.tar.gz", &compressed);
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        assert_eq!(report["format"], "tar.gz");
        assert_eq!(report["findings"][0]["kind"], "elf_binary");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        let big = make_tar(&[("big", 0o644, b'0', "", &vec![b'a'; 2048])]);
        let path = temp_file("quota.tar", &big);
        let cfg = ScanConfig {
            max_uncompressed: 1024,
            ..ScanConfig::default()
        };
        let report = scan_path(&path, &cfg).unwrap();
        assert_eq!(report["ok"], false);
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["kind"] == "archive_quota_exceeded")
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn zip_scans_stored_entries_and_unix_symlinks() {
        let zip = make_stored_zip(&[
            ("../escape.txt", b"x", 0o100644),
            ("bin/tool", b"\x7fELFxx", 0o100755),
            ("link", b"/etc/shadow", 0o120777),
        ]);
        let path = temp_file("bad.zip", &zip);
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        assert_eq!(report["format"], "zip");
        assert_eq!(report["ok"], false);
        let findings = report["findings"].as_array().unwrap();
        let kinds: HashSet<&str> = findings.iter().filter_map(|f| f["kind"].as_str()).collect();
        for expect in [
            "path_traversal",
            "elf_binary",
            "symlink_entry",
            "link_escape",
        ] {
            assert!(kinds.contains(expect), "missing {expect}: {findings:?}");
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        let safe = make_stored_zip(&[("docs/readme.txt", b"hello", 0o100644)]);
        let path = temp_file("safe.zip", &safe);
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["entries"], 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn zip_deflate_ratio_bomb_and_entry_limit() {
        let big = vec![b'A'; 64 * 1024];
        let zip = make_deflated_zip("bomb.txt", &big);
        let path = temp_file("bomb.zip", &zip);
        let cfg = ScanConfig {
            ratio_min: 1024,
            max_ratio: 10,
            ..ScanConfig::default()
        };
        let report = scan_path(&path, &cfg).unwrap();
        assert_eq!(report["ok"], false);
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["kind"] == "compression_ratio_bomb")
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        let zip = make_stored_zip(&[("a", b"x", 0o100644), ("b", b"y", 0o100644)]);
        let path = temp_file("many.zip", &zip);
        let cfg = ScanConfig {
            max_entries: 1,
            ..ScanConfig::default()
        };
        let report = scan_path(&path, &cfg).unwrap();
        assert_eq!(report["ok"], false);
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["kind"] == "archive_quota_exceeded")
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn zip_deflate_elf_payload_is_inspected() {
        let zip = make_deflated_zip("tool", b"\x7fELF\x02\x01\x01\x00abc");
        let path = temp_file("deflate.zip", &zip);
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        let kinds: HashSet<&str> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["kind"].as_str())
            .collect();
        assert!(kinds.contains("elf_binary"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn unknown_format_is_flagged_and_text_renders() {
        let path = temp_file("mystery.bin", b"not an archive at all");
        let report = scan_path(&path, &ScanConfig::default()).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(report["findings"][0]["kind"], "unknown_archive_format");
        let text = render_text(&report);
        assert!(text.contains("unknown"));
        assert!(text.contains("FAIL"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
