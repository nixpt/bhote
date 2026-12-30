//! Fingerprint-mask strict profile fragment (Wave 3 of
//! `docs/LINUX-GUARDS.md`): a named, opt-in set of Linux identity
//! sources that a sandboxed program must not read, plus normalize
//! values (synthetic machine-id, generic os-release / resolv.conf /
//! hosts / hostname, UTC localtime) for the sources programs
//! legitimately parse.
//!
//! Enforcement today is Landlock allowlist exclusion: `bhote run`
//! refuses a masked profile unless reads are an explicit allowlist
//! (`--allow-ro` / profile `allow_read`) that does not cover any
//! masked path, because Landlock cannot subtract paths under a
//! `readonly_root("/")` grant. That genuinely denies the masked
//! files. It does not bind-mount the normalize values over the
//! originals: zandbox 0.2.0 exposes no bind-mount or sethostname
//! hook, and a `pre_exec` added through `std_mut` would run before
//! zandbox unshares the mount/UTS namespaces, so mounting there
//! would leak into the host namespace. Until zandbox grows that
//! API the originals are denied (privacy holds, breakage is higher
//! than a bind), `materialize` writes the generic files for a
//! bind-capable launcher (e.g. systemd `BindReadOnlyPaths=`), and
//! `doctor` reports the gap instead of faking it. The netns half
//! (gateway MAC, adapter MACs/IP ranges via netlink) likewise waits
//! for the egress veth/nft wiring; masking `/sys/class/net` is
//! available opt-in but does not hide interfaces from netlink.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const SCHEMA: &str = "bhote.fingerprint_mask.v1";
pub const GENERIC_HOSTNAME: &str = "bhote";

/// One maskable identity source family.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Mask {
    pub id: &'static str,
    /// Paths denied when this mask is on. Enforcement is allowlist
    /// exclusion, so these are also the paths no allow entry may cover.
    pub paths: &'static [&'static str],
    /// What fingerprint field(s) this closes.
    pub closes: &'static str,
    /// What legitimately breaks when it is on. Every mask names its
    /// breakage so opting out is an informed, per-mask decision.
    pub breakage: &'static str,
    /// On in the default fragment. Display/net-diagnostic masks are
    /// opt-in per the design doc.
    pub default_on: bool,
}

pub const MASKS: &[Mask] = &[
    Mask {
        id: "machine-id",
        paths: &["/etc/machine-id", "/var/lib/dbus/machine-id"],
        closes: "stable machine ID (and install age via its mtime)",
        breakage: "apps keying licences/state to machine-id see a denial instead of the synthetic per-app ID until normalize binds land; use the materialized ID where the app accepts one",
        default_on: true,
    },
    Mask {
        id: "dmi",
        paths: &["/sys/class/dmi"],
        closes: "product/board/BIOS/chassis identity (DMI sysfs family)",
        breakage: "hardware inventory, support-bundle and firmware-update tools cannot identify the machine model",
        default_on: true,
    },
    Mask {
        id: "firmware",
        paths: &["/sys/firmware"],
        closes: "ACPI table signatures, UEFI presence, Secure Boot EFI variable",
        breakage: "firmware/boot tooling and Secure Boot checks cannot read EFI/ACPI state",
        default_on: true,
    },
    Mask {
        id: "gpu-uuid",
        paths: &["/proc/driver", "/sys/module/nvidia"],
        closes: "NVIDIA GPU UUID and driver version",
        breakage: "GPU monitoring/CUDA diagnostics that read the driver proc files fail; compute itself uses /dev nodes, not these files",
        default_on: true,
    },
    Mask {
        id: "boot-id",
        paths: &["/proc/sys/kernel/random/boot_id"],
        closes: "boot session ID",
        breakage: "crash reporters correlating by boot session lose that key",
        default_on: true,
    },
    Mask {
        id: "kernel-security",
        paths: &["/sys/kernel/security", "/proc/sys/kernel/tainted"],
        closes: "kernel lockdown mode and taint flags (security-posture probe)",
        breakage: "hardening self-checks cannot read lockdown/taint state",
        default_on: true,
    },
    Mask {
        id: "power-supply",
        paths: &["/sys/class/power_supply"],
        closes: "battery serial, installed/on-battery/cycles/wear",
        breakage: "battery widgets and power-aware apps see no battery",
        default_on: true,
    },
    Mask {
        id: "tpm",
        paths: &["/sys/class/tpm", "/dev/tpm0", "/dev/tpmrm0"],
        closes: "TPM presence and version",
        breakage: "TPM-backed key sealing/attestation cannot reach the device",
        default_on: true,
    },
    Mask {
        id: "bluetooth",
        paths: &["/sys/class/bluetooth"],
        closes: "Bluetooth adapter identity",
        breakage: "Bluetooth device enumeration via sysfs fails",
        default_on: true,
    },
    Mask {
        id: "block-devices",
        paths: &["/sys/class/block"],
        closes: "disk model/serial, LUKS device-mapper UUIDs, boot-drive identity",
        breakage: "disk inventory, encryption-status and installer tools cannot enumerate block devices",
        default_on: true,
    },
    Mask {
        id: "input-devices",
        paths: &["/dev/input", "/dev/uinput"],
        closes: "evdev keyboard/mouse capture and uinput injection",
        breakage: "gamepads, drawing tablets and other evdev peripherals do not work",
        default_on: true,
    },
    Mask {
        id: "kvm",
        paths: &["/dev/kvm"],
        closes: "hypervisor presence probe via /dev/kvm",
        breakage: "nested virtualisation/emulators cannot open KVM",
        default_on: true,
    },
    Mask {
        id: "drm-edid",
        paths: &["/sys/class/drm"],
        closes: "monitor serial numbers and manufacture dates (EDID), display connections",
        breakage: "display-aware apps (colour profiles, HDR, refresh-rate pickers) cannot read monitor EDID — opt-in for that reason; opt out per app if needed",
        default_on: false,
    },
    Mask {
        id: "proc-net",
        paths: &["/proc/net"],
        closes: "listening ports, ARP table (gateway MAC), route table",
        breakage: "network diagnostics reading /proc/net fail — opt-in for that reason; note /proc/self/net is the same inode family, so allowing /proc re-opens it and is rejected while this mask is on",
        default_on: false,
    },
    Mask {
        id: "net-interfaces",
        paths: &["/sys/class/net"],
        closes: "adapter MAC addresses and interface types (sysfs view only)",
        breakage: "interface enumeration via sysfs fails; netlink still lists interfaces until the egress veth/nft netns wiring lands, so this is partial by design",
        default_on: false,
    },
    Mask {
        id: "pci-devices",
        paths: &["/sys/bus/pci"],
        closes: "GPU and other PCI vendor/device IDs",
        breakage: "device enumeration and driver-binding tools cannot walk the PCI bus",
        default_on: false,
    },
];

/// Originals denied when normalize is on, so the real values never
/// leak while bind-mounting the generic replacements is unavailable.
/// (machine-id originals are already covered by the machine-id mask;
/// they are listed again here so normalize alone still denies them.)
pub const NORMALIZE_ORIGINALS: &[&str] = &[
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    "/etc/os-release",
    "/usr/lib/os-release",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/localtime",
    "/etc/hostname",
    "/proc/sys/kernel/hostname",
];

/// Profile fragment as stored in `bhote.zandbox_profile.v1` JSON
/// under `fingerprint_mask`. Absent or `enabled: false` leaves a
/// profile exactly as it behaved before Wave 3.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FingerprintMaskSpec {
    #[serde(default)]
    pub enabled: bool,
    /// Mask ids to turn off from the default set (informed breakage
    /// opt-out, e.g. `drm-edid` is already off; `power-supply` for a
    /// battery widget).
    #[serde(default)]
    pub opt_out: Vec<String>,
    /// Opt-in mask ids to turn on (`drm-edid`, `proc-net`,
    /// `net-interfaces`, `pci-devices`).
    #[serde(default)]
    pub opt_in: Vec<String>,
    /// Deny the normalize originals and expect generic values
    /// (materialized files / future bind-mounts). Defaults to true
    /// when the fragment is enabled.
    #[serde(default = "default_true")]
    pub normalize: bool,
}

fn default_true() -> bool {
    true
}

impl Default for FingerprintMaskSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            opt_out: Vec::new(),
            opt_in: Vec::new(),
            normalize: true,
        }
    }
}

pub fn mask_by_id(id: &str) -> Option<&'static Mask> {
    MASKS.iter().find(|m| m.id == id)
}

/// Resolve a spec to the active mask set, failing closed on unknown
/// ids and opt-in/opt-out conflicts — a typo must not silently
/// unmask a source.
pub fn active_masks(spec: &FingerprintMaskSpec) -> Result<Vec<&'static Mask>> {
    for id in spec.opt_in.iter().chain(spec.opt_out.iter()) {
        if mask_by_id(id).is_none() {
            bail!(
                "unknown fingerprint mask `{id}` (known: {})",
                MASKS.iter().map(|m| m.id).collect::<Vec<_>>().join(", ")
            );
        }
    }
    for id in &spec.opt_in {
        if spec.opt_out.contains(id) {
            bail!("fingerprint mask `{id}` is both opt_in and opt_out");
        }
    }
    if !spec.enabled {
        if !spec.opt_in.is_empty() || !spec.opt_out.is_empty() {
            bail!("fingerprint_mask opt_in/opt_out set but enabled is false; refusing to guess");
        }
        return Ok(Vec::new());
    }
    Ok(MASKS
        .iter()
        .filter(|m| {
            (m.default_on || spec.opt_in.iter().any(|id| id == m.id))
                && !spec.opt_out.iter().any(|id| id == m.id)
        })
        .collect())
}

/// Every path that must be unreadable for this spec: active mask
/// paths plus, when normalize is on, the normalize originals.
pub fn denied_paths(spec: &FingerprintMaskSpec) -> Result<Vec<&'static str>> {
    let mut out: Vec<&'static str> = Vec::new();
    for mask in active_masks(spec)? {
        for p in mask.paths {
            if !out.contains(p) {
                out.push(p);
            }
        }
    }
    if spec.enabled && spec.normalize {
        for p in NORMALIZE_ORIGINALS {
            if !out.contains(p) {
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// True when allowing `allow` would make `denied` readable: the
/// allow entry is the denied path, an ancestor of it (Landlock
/// grants the subtree), or inside it (re-opens part of the mask).
/// Component-wise, so `/sys/class/dmi2` does not cover
/// `/sys/class/dmi`.
pub fn path_covers(allow: &Path, denied: &Path) -> bool {
    allow == denied || denied.starts_with(allow) || allow.starts_with(denied)
}

/// Lexically absolutize a path: resolve `.`/`..`, keep symlinks.
fn lexical_abs(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    };
    let mut out = PathBuf::from("/");
    for comp in abs.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Resolve symlinks in the existing prefix of an absolute path, keeping
/// any not-yet-existing tail. Used so an allow entry's spelling (symlink
/// alias, `..`, relative path) cannot slip past the mask comparison.
fn resolve_path(p: &Path) -> PathBuf {
    let lex = lexical_abs(p);
    if let Ok(canon) = fs::canonicalize(&lex) {
        return canon;
    }
    let mut cur = lex.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut resolved) = fs::canonicalize(parent) {
            for name in tail.iter().rev() {
                resolved.push(name);
            }
            return resolved;
        }
        cur = parent;
    }
    lex
}

/// Every path spelling that identifies `denied` at validation time: its
/// lexical form, its canonical symlink target, and the canonical targets
/// of direct children (sysfs class/bus entries symlink into /sys/devices,
/// so allowing the target would re-open the masked alias).
fn denied_aliases(denied: &str) -> Vec<PathBuf> {
    let resolved = resolve_path(Path::new(denied));
    let mut out = BTreeSet::from([lexical_abs(Path::new(denied)), resolved.clone()]);
    if let Ok(entries) = fs::read_dir(&resolved) {
        for entry in entries.flatten() {
            out.insert(resolve_path(&entry.path()));
        }
    }
    out.into_iter().collect()
}

/// Validate that a masked launch is actually enforceable with the
/// given read/write allowlists. Fail closed with the reason.
pub fn validate_launch(
    spec: &FingerprintMaskSpec,
    allow_read: &[PathBuf],
    allow_write: &[PathBuf],
    best_effort: bool,
) -> Result<()> {
    if !spec.enabled {
        // Still validate ids/conflicts so a dormant typo surfaces now.
        active_masks(spec)?;
        return Ok(());
    }
    if best_effort {
        bail!(
            "fingerprint_mask is enabled but --best-effort would let the launch proceed without Landlock; refusing (mask would be unenforced)"
        );
    }
    if allow_read.is_empty() {
        bail!(
            "fingerprint_mask is enabled but no read allowlist was given: Landlock cannot subtract masked paths under readonly_root(\"/\"). Pass --allow-ro <path> (repeatable) or profile allow_read with exactly what the app needs"
        );
    }
    let denied = denied_paths(spec)?;
    let aliases: Vec<(String, PathBuf)> = denied
        .iter()
        .flat_map(|d| {
            let d = d.to_string();
            denied_aliases(&d).into_iter().map(move |a| (d.clone(), a))
        })
        .collect();
    for (kind, list) in [("allow_read", allow_read), ("allow_write", allow_write)] {
        for allow in list {
            let resolved_allow = resolve_path(allow);
            for (d, alias) in &aliases {
                if path_covers(&resolved_allow, alias) {
                    bail!(
                        "fingerprint_mask: {kind} path {} would re-open masked source {d}; narrow the allowlist or opt the mask out explicitly",
                        allow.display()
                    );
                }
            }
        }
    }
    Ok(())
}

pub const GENERIC_OS_RELEASE: &str = "NAME=\"Linux\"\nID=linux\nPRETTY_NAME=\"Linux\"\n";
pub const GENERIC_RESOLV_CONF: &str = "# generic resolver (bhote fingerprint-mask); egress proxy wiring pending\nnameserver 127.0.0.1\n";
pub const GENERIC_HOSTS: &str = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n";

/// One normalize bind: materialized file -> path it replaces.
#[derive(Debug, Clone, Serialize)]
pub struct NormalizeBind {
    pub name: &'static str,
    pub target: &'static str,
    pub closes: &'static str,
    pub breakage: &'static str,
}

pub const NORMALIZE_BINDS: &[NormalizeBind] = &[
    NormalizeBind {
        name: "machine-id",
        target: "/etc/machine-id",
        closes: "stable machine ID: per-app synthetic value, stable for the app, useless across apps",
        breakage: "per-app ID differs from the host ID other tools report; licence/state keyed to the host ID will not match",
    },
    NormalizeBind {
        name: "os-release",
        target: "/etc/os-release",
        closes: "distribution ID/version",
        breakage: "distro-specific code paths (package manager choice, support strings) see generic Linux",
    },
    NormalizeBind {
        name: "resolv.conf",
        target: "/etc/resolv.conf",
        closes: "DNS resolver identity (ISP/router fingerprint)",
        breakage: "name resolution depends on the generic resolver; LAN/mDNS search domains are gone",
    },
    NormalizeBind {
        name: "hosts",
        target: "/etc/hosts",
        closes: "hosts-file entries (LAN names, telemetry blocks, dev overrides)",
        breakage: "local name overrides in the real hosts file stop resolving",
    },
    NormalizeBind {
        name: "localtime",
        target: "/etc/localtime",
        closes: "timezone / locale-country signal (normalized to UTC)",
        breakage: "timestamps render in UTC instead of local time",
    },
    NormalizeBind {
        name: "hostname",
        target: "/etc/hostname",
        closes: "hostname category (file view; gethostname needs a UTS sethostname hook zandbox does not expose yet)",
        breakage: "apps displaying or keying state to the hostname see the generic name",
    },
];

fn valid_machine_id(s: &str) -> bool {
    let s = s.trim();
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Read a persisted synthetic machine-id if present. A symlink,
/// non-regular file, or unreadable/malformed file is an error, never
/// a reason to silently rotate the ID.
fn read_synthetic_id(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to follow symlink at synthetic machine-id path {}",
                    path.display()
                );
            }
            if !meta.file_type().is_file() {
                bail!(
                    "synthetic machine-id path {} is not a regular file",
                    path.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| {
                format!("stat existing synthetic machine-id at {}", path.display())
            });
        }
    }
    let text = fs::read_to_string(path).with_context(|| {
        format!(
            "read existing synthetic machine-id at {} (refusing to rotate it)",
            path.display()
        )
    })?;
    let id = text.trim().to_string();
    if valid_machine_id(&id) {
        Ok(Some(id))
    } else {
        bail!(
            "existing synthetic machine-id at {} is malformed; refusing to silently rotate it (delete it to regenerate)",
            path.display()
        )
    }
}

/// Read/write one normalize output without following a symlink in place.
fn write_safe(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to follow symlink at {}", path.display());
            }
            if !meta.file_type().is_file() {
                bail!("{} is not a regular file", path.display());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {} without following symlinks", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    file.sync_data().ok();
    Ok(())
}

/// Read the persisted per-app synthetic machine-id, or generate and
/// persist a fresh random one (0600). Never derived from the real
/// machine-id, so it cannot be correlated back to the host.
pub fn synthetic_machine_id(path: &Path) -> Result<String> {
    if let Some(existing) = read_synthetic_id(path)? {
        return Ok(existing);
    }
    let mut buf = [0u8; 16];
    fs::File::open("/dev/urandom")
        .context("open /dev/urandom for synthetic machine-id")?
        .read_exact(&mut buf)
        .context("read /dev/urandom for synthetic machine-id")?;
    let id: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(format!("{id}\n").as_bytes())
                .with_context(|| format!("write {}", path.display()))?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.sync_data().ok();
            Ok(id)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_synthetic_id(path)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "synthetic machine-id at {} vanished during creation",
                    path.display()
                )
            }),
        Err(e) => {
            Err(e).with_context(|| format!("create synthetic machine-id at {}", path.display()))
        }
    }
}

/// Fragment JSON for `bhote fingerprint-mask show`.
pub fn fragment_json(spec: &FingerprintMaskSpec) -> Result<serde_json::Value> {
    let active = active_masks(spec)?;
    let active_ids: Vec<&str> = active.iter().map(|m| m.id).collect();
    Ok(serde_json::json!({
        "schema": SCHEMA,
        "kind": "fingerprint_mask_fragment",
        "profile_field": {
            "fingerprint_mask": {
                "enabled": true,
                "opt_out": spec.opt_out,
                "opt_in": spec.opt_in,
                "normalize": spec.normalize,
            }
        },
        "active_masks": active.iter().map(|m| serde_json::json!({
            "id": m.id, "paths": m.paths, "closes": m.closes, "breakage": m.breakage,
        })).collect::<Vec<_>>(),
        "inactive_masks": MASKS.iter().filter(|m| !active_ids.contains(&m.id)).map(|m| serde_json::json!({
            "id": m.id, "paths": m.paths, "closes": m.closes, "breakage": m.breakage,
            "default_on": m.default_on,
        })).collect::<Vec<_>>(),
        "deny_read": denied_paths(spec)?,
        "normalize_binds": if spec.normalize { serde_json::json!(NORMALIZE_BINDS) } else { serde_json::json!([]) },
        "generic_hostname": GENERIC_HOSTNAME,
        "enforcement": "Landlock read-allowlist exclusion via bhote run (requires --allow-ro/profile allow_read not covering any deny_read path; readonly_root cannot subtract). Normalize bind-mounts and UTS sethostname wait for a zandbox bind API: originals are denied meanwhile and `fingerprint-mask materialize` writes the generic files for a bind-capable launcher. Netns MAC/gateway hiding waits for egress veth/nft wiring.",
    }))
}

/// Write the generic normalize files + manifest into `out`.
/// The synthetic machine-id persists across calls (same app, same
/// ID); the generic files are rewritten each time.
pub fn materialize(app: &str, out: &Path) -> Result<serde_json::Value> {
    if app.is_empty() || app.contains('/') {
        bail!("invalid app name `{app}`");
    }
    match fs::symlink_metadata(out) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink output directory {}", out.display());
            }
            if !meta.file_type().is_dir() {
                bail!("output path {} is not a directory", out.display());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", out.display())),
    }
    let machine_id = synthetic_machine_id(&out.join("machine-id"))?;
    write_safe(
        &out.join("os-release"),
        GENERIC_OS_RELEASE.as_bytes(),
        0o644,
    )?;
    write_safe(
        &out.join("resolv.conf"),
        GENERIC_RESOLV_CONF.as_bytes(),
        0o644,
    )?;
    write_safe(&out.join("hosts"), GENERIC_HOSTS.as_bytes(), 0o644)?;
    write_safe(
        &out.join("hostname"),
        format!("{GENERIC_HOSTNAME}\n").as_bytes(),
        0o644,
    )?;
    // UTC tzfile: copy the system zoneinfo so the bind target is a
    // real TZif file, not a symlink a sandbox could resolve outward.
    let utc_src = ["/usr/share/zoneinfo/UTC", "/usr/share/zoneinfo/Etc/UTC"]
        .iter()
        .map(Path::new)
        .find(|p| p.is_file());
    let localtime = match utc_src {
        Some(src) => {
            let bytes =
                fs::read(src).with_context(|| format!("read UTC zoneinfo {}", src.display()))?;
            write_safe(&out.join("localtime"), &bytes, 0o644)?;
            "utc"
        }
        None => bail!(
            "no UTC zoneinfo found under /usr/share/zoneinfo; cannot materialize localtime bind"
        ),
    };
    let binds: Vec<serde_json::Value> = NORMALIZE_BINDS
        .iter()
        .map(|b| {
            serde_json::json!({
                "name": b.name,
                "source": out.join(b.name).display().to_string(),
                "target": b.target,
                "closes": b.closes,
                "breakage": b.breakage,
            })
        })
        .collect();
    let manifest = serde_json::json!({
        "schema": SCHEMA,
        "kind": "normalize_binds",
        "app": app,
        "generic_hostname": GENERIC_HOSTNAME,
        "localtime": localtime,
        "binds": binds,
        "note": "bind each source read-only over its target (systemd BindReadOnlyPaths= or a future zandbox bind API); bhote run denies the originals until then. The synthetic machine-id value is in the machine-id file (0600), not repeated here.",
    });
    // machine-id is deliberately not echoed into the manifest/log.
    let _ = &machine_id;
    write_safe(
        &out.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?.as_bytes(),
        0o644,
    )?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> FingerprintMaskSpec {
        FingerprintMaskSpec {
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn default_set_covers_design_sources() {
        let spec = enabled();
        let denied = denied_paths(&spec).unwrap();
        for expect in [
            "/etc/machine-id",
            "/sys/class/dmi",
            "/sys/firmware",
            "/sys/class/bluetooth",
            "/sys/class/power_supply",
            "/proc/sys/kernel/random/boot_id",
            "/proc/driver",
            "/sys/kernel/security",
            "/dev/kvm",
            "/dev/input",
            "/etc/os-release",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/localtime",
            "/proc/sys/kernel/hostname",
        ] {
            assert!(denied.contains(&expect), "missing {expect} in {denied:?}");
        }
        // Opt-in masks stay off by default (display/net breakage).
        for absent in [
            "/sys/class/drm",
            "/proc/net",
            "/sys/class/net",
            "/sys/bus/pci",
        ] {
            assert!(!denied.contains(&absent), "opt-in {absent} on by default");
        }
        // Every mask documents breakage.
        assert!(
            MASKS
                .iter()
                .all(|m| !m.breakage.is_empty() && !m.closes.is_empty())
        );
    }

    #[test]
    fn opt_in_out_and_unknown_ids() {
        let mut spec = enabled();
        spec.opt_in = vec!["drm-edid".into()];
        spec.opt_out = vec!["power-supply".into()];
        let denied = denied_paths(&spec).unwrap();
        assert!(denied.contains(&"/sys/class/drm"));
        assert!(!denied.contains(&"/sys/class/power_supply"));

        let mut bad = enabled();
        bad.opt_out = vec!["dmi-typo".into()];
        assert!(active_masks(&bad).is_err());

        let mut conflict = enabled();
        conflict.opt_in = vec!["proc-net".into()];
        conflict.opt_out = vec!["proc-net".into()];
        assert!(active_masks(&conflict).is_err());

        let dormant = FingerprintMaskSpec {
            opt_out: vec!["dmi".into()],
            ..Default::default()
        };
        assert!(active_masks(&dormant).is_err());
        assert!(
            denied_paths(&FingerprintMaskSpec::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn normalize_off_drops_originals_but_keeps_masks() {
        let mut spec = enabled();
        spec.normalize = false;
        let denied = denied_paths(&spec).unwrap();
        assert!(denied.contains(&"/sys/class/dmi"));
        assert!(!denied.contains(&"/etc/os-release"));
        // machine-id mask still denies its own paths.
        assert!(denied.contains(&"/etc/machine-id"));
    }

    #[test]
    fn covering_paths_are_componentwise() {
        assert!(path_covers(Path::new("/sys"), Path::new("/sys/class/dmi")));
        assert!(path_covers(
            Path::new("/sys/class/dmi"),
            Path::new("/sys/class/dmi")
        ));
        assert!(path_covers(
            Path::new("/sys/class/dmi/id"),
            Path::new("/sys/class/dmi")
        ));
        assert!(!path_covers(
            Path::new("/sys/class/dmi2"),
            Path::new("/sys/class/dmi")
        ));
        assert!(!path_covers(
            Path::new("/etc/machine-idx"),
            Path::new("/etc/machine-id")
        ));
        assert!(!path_covers(Path::new("/usr"), Path::new("/sys/class/dmi")));
    }

    #[test]
    fn validate_launch_fails_closed() {
        let spec = enabled();
        // No allowlist: readonly_root cannot subtract.
        assert!(validate_launch(&spec, &[], &[], false).is_err());
        // best-effort would skip Landlock.
        assert!(validate_launch(&spec, &[PathBuf::from("/usr/bin")], &[], true).is_err());
        // Allowlist covering a mask re-opens it.
        assert!(validate_launch(&spec, &[PathBuf::from("/sys")], &[], false).is_err());
        assert!(
            validate_launch(
                &spec,
                &[PathBuf::from("/usr/bin")],
                &[PathBuf::from("/etc")],
                false
            )
            .is_err()
        );
        // Even /usr is too broad: it covers /usr/lib/os-release.
        assert!(validate_launch(&spec, &[PathBuf::from("/usr")], &[], false).is_err());
        // `..`/`.` spellings are normalized before comparison.
        assert!(validate_launch(&spec, &[PathBuf::from("/usr/bin/../lib")], &[], false).is_err());
        assert!(validate_launch(&spec, &[PathBuf::from("/tmp/../usr")], &[], false).is_err());
        // Narrow allowlist passes; disabled spec is unchanged behaviour.
        assert!(validate_launch(&spec, &[PathBuf::from("/usr/bin")], &[], false).is_ok());
        assert!(validate_launch(&FingerprintMaskSpec::default(), &[], &[], true).is_ok());
    }

    #[test]
    fn validate_launch_resolves_symlink_aliases() {
        let base = std::env::temp_dir().join(format!("bhote-fmask-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let link = base.join("sneaky");
        std::os::unix::fs::symlink("/", &link).unwrap();
        let spec = enabled();
        // A symlink to / would re-open every masked path.
        assert!(validate_launch(&spec, std::slice::from_ref(&link), &[], false).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn materialize_writes_generic_files_and_persists_id() {
        let base = std::env::temp_dir().join(format!("bhote-fmask-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let manifest = materialize("demo-app", &base).unwrap();
        assert_eq!(manifest["app"], "demo-app");
        assert_eq!(manifest["generic_hostname"], GENERIC_HOSTNAME);
        let id1 = fs::read_to_string(base.join("machine-id")).unwrap();
        assert!(valid_machine_id(&id1), "{id1}");
        assert_eq!(
            fs::metadata(base.join("machine-id"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Manifest must not echo the synthetic ID.
        assert!(!manifest.to_string().contains(id1.trim()));
        assert!(
            fs::read_to_string(base.join("os-release"))
                .unwrap()
                .contains("ID=linux")
        );
        assert!(
            fs::read_to_string(base.join("hosts"))
                .unwrap()
                .contains("localhost")
        );
        assert!(
            fs::read_to_string(base.join("resolv.conf"))
                .unwrap()
                .contains("nameserver")
        );
        assert_eq!(
            fs::read_to_string(base.join("hostname")).unwrap().trim(),
            GENERIC_HOSTNAME
        );
        assert!(base.join("localtime").is_file());
        // Second materialize keeps the same per-app ID.
        materialize("demo-app", &base).unwrap();
        assert_eq!(fs::read_to_string(base.join("machine-id")).unwrap(), id1);
        // A different app dir gets a different ID.
        let other = base.join("other");
        materialize("other-app", &other).unwrap();
        assert_ne!(fs::read_to_string(other.join("machine-id")).unwrap(), id1);
        // Malformed persisted ID fails closed instead of rotating.
        fs::write(base.join("machine-id"), "not-an-id\n").unwrap();
        assert!(materialize("demo-app", &base).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn materialize_refuses_symlinks_and_unreadable_ids() {
        let base = std::env::temp_dir().join(format!("bhote-fmask-safe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim");
        fs::write(&victim, "do-not-touch\n").unwrap();
        // Symlinked machine-id must not be read or overwritten.
        std::os::unix::fs::symlink(&victim, base.join("machine-id")).unwrap();
        assert!(materialize("demo-app", &base).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch\n");
        fs::remove_file(base.join("machine-id")).unwrap();
        // Non-regular machine-id is an error, not a rotation.
        fs::create_dir(base.join("machine-id")).unwrap();
        assert!(materialize("demo-app", &base).is_err());
        fs::remove_dir(base.join("machine-id")).unwrap();
        // Symlinked generic output is refused too.
        fs::write(base.join("os-release"), "real\n").unwrap();
        std::os::unix::fs::symlink(&victim, base.join("hosts")).unwrap();
        assert!(materialize("demo-app", &base).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch\n");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fragment_json_shape() {
        let mut spec = enabled();
        spec.opt_in = vec!["drm-edid".into()];
        let v = fragment_json(&spec).unwrap();
        assert_eq!(v["schema"], SCHEMA);
        assert_eq!(v["profile_field"]["fingerprint_mask"]["enabled"], true);
        assert!(
            v["active_masks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == "drm-edid")
        );
        assert!(
            v["deny_read"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "/sys/class/drm")
        );
        assert!(
            v["normalize_binds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["target"] == "/etc/machine-id")
        );
    }
}
