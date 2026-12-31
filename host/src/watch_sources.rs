//! Which of the canonical fingerprint sources `bhote watch` can see,
//! and where each one lives on disk.
//!
//! Every id in `fingerprint::SOURCES` is in exactly one of three
//! places here (a test keeps it that way): `FILES` when reading the
//! source means opening a file fanotify can mark, `NOT_FILES` when it
//! does not (with the reason), or the `web_*` group, which happens
//! inside a browser page. A source added to the shared table without a
//! decision here fails the build's tests instead of going unwatched.

use std::fs;
use std::path::{Path, PathBuf};

use crate::fingerprint;

/// Where to look for one source.
#[derive(Debug, Clone, Copy)]
pub enum At {
    /// One fixed file.
    File(&'static str),
    /// `dir/*/child`, for whatever devices exist.
    Each(&'static str, &'static str),
    /// Files directly inside `dir` whose name starts with the prefix.
    Named(&'static str, &'static str),
    /// Listing the directory is itself the read.
    Listing(&'static str),
    /// A device node, watched without ever being opened: opening a TPM
    /// node to resolve an event could lock out its real user.
    Device(&'static str),
}

/// Sources that are file reads on Linux.
#[rustfmt::skip]
pub const FILES: &[(&str, &[At])] = &[
    ("machine_id", &[At::File("/etc/machine-id"), At::File("/var/lib/dbus/machine-id")]),
    ("dmi", &[
        At::File("/sys/class/dmi/id/product_uuid"),
        At::File("/sys/class/dmi/id/product_serial"),
        At::File("/sys/class/dmi/id/board_serial"),
        At::File("/sys/class/dmi/id/chassis_serial"),
        At::File("/sys/class/dmi/id/product_name"),
        At::File("/sys/class/dmi/id/sys_vendor"),
        At::File("/sys/class/dmi/id/bios_version"),
        // What dmidecode reads instead of the files above.
        At::File("/sys/firmware/dmi/tables/DMI"),
        At::File("/sys/firmware/dmi/tables/smbios_entry_point"),
    ]),
    ("tpm", &[At::Each("/sys/class/tpm", "tpm_version_major"), At::Device("/dev/tpm0"), At::Device("/dev/tpmrm0")]),
    ("gpu_uuid", &[At::Each("/proc/driver/nvidia/gpus", "information")]),
    ("display_edid", &[At::Each("/sys/class/drm", "edid")]),
    ("mac_address", &[At::Each("/sys/class/net", "address")]),
    ("battery", &[At::Each("/sys/class/power_supply", "serial_number")]),
    ("luks_uuid", &[At::Each("/sys/class/block", "dm/uuid")]),
    ("boot_id", &[At::File("/proc/sys/kernel/random/boot_id")]),
    ("efivars", &[At::Named("/sys/firmware/efi/efivars", "SecureBoot-")]),
    ("acpi_tables", &[At::Named("/sys/firmware/acpi/tables", "")]),
    ("block_device", &[
        At::Each("/sys/class/block", "serial"),
        At::Each("/sys/class/block", "wwid"),
        At::Each("/sys/class/block", "device/serial"),
        At::Each("/sys/class/block", "device/wwid"),
        At::Each("/sys/class/block", "device/model"),
    ]),
    ("bluetooth", &[At::Listing("/sys/class/bluetooth"), At::Each("/sys/class/bluetooth", "address")]),
    ("container_probe", &[At::File("/run/.containerenv"), At::File("/.dockerenv"), At::File("/.flatpak-info")]),
    ("cgroup_probe", &[At::File("/proc/1/cgroup")]),
    ("hypervisor_probe", &[At::Device("/dev/kvm")]),
    ("kernel_lockdown", &[At::File("/sys/kernel/security/lockdown")]),
    ("kernel_taint", &[At::File("/proc/sys/kernel/tainted")]),
    ("hosts_file", &[At::File("/etc/hosts")]),
    ("os_release", &[At::File("/etc/os-release"), At::File("/usr/lib/os-release")]),
    ("kernel_release", &[At::File("/proc/sys/kernel/osrelease")]),
    ("uptime", &[At::File("/proc/uptime")]),
    ("cpuinfo", &[At::File("/proc/cpuinfo")]),
    ("meminfo", &[At::File("/proc/meminfo")]),
    ("hostname", &[At::File("/proc/sys/kernel/hostname"), At::File("/etc/hostname")]),
    ("resolv_conf", &[At::File("/etc/resolv.conf")]),
    ("localtime", &[At::File("/etc/localtime")]),
    ("gpu_driver", &[At::File("/sys/module/nvidia/version")]),
    ("wsl_probe", &[At::File("/proc/sys/fs/binfmt_misc/WSLInterop")]),
    ("pci_devices", &[
        At::File("/proc/bus/pci/devices"),
        At::Each("/sys/bus/pci/devices", "config"),
        At::Each("/sys/bus/pci/devices", "vendor"),
    ]),
];

/// Linux sources with no file to mark, and why. `web_*` sources are
/// not listed one by one: they run inside a page, not against a file.
#[rustfmt::skip]
pub const NOT_FILES: &[(&str, &str)] = &[
    ("keyring", "a D-Bus request; the key-storage service reads its own file"),
    ("anti_debug", "/proc/self/status is a separate file for every process, so it cannot be marked ahead of time"),
    ("proc_maps", "/proc/self/maps is a separate file for every process, so it cannot be marked ahead of time"),
    ("input_activity", "events counted inside the app; `bhote input-watch` covers the input devices"),
    ("net_tcp", "/proc/net is recreated for each lookup, so a mark on it never fires (measured)"),
    ("net_arp", "/proc/net is recreated for each lookup, so a mark on it never fires (measured)"),
    ("ssh_env", "environment variables, already in the process's own memory"),
    ("devtools_probe", "environment variables and command-line flags"),
    ("username", "a library call; the file behind it, /etc/passwd, is opened by nearly every program"),
    ("session_env", "environment variables, already in the process's own memory"),
    ("locale_env", "environment variables, already in the process's own memory"),
    ("proxy_env", "environment variables, already in the process's own memory"),
];

/// How an event on a target is delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    File,
    Listing,
    Device,
}

/// One concrete thing to watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Canonical source id, or `unknown` for an operator's own `--path`.
    pub source: &'static str,
    /// The path as people know it. The kernel reports the resolved one
    /// (`/sys/class/net/eth0/address` comes back as
    /// `/sys/devices/pci…/net/eth0/address`), so events are matched to
    /// targets by inode, never by this spelling.
    pub path: PathBuf,
    pub via: Via,
}

/// Sources that ordinary programs read all day: every category field
/// (severity `low` in the shared table) plus two that are routine in
/// practice, name lookups and PCI enumeration by graphics drivers. One
/// such read says nothing, so `watch` counts them and warns on the
/// sweep instead.
pub fn is_routine(id: &str) -> bool {
    matches!(id, "hosts_file" | "pci_devices")
        || fingerprint::source_by_id(id).is_some_and(|s| s.severity == "low")
}

fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

fn children(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    found.sort();
    found
}

/// The default set as (existing targets, missing fixed paths). Sources
/// where one read means something come first, so that a kernel limit on
/// the number of marks costs routine sources before stable hardware
/// IDs. `root` is `/` except in tests, which build a small fake tree.
pub fn default_targets(root: &Path) -> (Vec<Target>, Vec<PathBuf>) {
    let mut targets: Vec<Target> = Vec::new();
    let mut missing = Vec::new();
    let mut add = |source: &'static str, path: PathBuf, via: Via| {
        if !targets.iter().any(|t| t.path == path) {
            targets.push(Target { source, path, via });
        }
    };
    let (quiet, routine): (Vec<_>, Vec<_>) =
        FILES.iter().copied().partition(|(id, _)| !is_routine(id));
    for (id, places) in quiet.into_iter().chain(routine) {
        for at in places {
            match at {
                At::File(p) | At::Device(p) | At::Listing(p) => {
                    let path = under(root, p);
                    let via = match at {
                        At::Device(_) => Via::Device,
                        At::Listing(_) => Via::Listing,
                        _ => Via::File,
                    };
                    if path.exists() {
                        add(id, path, via);
                    } else {
                        missing.push(path);
                    }
                }
                At::Each(dir, child) => {
                    for device in children(&under(root, dir)) {
                        // Loopback's address is a constant, not an ID.
                        if id == "mac_address" && device.ends_with("lo") {
                            continue;
                        }
                        let path = device.join(child);
                        if path.is_file() {
                            add(id, path, Via::File);
                        }
                    }
                }
                At::Named(dir, prefix) => {
                    for path in children(&under(root, dir)) {
                        let named = path
                            .file_name()
                            .is_some_and(|n| n.to_string_lossy().starts_with(prefix));
                        if named && path.is_file() {
                            add(id, path, Via::File);
                        }
                    }
                }
            }
        }
    }
    (targets, missing)
}

/// Source id from a path alone, for `--path` files and for children of
/// a `--path` directory. Accepts both the `/sys/class/…` spelling and
/// the `/sys/devices/…` one the kernel resolves it to. Anything else is
/// `unknown`, never a made-up source.
pub fn source_for(path: &Path) -> &'static str {
    let p = path.to_string_lossy();
    for (id, places) in FILES {
        for at in *places {
            if let At::File(known) | At::Device(known) | At::Listing(known) = at
                && p == *known
            {
                return id;
            }
        }
    }
    // Anywhere in the path, so a copy of the tree (a chroot, the trap
    // decoys) is named the same way.
    let sys = p.contains("/sys/");
    if p.ends_with("/machine-id") {
        "machine_id"
    } else if p.ends_with("random/boot_id") {
        "boot_id"
    } else if sys && p.contains("/dmi/") {
        "dmi"
    } else if sys && p.contains("/drm/") && p.ends_with("/edid") {
        "display_edid"
    } else if sys && p.contains("/power_supply/") {
        "battery"
    } else if sys && p.contains("/tpm/") {
        "tpm"
    } else if sys && p.contains("/net/") && p.ends_with("/address") {
        "mac_address"
    } else if p.ends_with("/dm/uuid") {
        "luks_uuid"
    } else if sys
        && (p.contains("/block/") || p.contains("/nvme/"))
        && ["/serial", "/wwid", "/model"]
            .iter()
            .any(|s| p.ends_with(s))
    {
        "block_device"
    } else if p.contains("/driver/nvidia/") {
        "gpu_uuid"
    } else if sys && (p.contains("/efivars/") || p.contains("/firmware/efi/")) {
        "efivars"
    } else if sys && p.contains("/firmware/acpi/") {
        "acpi_tables"
    } else if sys && p.contains("/bluetooth/") {
        "bluetooth"
    } else if sys && p.contains("/pci") && ["/config", "/vendor"].iter().any(|s| p.ends_with(s)) {
        "pci_devices"
    } else if p.starts_with("/usr/share/zoneinfo/") {
        "localtime"
    } else {
        "unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_source_has_a_coverage_decision() {
        let files: Vec<&str> = FILES.iter().map(|(id, _)| *id).collect();
        let not: Vec<&str> = NOT_FILES.iter().map(|(id, _)| *id).collect();
        for s in fingerprint::SOURCES {
            let places = [
                files.contains(&s.id),
                not.contains(&s.id),
                fingerprint::is_web_source(s.id),
            ];
            assert_eq!(
                places.iter().filter(|p| **p).count(),
                1,
                "{} needs exactly one coverage decision",
                s.id
            );
        }
        for id in files.iter().chain(&not) {
            assert!(
                fingerprint::source_by_id(id).is_some(),
                "{id} is not a source"
            );
        }
        // The numbers docs/WATCH.md quotes.
        assert_eq!((files.len(), not.len()), (30, 12));
    }

    #[test]
    fn watch_docs_quote_the_table() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/WATCH.md");
        let doc = fs::read_to_string(path).unwrap();
        for (id, _) in FILES {
            assert!(doc.contains(&format!("`{id}`")), "WATCH.md omits {id}");
        }
        for (id, _) in NOT_FILES {
            assert!(
                doc.contains(&format!("| `{id}` |")),
                "WATCH.md omits why {id} is not seen"
            );
        }
    }

    #[test]
    fn kernel_resolved_paths_keep_their_source() {
        for (path, expected) in [
            // As typed.
            ("/etc/machine-id", "machine_id"),
            ("/proc/sys/kernel/random/boot_id", "boot_id"),
            ("/sys/class/dmi/id/product_uuid", "dmi"),
            ("/sys/class/drm/card0-DP-1/edid", "display_edid"),
            ("/sys/class/power_supply/BAT0/serial_number", "battery"),
            ("/sys/class/tpm/tpm0/tpm_version_major", "tpm"),
            ("/sys/class/net/eth0/address", "mac_address"),
            ("/sys/class/block/dm-0/dm/uuid", "luks_uuid"),
            ("/sys/class/block/sda/device/serial", "block_device"),
            (
                "/proc/driver/nvidia/gpus/0000:01:00.0/information",
                "gpu_uuid",
            ),
            (
                "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                "efivars",
            ),
            ("/sys/kernel/security/lockdown", "kernel_lockdown"),
            ("/proc/sys/kernel/hostname", "hostname"),
            // As the kernel reports the same files.
            ("/sys/devices/virtual/net/lo/address", "mac_address"),
            (
                "/sys/devices/pci0000:00/0000:00:1f.6/net/eth0/address",
                "mac_address",
            ),
            ("/sys/devices/virtual/dmi/id/product_uuid", "dmi"),
            (
                "/sys/devices/pci0000:00/0000:00:02.0/drm/card0/card0-DP-1/edid",
                "display_edid",
            ),
            (
                "/sys/devices/LNXSYSTM:00/PNP0C0A:00/power_supply/BAT0/serial_number",
                "battery",
            ),
            (
                "/sys/devices/platform/MSFT0101:00/tpm/tpm0/tpm_version_major",
                "tpm",
            ),
            ("/sys/devices/virtual/block/dm-0/dm/uuid", "luks_uuid"),
            (
                "/sys/devices/pci0000:00/0000:00:1d.0/0000:03:00.0/nvme/nvme0/serial",
                "block_device",
            ),
            ("/sys/devices/pci0000:00/0000:00:02.0/config", "pci_devices"),
            ("/usr/share/zoneinfo/Etc/UTC", "localtime"),
            ("/srv/traps/sys/class/dmi/id/product_serial", "dmi"),
        ] {
            assert_eq!(source_for(Path::new(path)), expected, "{path}");
            assert!(fingerprint::source_by_id(expected).is_some(), "{expected}");
        }
        for path in ["/etc/passwd", "/srv/net/x/address", "/home/u/tpm/notes"] {
            assert_eq!(source_for(Path::new(path)), "unknown", "{path}");
        }
    }

    #[test]
    fn default_set_is_unique_and_puts_routine_sources_last() {
        let (targets, missing) = default_targets(Path::new("/"));
        assert!(targets.iter().all(|t| t.path.exists()));
        assert!(missing.iter().all(|p| !p.exists()));
        let mut paths: Vec<_> = targets.iter().map(|t| &t.path).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), targets.len());
        let first_routine = targets.iter().position(|t| is_routine(t.source));
        let last_notable = targets.iter().rposition(|t| !is_routine(t.source));
        if let (Some(r), Some(n)) = (first_routine, last_notable) {
            assert!(n < r, "a mark limit must cost routine sources first");
        }
        for id in ["machine_id", "dmi", "mac_address", "boot_id", "tpm"] {
            assert!(!is_routine(id), "{id}");
        }
        for id in ["hosts_file", "resolv_conf", "localtime", "cpuinfo"] {
            assert!(is_routine(id), "{id}");
        }
    }
}
