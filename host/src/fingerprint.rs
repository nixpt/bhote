//! Linux fingerprint-source pattern pack (Wave 1 of the Linux guards
//! design): one table of general identity sources any program can read
//! on Linux, shared by the install gate here and mirrored in
//! `src/scanner.crush` (a parity test below keeps the two in step).
//!
//! Reading one source is usually innocent — a backup tool reads the
//! machine ID, a game reads the GPU model. The signal is the *sweep*:
//! many distinct sources referenced by one artifact. Each source
//! therefore carries a weight (stable hardware IDs above category
//! fields like distro/locale), and scanners report the distinct-source
//! count as `fingerprint_sweep_count` — the same field name
//! `bhote classify` already consumes — plus the source list.
//!
//! General indicators only: sources and behavior, no company or
//! product targeting. Static string matching only; constructed or
//! obfuscated paths are invisible here by design (runtime guards and
//! egress correlation are later waves).

/// One fingerprint source: a stable `id` (finding kind is
/// `fingerprint_<id>`), severity, scoring weight, whether it is a
/// stable hardware identifier, a human label, and lowercase needles
/// matched case-insensitively against artifact text.
#[derive(Debug, Clone, Copy)]
pub struct Source {
    pub id: &'static str,
    pub severity: &'static str,
    pub weight: u32,
    pub stable_id: bool,
    pub label: &'static str,
    pub needles: &'static [&'static str],
}

const fn src(
    id: &'static str,
    severity: &'static str,
    weight: u32,
    stable_id: bool,
    label: &'static str,
    needles: &'static [&'static str],
) -> Source {
    Source {
        id,
        severity,
        weight,
        stable_id,
        label,
        needles,
    }
}

/// The pattern pack. Order is report order for `fingerprint_sources`:
/// stable hardware IDs first, then posture/probing, then category
/// fields. Needles are longest-first so evidence names the most
/// specific match. Mirrored in `src/scanner.crush`
/// (`fingerprint_sources_table`); keep both in step.
#[rustfmt::skip]
pub const SOURCES: &[Source] = &[
    src("machine_id", "high", 25, true, "machine ID", &["/etc/machine-id", "dbus/machine-id"]),
    src("dmi", "high", 20, true, "DMI/hardware serial", &["/sys/class/dmi", "class/dmi", "dmidecode", "product_uuid", "product_serial", "board_serial"]),
    src("tpm", "high", 25, true, "TPM device/version", &["/sys/class/tpm", "class/tpm", "tpm_version", "/dev/tpm", "tpm2_"]),
    src("gpu_uuid", "high", 25, true, "GPU UUID", &["driver/nvidia/gpus", "driver/nvidia", "nvidia/gpus"]),
    src("display_edid", "high", 20, true, "display EDID/monitor serial", &["class/drm", "edid"]),
    src("mac_address", "high", 20, true, "network adapter MAC", &["class/net", "getifaddrs"]),
    src("battery", "medium", 15, true, "battery serial/power supply", &["class/power_supply", "power_supply"]),
    src("luks_uuid", "high", 20, true, "disk-encryption (LUKS) UUID", &["dm/uuid", "cryptsetup"]),
    src("boot_id", "medium", 15, false, "boot session ID", &["random/boot_id", "boot_id"]),
    src("efivars", "medium", 15, false, "EFI variables/Secure Boot", &["efivars", "firmware/efi"]),
    src("acpi_tables", "medium", 15, false, "ACPI firmware tables", &["firmware/acpi"]),
    src("block_device", "medium", 10, false, "block device model/serial", &["class/block"]),
    src("pci_devices", "medium", 10, false, "PCI device inventory", &["bus/pci", "lspci"]),
    src("bluetooth", "medium", 10, false, "Bluetooth adapter", &["class/bluetooth"]),
    src("keyring", "medium", 10, false, "key-storage service", &["org.freedesktop.secrets", "gnome-keyring", "safestorage", "kwallet"]),
    src("anti_debug", "medium", 15, false, "debugger-attach check", &["tracerpid"]),
    src("proc_maps", "medium", 10, false, "loaded-library map", &["dl_iterate_phdr", "self/maps"]),
    src("input_activity", "medium", 15, false, "in-app input activity counting", &["before-input-event", "powermonitor", "input-event"]),
    src("container_probe", "medium", 10, false, "container/sandbox probe", &[".containerenv", "flatpak-info", ".dockerenv"]),
    src("cgroup_probe", "medium", 10, false, "cgroup containment probe", &["self/cgroup", "/proc/1/cgroup"]),
    src("hypervisor_probe", "medium", 10, false, "hypervisor/VM probe", &["/dev/kvm"]),
    src("net_tcp", "medium", 10, false, "listening TCP ports table", &["proc/net/tcp"]),
    src("net_arp", "medium", 15, false, "ARP/gateway table", &["proc/net/arp"]),
    src("hosts_file", "medium", 10, false, "hosts file", &["/etc/hosts"]),
    src("ssh_env", "medium", 10, false, "SSH session environment", &["ssh_connection", "ssh_client", "ssh_tty"]),
    src("devtools_probe", "medium", 10, false, "developer-tools/inspector probe", &["node_options", "--inspect"]),
    src("kernel_lockdown", "medium", 10, false, "kernel lockdown mode", &["security/lockdown"]),
    src("kernel_taint", "medium", 10, false, "kernel taint flags", &["kernel/tainted"]),
    src("username", "low", 5, false, "username", &["getpwuid", "userinfo"]),
    src("os_release", "low", 5, false, "distribution ID/version", &["/etc/os-release", "os-release"]),
    src("kernel_release", "low", 5, false, "kernel release", &["kernel/osrelease", "osrelease"]),
    src("uptime", "low", 5, false, "system uptime", &["/proc/uptime"]),
    src("cpuinfo", "low", 5, false, "CPU model/family", &["/proc/cpuinfo", "cpuinfo"]),
    src("meminfo", "low", 5, false, "memory size", &["/proc/meminfo", "memtotal"]),
    src("hostname", "low", 5, false, "hostname", &["kernel/hostname", "/etc/hostname", "gethostname"]),
    src("resolv_conf", "low", 5, false, "DNS resolver config", &["resolv.conf"]),
    src("localtime", "low", 5, false, "timezone", &["/etc/localtime", "zoneinfo"]),
    src("session_env", "low", 5, false, "display server/desktop session", &["xdg_current_desktop", "xdg_session_type", "desktop_session"]),
    src("locale_env", "low", 5, false, "locale", &["resolvedoptions", "lc_messages", "lc_all"]),
    src("proxy_env", "low", 5, false, "proxy environment", &["https_proxy", "http_proxy", "all_proxy"]),
    src("gpu_driver", "low", 5, false, "GPU driver version", &["module/nvidia/version"]),
    src("wsl_probe", "low", 5, false, "WSL environment probe", &["binfmt_misc/wsl", "wslinterop"]),
];

/// A single source matched in one text, with the needle that matched.
#[derive(Debug, Clone, Copy)]
pub struct Hit {
    pub source: &'static Source,
    pub needle: &'static str,
}

/// Match every source against `text` (case-insensitive). At most one
/// hit per source, however many of its needles appear.
pub fn scan_text(text: &str) -> Vec<Hit> {
    let lower = text.to_ascii_lowercase();
    let mut hits = Vec::new();
    for source in SOURCES {
        if let Some(needle) = source.needles.iter().find(|n| lower.contains(**n)) {
            hits.push(Hit { source, needle });
        }
    }
    hits
}

/// Distinct source ids among `ids`, in table order. Unknown ids are
/// dropped, so callers can pass ids recovered from finding kinds.
pub fn distinct_source_ids<'a>(ids: impl Iterator<Item = &'a str>) -> Vec<&'static str> {
    let seen: Vec<&str> = ids.collect();
    SOURCES
        .iter()
        .map(|s| s.id)
        .filter(|id| seen.contains(id))
        .collect()
}

/// Aggregate sweep points for `count` distinct sources, mirroring the
/// classifier's sweep tiers: 2-4 sources is "multiple identity
/// sources" (+10), 5+ is a sweep (+25). A single source scores only
/// its own weight — one read is usually innocent.
pub fn sweep_points(count: usize) -> u32 {
    match count {
        0 | 1 => 0,
        2..=4 => 10,
        _ => 25,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_broad_unique_and_weighted() {
        assert!(SOURCES.len() >= 35, "only {} sources", SOURCES.len());
        let mut ids: Vec<&str> = SOURCES.iter().map(|s| s.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), SOURCES.len(), "duplicate source id");
        for s in SOURCES {
            assert!(!s.needles.is_empty(), "{} has no needles", s.id);
            assert!(
                s.needles.iter().all(|n| *n == n.to_ascii_lowercase()),
                "{} needle not lowercase",
                s.id
            );
            assert!(matches!(s.severity, "low" | "medium" | "high"), "{}", s.id);
            // Stable hardware IDs outweigh every category field.
            if s.stable_id {
                assert!(s.weight >= 15, "{} stable but weight {}", s.id, s.weight);
            }
            if s.severity == "low" {
                assert!(s.weight <= 5, "{} low but weight {}", s.id, s.weight);
            }
        }
    }

    #[test]
    fn sweep_fixture_counts_distinct_sources() {
        // The shared synthetic bundle: exactly 12 distinct sources,
        // however the strings repeat. Same fixture test.sh scans with
        // the Crush scanner; both must report sweep = 12.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../fixtures/fingerprint_bundle/sweep.js"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let hits = scan_text(&text);
        let ids = distinct_source_ids(hits.iter().map(|h| h.source.id));
        assert_eq!(ids.len(), 12, "sources: {ids:?}");
        assert_eq!(hits.len(), 12, "one hit per source: {ids:?}");
        for expected in [
            "machine_id",
            "dmi",
            "gpu_uuid",
            "display_edid",
            "battery",
            "mac_address",
            "boot_id",
            "luks_uuid",
            "efivars",
            "os_release",
            "kernel_lockdown",
            "kernel_taint",
        ] {
            assert!(ids.contains(&expected), "missing {expected}: {ids:?}");
        }
    }

    #[test]
    fn clean_text_and_repeats_do_not_inflate() {
        assert!(scan_text("export function greet(name) { return 'hi ' + name; }").is_empty());
        // Same source via several needles / repeats / case: one hit.
        let hits = scan_text("/ETC/MACHINE-ID /etc/machine-id dbus/machine-id");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source.id, "machine_id");
        assert_eq!(sweep_points(0), 0);
        assert_eq!(sweep_points(1), 0);
        assert_eq!(sweep_points(2), 10);
        assert_eq!(sweep_points(4), 10);
        assert_eq!(sweep_points(5), 25);
        assert_eq!(sweep_points(42), 25);
    }

    #[test]
    fn crush_scanner_table_mirrors_this_one() {
        // scanner.crush carries the same pack for the zero-network
        // capsule; drift between the two tables is a bug.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../src/scanner.crush");
        let crush = std::fs::read_to_string(path).unwrap();
        for s in SOURCES {
            let row = format!(
                "{{\"id\": \"{}\", \"severity\": \"{}\", \"weight\": {},",
                s.id, s.severity, s.weight
            );
            assert!(
                crush.contains(&row),
                "scanner.crush missing row for {}",
                s.id
            );
            for needle in s.needles {
                assert!(
                    crush.contains(&format!("\"{needle}\"")),
                    "scanner.crush missing needle {needle} for {}",
                    s.id
                );
            }
        }
    }
}
