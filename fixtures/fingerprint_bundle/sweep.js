// Synthetic bundle touching exactly 12 distinct fingerprint sources.
// Both scanners must report fingerprint_sweep_count == 12 for this
// directory (see test.sh and host/src/fingerprint.rs tests).
const paths = [
  "/etc/machine-id",
  "/sys/class/dmi/id/product_uuid",
  "/proc/driver/nvidia/gpus/0000:01:00.0/information",
  "/sys/class/drm/card0-eDP-1/edid",
  "/sys/class/power_supply/BAT0/serial_number",
  "/sys/class/net/eth0/address",
  "/proc/sys/kernel/random/boot_id",
  "/sys/devices/virtual/block/dm-0/dm/uuid",
  "/sys/firmware/efi/efivars/SecureBoot-<guid>",
  "/etc/os-release",
  "/sys/kernel/security/lockdown",
  "/proc/sys/kernel/tainted",
];
console.log(paths.length);
