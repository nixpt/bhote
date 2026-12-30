# Input watch — keyboard/mouse tracking

Umber-Finch-class reports included keyboard/mouse activity tracking.
bhote detects and contains; a root/kernel keylogger is below this layer.

- `bhote input-watch holders [--allow <proc>] [--json]` — live `/proc/*/fd`
  scan for holders of `/dev/input/*` and `/dev/uinput`. Compositor/logind
  allowlisted; unknown holder + socket = malicious (input + egress).
- `bhote input-watch scan <paths...>` — artifact scan: evdev, uinput,
  XRecord/XInput/XQueryKeymap, libinput, Wayland keyboard/virtual-keyboard,
  EVIOCGRAB; input+network correlation is critical.
- `bhote input-watch profile` — deny_read fragment for
  `bhote.zandbox_profile.v1` (`/dev/input`, `/dev/uinput`); use `--allow-ro`
  strict mode so Landlock truly blocks.
- `bhote input-watch trap-plant <dir>` / `trap-check <dir>` — decoy
  keyboard/mouse canary files; any access/modification is critical.
