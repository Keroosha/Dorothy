# Kernel command line

- `debian { kernelCmdline { "ipv6.disable=1" } }` declares at most one ordered parameter list per host. Reject duplicate parameters, empty values, whitespace, quotes, `$`, and backslashes.
- Own only `/etc/default/grub.d/90-dorothy.cfg`, root:root 0644, atomically replaced with a short managed header and an append to `GRUB_CMDLINE_LINUX`. Preserve other GRUB files and inherited parameters.
- Apply requires `update-grub`, regenerates after a content change, and verifies every declared parameter on every generated `linux` line. Read observes file/metadata and generated boot-entry drift without mutation; a retry repairs failed generation. Delete removes the drop-in and regenerates GRUB, including on retries.
- `rebootRequired` is true while any desired parameter is absent from `/proc/cmdline`; delete reports whether any formerly managed parameter remains active. Refresh recomputes this output after a reboot without treating pending reboot as configuration drift.
- Reboot is a manual operator step. Dorothy never reboots. Pulumi deletion removes resource outputs, so deletion also emits a manual-reboot warning when required.
- Test validation, rendering, temp-root apply/read/delete with fake `update-grub`, drift, generation failures and running-command-line transitions. No managed host is contacted.
