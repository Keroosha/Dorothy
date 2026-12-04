# Kernel command line

- `debian { kernelCmdline { "ipv6.disable=1" } }` declares at most one ordered parameter list per host. Tokens must match `^[A-Za-z0-9._,:=/+-]+$`; reject duplicates. Validate at DSL/provider/helper entry boundaries, never during rendering.
- Own only `/etc/default/grub.d/90-dorothy.cfg`, root:root 0644, atomically replaced with a short managed header and an append to `GRUB_CMDLINE_LINUX`. Preserve other GRUB files and inherited parameters.
- Every apply saves the old drop-in and boot menu, runs `update-grub`, and verifies all `/vmlinuz-*` or `/boot/vmlinuz-*` Debian `linux` entries, including recovery but excluding memtest. Failure restores both files. Refuse symlinks/special files at the drop-in and its parents. Read never repairs; delete removes the drop-in and regenerates GRUB.
- `rebootRequired` reports missing desired tokens; delete reports formerly managed tokens still running. Limitation: shrinking a list does not track removed tokens across refresh; operators must reboot after any removal even if the output is false.
- Reboot is a manual operator step. Dorothy never reboots. Pulumi deletion removes resource outputs, so deletion also emits a manual-reboot warning when required.
- `let deployed = Host.deploy host` returns `{ Packages; RebootRequired }`; export `deployed.RebootRequired` from the Pulumi program.
- Test validation, rendering, temp-root apply/read/delete with fake `update-grub`, drift, generation failures and running-command-line transitions. No managed host is contacted.
