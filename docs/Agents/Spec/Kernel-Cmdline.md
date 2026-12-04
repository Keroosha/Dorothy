# Kernel command line

- `debian { kernelCmdline { "ipv6.disable=1" } }` declares at most one ordered parameter list per host. Tokens must match `^[A-Za-z0-9._,:=/+-]+$`. Validate at DSL/provider/helper entry boundaries, never during rendering.
- Own only `/etc/default/grub.d/90-dorothy.cfg`, root:root 0644, atomically replaced with a short managed header and an append to `GRUB_CMDLINE_LINUX`. Preserve other GRUB files and inherited parameters.
- Apply/delete require `grub-mkconfig`, generate `/boot/grub/grub.cfg.dorothy`, and verify its `10_linux` section has kernel entries (and, on apply, all desired parameters). Ignore other sections. Atomically publish the verified menu with its previous mode; on failure remove the candidate and restore the old drop-in without touching the live menu. Refuse symlinks/special files at managed paths; read never repairs.
- `rebootRequired` reports missing desired tokens; delete reports formerly managed tokens still running. Limitation: shrinking a list does not track removed tokens across refresh; operators must reboot after any removal even if the output is false.
- Reboot is a manual operator step. Dorothy never reboots. Pulumi deletion removes resource outputs, so deletion also emits a manual-reboot warning when required.
- `let deployed = Host.deploy host` returns `{ Packages; RebootRequired }`; export `deployed.RebootRequired` from the Pulumi program.
- Test validation, rendering, temp-root apply/read/delete with fake `grub-mkconfig`, failed candidates, section boundaries and running-command-line transitions. No managed host is contacted.
