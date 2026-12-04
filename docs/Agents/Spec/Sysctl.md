# Sysctl

One optional `sysctl { setting "net.ipv6.conf.all.disable_ipv6" [ "1" ] }` block per Debian host manages kernel parameters. Each value is a nonempty token list; tokens are nonempty with no whitespace or `=`. Reject duplicate keys, empty/whitespace/`=` keys, empty dotted components, `/`, globs (`*`, `?`, `[`) and a leading `-`. Scalar strings are shorthand for a single token.

The helper checks its managed path once, refusing links and special files, and owns only `/etc/sysctl.d/90-dorothy.conf`. It atomically writes a managed header and sorted `key = token token` lines with root:root 0644 ownership/mode, refuses a masked systemd-sysctl unit, and restarts on file or live drift. Verification splits `/proc/sys` values on whitespace and compares tokens; restart exit status is not the verdict. Any exception after publication restores the previous bytes or removes a newly created file before raising; failures name differing keys without values and include restart stderr only on failure. Read reports only synchronization drift.

Delete removes the managed file and restarts `systemd-sysctl.service`. Removed settings are not reset: live values can remain until reboot (or another configuration changes them). This resource does not manage boot parameters or other sysctl files.

Tests cover DSL validation/single-block cardinality, deterministic rendering, temp-root apply/read/delete, failed restart/verification, file/live drift and provider lifecycle/diff. Build the solution and run the Dorothy test projects; never operate on real hosts during tests.
