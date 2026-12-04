# Sysctl

One optional `sysctl { setting "net.ipv6.conf.all.disable_ipv6" "1" }` block per Debian host manages kernel parameters. Reject duplicate keys, empty text, whitespace and `=` in keys or values; dotted key components must be nonempty, with no `/`, glob characters (`*`, `?`, `[`) or leading `-`.

The native helper owns only `/etc/sysctl.d/90-dorothy.conf`, refusing links and special files. Apply atomically writes sorted settings with a managed header and root:root 0644 permissions, restarts `systemd-sysctl.service` on content or live drift, then verifies declared `/proc/sys` values. Verification decides success even if restart exits nonzero; failures name differing keys without values and include restart stderr. Failed verification removes a newly created file, not a pre-existing one. Read reports only synchronization drift, never observed values.

Delete removes the managed file and restarts `systemd-sysctl.service`. Removed settings are not reset: live values can remain until reboot (or another configuration changes them). This resource does not manage boot parameters or other sysctl files.

Tests cover DSL validation/single-block cardinality, deterministic rendering, temp-root apply/read/delete, failed restart/verification, file/live drift and provider lifecycle/diff. Build the solution and run the Dorothy test projects; never operate on real hosts during tests.
