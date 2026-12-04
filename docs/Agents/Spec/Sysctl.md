# Sysctl

One optional `sysctl { setting "net.ipv6.conf.all.disable_ipv6" "1" }` block per Debian host manages kernel parameters. Settings use dotted keys; duplicate keys, empty text, whitespace and `=` in keys or values are rejected. Dotted key components must be nonempty and cannot contain `/`.

The native helper owns only `/etc/sysctl.d/90-dorothy.conf`, with a managed-by-Dorothy header, sorted `key=value` lines and root:root 0644 permissions. Apply atomically replaces changed content, restarts `systemd-sysctl.service` on content or live drift, and verifies all declared `/proc/sys` values; failures list mismatches. Read observes file content, permissions and live values without mutation; the provider exposes synchronization drift so refresh followed by preview schedules repair.

Delete removes the managed file and restarts `systemd-sysctl.service`. Removed settings are not reset: live values can remain until reboot (or another configuration changes them). This resource does not manage boot parameters or other sysctl files.

Tests cover DSL validation/single-block cardinality, deterministic rendering, temp-root apply/read/delete, failed restart/verification, file/live drift and provider lifecycle/diff. Build the solution and run the Dorothy test projects; never operate on real hosts during tests.
