# Sysctl

Declare at most one block inside `debian`:

```fsharp
sysctl {
    setting "net.ipv6.conf.all.disable_ipv6" "1"
    setting "net.ipv6.conf.default.disable_ipv6" "1"
}
```

Keys use dotted components; duplicate keys, empty strings, whitespace and `=` in keys or values are rejected. Dorothy owns `/etc/sysctl.d/90-dorothy.conf` (root:root, 0644), renders sorted settings, restarts `systemd-sysctl.service` after changes, and verifies every declared live value. A failed restart or verification fails the operation.

Refresh observes both file and live drift; use `pulumi preview --refresh` to detect hand-edited parameters. Other sysctl files can override Dorothy's settings; verification reports each mismatch.

Removal deletes only Dorothy's file and restarts the service. **It does not reset removed live values**: they can persist until reboot or another configuration changes them. Removing a setting from a block has the same limitation.
