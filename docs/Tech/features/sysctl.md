# Sysctl

Declare at most one block inside `debian`:

```fsharp
sysctl {
    setting "net.ipv6.conf.all.disable_ipv6" [ "1" ]
    setting "net.ipv4.ip_local_port_range" [ "32768"; "60999" ]
}
```

Values are nonempty token lists; tokens cannot be empty or contain whitespace or `=`. `setting key "1"` is shorthand for `[ "1" ]`. Keys use literal dotted components: reject duplicates, empty components, whitespace, `=`, `/`, globs (`*`, `?`, `[`) and a leading `-`. Dorothy owns `/etc/sysctl.d/90-dorothy.conf` (root:root, 0644), refuses links and special files, renders sorted `key = token token` lines, rejects a masked systemd-sysctl unit, and restarts after changes. Verification compares whitespace-separated `/proc/sys` tokens, including tab-separated kernel values. Restart failure alone does not fail apply; any failure after publishing restores the previous file or removes a newly created one.

Refresh observes both file and live drift; use `pulumi preview --refresh` to detect hand-edited parameters. Other sysctl files can override Dorothy's settings; verification reports each mismatch.

Removal deletes only Dorothy's file and restarts the service. **It does not reset removed live values**: they can persist until reboot or another configuration changes them. Removing a setting from a block has the same limitation.
