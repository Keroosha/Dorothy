# Journald on Debian 13

One optional `journald { ... }` block inside `debian { ... }` manages the default journal namespace. Omitting it on a new host leaves the journal alone. Cover the [Debian 13 Journal options](https://manpages.debian.org/trixie/systemd/journald.conf.5.en.html) with typed settings, including retention, file rotation, persistent and runtime budgets, rate limits, forwarding and log levels. Reject duplicate settings, invalid ranges and unsafe lines before connecting to the host. Leave unspecified options inherited, not filled in with Dorothy defaults.

```fsharp
open System
open Dorothy.DSL

let logs = journald {
    JournaldOptions.storage JournaldStorage.Persistent
    JournaldOptions.systemMaxUse 512<MiB>
    JournaldOptions.systemKeepFree 256<MiB>
    JournaldOptions.runtimeMaxUse 64<MiB>
    JournaldOptions.maxRetentionSec (TimeSpan.FromDays 7.)
    JournaldOptions.forwardToSyslog false
}

let environment = debian { logs }
```

`system*` budgets apply to persistent storage; `runtime*` budgets apply to volatile storage, including early boot. Use `TimeSpan.Zero` to explicitly disable time-based retention or rotation. Limits apply to archived files, not a hard quota on active journals. `compress` takes a boolean; `compressThreshold` and `lineMax` take bytes (`<B>`). Use `JournaldOptions.custom` only for additional single-line directives supported by the target systemd. Dorothy cannot guarantee a new option is recognized by older daemons.

Do not also declare the same drop-in through `content` or control `systemd-journald.service` with a second service declaration.

Manage only `/etc/systemd/journald.conf.d/zz-dorothy.conf` (root:root, 0644). Drop-ins sort by basename across directories, so a numeric prefix would lose to the `syslog.conf` shipped on our Debian hosts. Leave other drop-ins, the main configuration, the journal directories and stored logs alone. Refuse unsafe paths and foreign files.

Apply changes atomically and use a single `systemctl restart systemd-journald.service`, never a separate stop/start. Check that the service is active. Restore the prior file and restart with the previous configuration on activation failure. Refresh must not repair drift. Removing the declaration removes the owned drop-in and restarts with inherited configuration. No vacuum, flush, package installation or changes to production hosts.

Verify validation, deterministic rendering, preview and refresh, file and service drift, safe failure and deletion with targeted tests and an isolated Debian 13 Pulumi lifecycle. The observation boundary is configuration on disk and service status, not guaranteed live readback of every option. The journal may itself discard archived logs when tighter limits are activated; removing the declaration cannot recover them.
