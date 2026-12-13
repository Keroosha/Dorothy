# Per-container Docker logging

Declare a driver once per service or one-shot container. Without a declaration Dorothy leaves logging to Docker; the host's `daemon.json` and daemon lifecycle are not managed by this feature.

```fsharp
let web = container "web" {
    image "web:1"
    restart unlessStopped
    logDriver DockerLogDriver.Journald
    logOpt "tag" "{{.Name}}"
}

let worker = container "worker" {
    image "worker:1"
    restart unlessStopped
    logDriver DockerLogDriver.JsonFile
    logOpt "max-size" "10m"
    logOpt "max-file" "3"
    logOpt "compress" "true"
}
```

Use Docker's native option strings. Options require an explicit driver and unique keys. Validate driver names, basic option structure and standard rotation/delivery constraints before registering resources. Preserve driver-specific options, including templates, without interpreting them as shell commands. `DockerLogDriver.Custom` allows additional driver names; the engine must already provide the driver. Docker log options are visible via container inspection. Do not use them for credentials. Options selecting environment variables can put their values into logs.

A `Journald` container can use the existing system journal without a host-level `journald` declaration. When both are declared, the managed journal must be ready before the container starts. Do not change dependencies or logging inputs for other containers.

Use `DockerLogOptions.maxSize 10<MiB>`, `DockerLogOptions.maxFile 3`, `DockerLogOptions.compress true` and `DockerLogOptions.tag "{{.Name}}"` for typed options. `maxSize` sends the exact byte count. For `json-file`, specify `max-size` when setting `max-file` and at least two files for compression. For `journald`, set retention in the host journal instead. `max-buffer-size` requires `mode=non-blocking`, which can drop messages when full.

Removing an explicit driver returns to the daemon default on the replacement container, including when the previous driver was `none`.

Driver and option changes replace the affected container, not the Docker daemon. Replacing a `runOnce` job creates a new execution, so review migrations before changing their logging. Do not replace a self-hosted CI runner from a job it is running. Verify on an isolated Debian 13 guest with actual journal output, driver changes, no-op refresh and an untouched sibling. No production rollout.
