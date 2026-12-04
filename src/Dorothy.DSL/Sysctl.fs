namespace Dorothy.DSL

/// Kernel parameters persisted in Dorothy's single sysctl.d file.
[<Sealed>]
type SysctlSpec internal (settings: Map<string, string>) =
    member _.Settings = settings

/// Collects distinct dotted kernel parameter settings.
type SysctlBuilder() =
    member _.Yield(()) = []
    member _.Zero() = []
    [<CustomOperation("setting")>]
    member _.Setting(settings: (string * string) list, key: string, value: string) =
        (key, value) :: settings
    member _.Run(settings: (string * string) list) = SysctlSpec(SysctlModel.settings settings)

[<AutoOpen>]
module SysctlBuilders =
    let sysctl = SysctlBuilder()
