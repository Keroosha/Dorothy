namespace Dorothy.DSL

/// Kernel parameters persisted in Dorothy's single sysctl.d file.
[<Sealed>]
type SysctlSpec internal (settings: Map<string, string>) =
    member _.Settings = settings

/// Collects distinct dotted kernel parameter settings.
type SysctlBuilder() =
    member _.Yield(()) = []
    [<CustomOperation("setting")>]
    member _.Setting(settings: (string * string) list, key: string, value: string) =
        (key, value) :: settings
    member _.Yield(setting: string * string) = [ setting ]
    member _.YieldFrom(settings: seq<string * string>) = Seq.toList settings
    member _.Zero() = []
    member _.Combine(left: (string * string) list, right: (string * string) list) = left @ right
    member _.Delay(generator: unit -> (string * string) list) = generator()
    member _.For(values: seq<'T>, body: 'T -> (string * string) list) = values |> Seq.collect body |> Seq.toList
    member _.Run(settings: (string * string) list) = SysctlSpec(SysctlModel.settings settings)

[<AutoOpen>]
module SysctlBuilders =
    let sysctl = SysctlBuilder()
