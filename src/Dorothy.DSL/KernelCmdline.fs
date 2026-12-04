namespace Dorothy.DSL

/// Kernel boot parameters appended to every GRUB Linux boot entry; reboot is manual.
[<Sealed>]
type KernelCmdlineSpec internal (parameters: string list) =
    member _.Parameters = parameters

/// Collects literal kernel parameter tokens in declaration order.
type KernelCmdlineBuilder() =
    member _.Yield(parameter: string) = [ parameter ]
    member _.YieldFrom(parameters: seq<string>) = Seq.toList parameters
    member _.Zero() = []
    member _.Combine(left: string list, right: string list) = left @ right
    member _.Delay(generator: unit -> string list) = generator()
    member _.For(values: seq<'T>, body: 'T -> string list) = values |> Seq.collect body |> Seq.toList
    member _.Run(parameters: string list) =
        KernelCmdlineConfiguration.validate parameters
        KernelCmdlineSpec parameters

[<AutoOpen>]
module KernelCmdlineBuilders =
    let kernelCmdline = KernelCmdlineBuilder()
