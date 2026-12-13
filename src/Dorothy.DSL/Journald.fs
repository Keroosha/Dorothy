namespace Dorothy.DSL

open System
open System.Globalization

[<RequireQualifiedAccess>]
type JournaldStorage =
    | Volatile
    | Persistent
    | Auto
    | None

[<RequireQualifiedAccess>]
type JournaldSplitMode =
    | Uid
    | None

[<RequireQualifiedAccess>]
type JournaldLevel =
    | Emerg
    | Alert
    | Crit
    | Err
    | Warning
    | Notice
    | Info
    | Debug
    | Numeric of int

/// One immutable journald option emitted by JournaldOptions.
[<Sealed>]
type JournaldOption internal (name: string, value: string) =
    member _.Name = name
    member _.Value = value

/// The validated settings installed in Dorothy's journald drop-in.
[<Sealed>]
type JournaldSpec internal (settings: Map<string, string>) =
    member _.Settings = settings

/// Typed, namespaced constructors for the systemd-journald v257 [Journal] options.
module JournaldOptions =
    let private option name value = JournaldOption(name, value)
    let private invariant (value: IFormattable) = value.ToString(null, CultureInfo.InvariantCulture)
    let private boolean value = if value then "yes" else "no"
    let private duration name (value: TimeSpan) =
        if value.Ticks < 0L then invalidArg name (name + " cannot be negative.")
        (decimal value.Ticks / decimal TimeSpan.TicksPerSecond).ToString("0.#######", CultureInfo.InvariantCulture) + "s"
    let private mebibytes name (value: int<MiB>) =
        if value < 0<MiB> then invalidArg name (name + " cannot be negative.")
        invariant value + "M"
    let private logLevel (level: JournaldLevel) =
        match level with
        | JournaldLevel.Emerg -> "emerg"
        | JournaldLevel.Alert -> "alert"
        | JournaldLevel.Crit -> "crit"
        | JournaldLevel.Err -> "err"
        | JournaldLevel.Warning -> "warning"
        | JournaldLevel.Notice -> "notice"
        | JournaldLevel.Info -> "info"
        | JournaldLevel.Debug -> "debug"
        | JournaldLevel.Numeric value ->
            if value < 0 || value > 7 then invalidArg "level" "A numeric journald level must be between 0 and 7."
            invariant value

    /// Selects the journal storage backend.
    let storage value =
        let rendered =
            match value with
            | JournaldStorage.Volatile -> "volatile"
            | JournaldStorage.Persistent -> "persistent"
            | JournaldStorage.Auto -> "auto"
            | JournaldStorage.None -> "none"
        option "Storage" rendered

    /// Enables or disables compression. Boolean values are emitted as yes/no, never as ambiguous 0/1.
    let compress (enabled: bool) = option "Compress" (boolean enabled)

    let compressThreshold (value: int<B>) =
        if value <= 1<B> then invalidArg "compressThreshold" "A numeric compression threshold must exceed one byte."
        option "Compress" (invariant value)

    let seal (enabled: bool) = option "Seal" (boolean enabled)
    let splitMode value = option "SplitMode" (match value with JournaldSplitMode.Uid -> "uid" | JournaldSplitMode.None -> "none")
    let rateLimitIntervalSec value = option "RateLimitIntervalSec" (duration "rateLimitIntervalSec" value)
    let rateLimitBurst (value: uint32) = option "RateLimitBurst" (invariant value)

    let systemMaxUse (value: int<MiB>) = option "SystemMaxUse" (mebibytes "systemMaxUse" value)
    let systemKeepFree (value: int<MiB>) = option "SystemKeepFree" (mebibytes "systemKeepFree" value)
    let systemMaxFileSize (value: int<MiB>) = option "SystemMaxFileSize" (mebibytes "systemMaxFileSize" value)
    let systemMaxFiles (value: uint64) = option "SystemMaxFiles" (invariant value)
    let runtimeMaxUse (value: int<MiB>) = option "RuntimeMaxUse" (mebibytes "runtimeMaxUse" value)
    let runtimeKeepFree (value: int<MiB>) = option "RuntimeKeepFree" (mebibytes "runtimeKeepFree" value)
    let runtimeMaxFileSize (value: int<MiB>) = option "RuntimeMaxFileSize" (mebibytes "runtimeMaxFileSize" value)
    let runtimeMaxFiles (value: uint64) = option "RuntimeMaxFiles" (invariant value)

    let maxFileSec value = option "MaxFileSec" (duration "maxFileSec" value)
    let maxRetentionSec value = option "MaxRetentionSec" (duration "maxRetentionSec" value)
    let syncIntervalSec value = option "SyncIntervalSec" (duration "syncIntervalSec" value)

    let forwardToSyslog (enabled: bool) = option "ForwardToSyslog" (boolean enabled)
    let forwardToKMsg (enabled: bool) = option "ForwardToKMsg" (boolean enabled)
    let forwardToConsole (enabled: bool) = option "ForwardToConsole" (boolean enabled)
    let forwardToWall (enabled: bool) = option "ForwardToWall" (boolean enabled)
    let forwardToSocket address = option "ForwardToSocket" address
    let clearForwardToSocket () = option "ForwardToSocket" ""

    let maxLevelStore level = option "MaxLevelStore" (logLevel level)
    let maxLevelSyslog level = option "MaxLevelSyslog" (logLevel level)
    let maxLevelKMsg level = option "MaxLevelKMsg" (logLevel level)
    let maxLevelConsole level = option "MaxLevelConsole" (logLevel level)
    let maxLevelWall level = option "MaxLevelWall" (logLevel level)
    let maxLevelSocket level = option "MaxLevelSocket" (logLevel level)

    let readKMsg (enabled: bool) = option "ReadKMsg" (boolean enabled)
    let audit (enabled: bool) = option "Audit" (boolean enabled)
    let ttyPath path = option "TTYPath" path
    let lineMax (value: int<B>) =
        if value < 79<B> then invalidArg "lineMax" "LineMax must be at least 79 bytes."
        option "LineMax" (invariant value)

    /// Explicitly opts in to one future, unknown, safe single-line option. Known options and aliases
    /// remain governed by the v257 catalogue and their dedicated validators.
    let custom key value = option key value

/// Collects typed systemd-journald options and validates uniqueness before producing the spec.
type JournaldBuilder() =
    member _.Yield(value: JournaldOption) = [ value ]
    member _.YieldFrom(values: seq<JournaldOption>) = Seq.toList values
    member _.Zero() = []
    member _.Combine(left: JournaldOption list, right: JournaldOption list) = left @ right
    member _.Delay(generator: unit -> JournaldOption list) = generator ()
    member _.For(values: seq<'T>, body: 'T -> JournaldOption list) = values |> Seq.collect body |> Seq.toList
    member _.Run(options: JournaldOption list) =
        let settings =
            options
            |> Seq.map (fun value -> value.Name, value.Value)
            |> JournaldModel.settings
        JournaldSpec(settings)

[<AutoOpen>]
module JournaldBuilders =
    let journald = JournaldBuilder()
