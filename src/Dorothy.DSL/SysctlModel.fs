#if HOST_HELPER
namespace Dorothy.HostHelper
#else
namespace Dorothy.DSL
#endif

open System
open System.Text

/// Shared validation and deterministic rendering for dotted sysctl settings.
module SysctlModel =
    let validateSetting (key: string) (value: string list) =
        let validate name (text: string) =
            if String.IsNullOrEmpty text || text |> Seq.exists (fun c -> Char.IsWhiteSpace c || c = '=') then
                invalidArg name "Sysctl keys and values must be nonempty and contain no whitespace or '='."
        validate "key" key
        if value.IsEmpty then invalidArg "value" "A sysctl value requires at least one token."
        value |> List.iter (validate "value")
        if key.StartsWith('-') || key |> Seq.exists (fun c -> "/*?[".Contains c)
           || key.Split('.') |> Array.exists String.IsNullOrEmpty then
            invalidArg "key" "Sysctl keys must be literal nonempty dotted components, without '/', globs or a leading '-'."

    let settings (entries: seq<string * string list>) =
        entries
        |> Seq.fold (fun values (key, value) ->
            validateSetting key value
            if Map.containsKey key values then
                invalidArg "settings" ("Duplicate sysctl key '" + key + "'.")
            Map.add key value values) Map.empty

    let render (settings: Map<string, string list>) =
        let result = StringBuilder("# Managed by Dorothy.\n")
        for KeyValue(key, value) in settings do
            result.Append(key).Append(" = ").AppendJoin(" ", value).Append('\n') |> ignore
        result.ToString()
