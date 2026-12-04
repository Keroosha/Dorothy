namespace Dorothy.DSL

open System
open System.Collections.Generic

/// Shared parameter validation and GRUB drop-in rendering.
module KernelCmdlineConfiguration =
    let validate (parameters: string list) =
        let seen = HashSet<string>(StringComparer.Ordinal)
        for parameter in parameters do
            if String.IsNullOrEmpty parameter
               || parameter |> Seq.exists (fun c -> Char.IsWhiteSpace c || "\"'$\\".Contains c) then
                invalidArg "parameters" "Kernel parameters must be non-empty tokens without whitespace, quotes, $, or backslashes."
            if not (seen.Add parameter) then
                invalidArg "parameters" (sprintf "Duplicate kernel parameter '%s'." parameter)

    let render parameters =
        validate parameters
        // Backticks are valid parameter characters, but must remain literal inside shell double quotes.
        let text = String.concat " " parameters |> fun value -> value.Replace("`", "\\`")
        "# Managed by Dorothy. Reboot manually to activate changes.\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX " + text + "\"\n"
