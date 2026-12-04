namespace Dorothy.DSL

open System.Text.RegularExpressions

/// Shared parameter validation and GRUB drop-in rendering.
module KernelCmdlineConfiguration =
    let private parameterPattern = Regex(@"\A[A-Za-z0-9._,:=/+-]+\z", RegexOptions.CultureInvariant)
    let validate (parameters: string list) =
        for parameter in parameters do
            if isNull parameter || not (parameterPattern.IsMatch parameter) then
                invalidArg "parameters" "Kernel parameters must match ^[A-Za-z0-9._,:=/+-]+$."

    let render parameters =
        let text = String.concat " " parameters
        "# Managed by Dorothy. Reboot manually to activate changes.\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX " + text + "\"\n"
