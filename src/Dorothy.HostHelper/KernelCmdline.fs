namespace Dorothy.HostHelper

open System
open System.IO
open System.Text
open System.Text.Json
open System.Text.Json.Nodes
open Dorothy.DSL

module KernelCmdline =
    type BackendError(message: string) =
        inherit Exception(message)

    let private configurationPath = "/etc/default/grub.d/90-dorothy.cfg"
    let private grubMkconfigPath = "/usr/sbin/grub-mkconfig"
    let private mode = enum<UnixFileMode> 0o644
    let private tokens (text: string) = text.Split((null: char array), StringSplitOptions.RemoveEmptyEntries)
    let private run (environment: HostEnvironment) executable arguments =
        let result = environment.Run executable arguments None
        if result.ExitCode <> 0 then
            raise (BackendError("kernelCmdline: " + executable + " failed (exit " + string result.ExitCode + "): " + result.Stderr.Trim()))
        result.Stdout.Trim()

    let private requireGrub environment =
        if not (File.Exists(HostEnvironment.path environment grubMkconfigPath)) then
            raise (BackendError "kernelCmdline requires GRUB: /usr/sbin/grub-mkconfig is missing; no boot configuration was changed.")

    let private bootEntriesInSync path parameters =
        if not (File.Exists path) then false
        else
            let mutable inside = false
            let mutable found = false
            let mutable valid = true
            for line in File.ReadLines path do
                match line.Trim() with
                | "### BEGIN /etc/grub.d/10_linux ###" -> inside <- true
                | "### END /etc/grub.d/10_linux ###" -> inside <- false
                | _ when inside ->
                    let arguments = tokens line
                    if arguments.Length > 0 && arguments[0] = "linux" then
                        found <- true
                        valid <- valid && arguments.Length >= 2
                                 && (parameters |> List.forall (fun parameter -> Array.IndexOf(arguments, parameter, 2) >= 0))
                | _ -> ()
            found && valid && not inside

    let private snapshot environment parameters deleted =
        let path = HostEnvironment.path environment configurationPath
        let exists = File.Exists path
        let running = File.ReadAllText(HostEnvironment.path environment "/proc/cmdline") |> tokens
        let rebootRequired =
            if deleted then parameters |> List.exists (fun parameter -> Array.contains parameter running)
            else parameters |> List.exists (fun parameter -> not (Array.contains parameter running))
        let inSync =
            if deleted then not exists
            else
                exists
                && File.ReadAllText path = KernelCmdlineConfiguration.render parameters
                && run environment "stat" [ "-c"; "%u:%g:%a"; "--"; path ] = "0:0:644"
                && bootEntriesInSync (HostEnvironment.path environment "/boot/grub/grub.cfg") parameters
        let response = JsonObject()
        response["inSync"] <- JsonValue.Create inSync
        response["rebootRequired"] <- JsonValue.Create rebootRequired
        response :> JsonNode

    let handle (environment: HostEnvironment) (request: JsonElement) : JsonNode =
        let operation = request.GetProperty("operation").GetString()
        let parameters = request.GetProperty("parameters").EnumerateArray() |> Seq.map (fun value -> value.GetString()) |> Seq.toList
        KernelCmdlineConfiguration.validate parameters
        requireGrub environment
        let path = HostEnvironment.path environment configurationPath
        Content.ensureSafePath path
        if Directory.Exists path then invalidOp "Kernel command-line drop-in must be a regular file."
        match operation with
        | "read" -> snapshot environment parameters false
        | "apply" | "delete" ->
            let deleted = operation = "delete"
            let bootPath = HostEnvironment.path environment "/boot/grub/grub.cfg"
            let candidate = bootPath + ".dorothy-" + Guid.NewGuid().ToString("N")
            Content.ensureSafePath bootPath
            Content.ensureSafePath candidate
            let permissions = if File.Exists bootPath then File.GetUnixFileMode bootPath else mode
            let previous = if File.Exists path then Some(File.ReadAllBytes path, File.GetUnixFileMode path) else None
            try
                try
                    if deleted then File.Delete path
                    else
                        Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                        HostFiles.atomicWrite path (KernelCmdlineConfiguration.render parameters |> Encoding.UTF8.GetBytes) mode
                        run environment "chown" [ "0:0"; "--"; path ] |> ignore
                    run environment (HostEnvironment.path environment grubMkconfigPath) [ "-o"; candidate ] |> ignore
                    if not (bootEntriesInSync candidate (if deleted then [] else parameters)) then
                        raise (BackendError "kernelCmdline: grub-mkconfig produced missing or incomplete 10_linux kernel entries.")
                    use contents = File.OpenRead candidate
                    HostFiles.atomicWriteStream bootPath contents permissions
                with _ ->
                    match previous with
                    | Some(bytes, permissions) -> HostFiles.atomicWrite path bytes permissions
                    | None -> File.Delete path
                    reraise()
            finally
                for scratch in [ candidate; candidate + ".new" ] do
                    try File.Delete scratch with _ -> ()
            snapshot environment parameters deleted
        | _ -> invalidArg "operation" "Unsupported kernelCmdline operation."
