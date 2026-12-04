namespace Dorothy.HostHelper

open System
open System.IO
open System.Text
open System.Text.Json
open System.Text.Json.Nodes
open System.Text.RegularExpressions
open Dorothy.DSL

module KernelCmdline =
    type BackendError(message: string) =
        inherit Exception(message)

    let private configurationPath = "/etc/default/grub.d/90-dorothy.cfg"
    let private updateGrubPath = "/usr/sbin/update-grub"
    let private mode = enum<UnixFileMode> 0o644
    let private linuxLine = Regex(@"^\s*linux(?:efi|16)?\s+", RegexOptions.CultureInvariant)
    let private tokens (text: string) = text.Split((null: char array), StringSplitOptions.RemoveEmptyEntries)
    let private run (environment: HostEnvironment) executable arguments =
        let result = environment.Run executable arguments None
        if result.ExitCode <> 0 then
            raise (BackendError(sprintf "kernelCmdline: %s failed (exit %d): %s" executable result.ExitCode (result.Stderr.Trim())))
        result.Stdout.Trim()

    let private requireGrub environment =
        if not (File.Exists(HostEnvironment.path environment updateGrubPath)) then
            raise (BackendError "kernelCmdline requires GRUB: /usr/sbin/update-grub is missing; no boot configuration was changed.")

    let private bootEntriesInSync environment parameters =
        let path = HostEnvironment.path environment "/boot/grub/grub.cfg"
        if not (File.Exists path) then false
        else
            let entries = File.ReadLines path |> Seq.filter linuxLine.IsMatch |> Seq.toArray
            entries.Length > 0
            && entries |> Array.forall (fun line ->
                let arguments = tokens line |> Array.skip 2
                parameters |> List.forall (fun parameter -> Array.contains parameter arguments))

    let private regenerate environment = run environment (HostEnvironment.path environment updateGrubPath) [] |> ignore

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
                && bootEntriesInSync environment parameters
        let response = JsonObject()
        response["exists"] <- JsonValue.Create exists
        response["inSync"] <- JsonValue.Create inSync
        response["rebootRequired"] <- JsonValue.Create rebootRequired
        response :> JsonNode

    let handle (environment: HostEnvironment) (request: JsonElement) : JsonNode =
        let operation = request.GetProperty("operation").GetString()
        let parameters = request.GetProperty("parameters").EnumerateArray() |> Seq.map (fun value -> value.GetString()) |> Seq.toList
        KernelCmdlineConfiguration.validate parameters
        requireGrub environment
        let path = HostEnvironment.path environment configurationPath
        match operation with
        | "read" -> snapshot environment parameters false
        | "apply" ->
            let contents = KernelCmdlineConfiguration.render parameters
            let previous = if File.Exists path then Some(File.ReadAllText path) else None
            let changed = previous <> Some contents
            if changed then
                Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                HostFiles.atomicWrite path (Encoding.UTF8.GetBytes contents) mode
            // The helper runs as root; explicitly normalize ownership even when only metadata drifted.
            run environment "chown" [ "0:0"; "--"; path ] |> ignore
            File.SetUnixFileMode(path, mode)
            try
                if changed || not (bootEntriesInSync environment parameters) then regenerate environment
                if not (bootEntriesInSync environment parameters) then
                    raise (BackendError "kernelCmdline: update-grub did not put every declared parameter on every Linux boot entry in /boot/grub/grub.cfg.")
            with :? BackendError ->
                // Restore the old declaration so retry also regenerates when parameters were removed.
                if changed then
                    match previous with
                    | Some contents -> HostFiles.atomicWrite path (Encoding.UTF8.GetBytes contents) mode
                    | None -> File.Delete path
                reraise()
            snapshot environment parameters false
        | "delete" ->
            File.Delete path
            // Regenerate even when absent: an interrupted deletion must be safe to retry.
            regenerate environment
            snapshot environment parameters true
        | _ -> invalidArg "operation" "Unsupported kernelCmdline operation."
