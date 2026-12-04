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
    let private linuxLine = Regex(@"^\s*linux\s+/(?:boot/)?vmlinuz-\S+(?:\s|$)", RegexOptions.CultureInvariant)
    let private tokens (text: string) = text.Split((null: char array), StringSplitOptions.RemoveEmptyEntries)
    let private run (environment: HostEnvironment) executable arguments =
        let result = environment.Run executable arguments None
        if result.ExitCode <> 0 then
            raise (BackendError("kernelCmdline: " + executable + " failed (exit " + string result.ExitCode + "): " + result.Stderr.Trim()))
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
        | "apply" ->
            let bootPath = HostEnvironment.path environment "/boot/grub/grub.cfg"
            Content.ensureSafePath bootPath
            let backup target =
                if File.Exists target then Some(File.ReadAllBytes target, File.GetUnixFileMode target) else None
            let previous, savedBoot = backup path, backup bootPath
            let restore target contents =
                Content.ensureSafePath target
                match contents with
                | Some(bytes, permissions) -> HostFiles.atomicWrite target bytes permissions
                | None -> File.Delete target
            try
                Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                HostFiles.atomicWrite path (KernelCmdlineConfiguration.render parameters |> Encoding.UTF8.GetBytes) mode
                run environment "chown" [ "0:0"; "--"; path ] |> ignore
                regenerate environment
                if not (bootEntriesInSync environment parameters) then
                    raise (BackendError "kernelCmdline: update-grub omitted parameters from Debian kernel entries.")
            with error ->
                restore path previous
                restore bootPath savedBoot
                raise error
            snapshot environment parameters false
        | "delete" ->
            File.Delete path
            // Regenerate even when absent: an interrupted deletion must be safe to retry.
            regenerate environment
            snapshot environment parameters true
        | _ -> invalidArg "operation" "Unsupported kernelCmdline operation."
