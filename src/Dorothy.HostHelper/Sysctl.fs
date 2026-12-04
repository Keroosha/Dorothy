namespace Dorothy.HostHelper

open System
open System.IO
open System.Runtime.InteropServices
open System.Text
open System.Text.Json
open System.Text.Json.Nodes

module Sysctl =
    type BackendError(message: string) =
        inherit InvalidOperationException(message)

    [<Literal>]
    let FilePath = "/etc/sysctl.d/90-dorothy.conf"
    let private mode = enum<UnixFileMode> 0o644

    [<DllImport("libc", EntryPoint = "geteuid")>]
    extern uint32 private geteuid ()

    let private fail message = raise (BackendError message)
    let private production environment = Path.GetFullPath environment.Root = "/"
    let private checkedPath environment =
        let path = HostEnvironment.path environment FilePath
        try
            Content.ensureSafePath path
            HostFiles.requireRegularOrAbsent path
        with
        | :? Content.BackendError | :? IOException -> fail ("Sysctl path must be a regular file or absent: " + path)
        path
    let private restart environment =
        environment.Run "systemctl" [ "restart"; "systemd-sysctl.service" ] None |> fun result -> result.Stderr.Trim()

    let private observe environment (settings: Map<string, string>) content =
        let path = checkedPath environment
        let exists = File.Exists path
        let contentMatches = exists && File.ReadAllText path = content
        let metadataMatches =
            exists && File.GetUnixFileMode path = mode
            && (not (production environment) || (environment.Run "stat" [ "--format=%u:%g"; "--"; path ] None).Stdout.Trim() = "0:0")
        let mismatches =
            settings |> Map.toList |> List.choose (fun (key, expected) ->
                let path = HostEnvironment.path environment ("/proc/sys/" + key.Replace('.', '/'))
                if File.Exists path && File.ReadAllText(path).TrimEnd('\r', '\n') = expected then None
                else Some(key + " differs"))
        exists, contentMatches, metadataMatches, mismatches

    let private snapshot contentMatches metadataMatches mismatches =
        let result = JsonObject()
        result["inSync"] <- JsonValue.Create(contentMatches && metadataMatches && List.isEmpty mismatches)
        result

    let handle (environment: HostEnvironment) (request: JsonElement) : JsonNode =
        let operation = request.GetProperty("operation").GetString()
        let settings =
            request.GetProperty("settings").EnumerateObject()
            |> Seq.map (fun entry -> entry.Name, entry.Value.GetString())
            |> SysctlModel.settings
        let path = checkedPath environment
        let content = SysctlModel.render settings
        match operation with
        | "read" ->
            let _, contentMatches, metadataMatches, mismatches = observe environment settings content
            snapshot contentMatches metadataMatches mismatches
        | "apply" | "delete" ->
            if production environment && geteuid() <> 0u then fail "The sysctl helper must run as root."
            if operation = "delete" then
                File.Delete path
                restart environment |> ignore
                JsonObject()
            else
                let existed, contentMatches, metadataMatches, mismatches = observe environment settings content
                if not contentMatches || not metadataMatches then
                    Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                    HostFiles.atomicWrite path (Encoding.UTF8.GetBytes content) mode
                let stderr = if not contentMatches || not mismatches.IsEmpty then restart environment else ""
                let _, contentMatches, metadataMatches, mismatches = observe environment settings content
                if not mismatches.IsEmpty then
                    if not existed then File.Delete(checkedPath environment)
                    fail ("Sysctl verification failed: " + String.concat "; " mismatches
                          + (if stderr = "" then "" else ". systemd-sysctl: " + stderr))
                snapshot contentMatches metadataMatches mismatches
        | _ -> fail "Unsupported sysctl operation."
