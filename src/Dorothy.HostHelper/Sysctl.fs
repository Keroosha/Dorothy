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
    let private run environment command arguments =
        let result = environment.Run command arguments None
        if result.ExitCode <> 0 then
            fail (command + " " + String.concat " " arguments + " failed: " + result.Stderr.Trim())
        result.Stdout.Trim()
    let private restart environment =
        run environment "systemctl" [ "restart"; "systemd-sysctl.service" ] |> ignore

    let private observe (environment: HostEnvironment) (settings: Map<string, string>) =
        let path = HostEnvironment.path environment FilePath
        let exists = File.Exists path
        let content = if exists then File.ReadAllText path else ""
        let metadataMatches =
            exists && File.GetUnixFileMode path = mode
            && (not (production environment) || run environment "stat" [ "--format=%u:%g"; "--"; path ] = "0:0")
        let live =
            settings |> Map.toSeq |> Seq.choose (fun (key, _) ->
                let path = HostEnvironment.path environment ("/proc/sys/" + key.Replace('.', '/'))
                if File.Exists path then Some(key, File.ReadAllText(path).TrimEnd('\r', '\n')) else None)
            |> Map.ofSeq
        let mismatches =
            settings |> Map.toList |> List.choose (fun (key, expected) ->
                let actual = Map.tryFind key live
                if actual = Some expected then None
                else Some(sprintf "%s: expected '%s', got '%s'" key expected (defaultArg actual "<missing>")))
        let result = JsonObject()
        result["exists"] <- JsonValue.Create exists
        result["actualContent"] <- JsonValue.Create content
        let liveNode = JsonObject()
        for KeyValue(key, value) in live do liveNode[key] <- JsonValue.Create value
        result["liveValues"] <- liveNode
        result["inSync"] <- JsonValue.Create(metadataMatches && content = SysctlModel.render settings && mismatches.IsEmpty)
        result, mismatches, metadataMatches

    let handle (environment: HostEnvironment) (request: JsonElement) : JsonNode =
        let operation = request.GetProperty("operation").GetString()
        let settings =
            request.GetProperty("settings").EnumerateObject()
            |> Seq.map (fun entry -> entry.Name, entry.Value.GetString())
            |> SysctlModel.settings
        let path = HostEnvironment.path environment FilePath
        match operation with
        | "read" -> let result, _, _ = observe environment settings in result
        | "apply" | "delete" ->
            if production environment && geteuid() <> 0u then fail "The sysctl helper must run as root."
            if operation = "delete" then
                File.Delete path
                restart environment
                JsonObject()
            else
                let before, mismatches, metadataMatches = observe environment settings
                let content = SysctlModel.render settings
                let changed = before["actualContent"].GetValue<string>() <> content
                if changed || not metadataMatches then
                    Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                    HostFiles.atomicWrite path (Encoding.UTF8.GetBytes content) mode
                    if production environment then run environment "chown" [ "root:root"; "--"; path ] |> ignore
                if changed || not mismatches.IsEmpty then restart environment
                let result, mismatches, _ = observe environment settings
                if not mismatches.IsEmpty then
                    fail ("Sysctl verification failed: " + String.concat "; " mismatches)
                result
        | _ -> fail "Unsupported sysctl operation."
