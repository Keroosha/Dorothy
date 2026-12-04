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
    let private requireUnmasked environment =
        let state = (environment.Run "systemctl" [ "is-enabled"; "systemd-sysctl.service" ] None).Stdout.Trim()
        if state = "masked" || state = "masked-runtime" then fail "systemd-sysctl.service is masked; unmask it before managing sysctl settings."
    let private restart environment =
        environment.Run "systemctl" [ "restart"; "systemd-sysctl.service" ] None |> fun result -> result.Stderr.Trim()
    let private publish environment path content =
        HostFiles.atomicWrite path content mode
        let result = environment.Run "chown" [ "root:root"; "--"; path ] None
        if result.ExitCode <> 0 then fail ("Unable to set sysctl file ownership: " + result.Stderr.Trim())

    let private observe environment path (settings: Map<string, string list>) content =
        let previous = if File.Exists path then Some(File.ReadAllBytes path) else None
        let contentMatches = previous = Some content
        let metadataMatches =
            previous.IsSome && File.GetUnixFileMode path = mode
            && (environment.Run "stat" [ "--format=%u:%g"; "--"; path ] None).Stdout.Trim() = "0:0"
        let mismatches =
            settings |> Map.toList |> List.choose (fun (key, expected) ->
                let path = HostEnvironment.path environment ("/proc/sys/" + key.Replace('.', '/'))
                let matches =
                    if not (File.Exists path) then false
                    else
                        let actual = File.ReadAllText(path).Split((null: char array), StringSplitOptions.RemoveEmptyEntries)
                        actual.Length = expected.Length && Seq.forall2 (=) actual expected
                if matches then None else Some(key + " differs"))
        previous, contentMatches, metadataMatches, mismatches

    let private snapshot contentMatches metadataMatches mismatches =
        let result = JsonObject()
        result["inSync"] <- JsonValue.Create(contentMatches && metadataMatches && List.isEmpty mismatches)
        result

    let handle (environment: HostEnvironment) (request: JsonElement) : JsonNode =
        let operation = request.GetProperty("operation").GetString()
        let settings =
            request.GetProperty("settings").EnumerateObject()
            |> Seq.map (fun entry -> entry.Name, entry.Value.EnumerateArray() |> Seq.map _.GetString() |> Seq.toList)
            |> SysctlModel.settings
        let path = checkedPath environment
        let content = SysctlModel.render settings |> Encoding.UTF8.GetBytes
        match operation with
        | "read" ->
            let _, contentMatches, metadataMatches, mismatches = observe environment path settings content
            snapshot contentMatches metadataMatches mismatches
        | "apply" | "delete" ->
            if production environment && geteuid() <> 0u then fail "The sysctl helper must run as root."
            requireUnmasked environment
            if operation = "delete" then
                File.Delete path
                restart environment |> ignore
                JsonObject()
            else
                let previous, contentMatches, metadataMatches, mismatches = observe environment path settings content
                let mutable published = false
                let mutable stderr = ""
                try
                    if not contentMatches || not metadataMatches then
                        Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                        // Include failures after rename inside atomicWrite in the rollback boundary.
                        published <- true
                        publish environment path content
                    if not contentMatches || not mismatches.IsEmpty then stderr <- restart environment
                    let _, contentMatches, metadataMatches, mismatches = observe environment path settings content
                    if not mismatches.IsEmpty then fail ("Sysctl verification failed: " + String.concat "; " mismatches)
                    snapshot contentMatches metadataMatches mismatches
                with error ->
                    if published then
                        match previous with
                        | Some bytes -> publish environment path bytes
                        | None -> File.Delete path
                    if stderr = "" then reraise()
                    else fail (error.Message + ". systemd-sysctl: " + stderr)
        | _ -> fail "Unsupported sysctl operation."
