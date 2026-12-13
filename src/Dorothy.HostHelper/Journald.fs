namespace Dorothy.HostHelper

open System
open System.IO
open System.Runtime.InteropServices
open System.Text
open System.Text.Json
open System.Text.Json.Nodes

module Journald =
    type BackendError(message: string) =
        inherit InvalidOperationException(message)

    let FilePath = JournaldModel.FilePath
    let private mode = enum<UnixFileMode> 0o644
    let private managedHeader = Encoding.UTF8.GetBytes("# Managed by Dorothy.\n")

    type private FileState =
        { Bytes: byte array option
          Mode: UnixFileMode option }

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
        | :? Content.BackendError
        | :? IOException -> fail ("Journald path must be a regular file or absent: " + path)
        path

    let private fileState environment path =
        if not (File.Exists path) then
            { Bytes = None; Mode = None }
        else
            let ownership = environment.Run "stat" [ "--format=%u:%g"; "--"; path ] None
            if ownership.ExitCode <> 0 then fail "Unable to inspect journald drop-in ownership."
            if ownership.Stdout.Trim() <> "0:0" then
                fail "Refusing to manage a journald drop-in not owned by root:root."
            { Bytes = Some(File.ReadAllBytes path)
              Mode = Some(File.GetUnixFileMode path) }

    let private hasManagedHeader (bytes: byte array) = bytes.AsSpan().StartsWith(managedHeader)

    let private sameState left right = left.Bytes = right.Bytes && left.Mode = right.Mode

    let private requireManaged (state: FileState) =
        match state.Bytes with
        | Some bytes when not (hasManagedHeader bytes) ->
            fail "Refusing to replace a foreign journald configuration file."
        | _ -> ()

    let private effectivePathFromHeader (line: string) =
        let text = line.Trim()
        if not (text.StartsWith("# ", StringComparison.Ordinal)) then None
        else
            let value = text.Substring(2).Trim()
            if value.StartsWith("/", StringComparison.Ordinal) then Some value
            elif value.StartsWith("file://", StringComparison.Ordinal) then
                let firstPathSeparator = value.IndexOf('/', "file://".Length)
                if firstPathSeparator < 0 then None
                else Some(value.Substring firstPathSeparator)
            else None

    let private directiveName (line: string) =
        let equals = line.IndexOf '='
        if equals <= 0 then None
        else
            match line.Substring(0, equals).Trim() with
            | "RateLimitInterval" -> Some "RateLimitIntervalSec"
            | key -> Some key

    // systemd-analyze cat-config emits source-path comments and the files in
    // native precedence order. Only directive names in later [Journal] sections
    // are inspected; the helper deliberately does not parse or emulate INI values.
    let private laterOverrides environment settings =
        let result = environment.Run "systemd-analyze" [ "--no-pager"; "cat-config"; "systemd/journald.conf" ] None
        if result.ExitCode <> 0 then fail "Unable to inspect journald drop-in precedence."

        let mutable managedFileSeen = false
        let mutable afterManagedFile = false
        let mutable inJournalSection = false
        let overlaps = System.Collections.Generic.HashSet<string>(StringComparer.Ordinal)

        for line in result.Stdout.Split('\n') do
            match effectivePathFromHeader line with
            | Some sourcePath ->
                if sourcePath = FilePath then
                    managedFileSeen <- true
                    afterManagedFile <- false
                elif managedFileSeen then
                    afterManagedFile <- true
                inJournalSection <- false
            | None ->
                let text = line.Trim()
                if text.StartsWith("[", StringComparison.Ordinal) then
                    let closing = text.IndexOf ']'
                    inJournalSection <- closing > 1 && text.Substring(1, closing - 1).Trim() = "Journal"
                elif managedFileSeen && afterManagedFile && inJournalSection then
                    match directiveName text with
                    | Some name when Map.containsKey name settings -> overlaps.Add name |> ignore
                    | _ -> ()

        if not managedFileSeen then fail "systemd-analyze did not report Dorothy's journald drop-in."
        overlaps |> Seq.sort |> Seq.toList

    let private observe environment path settings expected =
        let state = fileState environment path
        let contentMatches = state.Bytes = Some expected
        let metadataMatches = state.Mode = Some mode
        let overlaps =
            match state.Bytes with
            | Some bytes when hasManagedHeader bytes -> laterOverrides environment settings
            | _ -> []
        state, contentMatches, metadataMatches, overlaps

    let private snapshot contentMatches metadataMatches overlaps =
        let result = JsonObject()
        result["inSync"] <- JsonValue.Create(contentMatches && metadataMatches && List.isEmpty overlaps)
        result

    let private requireNoOverrides overlaps =
        match overlaps with
        | key :: _ -> fail ("Journald setting '" + key + "' is overridden by a later drop-in.")
        | [] -> ()

    let private isLoaded environment =
        let state = environment.Run "systemctl" [ "show"; "-p"; "LoadState"; "--value"; "systemd-journald.service" ] None
        state.ExitCode = 0 && state.Stdout.Trim() = "loaded"

    let private requireLoaded environment =
        if not (isLoaded environment) then fail "systemd-journald.service is masked or could not be loaded."

    let private isActive environment =
        let result = environment.Run "systemctl" [ "is-active"; "systemd-journald.service" ] None
        result.ExitCode = 0 && result.Stdout.Trim() = "active"

    let private publish environment path bytes fileMode =
        Content.ensureSafePath path
        HostFiles.atomicWrite path bytes fileMode
        let result = environment.Run "chown" [ "root:root"; "--"; path ] None
        if result.ExitCode <> 0 then fail ("Unable to set journald drop-in ownership: " + result.Stderr.Trim())
        File.SetUnixFileMode(path, fileMode)

    let private restart environment =
        let result = environment.Run "systemctl" [ "restart"; "systemd-journald.service" ] None
        if result.ExitCode <> 0 then
            let detail = result.Stderr.Trim()
            fail (if String.IsNullOrEmpty detail then "systemd-journald restart failed." else "systemd-journald restart failed: " + detail)
        if not (isActive environment) then fail "systemd-journald.service is not active after restart."

    let private restore environment path previous expectedCurrent =
        Content.ensureSafePath path
        HostFiles.requireRegularOrAbsent path
        let current = fileState environment path
        if sameState current previous then ()
        elif sameState current expectedCurrent then
            match previous.Bytes, previous.Mode with
            | Some bytes, Some fileMode -> publish environment path bytes fileMode
            | None, None ->
                File.Delete path
                HostFiles.syncDirectory(Path.GetDirectoryName path)
            | _ -> fail "Unable to restore the previous journald file state."
        else
            fail "Journald file changed concurrently; refusing to overwrite it during rollback."

    let private rollbackFailure environment path previous expectedCurrent restartAttempted (error: exn) =
        let failures = ResizeArray<string>()
        failures.Add error.Message
        let mutable restored = true
        try restore environment path previous expectedCurrent
        with rollbackError ->
            restored <- false
            failures.Add("File rollback failed: " + rollbackError.Message)
        if restartAttempted && restored then
            try restart environment
            with restartError -> failures.Add("Restart after rollback failed: " + restartError.Message)
        fail (String.concat ". " failures)

    let handle (environment: HostEnvironment) (request: JsonElement) : JsonNode =
        let operation = request.GetProperty("operation").GetString()
        let settings =
            request.GetProperty("settings").EnumerateObject()
            |> Seq.map (fun entry -> entry.Name, entry.Value.GetString())
            |> JournaldModel.settings
        let path = checkedPath environment
        let expected = JournaldModel.render settings |> Encoding.UTF8.GetBytes

        match operation with
        | "read" ->
            let _, contentMatches, metadataMatches, overlaps = observe environment path settings expected
            let healthy = contentMatches && metadataMatches && isLoaded environment && isActive environment
            snapshot healthy metadataMatches overlaps
        | "apply" ->
            if production environment && geteuid() <> 0u then fail "The journald helper must run as root."
            let previous = fileState environment path
            requireManaged previous
            requireLoaded environment

            let contentMatches = previous.Bytes = Some expected
            let metadataMatches = previous.Mode = Some mode
            if contentMatches && metadataMatches then
                laterOverrides environment settings |> requireNoOverrides
                if not (isActive environment) then restart environment
                snapshot true true []
            else
                let expectedCurrent = { Bytes = Some expected; Mode = Some mode }
                let mutable restartAttempted = false
                try
                    Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                    publish environment path expected mode
                    let _, candidateContentMatches, candidateMetadataMatches, overlaps =
                        observe environment path settings expected
                    requireNoOverrides overlaps
                    if not candidateContentMatches || not candidateMetadataMatches then
                        fail "Journald drop-in verification failed."
                    if not contentMatches || not (isActive environment) then
                        restartAttempted <- true
                        restart environment
                    let finalState = fileState environment path
                    if finalState.Bytes <> Some expected || finalState.Mode <> Some mode then
                        fail "Journald drop-in changed during apply."
                    snapshot true true []
                with error -> rollbackFailure environment path previous expectedCurrent restartAttempted error
        | "delete" ->
            if production environment && geteuid() <> 0u then fail "The journald helper must run as root."
            let previous = fileState environment path
            requireManaged previous
            match previous.Bytes with
            | None -> JsonObject()
            | Some _ ->
                requireLoaded environment
                let expectedCurrent = { Bytes = None; Mode = None }
                let mutable restartAttempted = false
                try
                    let beforeDelete = fileState environment path
                    if not (sameState beforeDelete previous) then
                        fail "Journald file changed concurrently; refusing to delete it."
                    Content.ensureSafePath path
                    HostFiles.requireRegularOrAbsent path
                    File.Delete path
                    HostFiles.syncDirectory(Path.GetDirectoryName path)
                    restartAttempted <- true
                    restart environment
                    JsonObject()
                with error -> rollbackFailure environment path previous expectedCurrent restartAttempted error
        | _ -> fail "Unsupported journald operation."
