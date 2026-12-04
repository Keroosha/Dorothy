namespace Dorothy.Tests

open System
open System.Collections.Generic
open System.Collections.Immutable
open System.IO
open System.Text.Json
open System.Text.Json.Nodes
open System.Threading
open System.Threading.Tasks
open Dorothy.DSL
open Dorothy.DSL.Provider
open Dorothy.HostHelper
open NUnit.Framework
open Pulumi.Experimental
open Pulumi.Experimental.Provider

module private SysctlTestValues =
    let allKey = "net.ipv6.conf.all.disable_ipv6"
    let defaultKey = "net.ipv6.conf.default.disable_ipv6"
    let rangeKey = "net.ipv4.ip_local_port_range"
    let settings = Map.ofList [ allKey, [ "1" ]; defaultKey, [ "1" ]; rangeKey, [ "32768"; "60999" ] ]
    let content = "# Managed by Dorothy.\nnet.ipv4.ip_local_port_range = 32768 60999\nnet.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n"
    let map entries = ImmutableDictionary.CreateRange<string, PropertyValue>(entries |> Seq.map (fun (key, value) -> KeyValuePair(key, value)))
    let immutable (values: IDictionary<string, PropertyValue>) = ImmutableDictionary.CreateRange<string, PropertyValue> values
    let inputs settings =
        map [ "connection", PropertyValue(map [ "address", PropertyValue "192.0.2.1"; "user", PropertyValue "root" ])
              "settings", PropertyValue(settings |> Map.toSeq |> Seq.map (fun (key, value: string list) ->
                  key, PropertyValue(ImmutableArray.CreateRange<PropertyValue>(value |> Seq.map (fun token -> PropertyValue token)))) |> map) ]
    let urn = Pulumi.Urn("urn:pulumi:unit::unit::keroosha:debian:Sysctl::host-sysctl")
    let boolean (value: PropertyValue) =
        let mutable result = false
        Assert.That(value.TryGetBool(&result), Is.True)
        result

[<Sealed>]
type private SysctlFakeHost(root: string) =
    let calls = ResizeArray<string * string list>()
    let mutable desired = SysctlTestValues.settings
    let mutable applyLive = true
    let mutable failRestart = false
    let mutable unitState = "static"
    let mutable ownership = "0:0"
    let mutable failure = ""
    let mutable readLock: FileStream option = None
    let path (logical: string) = Path.Combine(root, logical.TrimStart('/'))
    let proc (key: string) = path ("/proc/sys/" + key.Replace('.', '/'))
    let writeLive key value =
        Directory.CreateDirectory(Path.GetDirectoryName(proc key)) |> ignore
        File.WriteAllText(proc key, value + "\n")
    let environment =
        TestSupport.fakeHostEnvironment root (fun command arguments _ ->
            calls.Add(command, arguments)
            let success output = { ExitCode = 0; Stdout = output; Stderr = "" }
            let failOnce kind =
                if failure = kind then
                    failure <- ""
                    raise (IOException("injected " + kind + " failure"))
            match command, arguments with
            | "stat", _ -> success ownership
            | "chown", [ "root:root"; "--"; _ ] ->
                failOnce "chown"
                ownership <- "0:0"
                success ""
            | "systemctl", [ "is-enabled"; "systemd-sysctl.service" ] ->
                { ExitCode = 1; Stdout = unitState; Stderr = "" }
            | "systemctl", [ "restart"; "systemd-sysctl.service" ] ->
                failOnce "spawn"
                if applyLive && File.Exists(path Sysctl.FilePath) then
                    Assert.That(File.ReadAllText(path Sysctl.FilePath), Is.EqualTo(Dorothy.DSL.SysctlModel.render desired))
                    Assert.That(int (File.GetUnixFileMode(path Sysctl.FilePath)), Is.EqualTo 0o644)
                    for KeyValue(key, value) in desired do writeLive key (String.concat "\t" value)
                if failure = "read" then
                    failure <- ""
                    readLock <- Some(new FileStream(proc SysctlTestValues.allKey, FileMode.Open, FileAccess.Read, FileShare.None))
                { ExitCode = (if failRestart then 1 else 0); Stdout = ""
                  Stderr = (if failRestart then "injected restart failure" else "") }
            | _ -> failwith ("Unexpected command: " + command)) (fun () -> DateTimeOffset.UnixEpoch)
    member _.Path = path Sysctl.FilePath
    member _.Proc key = proc key
    member _.Calls = calls
    member _.WriteLive key value = writeLive key value
    member _.Restarts = calls |> Seq.filter (fun (command, args) -> command = "systemctl" && args.Head = "restart") |> Seq.length
    member _.UnitState with set value = unitState <- value
    member _.Ownership with get() = ownership and set value = ownership <- value
    member _.Failure with set value = failure <- value
    member _.ReleaseReadLock() = readLock |> Option.iter _.Dispose()
    member _.ApplyLive with set value = applyLive <- value
    member _.FailRestart with set value = failRestart <- value
    member _.Invoke operation settings =
        desired <- settings
        let request = JsonObject()
        request["operation"] <- JsonValue.Create(operation: string)
        let values = JsonObject()
        for KeyValue(key, tokens) in settings do
            let value = JsonArray()
            for token in tokens do value.Add(JsonValue.Create token)
            values[key] <- value
        request["settings"] <- values
        use document = JsonDocument.Parse(request.ToJsonString())
        Sysctl.handle environment document.RootElement
    member this.Provider =
        SysctlProvider(fun _ operation settings ct ->
            ct.ThrowIfCancellationRequested()
            let node = this.Invoke operation settings
            Task.FromResult(operation <> "delete" && node["inSync"].GetValue<bool>()))

[<TestFixture>]
type SysctlDslTests() =
    [<Test>]
    member _.``Dotted settings round trip through a Debian host``() =
        let host = sshHost "host" {
            Address "192.0.2.1"
            User "root"
            debian {
                sysctl {
                    setting "net.ipv6.conf.default.disable_ipv6" "1"
                    setting "net.ipv6.conf.all.disable_ipv6" [ "1" ]
                    setting "net.ipv4.ip_local_port_range" [ "32768"; "60999" ]
                }
            }
        }
        Assert.That(host.Sysctl.Value.Settings, Is.EquivalentTo SysctlTestValues.settings)
        Assert.That(Dorothy.DSL.SysctlModel.render host.Sysctl.Value.Settings, Is.EqualTo SysctlTestValues.content)

    [<TestCase("")>]
    [<TestCase(" ")>]
    [<TestCase("net. ipv6")>]
    [<TestCase("net.ipv6\nmalicious")>]
    [<TestCase("net.ipv6\rmalicious")>]
    [<TestCase("net.\tipv6")>]
    [<TestCase("net.ipv6=value")>]
    [<TestCase("net/ipv6")>]
    [<TestCase(".net")>]
    [<TestCase("net.")>]
    [<TestCase("net..ipv6")>]
    [<TestCase("net.*.disable_ipv6")>]
    [<TestCase("net.?.disable_ipv6")>]
    [<TestCase("net.[ab].disable_ipv6")>]
    [<TestCase("-net.ipv6.conf.all.disable_ipv6")>]
    member _.``Invalid keys are rejected``(key: string) =
        Assert.Throws<ArgumentException>(fun () -> sysctl { setting key "1" } |> ignore) |> ignore

    [<TestCase("")>]
    [<TestCase(" ")>]
    [<TestCase("1 2")>]
    [<TestCase("1\n2")>]
    [<TestCase("1\r2")>]
    [<TestCase("1\t2")>]
    [<TestCase("1=2")>]
    member _.``Invalid values are rejected``(value: string) =
        Assert.Throws<ArgumentException>(fun () -> sysctl { setting "net.ipv6.conf.all.disable_ipv6" value } |> ignore) |> ignore
        Assert.Throws<ArgumentException>(fun () -> sysctl { setting "vm.swappiness" [ "1"; value ] } |> ignore) |> ignore

    [<Test>]
    member _.``An empty token list is rejected``() =
        Assert.Throws<ArgumentException>(fun () -> sysctl { setting "vm.swappiness" ([]: string list) } |> ignore) |> ignore

    [<TestCase("1")>]
    [<TestCase("0")>]
    member _.``Duplicate keys are rejected even when values agree``(second: string) =
        Assert.Throws<ArgumentException>(fun () ->
            sysctl {
                setting "net.ipv6.conf.all.disable_ipv6" "1"
                setting "net.ipv6.conf.all.disable_ipv6" second
            } |> ignore) |> ignore

    [<Test>]
    member _.``A host accepts no sysctl or one block but rejects two blocks``() =
        let absent = sshHost "absent" { Address "192.0.2.1"; User "root"; debian { apt { "curl" } } }
        Assert.That(absent.Sysctl.IsNone, Is.True)
        let spec = sysctl { setting "vm.swappiness" "10" }
        Assert.Throws<ArgumentException>(fun () -> debian { spec; spec } |> ignore) |> ignore

    [<Test>]
    member _.``Empty declaration renders only the managed header``() =
        let spec = sysctl { () }
        Assert.That(Dorothy.DSL.SysctlModel.render spec.Settings, Is.EqualTo "# Managed by Dorothy.\n")

[<TestFixture>]
type SysctlHelperTests() =
    let settings = SysctlTestValues.settings
    let inSync (node: JsonNode) = node["inSync"].GetValue<bool>()

    [<Test>]
    member _.``Apply writes sorted content before restarting and repeated apply is idle``() =
        use root = new TemporaryDirectory("dorothy-sysctl-")
        let host = SysctlFakeHost root.Path
        let before = host.Invoke "read" settings
        Assert.That(inSync before, Is.False)
        Assert.That(Directory.Exists(Path.GetDirectoryName host.Path), Is.False)
        let created = host.Invoke "apply" settings
        Assert.That(File.ReadAllText host.Path, Is.EqualTo SysctlTestValues.content)
        Assert.That(int (File.GetUnixFileMode host.Path), Is.EqualTo 0o644)
        Assert.That(inSync created, Is.True)
        Assert.That(host.Restarts, Is.EqualTo 1)
        Assert.That(inSync (host.Invoke "read" settings), Is.True)
        host.Invoke "apply" settings |> ignore
        Assert.That(host.Restarts, Is.EqualTo 1)
        Assert.That(Directory.GetFiles(Path.GetDirectoryName host.Path), Is.EquivalentTo [| host.Path |])

    [<TestCase("file")>]
    [<TestCase("live")>]
    [<TestCase("mode")>]
    [<TestCase("missing-file")>]
    [<TestCase("missing-live")>]
    member _.``Read reports drift without mutating and apply repairs it``(kind: string) =
        use root = new TemporaryDirectory("dorothy-sysctl-drift-")
        let host = SysctlFakeHost root.Path
        host.Invoke "apply" settings |> ignore
        host.Calls.Clear()
        match kind with
        | "file" -> File.WriteAllText(host.Path, "# hand edited\n")
        | "live" -> host.WriteLive SysctlTestValues.allKey "0"
        | "mode" -> File.SetUnixFileMode(host.Path, enum<UnixFileMode> 0o600)
        | "missing-file" -> File.Delete host.Path
        | _ -> File.Delete(host.Proc SysctlTestValues.defaultKey)
        let drift = host.Invoke "read" settings
        Assert.That(inSync drift, Is.False)
        Assert.That(host.Restarts, Is.Zero)
        Assert.That(inSync (host.Invoke "apply" settings), Is.True)
        Assert.That(File.ReadAllText host.Path, Is.EqualTo SysctlTestValues.content)
        Assert.That(host.Restarts, Is.EqualTo(if kind = "mode" then 0 else 1))

    [<Test>]
    member _.``Update replaces the owned file without removing other configuration``() =
        use root = new TemporaryDirectory("dorothy-sysctl-update-")
        let host = SysctlFakeHost root.Path
        host.Invoke "apply" settings |> ignore
        let other = Path.Combine(Path.GetDirectoryName host.Path, "99-local.conf")
        File.WriteAllText(other, "# local settings\n")
        let updated = Map.ofList [ "vm.swappiness", [ "10" ] ]
        Assert.That(inSync (host.Invoke "apply" updated), Is.True)
        Assert.That(File.ReadAllText host.Path, Is.EqualTo "# Managed by Dorothy.\nvm.swappiness = 10\n")
        host.Invoke "delete" updated |> ignore
        Assert.That(File.Exists host.Path, Is.False)
        Assert.That(File.ReadAllText other, Is.EqualTo "# local settings\n")
        Assert.That(File.ReadAllText(host.Proc "vm.swappiness"), Is.EqualTo "10\n")
        Assert.That(host.Restarts, Is.EqualTo 3)
        host.Invoke "delete" updated |> ignore
        Assert.That(File.Exists host.Path, Is.False)

    [<TestCase(false, false)>]
    [<TestCase(false, true)>]
    [<TestCase(true, false)>]
    [<TestCase(true, true)>]
    member _.``Failed verification restores previous bytes or removes new files without echoing values``(existed: bool, restartFails: bool) =
        use root = new TemporaryDirectory("dorothy-sysctl-mismatch-")
        let host = SysctlFakeHost root.Path
        if existed then host.Invoke "apply" settings |> ignore
        host.ApplyLive <- false
        host.FailRestart <- restartFails
        host.WriteLive SysctlTestValues.allKey "secret-actual"
        if existed then File.Delete(host.Proc SysctlTestValues.defaultKey)
        let desired = settings |> Map.map (fun _ _ -> [ "secret-expected" ])
        let error = Assert.Throws<Sysctl.BackendError>(fun () -> host.Invoke "apply" desired |> ignore)
        for key in settings.Keys do Assert.That(error.Message, Does.Contain(key + " differs"))
        Assert.That(error.Message, Does.Not.Contain "secret-")
        Assert.That(error.Message.Contains "injected restart failure", Is.EqualTo restartFails)
        Assert.That(File.Exists host.Path, Is.EqualTo existed)
        if existed then Assert.That(File.ReadAllText host.Path, Is.EqualTo SysctlTestValues.content)

    [<TestCase(false, "spawn")>]
    [<TestCase(true, "spawn")>]
    [<TestCase(false, "read")>]
    [<TestCase(true, "read")>]
    [<TestCase(false, "chown")>]
    [<TestCase(true, "chown")>]
    member _.``Every post-publication exception rolls back``(existed: bool, failure: string) =
        use root = new TemporaryDirectory("dorothy-sysctl-rollback-")
        let host = SysctlFakeHost root.Path
        if existed then host.Invoke "apply" settings |> ignore
        host.Failure <- failure
        host.FailRestart <- (failure = "read")
        let desired = settings |> Map.map (fun _ _ -> [ "2" ])
        try
            let error = Assert.Catch<Exception>(fun () -> host.Invoke "apply" desired |> ignore)
            if failure = "read" then Assert.That(error.Message, Does.Contain "injected restart failure")
            Assert.That(File.Exists host.Path, Is.EqualTo existed)
            if existed then Assert.That(File.ReadAllText host.Path, Is.EqualTo SysctlTestValues.content)
        finally host.ReleaseReadLock()

    [<TestCase(false, "masked")>]
    [<TestCase(true, "masked")>]
    [<TestCase(false, "masked-runtime")>]
    [<TestCase(true, "masked-runtime")>]
    member _.``Masked service fails before apply or delete changes the file``(existed: bool, state: string) =
        use root = new TemporaryDirectory("dorothy-sysctl-masked-")
        let host = SysctlFakeHost root.Path
        if existed then host.Invoke "apply" settings |> ignore
        host.UnitState <- state
        let restarts = host.Restarts
        for operation in [ "apply"; "delete" ] do
            let error = Assert.Throws<Sysctl.BackendError>(fun () -> host.Invoke operation settings |> ignore)
            Assert.That(error.Message, Does.Contain "systemd-sysctl.service is masked")
            Assert.That(File.Exists host.Path, Is.EqualTo existed)
            if existed then Assert.That(File.ReadAllText host.Path, Is.EqualTo SysctlTestValues.content)
        Assert.That(host.Restarts, Is.EqualTo restarts)

    [<TestCase(false)>]
    [<TestCase(true)>]
    member _.``Apply corrects ownership inherited from a setgid directory``(existed: bool) =
        use root = new TemporaryDirectory("dorothy-sysctl-owner-")
        let host = SysctlFakeHost root.Path
        if existed then host.Invoke "apply" settings |> ignore
        host.Ownership <- "0:1234"
        Assert.That(inSync (host.Invoke "apply" settings), Is.True)
        Assert.That(host.Ownership, Is.EqualTo "0:0")

    [<Test>]
    member _.``Whitespace-separated kernel tokens match but token order and count matter``() =
        use root = new TemporaryDirectory("dorothy-sysctl-tokens-")
        let host = SysctlFakeHost root.Path
        host.Invoke "apply" settings |> ignore
        host.WriteLive SysctlTestValues.rangeKey " 32768\t60999 \r\n"
        Assert.That(inSync (host.Invoke "read" settings), Is.True)
        host.WriteLive SysctlTestValues.rangeKey "60999\t32768"
        Assert.That(inSync (host.Invoke "read" settings), Is.False)
        host.WriteLive SysctlTestValues.rangeKey "32768"
        Assert.That(inSync (host.Invoke "read" settings), Is.False)

    [<Test>]
    member _.``Nonzero restart succeeds when live values match and never fails delete``() =
        use root = new TemporaryDirectory("dorothy-sysctl-restart-")
        let host = SysctlFakeHost root.Path
        host.FailRestart <- true
        Assert.That(inSync (host.Invoke "apply" settings), Is.True)
        host.Invoke "delete" settings |> ignore
        Assert.That(File.Exists host.Path, Is.False)

    [<Test>]
    member _.``Read apply and delete refuse symlinks dangling links directories and FIFOs``() =
        for kind in [ "symlink"; "dangling"; "directory"; "fifo" ] do
            use root = new TemporaryDirectory("dorothy-sysctl-path-")
            let host = SysctlFakeHost root.Path
            Directory.CreateDirectory(Path.GetDirectoryName host.Path) |> ignore
            let target = Path.Combine(root.Path, "target")
            if kind <> "dangling" then File.WriteAllText(target, "untouched")
            match kind with
            | "directory" -> Directory.CreateDirectory host.Path |> ignore
            | "fifo" -> Assert.That((HostEnvironment.system.Run "mkfifo" [ host.Path ] None).ExitCode, Is.Zero)
            | _ -> File.CreateSymbolicLink(host.Path, target) |> ignore
            for operation in [ "read"; "apply"; "delete" ] do
                let error = Assert.Throws<Sysctl.BackendError>(fun () -> host.Invoke operation settings |> ignore)
                Assert.That(error.Message, Does.Contain "regular file or absent")
            Assert.That(host.Calls, Is.Empty)
            if kind <> "dangling" then Assert.That(File.ReadAllText target, Is.EqualTo "untouched")

[<TestFixture>]
type SysctlProviderTests() =
    let ct = CancellationToken.None
    let inputs = SysctlTestValues.inputs SysctlTestValues.settings
    let urn = SysctlTestValues.urn
    let check values = DorothyProvider().Check(CheckRequest(urn, ImmutableDictionary.Empty, values, ImmutableArray<byte>.Empty), ct).GetAwaiter().GetResult()
    let diff (provider: SysctlProvider) id before outputs after =
        provider.Diff(DiffRequest(urn, id, outputs, after, ImmutableArray<string>.Empty, before), ct).GetAwaiter().GetResult()

    [<Test>]
    member _.``Provider validates settings and preview keeps computed values without host access``() =
        Assert.That((check inputs).Failures, Is.Empty)
        let invalid = SysctlTestValues.inputs (Map.ofList [ "net.ipv6.conf.all.disable_ipv6", [ "1\n2" ] ])
        Assert.That((check invalid).Failures |> Seq.exists (fun failure -> failure.Property = "settings"), Is.True)
        let scalar = SysctlTestValues.map [ "vm.swappiness", PropertyValue "10" ]
        Assert.That((check (inputs.SetItem("settings", PropertyValue scalar))).Failures |> Seq.exists (fun failure -> failure.Property = "settings"), Is.True)
        let blankIdentity = SysctlTestValues.map [ "address", PropertyValue "192.0.2.1"; "user", PropertyValue "root"; "identityFile", PropertyValue "" ]
        Assert.That((check (inputs.SetItem("connection", PropertyValue blankIdentity))).Failures |> Seq.exists (fun failure -> failure.Property = "connection"), Is.True)
        let unknown = inputs.SetItem("settings", PropertyValue.Computed)
        Assert.That((check unknown).Failures, Is.Empty)
        let preview = DorothyProvider().Create(CreateRequest(urn, unknown, TimeSpan.FromSeconds 1., true), ct).GetAwaiter().GetResult()
        Assert.That(preview.Id, Is.Empty)
        Assert.That(preview.Outputs["inSync"].IsComputed, Is.True)
        Assert.That(preview.Outputs.Keys, Is.EquivalentTo [ "connection"; "settings"; "inSync" ])
        let computedTokens = SysctlTestValues.map [ "vm.swappiness", PropertyValue(ImmutableArray.Create PropertyValue.Computed) ]
        Assert.That((check (inputs.SetItem("settings", PropertyValue computedTokens))).Failures, Is.Empty)

    [<Test>]
    member _.``Refresh preserves inputs and identity while live drift schedules an update``() =
        use root = new TemporaryDirectory("dorothy-sysctl-provider-")
        let host = SysctlFakeHost root.Path
        let provider = host.Provider
        let created = provider.Create(CreateRequest(urn, inputs, TimeSpan.FromSeconds 1., false), ct).GetAwaiter().GetResult()
        let outputs = SysctlTestValues.immutable created.Outputs
        Assert.That((diff provider created.Id inputs outputs inputs).Changes.Value, Is.False)
        host.WriteLive SysctlTestValues.allKey "0"
        let read = provider.Read(ReadRequest(urn, created.Id, outputs, inputs), ct).GetAwaiter().GetResult()
        Assert.That(read.Id, Is.EqualTo created.Id)
        Assert.That(read.Inputs["settings"], Is.EqualTo inputs["settings"])
        Assert.That(read.Outputs.Keys, Is.EquivalentTo [ "connection"; "settings"; "inSync" ])
        Assert.That(SysctlTestValues.boolean read.Outputs["inSync"], Is.False)
        let refreshed = SysctlTestValues.immutable read.Outputs
        let changed = diff provider created.Id inputs refreshed inputs
        Assert.That(changed.Changes.Value, Is.True)
        Assert.That(changed.Diffs, Does.Contain "inSync")
        Assert.That(changed.DetailedDiff["inSync"].InputDiff, Is.False)
        let updated = provider.Update(UpdateRequest(urn, created.Id, refreshed, inputs, TimeSpan.FromSeconds 1., ImmutableArray<string>.Empty, false, inputs), ct).GetAwaiter().GetResult()
        Assert.That(SysctlTestValues.boolean updated.Outputs["inSync"], Is.True)
        provider.Delete(DeleteRequest(urn, created.Id, SysctlTestValues.immutable updated.Outputs, TimeSpan.FromSeconds 1., inputs), ct).GetAwaiter().GetResult()
        Assert.That(File.Exists host.Path, Is.False)
        Assert.That(File.ReadAllText(host.Proc SysctlTestValues.allKey), Is.EqualTo "1\n")

    [<TestCase("address", true)>]
    [<TestCase("port", false)>]
    member _.``Settings update in place and connection replacement matches Swapfile``(field: string, replace: bool) =
        let provider = SysctlProvider()
        let outputs = inputs.SetItem("inSync", PropertyValue true)
        let after = SysctlTestValues.inputs(Map.ofList [ SysctlTestValues.allKey, [ "0" ] ])
        let changed = diff provider "existing" inputs outputs after
        Assert.That(changed.Diffs, Does.Contain "settings")
        Assert.That(changed.Replaces, Is.Empty)
        let newConnection =
            SysctlTestValues.map [ "address", PropertyValue(if field = "address" then "192.0.2.2" else "192.0.2.1");
                                  "user", PropertyValue "root"; "port", PropertyValue(if field = "port" then 2222. else 22.) ]
        let moved = diff provider "existing" inputs outputs (inputs.SetItem("connection", PropertyValue newConnection))
        Assert.That(moved.Replaces.Contains "connection", Is.EqualTo replace)
        Assert.That(moved.DeleteBeforeReplace, Is.EqualTo replace)
