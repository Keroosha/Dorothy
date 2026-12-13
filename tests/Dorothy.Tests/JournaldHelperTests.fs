namespace Dorothy.Tests

open System
open System.IO
open System.Text.Json
open System.Text.Json.Nodes
open Dorothy.HostHelper
open NUnit.Framework

module private JournaldTestValues =
    let settings = Map.ofList [ "ForwardToSyslog", "no"; "Storage", "persistent" ]
    let contents (values: Map<string, string>) = Dorothy.HostHelper.JournaldModel.render values
    let inSync (node: JsonNode) = node["inSync"].GetValue<bool>()

[<Sealed>]
type private JournaldFakeHost(root: string) =
    let calls = ResizeArray<string * string list>()
    let restartFiles = ResizeArray<string>()
    let mutable ownership = "0:0"
    let mutable unitState = "loaded"
    let mutable active = true
    let mutable restartFailures = 0
    let mutable chownFailures = 0
    let mutable laterDropIn: (string * string) option = None
    let path = Path.Combine(root, Journald.FilePath.TrimStart([| '/' |]))
    let vendorPath = "/usr/lib/systemd/journald.conf.d/syslog.conf"

    let configOutput () =
        let baseConfiguration =
            [ "# /etc/systemd/journald.conf\n"
              "[Journal]\n#Storage=auto\n"
              "\n# " + vendorPath + "\n"
              "# Undo upstream commit 46b131574fdd7d77 for now. For details see\n"
              "#  http://lists.freedesktop.org/archives/systemd-devel/2014-November/025550.html\n"
              "\n[Journal]\nForwardToSyslog=yes\n" ]
        let managed =
            if File.Exists path then [ "\n# " + Journald.FilePath + "\n"; File.ReadAllText path ] else []
        let later =
            match laterDropIn with
            | Some(source, contents) -> [ "\n# " + source + "\n"; contents ]
            | None -> []
        String.concat "" (baseConfiguration @ managed @ later)

    let environment =
        TestSupport.fakeHostEnvironment root (fun command arguments _ ->
            calls.Add(command, arguments)
            let success output = { ExitCode = 0; Stdout = output; Stderr = "" }
            match command, arguments with
            | "stat", [ "--format=%u:%g"; "--"; _ ] -> success ownership
            | "chown", [ "root:root"; "--"; _ ] ->
                if chownFailures > 0 then
                    chownFailures <- chownFailures - 1
                    { ExitCode = 1; Stdout = ""; Stderr = "injected chown failure" }
                else
                    ownership <- "0:0"
                    success ""
            | "systemctl", [ "show"; "-p"; "LoadState"; "--value"; "systemd-journald.service" ] -> success unitState
            | "systemctl", [ "is-active"; "systemd-journald.service" ] ->
                if active then success "active"
                else { ExitCode = 3; Stdout = "inactive"; Stderr = "" }
            | "systemctl", [ "restart"; "systemd-journald.service" ] ->
                restartFiles.Add(if File.Exists path then File.ReadAllText path else "<absent>")
                if restartFailures > 0 then
                    restartFailures <- restartFailures - 1
                    { ExitCode = 1; Stdout = ""; Stderr = "injected restart failure" }
                else
                    active <- true
                    success ""
            | "systemd-analyze", [ "--no-pager"; "cat-config"; "systemd/journald.conf" ] -> success (configOutput ())
            | _ -> failwith ("Unexpected command: " + command + " " + String.concat " " arguments)) (fun () -> DateTimeOffset.UnixEpoch)

    member _.Path = path
    member _.Calls = calls
    member _.RestartFiles = restartFiles
    member _.Restarts = restartFiles.Count
    member _.Ownership with get() = ownership and set value = ownership <- value
    member _.UnitState with set value = unitState <- value
    member _.Active with get() = active and set value = active <- value
    member _.RestartFailures with set value = restartFailures <- value
    member _.ChownFailures with set value = chownFailures <- value
    member _.LaterDropIn with set value = laterDropIn <- value

    member _.Invoke (operation: string) (settings: Map<string, string>) =
        let request = JsonObject()
        request["operation"] <- JsonValue.Create(operation: string)
        let values = JsonObject()
        for KeyValue(key, value) in settings do values[key] <- JsonValue.Create value
        request["settings"] <- values
        use document = JsonDocument.Parse(request.ToJsonString())
        Journald.handle environment document.RootElement

[<TestFixture>]
type JournaldHelperTests() =
    [<Test>]
    member _.``Read is observational and apply writes the managed drop-in before one restart``() =
        use root = new TemporaryDirectory("dorothy-journald-apply-")
        let host = JournaldFakeHost(root.Path)
        Assert.That(JournaldTestValues.inSync(host.Invoke "read" JournaldTestValues.settings), Is.False)
        Assert.That(Directory.Exists(Path.GetDirectoryName host.Path), Is.False)
        Assert.That(host.Restarts, Is.Zero)

        let applied = host.Invoke "apply" JournaldTestValues.settings
        Assert.That(File.ReadAllText host.Path, Is.EqualTo(JournaldTestValues.contents JournaldTestValues.settings))
        Assert.That(int (File.GetUnixFileMode host.Path), Is.EqualTo 0o644)
        Assert.That(JournaldTestValues.inSync applied, Is.True)
        Assert.That(host.Restarts, Is.EqualTo 1)
        Assert.That(host.RestartFiles[0], Is.EqualTo(JournaldTestValues.contents JournaldTestValues.settings))

        host.Calls.Clear()
        Assert.That(JournaldTestValues.inSync(host.Invoke "read" JournaldTestValues.settings), Is.True)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        Assert.That(host.Restarts, Is.EqualTo 1)
        Assert.That(host.Calls |> Seq.exists (fun (command, arguments) -> command = "systemctl" && arguments.Head = "restart"), Is.False)

    [<Test>]
    member _.``Inactive journald is drift and is repaired even when the file matches``() =
        use root = new TemporaryDirectory("dorothy-journald-inactive-")
        let host = JournaldFakeHost(root.Path)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        host.Active <- false
        Assert.That(JournaldTestValues.inSync(host.Invoke "read" JournaldTestValues.settings), Is.False)
        Assert.That(host.Active, Is.False)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        Assert.That(host.Active, Is.True)
        Assert.That(host.Restarts, Is.EqualTo 2)

    [<Test>]
    member _.``Read reports drift and repair restarts only for configuration byte changes``() =
        use root = new TemporaryDirectory("dorothy-journald-drift-")
        let host = JournaldFakeHost(root.Path)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        let originalRestarts = host.Restarts

        File.SetUnixFileMode(host.Path, enum<UnixFileMode> 0o600)
        Assert.That(JournaldTestValues.inSync(host.Invoke "read" JournaldTestValues.settings), Is.False)
        Assert.That(host.Restarts, Is.EqualTo originalRestarts)
        Assert.That(JournaldTestValues.inSync(host.Invoke "apply" JournaldTestValues.settings), Is.True)
        Assert.That(int (File.GetUnixFileMode host.Path), Is.EqualTo 0o644)
        Assert.That(host.Restarts, Is.EqualTo originalRestarts)

        File.WriteAllText(host.Path, JournaldTestValues.contents JournaldTestValues.settings + "# drift\n")
        Assert.That(JournaldTestValues.inSync(host.Invoke "read" JournaldTestValues.settings), Is.False)
        Assert.That(host.Restarts, Is.EqualTo originalRestarts)
        Assert.That(JournaldTestValues.inSync(host.Invoke "apply" JournaldTestValues.settings), Is.True)
        Assert.That(File.ReadAllText host.Path, Is.EqualTo(JournaldTestValues.contents JournaldTestValues.settings))
        Assert.That(host.Restarts, Is.EqualTo(originalRestarts + 1))

    [<Test>]
    member _.``Failed apply restores the exact prior bytes and mode and restarts the old configuration``() =
        use root = new TemporaryDirectory("dorothy-journald-apply-failure-")
        let host = JournaldFakeHost(root.Path)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        File.SetUnixFileMode(host.Path, enum<UnixFileMode> 0o600)
        let original = File.ReadAllBytes host.Path
        let changed = Map.add "Storage" "volatile" JournaldTestValues.settings
        host.RestartFailures <- 1

        let error = Assert.Throws<Journald.BackendError>(fun () -> host.Invoke "apply" changed |> ignore)
        Assert.That(error.Message, Does.Contain "injected restart failure")
        Assert.That(File.ReadAllBytes host.Path, Is.EqualTo<byte[]>(original))
        Assert.That(int (File.GetUnixFileMode host.Path), Is.EqualTo 0o600)
        Assert.That(host.Restarts, Is.EqualTo 3)
        Assert.That(host.RestartFiles[1], Is.EqualTo(JournaldTestValues.contents changed))
        Assert.That(host.RestartFiles[2], Is.EqualTo(JournaldTestValues.contents JournaldTestValues.settings))

    [<Test>]
    member _.``Failed delete restores the file and restarts journald with the restored configuration``() =
        use root = new TemporaryDirectory("dorothy-journald-delete-failure-")
        let host = JournaldFakeHost(root.Path)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        let original = File.ReadAllBytes host.Path
        host.RestartFailures <- 1

        let error = Assert.Throws<Journald.BackendError>(fun () -> host.Invoke "delete" JournaldTestValues.settings |> ignore)
        Assert.That(error.Message, Does.Contain "injected restart failure")
        Assert.That(File.ReadAllBytes host.Path, Is.EqualTo<byte[]>(original))
        Assert.That(host.Restarts, Is.EqualTo 3)
        Assert.That(host.RestartFiles[1], Is.EqualTo "<absent>")
        Assert.That(host.RestartFiles[2], Is.EqualTo(JournaldTestValues.contents JournaldTestValues.settings))

    [<Test>]
    member _.``Later drop-in overrides are reported and apply refuses them without restarting``() =
        use root = new TemporaryDirectory("dorothy-journald-override-")
        let host = JournaldFakeHost(root.Path)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        let original = File.ReadAllBytes host.Path
        host.LaterDropIn <- Some("/usr/lib/systemd/journald.conf.d/zzz-vendor.conf", "[Journal]\nStorage = volatile # last value\n")

        Assert.That(JournaldTestValues.inSync(host.Invoke "read" JournaldTestValues.settings), Is.False)
        let error = Assert.Throws<Journald.BackendError>(fun () -> host.Invoke "apply" JournaldTestValues.settings |> ignore)
        Assert.That(error.Message, Does.Contain "Storage")
        Assert.That(File.ReadAllBytes host.Path, Is.EqualTo<byte[]>(original))
        Assert.That(host.Restarts, Is.EqualTo 1)

    [<Test>]
    member _.``Vendor syslog precedence and later prefix or comment text do not shadow managed keys``() =
        use root = new TemporaryDirectory("dorothy-journald-precedence-")
        let host = JournaldFakeHost(root.Path)
        Assert.That(JournaldTestValues.inSync(host.Invoke "apply" JournaldTestValues.settings), Is.True)
        Assert.That(host.Restarts, Is.EqualTo 1)

        use secondRoot = new TemporaryDirectory("dorothy-journald-prefix-")
        let secondHost = JournaldFakeHost(secondRoot.Path)
        let settings = Map.ofList [ "MaxLevelStore", "debug" ]
        secondHost.LaterDropIn <-
            Some(
                "/usr/lib/systemd/journald.conf.d/zzz-local.conf",
                "[Journal]\n# MaxLevelStore = err\nMaxLevelSocket = info # MaxLevelStore = debug\n"
            )
        Assert.That(JournaldTestValues.inSync(secondHost.Invoke "apply" settings), Is.True)
        Assert.That(secondHost.Restarts, Is.EqualTo 1)

    [<Test>]
    member _.``Masked unit refuses apply and delete without changing an owned file``() =
        use root = new TemporaryDirectory("dorothy-journald-masked-")
        let host = JournaldFakeHost(root.Path)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        let original = File.ReadAllBytes host.Path
        host.UnitState <- "masked"

        for operation in [ "apply"; "delete" ] do
            let error = Assert.Throws<Journald.BackendError>(fun () -> host.Invoke operation JournaldTestValues.settings |> ignore)
            Assert.That(error.Message, Does.Contain "systemd-journald.service is masked")
        Assert.That(File.ReadAllBytes host.Path, Is.EqualTo<byte[]>(original))
        Assert.That(host.Restarts, Is.EqualTo 1)

    [<Test>]
    member _.``Foreign and unowned files are never adopted or deleted``() =
        use root = new TemporaryDirectory("dorothy-journald-foreign-")
        let host = JournaldFakeHost(root.Path)
        Directory.CreateDirectory(Path.GetDirectoryName host.Path) |> ignore
        File.WriteAllText(host.Path, "# A local file, not Dorothy's.\n[Journal]\nStorage=volatile\n")
        let original = File.ReadAllBytes host.Path
        Assert.That(JournaldTestValues.inSync(host.Invoke "read" JournaldTestValues.settings), Is.False)
        for operation in [ "apply"; "delete" ] do
            Assert.Throws<Journald.BackendError>(fun () -> host.Invoke operation JournaldTestValues.settings |> ignore) |> ignore
        Assert.That(File.ReadAllBytes host.Path, Is.EqualTo<byte[]>(original))
        Assert.That(host.Restarts, Is.Zero)

        use unownedRoot = new TemporaryDirectory("dorothy-journald-unowned-")
        let unowned = JournaldFakeHost(unownedRoot.Path)
        unowned.Invoke "apply" JournaldTestValues.settings |> ignore
        let before = File.ReadAllBytes unowned.Path
        unowned.Ownership <- "1000:1000"
        for operation in [ "read"; "apply"; "delete" ] do
            Assert.Throws<Journald.BackendError>(fun () -> unowned.Invoke operation JournaldTestValues.settings |> ignore) |> ignore
        Assert.That(File.ReadAllBytes unowned.Path, Is.EqualTo<byte[]>(before))
        Assert.That(unowned.Restarts, Is.EqualTo 1)

    [<Test>]
    member _.``Read apply and delete refuse symlinks dangling links directories and FIFOs``() =
        for kind in [ "symlink"; "dangling"; "directory"; "fifo" ] do
            use root = new TemporaryDirectory("dorothy-journald-path-")
            let host = JournaldFakeHost(root.Path)
            Directory.CreateDirectory(Path.GetDirectoryName host.Path) |> ignore
            let target = Path.Combine(root.Path, "target")
            if kind <> "dangling" then File.WriteAllText(target, "untouched")
            match kind with
            | "directory" -> Directory.CreateDirectory host.Path |> ignore
            | "fifo" -> Assert.That((HostEnvironment.system.Run "mkfifo" [ host.Path ] None).ExitCode, Is.Zero)
            | _ -> File.CreateSymbolicLink(host.Path, target) |> ignore
            for operation in [ "read"; "apply"; "delete" ] do
                Assert.Throws<Journald.BackendError>(fun () -> host.Invoke operation JournaldTestValues.settings |> ignore) |> ignore
            Assert.That(host.Calls, Is.Empty)
            if kind <> "dangling" then Assert.That(File.ReadAllText target, Is.EqualTo "untouched")

    [<Test>]
    member _.``Failed ownership change restores the previous file without restarting``() =
        use root = new TemporaryDirectory("dorothy-journald-owner-failure-")
        let host = JournaldFakeHost(root.Path)
        host.Invoke "apply" JournaldTestValues.settings |> ignore
        let original = File.ReadAllBytes host.Path
        let changed = Map.add "Storage" "volatile" JournaldTestValues.settings
        host.ChownFailures <- 1

        let error = Assert.Throws<Journald.BackendError>(fun () -> host.Invoke "apply" changed |> ignore)
        Assert.That(error.Message, Does.Contain "injected chown failure")
        Assert.That(File.ReadAllBytes host.Path, Is.EqualTo<byte[]>(original))
        Assert.That(host.Restarts, Is.EqualTo 1)
