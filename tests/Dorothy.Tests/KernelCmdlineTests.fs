namespace Dorothy.Tests

open System
open System.IO
open System.Collections.Immutable
open System.Threading
open System.Threading.Tasks
open System.Text.Json
open System.Text.Json.Nodes
open Dorothy.DSL
open Dorothy.DSL.Provider
open Dorothy.HostHelper
open NUnit.Framework
open Pulumi.Experimental
open Pulumi.Experimental.Provider

/// Exercises shell sourcing and generated entries without touching the host's boot configuration.
type private KernelCmdlineFakeHost(root: string) =
    let map path = HostEnvironment.path { HostEnvironment.system with Root = root } path
    let mutable generations = 0
    let mutable failGeneration = false
    let mutable omitRecoveryParameters = false
    let mutable emptyLinuxSection = false
    let mutable owner = "0:0"
    let success stdout : CommandResult = { ExitCode = 0; Stdout = stdout; Stderr = "" }
    do
        for path in [ "/etc/default/grub.d"; "/usr/sbin"; "/boot/grub"; "/proc" ] do Directory.CreateDirectory(map path) |> ignore
        File.WriteAllText(map "/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/vda1 quiet\n")
        File.WriteAllText(map "/etc/default/grub", "GRUB_CMDLINE_LINUX=\"root=/dev/vda1\"\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n")
        File.WriteAllText(map "/etc/default/grub.d/10-foreign.cfg", "# untouched\n")
        File.WriteAllText(map "/usr/sbin/grub-mkconfig", "#!/bin/sh\nset -eu\nroot=$1\noutput=$2\n. \"$root/etc/default/grub\"\nif [ -f \"$root/etc/default/grub.d/90-dorothy.cfg\" ]; then . \"$root/etc/default/grub.d/90-dorothy.cfg\"; fi\nprintf 'linux /boot/memtest86+.bin\\n### BEGIN /etc/grub.d/10_linux ###\\n  linux /@/boot/vmlinuz-6.12 %s %s\\n\\tlinux /boot/vmlinuz-6.12 %s recovery\\n### END /etc/grub.d/10_linux ###\\nlinux /vmlinuz-foreign root=/dev/other\\n' \"$GRUB_CMDLINE_LINUX\" \"$GRUB_CMDLINE_LINUX_DEFAULT\" \"$GRUB_CMDLINE_LINUX\" > \"$output\"\n")
    member _.Map path = map path
    member _.Generations = generations
    member _.FailGeneration with set value = failGeneration <- value
    member _.OmitRecoveryParameters with set value = omitRecoveryParameters <- value
    member _.EmptyLinuxSection with set value = emptyLinuxSection <- value
    member _.Owner with get() = owner and set value = owner <- value
    member _.Environment =
        { HostEnvironment.system with
            Root = root
            Run = fun executable arguments input ->
                match executable, arguments with
                | "chown", [ "0:0"; "--"; _ ] -> owner <- "0:0"; success ""
                | "stat", [ "-c"; "%u:%g:%a"; "--"; path ] -> success (owner + ":" + Convert.ToString(int (File.GetUnixFileMode path), 8))
                | command, [ "-o"; candidate ] when command = map "/usr/sbin/grub-mkconfig" ->
                    generations <- generations + 1
                    if failGeneration then
                        File.WriteAllText(candidate, "# partial candidate\n")
                        File.WriteAllText(candidate + ".new", "# failed script check\n")
                        { ExitCode = 1; Stdout = ""; Stderr = "fixture generation failure" }
                    else
                        let result = HostEnvironment.system.Run "/bin/sh" [ command; root; candidate ] input
                        if emptyLinuxSection then File.WriteAllText(candidate, "### BEGIN /etc/grub.d/10_linux ###\n### END /etc/grub.d/10_linux ###\n")
                        if omitRecoveryParameters then File.WriteAllText(candidate, "### BEGIN /etc/grub.d/10_linux ###\nlinux /@/boot/vmlinuz-6.12 root=/dev/vda1 recovery\n### END /etc/grub.d/10_linux ###\n")
                        result
                | _ -> failwithf "Unexpected command: %s %A" executable arguments }
    member this.Invoke operation (parameters: string list) =
        let request = JsonObject()
        request["operation"] <- JsonValue.Create(operation: string)
        let values = JsonArray()
        for parameter in parameters do values.Add(JsonValue.Create parameter)
        request["parameters"] <- values
        use document = JsonDocument.Parse(request.ToJsonString())
        Dorothy.HostHelper.KernelCmdline.handle this.Environment document.RootElement

[<TestFixture>]
type KernelCmdlineTests() =
    let boolean (node: JsonNode) (name: string) = node[name].GetValue<bool>()
    let parameters = [ "ipv6.disable=1"; "audit=1" ]
    let cfg = "/etc/default/grub.d/90-dorothy.cfg"

    [<TestCase("")>]
    [<TestCase("two tokens")>]
    [<TestCase("x\ty")>]
    [<TestCase("x\ny")>]
    [<TestCase("x\ry")>]
    [<TestCase("x\u00a0y")>]
    [<TestCase("x'y")>]
    [<TestCase("x\"y")>]
    [<TestCase("x$y")>]
    [<TestCase("x\\y")>]
    [<TestCase("x;y")>]
    [<TestCase("x`y")>]
    [<TestCase("x#y")>]
    [<TestCase("x&y")>]
    [<TestCase("x|y")>]
    [<TestCase("x(y)")>]
    member _.``DSL rejects forbidden parameter characters``(parameter: string) =
        Assert.Throws<ArgumentException>(fun () -> kernelCmdline { parameter } |> ignore) |> ignore

    [<Test>]
    member _.``DSL rejects repeated host declarations``() =
        Assert.Throws<ArgumentException>(fun () -> debian { kernelCmdline { "audit=1" }; kernelCmdline { "ipv6.disable=1" } } |> ignore) |> ignore
        let host = sshHost "boot" { Address "example.test"; User "operator"; debian { kernelCmdline { yield! parameters } } }
        Assert.That(host.KernelCmdline.Value.Parameters = parameters, Is.True)

    [<Test>]
    member _.``Rendered configuration appends parameters without changing inherited defaults``() =
        use temporary = new TemporaryDirectory("dorothy-kernel-")
        let host = KernelCmdlineFakeHost temporary.Path
        let snapshot = host.Invoke "apply" parameters
        Assert.That(File.ReadAllText(host.Map cfg), Is.EqualTo("# Managed by Dorothy. Reboot manually to activate changes.\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX ipv6.disable=1 audit=1\"\n"))
        Assert.That(File.ReadAllText(host.Map "/boot/grub/grub.cfg"), Does.Contain "root=/dev/vda1 ipv6.disable=1 audit=1 quiet")
        Assert.That(File.GetUnixFileMode(host.Map cfg) |> int, Is.EqualTo 0o644)
        Assert.That(host.Owner, Is.EqualTo "0:0")
        Assert.That(boolean snapshot "inSync", Is.True)
        Assert.That(boolean snapshot "rebootRequired", Is.True)
        host.Invoke "apply" parameters |> ignore
        Assert.That(host.Generations, Is.EqualTo 2)
        Assert.That(File.ReadAllText(host.Map "/etc/default/grub.d/10-foreign.cfg"), Is.EqualTo "# untouched\n")
        File.WriteAllText(host.Map "/boot/grub/grub.cfg", "### BEGIN /etc/grub.d/10_linux ###\nlinux /@/boot/vmlinuz-6.12\n### END /etc/grub.d/10_linux ###\n")
        Assert.That(boolean (host.Invoke "read" parameters) "inSync", Is.False)
        File.WriteAllText(host.Map "/boot/grub/grub.cfg", "linux /boot/memtest86+.bin\n")
        Assert.That(boolean (host.Invoke "read" parameters) "inSync", Is.False)

    [<Test>]
    member _.``Refresh observes file and metadata drift without repair and clears reboot after boot``() =
        use temporary = new TemporaryDirectory("dorothy-kernel-")
        let host = KernelCmdlineFakeHost temporary.Path
        host.Invoke "apply" parameters |> ignore
        File.WriteAllText(host.Map "/proc/cmdline", "root=/dev/vda1 ipv6.disable=10 audit=1")
        Assert.That(boolean (host.Invoke "read" parameters) "rebootRequired", Is.True)
        File.WriteAllText(host.Map "/proc/cmdline", "root=/dev/vda1 ipv6.disable=1 audit=1 quiet")
        Assert.That(boolean (host.Invoke "read" parameters) "rebootRequired", Is.False)
        File.SetUnixFileMode(host.Map cfg, enum<UnixFileMode> 0o600)
        host.Owner <- "1000:1000"
        Assert.That(boolean (host.Invoke "read" parameters) "inSync", Is.False)
        Assert.That(host.Owner, Is.EqualTo "1000:1000")
        host.Invoke "apply" parameters |> ignore
        Assert.That(host.Generations, Is.EqualTo 2)
        File.WriteAllText(host.Map cfg, "# drift\n")
        Assert.That(boolean (host.Invoke "read" parameters) "inSync", Is.False)
        Assert.That(File.ReadAllText(host.Map cfg), Is.EqualTo "# drift\n")
        host.Invoke "apply" parameters |> ignore
        File.Delete(host.Map cfg)
        Assert.That(boolean (host.Invoke "read" parameters) "inSync", Is.False)
        host.Invoke "apply" parameters |> ignore
        Assert.That(boolean (host.Invoke "read" parameters) "inSync", Is.True)

    [<Test>]
    member _.``Delete preserves foreign configuration and reports still running parameters``() =
        use temporary = new TemporaryDirectory("dorothy-kernel-")
        let host = KernelCmdlineFakeHost temporary.Path
        host.Invoke "apply" parameters |> ignore
        File.WriteAllText(host.Map "/proc/cmdline", "root=/dev/vda1 ipv6.disable=1")
        let deleted = host.Invoke "delete" parameters
        Assert.That(File.Exists(host.Map cfg), Is.False)
        Assert.That(boolean deleted "rebootRequired", Is.True)
        Assert.That(File.ReadAllText(host.Map "/boot/grub/grub.cfg"), Does.Not.Contain "ipv6.disable=1")
        Assert.That(File.ReadAllText(host.Map "/etc/default/grub.d/10-foreign.cfg"), Is.EqualTo "# untouched\n")
        File.WriteAllText(host.Map "/proc/cmdline", "root=/dev/vda1 quiet")
        Assert.That(boolean (host.Invoke "delete" parameters) "rebootRequired", Is.False)
        Assert.That(host.Generations, Is.EqualTo 3)

    [<Test>]
    member _.``Missing grub-mkconfig fails before modifying configuration``() =
        use temporary = new TemporaryDirectory("dorothy-kernel-")
        let host = KernelCmdlineFakeHost temporary.Path
        File.Delete(host.Map "/usr/sbin/grub-mkconfig")
        for operation in [ "apply"; "read"; "delete" ] do
            let error = Assert.Throws<Dorothy.HostHelper.KernelCmdline.BackendError>(fun () -> host.Invoke operation parameters |> ignore)
            Assert.That(error.Message, Does.Contain "grub-mkconfig is missing")
        Assert.That(File.Exists(host.Map cfg), Is.False)

    [<TestCase(true, true)>]
    [<TestCase(false, true)>]
    [<TestCase(true, false)>]
    member _.``Failed candidate never replaces the live menu and restores the drop-in``(fail: bool, existing: bool) =
        use temporary = new TemporaryDirectory("dorothy-kernel-")
        let host = KernelCmdlineFakeHost temporary.Path
        host.Invoke "apply" parameters |> ignore
        let before = File.ReadAllBytes(host.Map "/boot/grub/grub.cfg")
        let beforeCfg = File.ReadAllText(host.Map cfg)
        if not existing then File.Delete(host.Map cfg)
        File.SetUnixFileMode(host.Map "/boot/grub/grub.cfg", enum<UnixFileMode> 0o444)
        host.FailGeneration <- fail
        host.OmitRecoveryParameters <- not fail
        File.SetLastWriteTimeUtc(host.Map "/boot/grub/grub.cfg", DateTime(2001, 1, 1, 0, 0, 0, DateTimeKind.Utc))
        let beforeWrite = File.GetLastWriteTimeUtc(host.Map "/boot/grub/grub.cfg")
        Assert.Throws<Dorothy.HostHelper.KernelCmdline.BackendError>(fun () -> host.Invoke "apply" [ "audit=2" ] |> ignore) |> ignore
        Assert.That(File.ReadAllBytes(host.Map "/boot/grub/grub.cfg") = before, Is.True)
        Assert.That(int (File.GetUnixFileMode(host.Map "/boot/grub/grub.cfg")), Is.EqualTo 0o444)
        Assert.That(File.GetLastWriteTimeUtc(host.Map "/boot/grub/grub.cfg"), Is.EqualTo beforeWrite)
        if existing then Assert.That(File.ReadAllText(host.Map cfg), Is.EqualTo beforeCfg)
        else Assert.That(File.Exists(host.Map cfg), Is.False)
        Assert.That(Directory.GetFiles(host.Map "/boot/grub", "grub.cfg.dorothy*"), Is.Empty)
        host.FailGeneration <- false
        host.OmitRecoveryParameters <- false
        Assert.That(boolean (host.Invoke "apply" []) "inSync", Is.True)
        Assert.That(int (File.GetUnixFileMode(host.Map "/boot/grub/grub.cfg")), Is.EqualTo 0o444)

    [<Test>]
    member _.``Delete rejects an empty 10_linux section without publishing``() =
        use temporary = new TemporaryDirectory("dorothy-kernel-")
        let host = KernelCmdlineFakeHost temporary.Path
        host.Invoke "apply" parameters |> ignore
        let before = File.ReadAllText(host.Map "/boot/grub/grub.cfg")
        let beforeCfg = File.ReadAllText(host.Map cfg)
        host.EmptyLinuxSection <- true
        Assert.Throws<Dorothy.HostHelper.KernelCmdline.BackendError>(fun () -> host.Invoke "delete" parameters |> ignore) |> ignore
        Assert.That(File.ReadAllText(host.Map "/boot/grub/grub.cfg"), Is.EqualTo before)
        Assert.That(File.ReadAllText(host.Map cfg), Is.EqualTo beforeCfg)
        Assert.That(Directory.GetFiles(host.Map "/boot/grub", "grub.cfg.dorothy*"), Is.Empty)

    [<TestCase(false)>]
    [<TestCase(true)>]
    member _.``Symlink drop-in or parent is refused for every operation``(parent: bool) =
        use temporary = new TemporaryDirectory("dorothy-kernel-")
        let host = KernelCmdlineFakeHost temporary.Path
        let target = host.Map "/foreign"
        File.WriteAllText(target, "untouched")
        if parent then
            Directory.Delete(host.Map "/etc/default/grub.d", true)
            Directory.CreateSymbolicLink(host.Map "/etc/default/grub.d", temporary.Path) |> ignore
        else File.CreateSymbolicLink(host.Map cfg, target) |> ignore
        for operation in [ "read"; "apply"; "delete" ] do
            Assert.Catch(fun () -> host.Invoke operation parameters |> ignore) |> ignore
        Assert.That(File.ReadAllText target, Is.EqualTo "untouched")

    [<Test>]
    member _.``Provider refresh recomputes reboot output without scheduling repeated updates``() =
        use temporary = new TemporaryDirectory("dorothy-kernel-provider-")
        let host = KernelCmdlineFakeHost temporary.Path
        let backend _ operation values _ =
            let node = host.Invoke operation values
            Task.FromResult<KernelCmdlineBackend.Snapshot>(
                { InSync = boolean node "inSync"; RebootRequired = boolean node "rebootRequired" })
        let provider = KernelCmdlineProvider backend
        let map entries =
            entries |> Seq.map (fun (key, value) -> System.Collections.Generic.KeyValuePair(key, value))
            |> ImmutableDictionary.CreateRange<string, PropertyValue>
        let inputs =
            map [
                "connection", PropertyValue(map [ "address", PropertyValue "example.test"; "user", PropertyValue "operator" ])
                "parameters", PropertyValue(ImmutableArray.CreateRange(parameters |> Seq.map PropertyValue))
            ]
        let urn = Pulumi.Urn("urn:pulumi:unit::unit::keroosha:debian:KernelCmdline::boot")
        let ct = CancellationToken.None
        let created = provider.Create(CreateRequest(urn, inputs, TimeSpan.FromSeconds 5., false), ct).GetAwaiter().GetResult()
        let outputs = created.Outputs |> Seq.map (fun entry -> entry.Key, entry.Value) |> map
        let diff previous =
            provider.Diff(DiffRequest(urn, created.Id, previous, inputs, ImmutableArray<string>.Empty, inputs), ct).GetAwaiter().GetResult()
        Assert.That((diff outputs).Changes.Value, Is.False)
        File.WriteAllText(host.Map "/proc/cmdline", "root=/dev/vda1 ipv6.disable=1 audit=1")
        let refreshed = provider.Read(ReadRequest(urn, created.Id, inputs, outputs), ct).GetAwaiter().GetResult()
        let refreshedOutputs = refreshed.Outputs |> Seq.map (fun entry -> entry.Key, entry.Value) |> map
        Assert.That(refreshedOutputs["rebootRequired"].Equals(PropertyValue false), Is.True)
        File.Delete(host.Map cfg)
        let drifted = provider.Read(ReadRequest(urn, created.Id, inputs, refreshedOutputs), ct).GetAwaiter().GetResult()
        Assert.That(drifted.Id, Is.EqualTo created.Id)
        let driftOutputs = drifted.Outputs |> Seq.map (fun entry -> entry.Key, entry.Value) |> map
        Assert.That((diff driftOutputs).Changes.Value, Is.True)
        let repaired = provider.Update(UpdateRequest(urn, created.Id, driftOutputs, inputs, TimeSpan.FromSeconds 5., ImmutableArray<string>.Empty, false, inputs), ct).GetAwaiter().GetResult()
        Assert.That(repaired.Outputs["inSync"].Equals(PropertyValue true), Is.True)
        provider.Delete(DeleteRequest(urn, created.Id, refreshedOutputs, TimeSpan.FromSeconds 5., inputs), ct).GetAwaiter().GetResult()
        Assert.That(File.Exists(host.Map cfg), Is.False)

    [<Test>]
    member _.``Public provider checks validation and previews without contacting a host``() =
        let map entries =
            entries |> Seq.map (fun (key, value) -> System.Collections.Generic.KeyValuePair(key, value))
            |> ImmutableDictionary.CreateRange<string, PropertyValue>
        let connection = PropertyValue(map [ "address", PropertyValue "example.test"; "user", PropertyValue "operator" ])
        let inputs parameter = map [ "connection", connection; "parameters", PropertyValue(ImmutableArray.Create(PropertyValue(parameter: string))) ]
        let urn = Pulumi.Urn("urn:pulumi:unit::unit::keroosha:debian:KernelCmdline::boot")
        let provider = DorothyProvider()
        let ct = CancellationToken.None
        let check values = provider.Check(CheckRequest(urn, ImmutableDictionary<string, PropertyValue>.Empty, values, ImmutableArray<byte>.Empty), ct).GetAwaiter().GetResult()
        Assert.That((check (inputs "ipv6.disable=1")).Failures, Is.Empty)
        Assert.That((check (inputs "bad value")).Failures, Has.Count.EqualTo 1)
        let malformed = (inputs "unused").SetItem("parameters", PropertyValue(ImmutableArray.Create(PropertyValue 42.)))
        Assert.That((check malformed).Failures, Has.Count.EqualTo 1)
        let preview = provider.Create(CreateRequest(urn, inputs "ipv6.disable=1", TimeSpan.FromSeconds 1., true), ct).GetAwaiter().GetResult()
        Assert.That(preview.Outputs["rebootRequired"].IsComputed, Is.True)
        Assert.That(preview.Outputs["inSync"].IsComputed, Is.True)
