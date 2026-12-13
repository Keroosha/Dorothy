namespace Dorothy.Tests

open System
open Dorothy.DSL
open Dorothy.DSL.HostContent
open NUnit.Framework

[<TestFixture>]
type JournaldDslTests() =
    [<Test>]
    member _.``Typed v257 options round trip through the host and render in stable order``() =
        let expected =
            Map.ofList
                [ "Audit", "yes"
                  "Compress", "no"
                  "ForwardToConsole", "yes"
                  "ForwardToKMsg", "no"
                  "ForwardToSocket", "vsock:2:1234"
                  "ForwardToSyslog", "yes"
                  "ForwardToWall", "no"
                  "LineMax", "49152"
                  "MaxFileSec", "86400s"
                  "MaxLevelConsole", "warning"
                  "MaxLevelKMsg", "notice"
                  "MaxLevelSocket", "3"
                  "MaxLevelStore", "debug"
                  "MaxLevelSyslog", "info"
                  "MaxLevelWall", "emerg"
                  "MaxRetentionSec", "604800s"
                  "RateLimitBurst", "10000"
                  "RateLimitIntervalSec", "30s"
                  "ReadKMsg", "yes"
                  "RuntimeKeepFree", "16M"
                  "RuntimeMaxFileSize", "8M"
                  "RuntimeMaxFiles", "100"
                  "RuntimeMaxUse", "32M"
                  "Seal", "yes"
                  "SplitMode", "uid"
                  "Storage", "persistent"
                  "SyncIntervalSec", "300s"
                  "SystemKeepFree", "128M"
                  "SystemMaxFileSize", "64M"
                  "SystemMaxFiles", "100"
                  "SystemMaxUse", "512M"
                  "TTYPath", "/dev/console" ]
        let settings =
            journald {
                JournaldOptions.storage JournaldStorage.Persistent
                JournaldOptions.compress false
                JournaldOptions.seal true
                JournaldOptions.splitMode JournaldSplitMode.Uid
                JournaldOptions.rateLimitIntervalSec (TimeSpan.FromSeconds 30.)
                JournaldOptions.rateLimitBurst 10000u
                JournaldOptions.systemMaxUse 512<MiB>
                JournaldOptions.systemKeepFree 128<MiB>
                JournaldOptions.systemMaxFileSize 64<MiB>
                JournaldOptions.systemMaxFiles 100UL
                JournaldOptions.runtimeMaxUse 32<MiB>
                JournaldOptions.runtimeKeepFree 16<MiB>
                JournaldOptions.runtimeMaxFileSize 8<MiB>
                JournaldOptions.runtimeMaxFiles 100UL
                JournaldOptions.maxFileSec (TimeSpan.FromDays 1.)
                JournaldOptions.maxRetentionSec (TimeSpan.FromDays 7.)
                JournaldOptions.syncIntervalSec (TimeSpan.FromMinutes 5.)
                JournaldOptions.forwardToSyslog true
                JournaldOptions.forwardToKMsg false
                JournaldOptions.forwardToConsole true
                JournaldOptions.forwardToWall false
                JournaldOptions.forwardToSocket "vsock:2:1234"
                JournaldOptions.maxLevelStore JournaldLevel.Debug
                JournaldOptions.maxLevelSyslog JournaldLevel.Info
                JournaldOptions.maxLevelKMsg JournaldLevel.Notice
                JournaldOptions.maxLevelConsole JournaldLevel.Warning
                JournaldOptions.maxLevelWall JournaldLevel.Emerg
                JournaldOptions.maxLevelSocket (JournaldLevel.Numeric 3)
                JournaldOptions.readKMsg true
                JournaldOptions.audit true
                JournaldOptions.ttyPath "/dev/console"
                JournaldOptions.lineMax 49152<B>
            }
        let host = sshHost "journal-host" {
            Address "192.0.2.15"
            User "root"
            debian { settings }
        }

        Assert.That(settings.Settings, Is.EquivalentTo expected)
        Assert.That(host.Journald.Value.Settings, Is.EquivalentTo expected)
        let expectedContent =
            "# Managed by Dorothy.\n[Journal]\n"
            + (expected |> Map.toSeq |> Seq.map (fun (key, value) -> key + " = " + value + "\n") |> String.concat "")
        Assert.That(JournaldModel.render host.Journald.Value.Settings, Is.EqualTo expectedContent)

    [<Test>]
    member _.``Compress threshold and explicit extension settings are supported``() =
        let settings = journald {
            JournaldOptions.compressThreshold 512<B>
            JournaldOptions.custom "FutureJournalMode" "remote:one line"
        }
        Assert.That(settings.Settings, Is.EquivalentTo(Map.ofList [ "Compress", "512"; "FutureJournalMode", "remote:one line" ]))

    [<Test>]
    member _.``An empty forwarding socket explicitly clears the configured address``() =
        let settings = journald { JournaldOptions.clearForwardToSocket () }
        Assert.That(settings.Settings, Is.EquivalentTo(Map.ofList [ "ForwardToSocket", "" ]))
        Assert.That(JournaldModel.render settings.Settings, Is.EqualTo "# Managed by Dorothy.\n[Journal]\nForwardToSocket = \n")

    [<TestCase("192.0.2.10:4444")>]
    [<TestCase("[2001:db8::1]:4444")>]
    [<TestCase("/run/host/journal/socket")>]
    [<TestCase("vsock:2:1234")>]
    member _.``Forwarding accepts documented socket address families``(address: string) =
        let settings = journald { JournaldOptions.forwardToSocket address }
        Assert.That(settings.Settings["ForwardToSocket"], Is.EqualTo address)

    [<Test>]
    member _.``No journald declaration remains absent on the host``() =
        let host = sshHost "without-journal" {
            Address "192.0.2.16"
            User "root"
            debian { apt { "curl" } }
        }
        Assert.That(host.Journald.IsNone, Is.True)

    [<Test>]
    member _.``A Debian host accepts at most one journald block``() =
        let settings = journald { JournaldOptions.storage JournaldStorage.Auto }
        Assert.Throws<ArgumentException>(TestDelegate(fun () -> debian { settings; settings } |> ignore)) |> ignore

    [<Test>]
    member _.``Duplicate option names are rejected``() =
        Assert.Throws<ArgumentException>(TestDelegate(fun () ->
            journald {
                JournaldOptions.storage JournaldStorage.Persistent
                JournaldOptions.storage JournaldStorage.Auto
            } |> ignore)) |> ignore
        Assert.Throws<ArgumentException>(TestDelegate(fun () ->
            journald {
                JournaldOptions.custom "FutureMode" "first"
                JournaldOptions.custom "futuremode" "second"
            } |> ignore)) |> ignore

    [<Test>]
    member _.``Empty journald blocks are rejected``() =
        Assert.Throws<ArgumentException>(TestDelegate(fun () -> journald { () } |> ignore)) |> ignore
        Assert.Throws<ArgumentException>(TestDelegate(fun () -> JournaldModel.settings Seq.empty |> ignore)) |> ignore

    [<TestCase("Storage", "PERSISTENT")>]
    [<TestCase("Compress", "0")>]
    [<TestCase("Compress", "1")>]
    [<TestCase("Seal", "maybe")>]
    [<TestCase("RateLimitInterval", "30s")>]
    [<TestCase("MaxLevelStore", "8")>]
    [<TestCase("LineMax", "78")>]
    member _.``Known options and legacy aliases cannot bypass their validators``(key: string, value: string) =
        Assert.Throws<ArgumentException>(TestDelegate(fun () ->
            journald { JournaldOptions.custom key value } |> ignore)) |> ignore

    [<TestCase("FutureMode", "line one\nStorage=persistent")>]
    [<TestCase("FutureMode", "line one\rStorage=persistent")>]
    [<TestCase("FutureMode", "line one\\")>]
    [<TestCase("Future=Mode", "value")>]
    [<TestCase("FutureMode", "value#comment")>]
    member _.``Extension settings reject unsafe keys and values``(key: string, value: string) =
        Assert.Throws<ArgumentException>(TestDelegate(fun () ->
            journald { JournaldOptions.custom key value } |> ignore)) |> ignore

    [<TestCase("[2001:db8::1]4444")>]
    [<TestCase("192.0.2.10:0")>]
    [<TestCase("not-a-socket")>]
    [<TestCase("vsock:2:0")>]
    member _.``Forwarding socket addresses are validated``(address: string) =
        Assert.Throws<ArgumentException>(TestDelegate(fun () ->
            journald { JournaldOptions.forwardToSocket address } |> ignore)) |> ignore

    [<Test>]
    member _.``Invalid typed quantities and durations are rejected``() =
        Assert.Throws<ArgumentException>(TestDelegate(fun () -> JournaldOptions.systemMaxUse -1<MiB> |> ignore)) |> ignore
        Assert.Throws<ArgumentException>(TestDelegate(fun () -> JournaldOptions.maxRetentionSec (TimeSpan.FromSeconds -1.) |> ignore)) |> ignore
        Assert.Throws<ArgumentException>(TestDelegate(fun () -> JournaldOptions.compressThreshold 1<B> |> ignore)) |> ignore
        Assert.Throws<ArgumentException>(TestDelegate(fun () ->
            journald { JournaldOptions.lineMax 78<B> } |> ignore)) |> ignore

    [<Test>]
    member _.``Journald cannot share its owned path with content or systemd-journald``() =
        let settings = journald { JournaldOptions.storage JournaldStorage.Persistent }
        let contentConflict = fun () ->
            debian {
                settings
                content { text "journald-dropin" { value "foreign"; installTo JournaldModel.FilePath } }
            } |> ignore
        let serviceConflict = fun () ->
            debian {
                settings
                systemdUnit "systemd-journald" { }
            } |> ignore

        Assert.Throws<ArgumentException>(TestDelegate contentConflict) |> ignore
        Assert.Throws<ArgumentException>(TestDelegate serviceConflict) |> ignore
