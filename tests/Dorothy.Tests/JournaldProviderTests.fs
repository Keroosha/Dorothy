namespace Dorothy.Tests

open System
open System.Collections.Generic
open System.Collections.Immutable
open System.Threading
open System.Threading.Tasks
open Dorothy.DSL
open Dorothy.DSL.Provider
open NUnit.Framework
open Pulumi.Experimental
open Pulumi.Experimental.Provider

module private JournaldProviderTestValues =
    let settings = Map.ofList [ "Storage", "auto" ]

    let map entries =
        ImmutableDictionary.CreateRange<string, PropertyValue>(entries |> Seq.map (fun (key, value) -> KeyValuePair(key, value)))

    let immutable (values: IDictionary<string, PropertyValue>) =
        ImmutableDictionary.CreateRange<string, PropertyValue> values

    let settingsValue (settings: Map<string, string>) =
        settings
        |> Map.toSeq
        |> Seq.map (fun (key, value) -> key, PropertyValue(value: string))
        |> map
        |> PropertyValue

    let inputs settings =
        map
            [ "connection", PropertyValue(map [ "address", PropertyValue "192.0.2.1"; "user", PropertyValue "root" ])
              "settings", settingsValue settings ]

    let urn = Pulumi.Urn("urn:pulumi:unit::unit::keroosha:debian:Journald::host-journald")

    let boolean (value: PropertyValue) =
        let mutable result = false
        Assert.That(value.TryGetBool(&result), Is.True)
        result

[<TestFixture>]
type JournaldProviderTests() =
    let ct = CancellationToken.None
    let inputs = JournaldProviderTestValues.inputs JournaldProviderTestValues.settings
    let urn = JournaldProviderTestValues.urn

    let check values =
        DorothyProvider().Check(CheckRequest(urn, ImmutableDictionary.Empty, values, ImmutableArray<byte>.Empty), ct).GetAwaiter().GetResult()

    let diff (provider: JournaldProvider) id before outputs after =
        provider.Diff(DiffRequest(urn, id, outputs, after, ImmutableArray<string>.Empty, before), ct).GetAwaiter().GetResult()

    [<Test>]
    member _.``Check validates settings and preview does not access the host``() =
        Assert.That((check inputs).Failures, Is.Empty)

        let unsafeSettings = JournaldProviderTestValues.map [ "Storage", PropertyValue "auto\nForwardToSyslog=yes" ]
        let invalid = inputs.SetItem("settings", PropertyValue unsafeSettings)
        Assert.That((check invalid).Failures |> Seq.exists (fun failure -> failure.Property = "settings"), Is.True)

        let empty = inputs.SetItem("settings", JournaldProviderTestValues.settingsValue Map.empty)
        let invalidConnection =
            inputs.SetItem("connection", PropertyValue(JournaldProviderTestValues.map [ "address", PropertyValue ""; "user", PropertyValue "root" ]))
        Assert.That((check invalidConnection).Failures |> Seq.exists (fun failure -> failure.Property = "connection"), Is.True)
        Assert.That((check empty).Failures |> Seq.exists (fun failure -> failure.Property = "settings"), Is.True)

        let unknown = inputs.SetItem("settings", PropertyValue.Computed)
        Assert.That((check unknown).Failures, Is.Empty)
        let mutable calls = 0
        let provider = JournaldProvider(fun _ _ _ _ ->
            calls <- calls + 1
            Task.FromResult true)
        let preview = provider.Create(CreateRequest(urn, unknown, TimeSpan.FromSeconds 1., true), ct).GetAwaiter().GetResult()
        Assert.That(preview.Id, Is.Empty)
        Assert.That(preview.Outputs["inSync"].IsComputed, Is.True)
        Assert.That(preview.Outputs.Keys, Is.EquivalentTo [ "connection"; "settings"; "inSync" ])
        Assert.That(calls, Is.Zero)

    [<Test>]
    member _.``Refresh reports drift, diff schedules repair, update applies, and delete removes``() =
        let calls = ResizeArray<string * Map<string, string>>()
        let mutable inSync = true
        let invoke _ operation settings _ =
            calls.Add(operation, settings)
            if operation = "apply" then inSync <- true
            Task.FromResult inSync
        let provider = JournaldProvider(invoke)

        let created = provider.Create(CreateRequest(urn, inputs, TimeSpan.FromSeconds 1., false), ct).GetAwaiter().GetResult()
        Assert.That(created.Id, Is.EqualTo(urn.ToString() + "::192.0.2.1"))
        Assert.That(JournaldProviderTestValues.boolean created.Outputs["inSync"], Is.True)
        Assert.That(calls[0], Is.EqualTo(("apply", JournaldProviderTestValues.settings)))
        let createdOutputs = JournaldProviderTestValues.immutable created.Outputs
        Assert.That((diff provider created.Id inputs createdOutputs inputs).Changes.Value, Is.False)

        inSync <- false
        let refreshed = provider.Read(ReadRequest(urn, created.Id, createdOutputs, inputs), ct).GetAwaiter().GetResult()
        Assert.That(refreshed.Id, Is.EqualTo created.Id)
        Assert.That(refreshed.Inputs["settings"], Is.EqualTo inputs["settings"])
        Assert.That(JournaldProviderTestValues.boolean refreshed.Outputs["inSync"], Is.False)
        Assert.That(fst calls[calls.Count - 1], Is.EqualTo "read")
        let refreshedOutputs = JournaldProviderTestValues.immutable refreshed.Outputs
        let drift = diff provider created.Id inputs refreshedOutputs inputs
        Assert.That(drift.Changes.Value, Is.True)
        Assert.That(drift.Diffs, Does.Contain "inSync")

        let updated = provider.Update(UpdateRequest(urn, created.Id, refreshedOutputs, inputs, TimeSpan.FromSeconds 1., ImmutableArray<string>.Empty, false, inputs), ct).GetAwaiter().GetResult()
        Assert.That(JournaldProviderTestValues.boolean updated.Outputs["inSync"], Is.True)
        provider.Delete(DeleteRequest(urn, created.Id, JournaldProviderTestValues.immutable updated.Outputs, TimeSpan.FromSeconds 1., inputs), ct).GetAwaiter().GetResult()
        Assert.That(fst calls[calls.Count - 1], Is.EqualTo "delete")
        Assert.That(snd calls[calls.Count - 1], Is.EquivalentTo JournaldProviderTestValues.settings)

    [<Test>]
    member _.``Settings update in place while a host address change replaces the resource``() =
        let provider = JournaldProvider()
        let outputs = inputs.SetItem("inSync", PropertyValue true)
        let changedSettings = JournaldProviderTestValues.inputs (Map.ofList [ "Storage", "volatile" ])
        let settingsDiff = diff provider "existing" inputs outputs changedSettings
        Assert.That(settingsDiff.Diffs, Does.Contain "settings")
        Assert.That(settingsDiff.Replaces, Is.Empty)
        Assert.That(settingsDiff.DetailedDiff["settings"].InputDiff, Is.True)

        let newConnection = JournaldProviderTestValues.map [ "address", PropertyValue "192.0.2.2"; "user", PropertyValue "root" ]
        let moved = diff provider "existing" inputs outputs (inputs.SetItem("connection", PropertyValue newConnection))
        Assert.That(moved.Replaces, Does.Contain "connection")
        Assert.That(moved.DeleteBeforeReplace, Is.True)

    [<Test>]
    member _.``Create timeout cancels the active backend operation``() =
        let invoke _ _ _ (token: CancellationToken) =
            task {
                do! Task.Delay(Timeout.InfiniteTimeSpan, token)
                return true
            }
        let provider = JournaldProvider(invoke)
        let error =
            Assert.Catch<OperationCanceledException>(fun () ->
                provider.Create(CreateRequest(urn, inputs, TimeSpan.FromMilliseconds 30., false), ct).GetAwaiter().GetResult()
                |> ignore)
        Assert.That(error, Is.Not.Null)
