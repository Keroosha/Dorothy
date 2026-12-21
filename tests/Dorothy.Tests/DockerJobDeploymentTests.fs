namespace Dorothy.Tests

open System
open System.Collections.Concurrent
open System.Collections.Immutable
open System.Security.Cryptography
open System.Text
open System.Text.Json
open System.Text.Json.Nodes
open System.Threading.Tasks
open Dorothy.DSL
open NUnit.Framework
open Pulumi
open Pulumi.Testing

module private DockerJobDeploymentValues =
    let id name = SHA256.HashData(Encoding.UTF8.GetBytes(name: string)) |> Convert.ToHexStringLower
    let name (resource: Resource) =
        let urn = Utilities.OutputUtilities.GetValueAsync(resource.Urn).GetAwaiter().GetResult()
        urn.Substring(urn.LastIndexOf("::", StringComparison.Ordinal) + 2)

    type Mocks() =
        let resources = ConcurrentDictionary<string, MockResourceArgs>()
        member _.Resources = resources
        interface IMocks with
            member _.NewResourceAsync(args) =
                resources[args.Name] <- args
                let outputs =
                    match args.Type with
                    | "docker:index/remoteImage:RemoteImage" -> args.Inputs.SetItem("imageId", box ("sha256:" + String('b', 64)))
                    | "keroosha:debian:DockerJob" -> args.Inputs.SetItem("completed", box true)
                    | _ -> args.Inputs
                Task.FromResult(id args.Name, box outputs)
            member _.CallAsync(_) = Task.FromResult(box ImmutableDictionary<string, obj>.Empty)
            member _.RegisterResourceOutputs(_) = Task.CompletedTask
            member _.RegisterTransform(_) = Task.CompletedTask
            member _.RegisterInvokeTransform(_) = Task.CompletedTask

    let stackOptions (captured: ConcurrentDictionary<Resource, ResourceTransformationArgs>) =
        let options = StackOptions()
        options.ResourceTransformations.Add(ResourceTransformation(fun args ->
            captured[args.Resource] <- args
            Nullable<ResourceTransformationResult>()))
        options

    let host name timeout =
        let database = container "mariadb" {
            image "mariadb:12"
            restart unlessStopped
            cpu 1.0<cpu>
            healthcheck { healthExec [ "healthcheck.sh"; "--connect" ] }
            waitHealthy (TimeSpan.FromMinutes 1.)
        }
        let migration = container "migrator" {
            image "web:1"
            command [ "--migrator" ]
            runOnce timeout
            cpu 0.5<cpu>
            dependsOn database
            env "PUBLIC_FLAG" "1"
            env "PUBLIC_OUTPUT" (Output.Create("true"))
            env "SECRET_PIN" (Output.CreateSecret("s7"))
        }
        let web = container "web" { image "web:1"; restart unlessStopped; dependsOn migration }
        let telegram = container "telegram" { image "telegram:1"; restart unlessStopped; dependsOn web }
        sshHost name {
            Address "192.0.2.1"
            User "root"
            debian { docker { telegram; web; migration; database } }
        }

    let loggingHost name =
        let journalService =
            container "journal-service" {
                image "web:1"
                restart unlessStopped
                logDriver DockerLogDriver.Journald
                DockerLogOptions.tag "{{.Name}}"
            }
        let journalJob =
            container "journal-job" {
                image "web:1"
                runOnce (TimeSpan.FromMinutes 5.)
                logDriver DockerLogDriver.Journald
                logOpt "tag" "{{.Name}}/job"
            }
        let jsonService =
            container "json-service" {
                image "web:1"
                restart unlessStopped
                logDriver DockerLogDriver.JsonFile
                DockerLogOptions.maxSize 10<MiB>
                DockerLogOptions.maxFile 3
                DockerLogOptions.compress true
            }
        let untouchedService =
            container "untouched-service" {
                image "web:1"
                restart unlessStopped
            }
        sshHost name {
            Address "192.0.2.2"
            User "root"
            debian {
                journald { JournaldOptions.storage JournaldStorage.Persistent }
                docker { journalService; journalJob; jsonService; untouchedService }
            }
        }

    let externalJournalHost name =
        let consumer =
            container "external-journal" {
                image "web:1"
                restart unlessStopped
                logDriver DockerLogDriver.Journald
            }
        sshHost name {
            Address "192.0.2.3"
            User "root"
            debian { docker { consumer } }
        }

/// Instance-local capture: no static test state survives another Deployment.TestAsync call.
type DockerJobCompositionStack(captured: ConcurrentDictionary<Resource, ResourceTransformationArgs>) =
    inherit Stack(DockerJobDeploymentValues.stackOptions captured)
    do
        Host.deploy (DockerJobDeploymentValues.host "short" (TimeSpan.FromMinutes 5.)) |> ignore
        Host.deploy (DockerJobDeploymentValues.host "long" (TimeSpan.FromMinutes 10.)) |> ignore
    new() = DockerJobCompositionStack(ConcurrentDictionary<Resource, ResourceTransformationArgs>())
    member _.Captured = captured

type DockerLoggingDeploymentStack(captured: ConcurrentDictionary<Resource, ResourceTransformationArgs>) =
    inherit Stack(DockerJobDeploymentValues.stackOptions captured)
    do
        Host.deploy (DockerJobDeploymentValues.loggingHost "logging") |> ignore
        Host.deploy (DockerJobDeploymentValues.externalJournalHost "external") |> ignore
    new() = DockerLoggingDeploymentStack(ConcurrentDictionary<Resource, ResourceTransformationArgs>())
    member _.Captured = captured


type DockerNetworkDeploymentStack(captured: ConcurrentDictionary<Resource, ResourceTransformationArgs>) =
    inherit Stack(DockerJobDeploymentValues.stackOptions captured)
    do
        sshHost "node" {
            Address "192.0.2.1"
            User "root"
            debian {
                docker {
                    network "automatic" { driver bridge }
                    network "fixed" { driver bridge; subnet "192.0.2.128/25"; gateway "192.0.2.254" }
                }
            }
        } |> Host.deploy |> ignore
    new() = DockerNetworkDeploymentStack(ConcurrentDictionary<Resource, ResourceTransformationArgs>())
    member _.Captured = captured

[<TestFixture>]
type DockerJobDeploymentTests() =
    [<Test>]
    [<NonParallelizable>]
    member _.``Network inputs retain the original bridge shape unless IPAM is declared``() =
        let mocks = DockerJobDeploymentValues.Mocks()
        let options = TestOptions(ProjectName = "project", StackName = "stack")
        let resources = Deployment.TestAsync<DockerNetworkDeploymentStack>(mocks, options).GetAwaiter().GetResult()
        let stack = resources |> Seq.pick (function :? DockerNetworkDeploymentStack as stack -> Some stack | _ -> None)
        let inputs name = JsonSerializer.SerializeToNode(mocks.Resources["node-network-" + name].Inputs)
        let digest = DockerJobDeploymentValues.id "project/stack/node/automatic"
        let original = JsonSerializer.SerializeToNode({| name = "keroosha-node-automatic-" + digest.Substring(0, 12); driver = "bridge" |})
        Assert.That(JsonNode.DeepEquals(inputs "automatic", original), Is.True)
        let expected = JsonNode.Parse("""[{"subnet":"192.0.2.128/25","gateway":"192.0.2.254"}]""")
        Assert.That(JsonNode.DeepEquals((inputs "fixed")["ipamConfigs"], expected), Is.True)
        let fixedNetwork = stack.Captured.Values |> Seq.find (fun args -> DockerJobDeploymentValues.name args.Resource = "node-network-fixed")
        Assert.That((fixedNetwork.Options :?> CustomResourceOptions).DeleteBeforeReplace.Value, Is.True)

    [<Test>]
    [<NonParallelizable>]
    member _.``A second deployment matches the replacement-sensitive IPAM fields after Docker readback``() =
        let deploy () =
            let mocks = DockerJobDeploymentValues.Mocks()
            Deployment.TestAsync<DockerNetworkDeploymentStack>(mocks, TestOptions()).GetAwaiter().GetResult() |> ignore
            let inputs = mocks.Resources["node-network-fixed"].Inputs
            JsonSerializer.SerializeToNode(inputs["ipamConfigs"]).AsArray() |> Seq.exactlyOne

        // Model Docker's gateway assignment on Read and the provider's empty defaults.
        let readback = (deploy ()).AsObject()
        if not (readback.ContainsKey "gateway") then readback["gateway"] <- JsonValue.Create "192.0.2.129"
        readback["ipRange"] <- JsonValue.Create ""
        readback["auxAddress"] <- JsonObject()

        // Docker v5.2.0 treats a missing gateway as empty, not computed, on the next Diff.
        let diff (desired: JsonNode) =
            [ for field in [ "subnet"; "gateway" ] do
                if not (JsonNode.DeepEquals(readback[field], desired[field])) then yield field ]
        let second = deploy ()
        Assert.That(diff second, Is.Empty)
        Assert.That(diff (JsonNode.Parse("""{"subnet":"192.0.2.128/25"}""")), Is.EqualTo(box [ "gateway" ]))

    [<Test>]
    [<NonParallelizable>]
    member _.``Host deployment gates services on successful jobs and keeps timeout outside execution identity``() =
        let mocks = DockerJobDeploymentValues.Mocks()
        let resources = Deployment.TestAsync<DockerJobCompositionStack>(mocks, TestOptions()).GetAwaiter().GetResult()
        let stack = resources |> Seq.pick (function :? DockerJobCompositionStack as stack -> Some stack | _ -> None)
        let captured = stack.Captured |> Seq.map (fun entry -> DockerJobDeploymentValues.name entry.Key, entry.Value) |> Map.ofSeq
        let jobOptions = captured["short-container-migrator"].Options :?> CustomResourceOptions
        let prepared = mocks.Resources["short-container-migrator"]
        Assert.That(prepared.Type, Is.EqualTo("docker:index/container:Container"))
        Assert.That(unbox<bool> prepared.Inputs["start"], Is.False)
        Assert.That(unbox<bool> prepared.Inputs["mustRun"], Is.False)
        Assert.That(unbox<string> prepared.Inputs["restart"], Is.EqualTo("no"))
        Assert.That(prepared.Inputs["cpus"], Is.EqualTo "0.5")
        Assert.That(mocks.Resources["short-container-mariadb"].Inputs["cpus"], Is.EqualTo "1.0")
        Assert.That(jobOptions.ReplaceOnChanges, Is.EquivalentTo([ "*" ]))
        Assert.That(jobOptions.DeleteBeforeReplace.Value, Is.True)
        Assert.That(jobOptions.AdditionalSecretOutputs, Does.Contain("envs"))
        let preparedArgs = captured["short-container-migrator"].Args :?> Pulumi.Docker.ContainerArgs
        Assert.That(Output.IsSecretAsync(preparedArgs.Envs.ToOutput()).GetAwaiter().GetResult(), Is.True)

        let barrier = mocks.Resources["short-container-migrator-completion"]
        Assert.That(barrier.Type, Is.EqualTo("keroosha:debian:DockerJob"))
        Assert.That(unbox<string> barrier.Inputs["containerId"], Is.EqualTo(DockerJobDeploymentValues.id prepared.Name))
        let secretKeys = barrier.Inputs["secretEnvironmentKeys"] :?> System.Collections.IEnumerable |> Seq.cast<obj> |> Seq.map unbox<string>
        Assert.That(secretKeys, Is.EquivalentTo([ "SECRET_PIN" ]))
        Assert.That(unbox<bool> mocks.Resources["short-container-mariadb"].Inputs["wait"], Is.True)

        let dependencies name =
            Utilities.OutputUtilities.GetValueAsync(captured[name].Options.DependsOn.ToOutput()).GetAwaiter().GetResult()
            |> Seq.map DockerJobDeploymentValues.name
            |> Set.ofSeq
        Assert.That(dependencies "short-container-web", Is.EquivalentTo([ "short"; "short-container-migrator-completion" ]))
        Assert.That(dependencies "short-container-migrator-completion", Is.EquivalentTo([ "short-container-migrator" ]))
        Assert.That(dependencies "short-container-migrator", Is.EquivalentTo([ "short"; "short-container-mariadb" ]))
        Assert.That(dependencies "short-container-telegram", Is.EquivalentTo([ "short"; "short-container-web" ]))

        // Identical execution specs with a different timeout must produce identical container inputs.
        let firstInputs = JsonSerializer.SerializeToNode(prepared.Inputs.Remove("name"))
        let secondInputs = JsonSerializer.SerializeToNode(mocks.Resources["long-container-migrator"].Inputs.Remove("name"))
        Assert.That(JsonNode.DeepEquals(firstInputs, secondInputs), Is.True)
        Assert.That(Convert.ToInt32(barrier.Inputs["timeoutSeconds"]), Is.EqualTo(300))
        Assert.That(Convert.ToInt32(mocks.Resources["long-container-migrator-completion"].Inputs["timeoutSeconds"]), Is.EqualTo(600))

    [<Test>]
    [<NonParallelizable>]
    member _.``Host deployment preserves logging inputs and gates only journald consumers``() =
        let mocks = DockerJobDeploymentValues.Mocks()
        let resources = Deployment.TestAsync<DockerLoggingDeploymentStack>(mocks, TestOptions()).GetAwaiter().GetResult()
        let stack = resources |> Seq.pick (function :? DockerLoggingDeploymentStack as stack -> Some stack | _ -> None)
        let captured =
            stack.Captured
            |> Seq.map (fun entry -> DockerJobDeploymentValues.name entry.Key, entry.Value)
            |> Map.ofSeq
        let dependencies name =
            Utilities.OutputUtilities.GetValueAsync(captured[name].Options.DependsOn.ToOutput()).GetAwaiter().GetResult()
            |> Seq.map DockerJobDeploymentValues.name
            |> Set.ofSeq
        let logOptions name =
            mocks.Resources[name].Inputs["logOpts"] :?> ImmutableDictionary<string, obj>
        let assertOption name (key: string) (value: string) =
            Assert.That(unbox<string> ((logOptions name)[key]), Is.EqualTo(value))

        Assert.That(mocks.Resources.ContainsKey "logging-journald", Is.True)
        let journalService = mocks.Resources["logging-container-journal-service"]
        Assert.That(unbox<string> journalService.Inputs["logDriver"], Is.EqualTo("journald"))
        assertOption "logging-container-journal-service" "tag" "{{.Name}}"

        let journalJob = mocks.Resources["logging-container-journal-job"]
        Assert.That(unbox<bool> journalJob.Inputs["start"], Is.False)
        Assert.That(unbox<bool> journalJob.Inputs["mustRun"], Is.False)
        Assert.That(unbox<string> journalJob.Inputs["logDriver"], Is.EqualTo("journald"))
        assertOption "logging-container-journal-job" "tag" "{{.Name}}/job"

        let jsonService = mocks.Resources["logging-container-json-service"]
        Assert.That(unbox<string> jsonService.Inputs["logDriver"], Is.EqualTo("json-file"))
        let jsonOptions = logOptions "logging-container-json-service"
        Assert.That(unbox<string> jsonOptions["max-size"], Is.EqualTo("10485760"))
        Assert.That(unbox<string> jsonOptions["max-file"], Is.EqualTo("3"))
        Assert.That(unbox<string> jsonOptions["compress"], Is.EqualTo("true"))

        let untouched = mocks.Resources["logging-container-untouched-service"]
        Assert.That(untouched.Inputs.ContainsKey "logDriver", Is.False)
        Assert.That(untouched.Inputs.ContainsKey "logOpts", Is.False)
        for containerName in
            [ "logging-container-journal-service"
              "logging-container-journal-job" ] do
            Assert.That(dependencies containerName, Does.Contain "logging-journald")
        for containerName in
            [ "logging-container-json-service"
              "logging-container-untouched-service" ] do
            Assert.That(dependencies containerName, Does.Not.Contain "logging-journald")

        Assert.That(mocks.Resources.ContainsKey "external-journald", Is.False)
        let externalConsumer = mocks.Resources["external-container-external-journal"]
        Assert.That(unbox<string> externalConsumer.Inputs["logDriver"], Is.EqualTo("journald"))
        Assert.That(dependencies "external-container-external-journal", Does.Not.Contain "external-journald")
