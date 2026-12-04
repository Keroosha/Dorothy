namespace Dorothy.DSL.Provider

open System
open System.Collections.Generic
open System.Collections.Immutable
open System.Threading
open System.Threading.Tasks
open Dorothy.DSL
open Pulumi.Experimental
open Pulumi.Experimental.Provider

module private KernelCmdlineInputs =
    let token = "keroosha:debian:KernelCmdline"
    let keys = [ "connection"; "parameters" ]
    let array (value: PropertyValue) =
        let mutable result = ImmutableArray<PropertyValue>.Empty
        if not (value.TryGetArray(&result)) then invalidArg "parameters" "Expected an array of kernel parameters."
        result
    let parameters (values: IDictionary<string, PropertyValue>) = array values["parameters"] |> Seq.map HostResourceInputs.stringValue |> Seq.toList
    let check (inputs: ImmutableDictionary<string, PropertyValue>) =
        let values = HostResourceInputs.dictionary inputs
        let failures = List<CheckFailure>()
        for entry in inputs do
            if not (List.contains entry.Key keys) then failures.Add(CheckFailure(entry.Key, "Unsupported property."))
        for key in keys do
            if not (values.ContainsKey key) then failures.Add(CheckFailure(key, "Required property."))
        if failures.Count = 0 then
            if not (HostResourceInputs.unknown values["connection"]) then
                try HostResourceInputs.connection values |> ignore
                with :? InvalidOperationException | :? KeyNotFoundException -> failures.Add(CheckFailure("connection", "Invalid SSH connection."))
            if not (HostResourceInputs.unknown values["parameters"]) then
                try parameters values |> KernelCmdlineConfiguration.validate
                with error when (error :? ArgumentException) || (error :? InvalidOperationException) ->
                    failures.Add(CheckFailure("parameters", error.Message))
        values, failures
    let checkedInputs inputs =
        let values, failures = check inputs
        if failures.Count > 0 then invalidArg "inputs" (failures |> Seq.map _.Reason |> String.concat " ")
        values
    let stored (preferred: ImmutableDictionary<string, PropertyValue>) (fallback: ImmutableDictionary<string, PropertyValue>) =
        let values = Dictionary<string, PropertyValue>()
        for key in keys do
            match preferred.TryGetValue key with
            | true, value -> values[key] <- value
            | _ -> match fallback.TryGetValue key with true, value -> values[key] <- value | _ -> ()
        values
    let outputs (values: IDictionary<string, PropertyValue>) (snapshot: KernelCmdlineBackend.Snapshot option) =
        let result = Dictionary<string, PropertyValue>(values)
        for name, value in [ "inSync", snapshot |> Option.map _.InSync; "rebootRequired", snapshot |> Option.map _.RebootRequired ] do
            result[name] <- value |> Option.map PropertyValue |> Option.defaultValue PropertyValue.Computed
        result
    let schema = """{
      "name":"keroosha", "version":"0.1.0", "resources": {
        "keroosha:debian:KernelCmdline": {
          "description":"Appends GRUB Linux boot parameters; reboot is a manual operator step.",
          "inputProperties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"parameters":{"type":"array","items":{"type":"string"}}},
          "requiredInputs":["connection","parameters"],
          "properties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"parameters":{"type":"array","items":{"type":"string"}},"inSync":{"type":"boolean"},"rebootRequired":{"type":"boolean"}},
          "required":["connection","parameters","inSync","rebootRequired"]
        }
      }
    }"""

type KernelCmdlineProvider internal (invoke: SshConnection -> string -> string list -> CancellationToken -> Task<KernelCmdlineBackend.Snapshot>) =
    inherit Pulumi.Experimental.Provider.Provider()
    new() = KernelCmdlineProvider(KernelCmdlineBackend.invoke)
    static member ResourceToken = KernelCmdlineInputs.token
    static member Schema = KernelCmdlineInputs.schema

    override _.Check(request: CheckRequest, ct: CancellationToken) =
        ct.ThrowIfCancellationRequested()
        let values, failures = KernelCmdlineInputs.check request.NewInputs
        Task.FromResult(CheckResponse(Inputs = values, Failures = failures))

    override _.Diff(request: DiffRequest, ct: CancellationToken) =
        ct.ThrowIfCancellationRequested()
        let fresh = KernelCmdlineInputs.checkedInputs request.NewInputs
        let old = KernelCmdlineInputs.stored request.OldInputs request.OldOutputs
        let response = DiffResponse(Diffs = List<string>(), Replaces = List<string>(), DetailedDiff = Dictionary<string, PropertyDiff>())
        if HostResourceInputs.hasUnknown fresh then response.Changes <- Nullable()
        elif old.Count = 0 then response.Changes <- Nullable true
        else
            let add key replace input =
                response.Diffs.Add key
                if replace then response.Replaces.Add key
                response.DetailedDiff[key] <- PropertyDiff(Kind = (if replace then PropertyDiffKind.UpdateReplace else PropertyDiffKind.Update), InputDiff = input)
            if HostResourceInputs.connection old <> HostResourceInputs.connection fresh then
                add "connection" ((HostResourceInputs.connection old).Address <> (HostResourceInputs.connection fresh).Address) true
            if KernelCmdlineInputs.parameters old <> KernelCmdlineInputs.parameters fresh then add "parameters" false true
            match request.OldOutputs.TryGetValue "inSync" with
            | true, value when not value.IsComputed && not (HostResourceInputs.boolean value) -> add "inSync" false false
            | _ -> ()
            response.Changes <- Nullable(response.Diffs.Count > 0)
            response.DeleteBeforeReplace <- response.Replaces.Count > 0
        Task.FromResult response

    override _.Create(request: CreateRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = KernelCmdlineInputs.checkedInputs request.Inputs
            if request.Preview then return CreateResponse(Id = "", Outputs = KernelCmdlineInputs.outputs values None)
            else
                if HostResourceInputs.hasUnknown values then invalidOp "kernelCmdline creation requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let connection = HostResourceInputs.connection values
                let! snapshot = invoke connection "apply" (KernelCmdlineInputs.parameters values) linked.Token
                return CreateResponse(Id = request.Urn.ToString() + "::" + connection.Address, Outputs = KernelCmdlineInputs.outputs values (Some snapshot))
        }

    override _.Read(request: ReadRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = KernelCmdlineInputs.stored request.Inputs request.Outputs
            let! snapshot = invoke (HostResourceInputs.connection values) "read" (KernelCmdlineInputs.parameters values) ct
            // Keep identity on file drift so Update repairs it without replacing the resource.
            return ReadResponse(Id = request.Id, Inputs = values, Outputs = KernelCmdlineInputs.outputs values (Some snapshot))
        }

    override _.Update(request: UpdateRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = KernelCmdlineInputs.checkedInputs request.NewInputs
            if request.Preview then return UpdateResponse(Outputs = KernelCmdlineInputs.outputs values None)
            else
                if HostResourceInputs.hasUnknown values then invalidOp "kernelCmdline update requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let! snapshot = invoke (HostResourceInputs.connection values) "apply" (KernelCmdlineInputs.parameters values) linked.Token
                return UpdateResponse(Outputs = KernelCmdlineInputs.outputs values (Some snapshot))
        }

    override _.Delete(request: DeleteRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = KernelCmdlineInputs.stored request.OldInputs request.OldOutputs
            use linked = CancellationTokenSource.CreateLinkedTokenSource ct
            if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
            let! snapshot = invoke (HostResourceInputs.connection values) "delete" (KernelCmdlineInputs.parameters values) linked.Token
            if snapshot.RebootRequired then Console.Error.WriteLine("kernelCmdline removed: formerly managed parameters are still running; reboot manually to complete removal.")
        } :> Task
