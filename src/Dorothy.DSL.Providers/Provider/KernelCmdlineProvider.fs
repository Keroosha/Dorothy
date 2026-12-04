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
    let dictionary (values: ImmutableDictionary<string, PropertyValue>) = Dictionary<string, PropertyValue>(values)
    let text (value: PropertyValue) =
        let mutable result = ""
        if not (value.TryGetString(&result)) then invalidArg "inputs" "Expected a string."
        result
    let boolean (value: PropertyValue) =
        let mutable result = false
        value.TryGetBool(&result) && result
    let array (value: PropertyValue) =
        let mutable result = ImmutableArray<PropertyValue>.Empty
        if not (value.TryGetArray(&result)) then invalidArg "parameters" "Expected an array of kernel parameters."
        result
    let rec unknown (value: PropertyValue) =
        let mutable map = ImmutableDictionary<string, PropertyValue>.Empty
        let mutable values = ImmutableArray<PropertyValue>.Empty
        value.IsComputed || (value.TryGetMap(&map) && map.Values |> Seq.exists unknown) || (value.TryGetArray(&values) && values |> Seq.exists unknown)
    let hasUnknown (values: IDictionary<string, PropertyValue>) = values.Values |> Seq.exists unknown
    let connection (values: IDictionary<string, PropertyValue>) =
        let mutable map = ImmutableDictionary<string, PropertyValue>.Empty
        if not (values["connection"].TryGetMap(&map)) then invalidArg "connection" "Expected an SSH connection object."
        let address, user = text map["address"], text map["user"]
        let mutable port = 22.
        match map.TryGetValue "port" with
        | true, value when not value.IsNull -> if not (value.TryGetNumber(&port)) then invalidArg "connection" "Expected an SSH port."
        | _ -> ()
        if String.IsNullOrWhiteSpace address || address.StartsWith('-') || address.Contains('@') || address |> Seq.exists (fun c -> Char.IsWhiteSpace c || Char.IsControl c)
           || String.IsNullOrWhiteSpace user || user.StartsWith('-') || user.Contains('@') || user.Contains('/') || user |> Seq.exists (fun c -> Char.IsWhiteSpace c || Char.IsControl c)
           || not (Double.IsFinite port) || port < 1. || port > 65535. || port <> Math.Truncate port then invalidArg "connection" "Invalid SSH connection."
        let identity =
            match map.TryGetValue "identityFile" with
            | true, value when not value.IsNull -> Some(text value)
            | _ -> None
        { Address = address; User = user; Port = int port; IdentityFile = identity }
    let parameters (values: IDictionary<string, PropertyValue>) = array values["parameters"] |> Seq.map text |> Seq.toList
    let check (inputs: ImmutableDictionary<string, PropertyValue>) =
        let values = dictionary inputs
        let failures = List<CheckFailure>()
        for entry in inputs do
            if not (List.contains entry.Key keys) then failures.Add(CheckFailure(entry.Key, "Unsupported property."))
        for key in keys do
            if not (values.ContainsKey key) then failures.Add(CheckFailure(key, "Required property."))
        if failures.Count = 0 then
            if not (unknown values["connection"]) then
                try connection values |> ignore
                with :? ArgumentException | :? KeyNotFoundException -> failures.Add(CheckFailure("connection", "Invalid SSH connection."))
            if not (unknown values["parameters"]) then
                try parameters values |> KernelCmdlineConfiguration.validate
                with :? ArgumentException as error -> failures.Add(CheckFailure("parameters", error.Message))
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
        for name, value in [ "exists", snapshot |> Option.map _.Exists; "inSync", snapshot |> Option.map _.InSync; "rebootRequired", snapshot |> Option.map _.RebootRequired ] do
            result[name] <- value |> Option.map PropertyValue |> Option.defaultValue PropertyValue.Computed
        result
    let schema = """{
      "name":"keroosha", "version":"0.1.0", "resources": {
        "keroosha:debian:KernelCmdline": {
          "description":"Appends GRUB Linux boot parameters; reboot is a manual operator step.",
          "inputProperties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"parameters":{"type":"array","items":{"type":"string"}}},
          "requiredInputs":["connection","parameters"],
          "properties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"parameters":{"type":"array","items":{"type":"string"}},"exists":{"type":"boolean"},"inSync":{"type":"boolean"},"rebootRequired":{"type":"boolean"}},
          "required":["connection","parameters","exists","inSync","rebootRequired"]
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
        if KernelCmdlineInputs.hasUnknown fresh then response.Changes <- Nullable()
        elif old.Count = 0 then response.Changes <- Nullable true
        else
            let add key replace input =
                response.Diffs.Add key
                if replace then response.Replaces.Add key
                response.DetailedDiff[key] <- PropertyDiff(Kind = (if replace then PropertyDiffKind.UpdateReplace else PropertyDiffKind.Update), InputDiff = input)
            if KernelCmdlineInputs.connection old <> KernelCmdlineInputs.connection fresh then
                add "connection" ((KernelCmdlineInputs.connection old).Address <> (KernelCmdlineInputs.connection fresh).Address) true
            if KernelCmdlineInputs.parameters old <> KernelCmdlineInputs.parameters fresh then add "parameters" false true
            match request.OldOutputs.TryGetValue "inSync" with
            | true, value when not value.IsComputed && not (KernelCmdlineInputs.boolean value) -> add "inSync" false false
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
                if KernelCmdlineInputs.hasUnknown values then invalidOp "kernelCmdline creation requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let connection = KernelCmdlineInputs.connection values
                let! snapshot = invoke connection "apply" (KernelCmdlineInputs.parameters values) linked.Token
                return CreateResponse(Id = request.Urn.ToString() + "::" + connection.Address, Outputs = KernelCmdlineInputs.outputs values (Some snapshot))
        }

    override _.Read(request: ReadRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = KernelCmdlineInputs.stored request.Inputs request.Outputs
            let! snapshot = invoke (KernelCmdlineInputs.connection values) "read" (KernelCmdlineInputs.parameters values) ct
            // Keep identity on file drift so Update repairs it without replacing the resource.
            return ReadResponse(Id = request.Id, Inputs = values, Outputs = KernelCmdlineInputs.outputs values (Some snapshot))
        }

    override _.Update(request: UpdateRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = KernelCmdlineInputs.checkedInputs request.NewInputs
            if request.Preview then return UpdateResponse(Outputs = KernelCmdlineInputs.outputs values None)
            else
                if KernelCmdlineInputs.hasUnknown values then invalidOp "kernelCmdline update requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let! snapshot = invoke (KernelCmdlineInputs.connection values) "apply" (KernelCmdlineInputs.parameters values) linked.Token
                return UpdateResponse(Outputs = KernelCmdlineInputs.outputs values (Some snapshot))
        }

    override _.Delete(request: DeleteRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = KernelCmdlineInputs.stored request.OldInputs request.OldOutputs
            use linked = CancellationTokenSource.CreateLinkedTokenSource ct
            if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
            let! snapshot = invoke (KernelCmdlineInputs.connection values) "delete" (KernelCmdlineInputs.parameters values) linked.Token
            if snapshot.RebootRequired then Console.Error.WriteLine("kernelCmdline removed: formerly managed parameters are still running; reboot manually to complete removal.")
        } :> Task
