namespace Dorothy.DSL.Provider

open System
open System.Collections.Generic
open System.Collections.Immutable
open System.Threading
open System.Threading.Tasks
open Dorothy.DSL
open Pulumi.Experimental
open Pulumi.Experimental.Provider

module private SysctlInputs =
    let keys = [ "connection"; "settings" ]
    let dictionary (values: ImmutableDictionary<string, PropertyValue>) = Dictionary<string, PropertyValue>(values)
    let map (value: PropertyValue) =
        let mutable result = ImmutableDictionary<string, PropertyValue>.Empty
        if not (value.TryGetMap(&result)) then invalidArg "value" "Expected an object."
        result
    let text (value: PropertyValue) =
        let mutable result = ""
        if not (value.TryGetString(&result)) then invalidArg "value" "Expected a string."
        result
    let tokens (value: PropertyValue) =
        let mutable values = ImmutableArray<PropertyValue>.Empty
        if not (value.TryGetArray(&values)) then invalidArg "value" "Expected a token array."
        values |> Seq.map text |> Seq.toList
    let rec unknown (value: PropertyValue) =
        let mutable values = ImmutableDictionary<string, PropertyValue>.Empty
        let mutable tokens = ImmutableArray<PropertyValue>.Empty
        value.IsComputed || (value.TryGetMap(&values) && values.Values |> Seq.exists unknown)
        || (value.TryGetArray(&tokens) && tokens |> Seq.exists unknown)
    let hasUnknown (values: IDictionary<string, PropertyValue>) = values.Values |> Seq.exists unknown
    let connection (values: IDictionary<string, PropertyValue>) =
        let values = map values["connection"]
        let address = text values["address"]
        let user = text values["user"]
        let mutable port = 22.
        match values.TryGetValue "port" with
        | true, value when not value.IsNull -> if not (value.TryGetNumber(&port)) then invalidArg "port" "Expected an SSH port."
        | _ -> ()
        if not (Double.IsFinite port) || port < 1. || port > 65535. || port <> Math.Truncate port then
            invalidArg "connection" "Invalid SSH port."
        let identity =
            match values.TryGetValue "identityFile" with
            | true, value when not value.IsNull -> Some(text value)
            | _ -> None
        let connection = { Address = address; User = user; Port = int port; IdentityFile = identity }
        SshTransport.validateConnection connection
        connection
    let settings (values: IDictionary<string, PropertyValue>) =
        map values["settings"] |> Seq.map (fun entry -> entry.Key, tokens entry.Value) |> SysctlModel.settings
    let check (inputs: ImmutableDictionary<string, PropertyValue>) =
        let values = dictionary inputs
        let failures = List<CheckFailure>()
        for key in inputs.Keys do
            if not (List.contains key keys) then failures.Add(CheckFailure(key, "Unsupported property."))
        for key in keys do
            match values.TryGetValue key with
            | false, _ -> failures.Add(CheckFailure(key, "Required property."))
            | true, value when unknown value -> ()
            | _ ->
                try
                    if key = "connection" then connection values |> ignore else settings values |> ignore
                with error -> failures.Add(CheckFailure(key, error.Message))
        values, failures
    let checkedInputs inputs =
        let values, failures = check inputs
        if failures.Count > 0 then invalidOp (failures |> Seq.map _.Reason |> String.concat " ")
        values
    let stored (preferred: ImmutableDictionary<string, PropertyValue>) (fallback: ImmutableDictionary<string, PropertyValue>) =
        let result = Dictionary<string, PropertyValue>()
        for key in keys do
            match preferred.TryGetValue key with
            | true, value -> result[key] <- value
            | _ -> match fallback.TryGetValue key with true, value -> result[key] <- value | _ -> ()
        result
    let preview (values: IDictionary<string, PropertyValue>) =
        let result = Dictionary<string, PropertyValue>(values)
        result["inSync"] <- PropertyValue.Computed
        result
    let outputs (values: IDictionary<string, PropertyValue>) inSync =
        let result = Dictionary<string, PropertyValue>(values)
        result["inSync"] <- PropertyValue(inSync: bool)
        result

/// One persistent sysctl.d file and its declared live kernel values.
type SysctlProvider internal (invoke: SshConnection -> string -> Map<string, string list> -> CancellationToken -> Task<bool>) =
    inherit Pulumi.Experimental.Provider.Provider()
    new() = SysctlProvider(SysctlBackend.invoke)
    static member ResourceToken = "keroosha:debian:Sysctl"
    static member Schema = """{
      "name":"keroosha","version":"0.1.0",
      "resources":{"keroosha:debian:Sysctl":{
        "description":"Manages /etc/sysctl.d/90-dorothy.conf and declared live kernel parameters. Delete does not reset live values; they may persist until reboot.",
        "inputProperties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"settings":{"type":"object","additionalProperties":{"type":"array","items":{"type":"string"}}}},
        "requiredInputs":["connection","settings"],
        "properties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"settings":{"type":"object","additionalProperties":{"type":"array","items":{"type":"string"}}},"inSync":{"type":"boolean"}},
        "required":["connection","settings","inSync"]
      }}}
    """

    override _.Check(request: CheckRequest, ct: CancellationToken) =
        ct.ThrowIfCancellationRequested()
        let values, failures = SysctlInputs.check request.NewInputs
        Task.FromResult(CheckResponse(Inputs = values, Failures = failures))

    override _.Diff(request: DiffRequest, ct: CancellationToken) =
        ct.ThrowIfCancellationRequested()
        let fresh = SysctlInputs.checkedInputs request.NewInputs
        let old = SysctlInputs.stored request.OldInputs request.OldOutputs
        let response = DiffResponse(Diffs = List<string>(), Replaces = List<string>(), DetailedDiff = Dictionary<string, PropertyDiff>())
        if SysctlInputs.hasUnknown fresh then response.Changes <- Nullable()
        elif old.Count = 0 then response.Changes <- Nullable true
        else
            let add key replace input =
                response.Diffs.Add key
                if replace then response.Replaces.Add key
                response.DetailedDiff[key] <- PropertyDiff(Kind = (if replace then PropertyDiffKind.UpdateReplace else PropertyDiffKind.Update), InputDiff = input)
            let oldConnection, newConnection = SysctlInputs.connection old, SysctlInputs.connection fresh
            if oldConnection <> newConnection then add "connection" (oldConnection.Address <> newConnection.Address) true
            if SysctlInputs.settings old <> SysctlInputs.settings fresh then add "settings" false true
            let mutable inSync = false
            match request.OldOutputs.TryGetValue "inSync" with
            | true, value when value.TryGetBool(&inSync) && inSync -> ()
            | _ -> add "inSync" false false
            response.Changes <- Nullable(response.Diffs.Count > 0)
            response.DeleteBeforeReplace <- response.Replaces.Count > 0
        Task.FromResult response

    override _.Create(request: CreateRequest, ct: CancellationToken) =
        task {
            let values = SysctlInputs.checkedInputs request.Inputs
            if request.Preview then return CreateResponse(Id = "", Outputs = SysctlInputs.preview values)
            else
                if SysctlInputs.hasUnknown values then invalidOp "Sysctl creation requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let connection = SysctlInputs.connection values
                let! snapshot = invoke connection "apply" (SysctlInputs.settings values) linked.Token
                return CreateResponse(Id = request.Urn.ToString() + "::" + connection.Address, Outputs = SysctlInputs.outputs values snapshot)
        }

    override _.Read(request: ReadRequest, ct: CancellationToken) =
        task {
            let values = SysctlInputs.stored request.Inputs request.Outputs
            let! snapshot = invoke (SysctlInputs.connection values) "read" (SysctlInputs.settings values) ct
            // A missing file is repairable drift, not a lost host resource identity.
            return ReadResponse(Id = request.Id, Inputs = values, Outputs = SysctlInputs.outputs values snapshot)
        }

    override _.Update(request: UpdateRequest, ct: CancellationToken) =
        task {
            let values = SysctlInputs.checkedInputs request.NewInputs
            if request.Preview then return UpdateResponse(Outputs = SysctlInputs.preview values)
            else
                if SysctlInputs.hasUnknown values then invalidOp "Sysctl update requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let! snapshot = invoke (SysctlInputs.connection values) "apply" (SysctlInputs.settings values) linked.Token
                return UpdateResponse(Outputs = SysctlInputs.outputs values snapshot)
        }

    override _.Delete(request: DeleteRequest, ct: CancellationToken) =
        task {
            let values = SysctlInputs.stored request.OldInputs request.OldOutputs
            use linked = CancellationTokenSource.CreateLinkedTokenSource ct
            if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
            let! _ = invoke (SysctlInputs.connection values) "delete" (SysctlInputs.settings values) linked.Token
            return ()
        } :> Task
