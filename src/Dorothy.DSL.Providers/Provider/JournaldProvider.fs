namespace Dorothy.DSL.Provider

open System
open System.Collections.Generic
open System.Collections.Immutable
open System.Threading
open System.Threading.Tasks
open Dorothy.DSL
open Pulumi.Experimental
open Pulumi.Experimental.Provider

module private JournaldInputs =
    let token = "keroosha:debian:Journald"
    let keys = [ "connection"; "settings" ]

    let private map (value: PropertyValue) =
        let mutable result = ImmutableDictionary<string, PropertyValue>.Empty
        if not (value.TryGetMap(&result)) then invalidArg "settings" "Expected an object of journald settings."
        result

    let connection (values: IDictionary<string, PropertyValue>) =
        let connection = HostResourceInputs.connection values
        SshTransport.validateConnection connection
        connection

    let settings (values: IDictionary<string, PropertyValue>) =
        map values["settings"]
        |> Seq.map (fun (KeyValue(key, value)) -> key, HostResourceInputs.stringValue value)
        |> JournaldModel.settings

    let check (inputs: ImmutableDictionary<string, PropertyValue>) =
        let values = HostResourceInputs.dictionary inputs
        let failures = List<CheckFailure>()
        for entry in inputs do
            if not (List.contains entry.Key keys) then failures.Add(CheckFailure(entry.Key, "Unsupported property."))
        for key in keys do
            match values.TryGetValue key with
            | false, _ -> failures.Add(CheckFailure(key, "Required property."))
            | true, value when HostResourceInputs.unknown value -> ()
            | true, _ ->
                try
                    if key = "connection" then connection values |> ignore else settings values |> ignore
                with error when (error :? ArgumentException) || (error :? InvalidOperationException) || (error :? KeyNotFoundException) ->
                    failures.Add(CheckFailure(key, error.Message))
        values, failures

    let checkedInputs inputs =
        let values, failures = check inputs
        if failures.Count > 0 then invalidArg "inputs" (failures |> Seq.map _.Reason |> String.concat " ")
        values

    let hasUnknown (values: IDictionary<string, PropertyValue>) =
        values.Values |> Seq.exists HostResourceInputs.unknown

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

    let outputs (values: IDictionary<string, PropertyValue>) (inSync: bool) =
        let result = Dictionary<string, PropertyValue>(values)
        result["inSync"] <- PropertyValue(inSync: bool)
        result

    let schema = """{
      "name":"keroosha", "version":"0.1.0", "resources": {
        "keroosha:debian:Journald": {
          "description":"Manages /etc/systemd/journald.conf.d/zz-dorothy.conf and reports whether the managed drop-in matches the declared settings.",
          "inputProperties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"settings":{"type":"object","additionalProperties":{"type":"string"}}},
          "requiredInputs":["connection","settings"],
          "properties":{"connection":{"$ref":"#/types/keroosha:debian:SshConnection"},"settings":{"type":"object","additionalProperties":{"type":"string"}},"inSync":{"type":"boolean"}},
          "required":["connection","settings","inSync"]
        }
      }
    }"""

/// Manages the default systemd journal configuration through one owned drop-in.
type JournaldProvider internal (invoke: SshConnection -> string -> Map<string, string> -> CancellationToken -> Task<bool>) =
    inherit Pulumi.Experimental.Provider.Provider()

    new() = JournaldProvider(JournaldBackend.invoke)

    static member ResourceToken = JournaldInputs.token
    static member Schema = JournaldInputs.schema

    override _.Check(request: CheckRequest, ct: CancellationToken) =
        ct.ThrowIfCancellationRequested()
        let values, failures = JournaldInputs.check request.NewInputs
        Task.FromResult(CheckResponse(Inputs = values, Failures = failures))

    override _.Diff(request: DiffRequest, ct: CancellationToken) =
        ct.ThrowIfCancellationRequested()
        let fresh = JournaldInputs.checkedInputs request.NewInputs
        let old = JournaldInputs.stored request.OldInputs request.OldOutputs
        let response = DiffResponse(Diffs = List<string>(), Replaces = List<string>(), DetailedDiff = Dictionary<string, PropertyDiff>())
        if JournaldInputs.hasUnknown fresh then response.Changes <- Nullable()
        elif old.Count = 0 then response.Changes <- Nullable true
        else
            let add key replace input =
                response.Diffs.Add key
                if replace then response.Replaces.Add key
                response.DetailedDiff[key] <- PropertyDiff(Kind = (if replace then PropertyDiffKind.UpdateReplace else PropertyDiffKind.Update), InputDiff = input)
            let oldConnection, newConnection = JournaldInputs.connection old, JournaldInputs.connection fresh
            if oldConnection <> newConnection then add "connection" (oldConnection.Address <> newConnection.Address) true
            if JournaldInputs.settings old <> JournaldInputs.settings fresh then add "settings" false true
            let mutable inSync = false
            match request.OldOutputs.TryGetValue "inSync" with
            | true, value when value.TryGetBool(&inSync) && inSync -> ()
            | _ -> add "inSync" false false
            response.Changes <- Nullable(response.Diffs.Count > 0)
            response.DeleteBeforeReplace <- response.Replaces.Count > 0
        Task.FromResult response

    override _.Create(request: CreateRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = JournaldInputs.checkedInputs request.Inputs
            if request.Preview then return CreateResponse(Id = "", Outputs = JournaldInputs.preview values)
            else
                if JournaldInputs.hasUnknown values then invalidOp "Journald creation requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let connection = JournaldInputs.connection values
                let! inSync = invoke connection "apply" (JournaldInputs.settings values) linked.Token
                return CreateResponse(Id = request.Urn.ToString() + "::" + connection.Address, Outputs = JournaldInputs.outputs values inSync)
        }

    override _.Read(request: ReadRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = JournaldInputs.stored request.Inputs request.Outputs
            let! inSync = invoke (JournaldInputs.connection values) "read" (JournaldInputs.settings values) ct
            return ReadResponse(Id = request.Id, Inputs = values, Outputs = JournaldInputs.outputs values inSync)
        }

    override _.Update(request: UpdateRequest, ct: CancellationToken) =
        task {
            ct.ThrowIfCancellationRequested()
            let values = JournaldInputs.checkedInputs request.NewInputs
            if request.Preview then return UpdateResponse(Outputs = JournaldInputs.preview values)
            else
                if JournaldInputs.hasUnknown values then invalidOp "Journald update requires known inputs."
                use linked = CancellationTokenSource.CreateLinkedTokenSource ct
                if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
                let! inSync = invoke (JournaldInputs.connection values) "apply" (JournaldInputs.settings values) linked.Token
                return UpdateResponse(Outputs = JournaldInputs.outputs values inSync)
        }

    override _.Delete(request: DeleteRequest, ct: CancellationToken) =
        task {
            let values = JournaldInputs.stored request.OldInputs request.OldOutputs
            use linked = CancellationTokenSource.CreateLinkedTokenSource ct
            if request.Timeout > TimeSpan.Zero then linked.CancelAfter request.Timeout
            let! _ = invoke (JournaldInputs.connection values) "delete" (JournaldInputs.settings values) linked.Token
            return ()
        } :> Task
