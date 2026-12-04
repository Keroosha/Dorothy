namespace Dorothy.DSL.Provider

open System.Text.Json.Nodes
open System.Threading
open System.Threading.Tasks

module SysctlBackend =
    let invoke (connection: SshConnection) (operation: string) (settings: Map<string, string list>) (ct: CancellationToken) : Task<bool> =
        task {
            let payload = JsonObject()
            payload["operation"] <- JsonValue.Create operation
            let values = JsonObject()
            for KeyValue(key, tokens) in settings do
                let value = JsonArray()
                for token in tokens do value.Add(JsonValue.Create token)
                values[key] <- value
            payload["settings"] <- values
            let! output = SshTransport.runHelper connection "sysctl" "kernel parameters" (payload.ToJsonString()) ct
            let node = JsonNode.Parse output
            return operation <> "delete" && node["inSync"].GetValue<bool>()
        }
