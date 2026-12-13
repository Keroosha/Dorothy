namespace Dorothy.DSL.Provider

open System.Text.Json.Nodes
open System.Threading
open System.Threading.Tasks

module JournaldBackend =
    let invoke (connection: SshConnection) (operation: string) (settings: Map<string, string>) (ct: CancellationToken) : Task<bool> =
        task {
            let payload = JsonObject()
            payload["operation"] <- JsonValue.Create operation
            let values = JsonObject()
            for KeyValue(key, value) in settings do
                values[key] <- JsonValue.Create value
            payload["settings"] <- values
            let! output = SshTransport.runHelper connection "journald" "systemd journal configuration" (payload.ToJsonString()) ct
            let node = JsonNode.Parse output
            return operation <> "delete" && node["inSync"].GetValue<bool>()
        }
