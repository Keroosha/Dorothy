namespace Dorothy.DSL.Provider

open System.Text.Json.Nodes
open System.Threading
open System.Threading.Tasks

module SysctlBackend =
    type Snapshot =
        { Exists: bool
          ActualContent: string
          LiveValues: Map<string, string>
          InSync: bool }

    let invoke (connection: SshConnection) (operation: string) (settings: Map<string, string>) (ct: CancellationToken) : Task<Snapshot> =
        task {
            let payload = JsonObject()
            payload["operation"] <- JsonValue.Create operation
            let values = JsonObject()
            for KeyValue(key, value) in settings do values[key] <- JsonValue.Create value
            payload["settings"] <- values
            let! output = SshTransport.runHelper connection "sysctl" "kernel parameters" (payload.ToJsonString()) ct
            let node = JsonNode.Parse output
            if operation = "delete" then
                return { Exists = false; ActualContent = ""; LiveValues = Map.empty; InSync = false }
            else
                return
                    { Exists = node["exists"].GetValue<bool>()
                      ActualContent = node["actualContent"].GetValue<string>()
                      LiveValues = node["liveValues"].AsObject() |> Seq.map (fun entry -> entry.Key, entry.Value.GetValue<string>()) |> Map.ofSeq
                      InSync = node["inSync"].GetValue<bool>() }
        }
