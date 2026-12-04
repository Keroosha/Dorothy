namespace Dorothy.DSL.Provider

open System.Text.Json.Nodes
open System.Threading

module KernelCmdlineBackend =
    type Snapshot =
        { Exists: bool
          InSync: bool
          RebootRequired: bool }

    let invoke (connection: SshConnection) (operation: string) (parameters: string list) (ct: CancellationToken) =
        task {
            let request = JsonObject()
            request["operation"] <- JsonValue.Create operation
            let values = JsonArray()
            for parameter in parameters do values.Add(JsonValue.Create parameter)
            request["parameters"] <- values
            let! output = SshTransport.runHelper connection "kernel-cmdline" "GRUB kernel command line" (request.ToJsonString()) ct
            let response = JsonNode.Parse output
            return
                { Exists = response["exists"].GetValue<bool>()
                  InSync = response["inSync"].GetValue<bool>()
                  RebootRequired = response["rebootRequired"].GetValue<bool>() }
        }
