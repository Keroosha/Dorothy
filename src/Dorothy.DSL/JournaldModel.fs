#if HOST_HELPER
namespace Dorothy.HostHelper
#else
namespace Dorothy.DSL
#endif

open System
open System.Collections.Generic
open System.Globalization
open System.Net
open System.Net.Sockets
open System.Text

/// Shared validation, wire-key catalogue, and deterministic drop-in rendering for journald.
module JournaldModel =
    let FilePath = "/etc/systemd/journald.conf.d/zz-dorothy.conf"

    let private knownKeys =
        [ "Storage"; "Compress"; "Seal"; "ReadKMsg"; "Audit"; "SyncIntervalSec"
          "RateLimitIntervalSec"; "RateLimitBurst"; "SystemMaxUse"; "SystemMaxFileSize"
          "SystemKeepFree"; "SystemMaxFiles"; "RuntimeMaxUse"; "RuntimeMaxFileSize"
          "RuntimeKeepFree"; "RuntimeMaxFiles"; "MaxRetentionSec"; "MaxFileSec"
          "ForwardToSyslog"; "ForwardToKMsg"; "ForwardToConsole"; "ForwardToWall"
          "ForwardToSocket"; "TTYPath"; "MaxLevelStore"; "MaxLevelSyslog"; "MaxLevelKMsg"
          "MaxLevelConsole"; "MaxLevelWall"; "MaxLevelSocket"; "SplitMode"; "LineMax" ]

    let private fail parameter message = invalidArg parameter message

    let private oneLine parameter allowEmpty (value: string) =
        if isNull value then fail parameter (parameter + " cannot be null.")
        if not allowEmpty && value.Length = 0 then fail parameter (parameter + " cannot be empty.")
        if value |> Seq.exists Char.IsControl then
            fail parameter (parameter + " must be a single line without control characters.")
        value

    let private parseUnsigned64 parameter (value: string) =
        match UInt64.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture) with
        | true, number -> number
        | _ -> fail parameter (parameter + " must be an unsigned decimal integer.")

    let private parseUnsigned32 parameter (value: string) =
        match UInt32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture) with
        | true, number -> number
        | _ -> fail parameter (parameter + " must be an unsigned 32-bit decimal integer.")

    let private parseIecSize parameter (value: string) =
        let digitCount = value |> Seq.takeWhile Char.IsAsciiDigit |> Seq.length
        if digitCount = 0 then fail parameter (parameter + " must be a nonnegative byte size.")
        let amount = value.Substring(0, digitCount) |> parseUnsigned64 parameter
        let suffix = value.Substring digitCount |> fun text -> text.ToUpperInvariant()
        let power =
            match suffix with
            | "" | "B" -> 0
            | "K" | "KB" | "KIB" -> 1
            | "M" | "MB" | "MIB" -> 2
            | "G" | "GB" | "GIB" -> 3
            | "T" | "TB" | "TIB" -> 4
            | "P" | "PB" | "PIB" -> 5
            | "E" | "EB" | "EIB" -> 6
            | _ -> fail parameter (parameter + " has an unsupported byte-size suffix.")
        let multiplier = 1UL <<< (power * 10)
        if amount > UInt64.MaxValue / multiplier then
            fail parameter (parameter + " exceeds the supported byte-size range.")
        amount * multiplier

    let private validateDuration parameter key (value: string) =
        let numberLength = value |> Seq.takeWhile (fun c -> Char.IsAsciiDigit c || c = '.') |> Seq.length
        if numberLength = 0 then fail parameter (parameter + " must be a finite nonnegative time span.")
        let numberText = value.Substring(0, numberLength)
        let unit = value.Substring numberLength
        let mutable number = 0M
        if not (Decimal.TryParse(numberText, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, &number)) then
            fail parameter (parameter + " must be a finite nonnegative time span.")
        let extended = key = "MaxFileSec" || key = "MaxRetentionSec"
        let factor =
            match unit with
            | "" | "s" | "sec" | "second" | "seconds" -> 1M
            | "ms" -> 0.001M
            | "us" | "µs" -> 0.000001M
            | "ns" -> 0.000000001M
            | "m" | "min" | "minute" | "minutes" -> 60M
            | "h" | "hr" | "hour" | "hours" -> 3600M
            | "d" | "day" | "days" when extended -> 86400M
            | "w" | "week" | "weeks" when extended -> 604800M
            | "month" | "months" when extended -> 2678400M
            | "y" | "year" | "years" when extended -> 31557600M
            | _ -> fail parameter (parameter + " has an unsupported time unit.")
        let maxSeconds = decimal TimeSpan.MaxValue.Ticks / decimal TimeSpan.TicksPerSecond
        if number < 0M || number > maxSeconds / factor then
            fail parameter (parameter + " exceeds the supported time-span range.")

    let private validatePath parameter (value: string) =
        let safeCharacter c = Char.IsAsciiLetterOrDigit c || "/._-+@:".Contains c
        if value.Length < 2 || value[0] <> '/' || value.EndsWith("/", StringComparison.Ordinal)
           || value.Contains('\\') || not (value |> Seq.forall safeCharacter) then
            fail parameter (parameter + " must be a safe canonical absolute path.")
        let segments = value.Substring(1).Split('/')
        if segments |> Array.exists (fun segment -> segment.Length = 0 || segment = "." || segment = "..") then
            fail parameter (parameter + " must be a safe canonical absolute path.")

    let private validateSocketAddress (value: string) =
        let port parameter (text: string) =
            match UInt16.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture) with
            | true, number when number > 0us -> ()
            | _ -> fail parameter "ForwardToSocket requires a valid nonzero port."
        if value.StartsWith("vsock:", StringComparison.Ordinal) then
            match value.Split(':') with
            | [| "vsock"; cid; vsockPort |] ->
                if cid <> "any" && cid <> "host" then parseUnsigned32 "ForwardToSocket" cid |> ignore
                if parseUnsigned32 "ForwardToSocket" vsockPort = 0u then
                    fail "ForwardToSocket" "ForwardToSocket requires a valid nonzero port."
            | _ -> fail "ForwardToSocket" "Expected vsock:<cid>:<port>."
        elif value.StartsWith("[", StringComparison.Ordinal) then
            let close = value.IndexOf(']')
            if close <= 1 || close + 2 >= value.Length || value[close + 1] <> ':' then
                fail "ForwardToSocket" "Expected [IPv6]:<port>."
            let host = value.Substring(1, close - 1)
            match IPAddress.TryParse host with
            | true, address when address.AddressFamily = AddressFamily.InterNetworkV6 -> ()
            | _ -> fail "ForwardToSocket" "Expected a valid IPv6 socket address."
            port "ForwardToSocket" (value.Substring(close + 2))
        elif value.StartsWith("/", StringComparison.Ordinal) then
            validatePath "ForwardToSocket" value
            if Encoding.UTF8.GetByteCount value >= 108 then
                fail "ForwardToSocket" "The Unix socket path is too long."
        else
            let separator = value.LastIndexOf(':')
            if separator <= 0 then fail "ForwardToSocket" "Expected an IPv4, IPv6, Unix, or vsock address."
            let host = value.Substring(0, separator)
            match IPAddress.TryParse host with
            | true, address when address.AddressFamily = AddressFamily.InterNetwork && address.ToString() = host -> ()
            | _ -> fail "ForwardToSocket" "Expected a canonical IPv4 socket address."
            port "ForwardToSocket" (value.Substring(separator + 1))

    let private validateBoolean parameter (value: string) =
        if value <> "yes" && value <> "no" then
            fail parameter (parameter + " must be expressed as yes or no.")

    let private validateKnown (key: string) (value: string) =
        match key with
        | "Storage" ->
            if not (List.contains value [ "volatile"; "persistent"; "auto"; "none" ]) then
                fail key "Storage must be volatile, persistent, auto, or none."
        | "Compress" ->
            if value = "yes" || value = "no" then ()
            else
                let bytes = parseIecSize key value
                if bytes < 2UL then fail key "Compress byte thresholds must be at least two bytes; use yes/no for booleans."
        | "Seal" | "ReadKMsg" | "Audit" | "ForwardToSyslog" | "ForwardToKMsg"
        | "ForwardToConsole" | "ForwardToWall" -> validateBoolean key value
        | "SplitMode" ->
            if value <> "uid" && value <> "none" then fail key "SplitMode must be uid or none."
        | "RateLimitIntervalSec" | "SyncIntervalSec" | "MaxFileSec" | "MaxRetentionSec" ->
            validateDuration key key value
        | "RateLimitBurst" -> parseUnsigned32 key value |> ignore
        | "SystemMaxUse" | "SystemMaxFileSize" | "SystemKeepFree" | "RuntimeMaxUse"
        | "RuntimeMaxFileSize" | "RuntimeKeepFree" -> parseIecSize key value |> ignore
        | "SystemMaxFiles" | "RuntimeMaxFiles" -> parseUnsigned64 key value |> ignore
        | "ForwardToSocket" ->
            if value.Length > 0 then validateSocketAddress value
        | "TTYPath" -> validatePath key value
        | "MaxLevelStore" | "MaxLevelSyslog" | "MaxLevelKMsg" | "MaxLevelConsole"
        | "MaxLevelWall" | "MaxLevelSocket" ->
            if not (List.contains value [ "emerg"; "alert"; "crit"; "err"; "warning"; "notice"; "info"; "debug" ]) then
                match Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture) with
                | true, level when level >= 0 && level <= 7 -> ()
                | _ -> fail key (key + " must be a journald priority name or integer from 0 through 7.")
        | "LineMax" ->
            let bytes = parseIecSize key value
            if bytes < 79UL then fail key "LineMax must be at least 79 bytes."
        | _ -> fail key "Unsupported journald option."

    let private validateExtensionKey (key: string) =
        if key.Length = 0 || not (Char.IsAsciiLetter key[0])
           || not (key |> Seq.forall Char.IsAsciiLetterOrDigit) then
            fail "key" "Extension keys must be one literal ASCII alphanumeric journald key."

    let private validateExtensionValue (value: string) =
        oneLine "value" false value |> ignore
        if value <> value.Trim()
           || value |> Seq.exists (fun c -> c = '\\' || c = '#' || c = '"' || c = '\'' || c = '=') then
            fail "value" "Extension values must be trimmed, single-line text without config delimiters or escapes."

    let private validateEntry (key: string) (value: string) =
        oneLine "value" (key = "ForwardToSocket") value |> ignore
        if StringComparer.OrdinalIgnoreCase.Equals(key, "RateLimitInterval") then
            fail "key" "RateLimitInterval is a legacy alias; use RateLimitIntervalSec."
        match knownKeys |> List.tryFind (fun candidate -> StringComparer.OrdinalIgnoreCase.Equals(candidate, key)) with
        | Some canonical when key = canonical -> validateKnown key value
        | Some _ -> fail "key" "Use the canonical case for known journald options."
        | None ->
            validateExtensionKey key
            validateExtensionValue value

    /// Validates one exact, nonempty journald option map; duplicate keys are rejected case-insensitively.
    let settings (entries: seq<string * string>) =
        if isNull (box entries) then fail "settings" "Journald settings cannot be null."
        let mutable values = Map.empty
        let seen = HashSet<string>(StringComparer.OrdinalIgnoreCase)
        for key, value in entries do
            if isNull key then fail "key" "A journald key cannot be null."
            if not (seen.Add key) then fail "settings" ("Duplicate journald key '" + key + "'.")
            validateEntry key value
            values <- Map.add key value values
        if values.IsEmpty then fail "settings" "A journald block must declare at least one setting."
        values

    /// Renders the already-validated canonical settings in deterministic key order.
    let render (configuration: Map<string, string>) =
        let validated = configuration |> Map.toSeq |> settings
        let output = StringBuilder("# Managed by Dorothy.\n[Journal]\n")
        for KeyValue(key, value) in validated do
            output.Append(key).Append(" = ").Append(value).Append('\n') |> ignore
        output.ToString()
