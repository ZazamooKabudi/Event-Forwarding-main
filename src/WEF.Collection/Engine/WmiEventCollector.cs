using Microsoft.Extensions.Logging;
using System.Management;
using System.Text;
using System.Text.Json;
using WEF.Core.Enums;
using WEF.Core.Interfaces;
using WEF.Core.Models;

namespace WEF.Collection.Engine;

public class WmiEventCollector
{
    private readonly ILogger<WmiEventCollector> _logger;

    private const int MaxEventsPerCollection = 5000;
    private const int QueryTimeoutSeconds = 45;

    public WmiEventCollector(ILogger<WmiEventCollector> logger)
    {
        _logger = logger;
    }

    public async Task<CollectionResult> CollectEventsAsync(
        Computer computer,
        IEnumerable<EventRule> activeRules,
        CancellationToken cancellationToken)
    {
        var startTime = DateTimeOffset.UtcNow;
        var collectedEvents = new List<WindowsEvent>();

        try
        {
            var connectionOptions = BuildConnectionOptions(computer);
            var scope = new ManagementScope($@"\\{computer.Hostname}\root\cimv2", connectionOptions);

            await Task.Run(() => scope.Connect(), cancellationToken);

            if (!scope.IsConnected)
                return new CollectionResult(false, 0, 0, computer.LastEventRecordId, "Failed to connect via WMI");

            var logGroups = activeRules
                .GroupBy(r => r.LogSource)
                .ToDictionary(g => g.Key, g => g.Select(r => r.EventId).Distinct().ToArray());

            foreach (var (logName, eventIds) in logGroups)
            {
                if (cancellationToken.IsCancellationRequested) break;

                var logEvents = await CollectFromLogAsync(
                    computer, scope, logName, eventIds,
                    computer.LastEventRecordId, cancellationToken);

                collectedEvents.AddRange(logEvents);
            }

            var maxRecordId = collectedEvents.Any()
                ? collectedEvents.Max(e => e.RecordId)
                : computer.LastEventRecordId;

            return new CollectionResult(
                true,
                collectedEvents.Count,
                0,
                maxRecordId,
                Duration: DateTimeOffset.UtcNow - startTime);
        }
        catch (ManagementException ex) when (ex.ErrorCode == ManagementStatus.AccessDenied)
        {
            _logger.LogWarning("Access denied collecting from {Host}: {Message}", computer.Hostname, ex.Message);
            return new CollectionResult(false, 0, 0, computer.LastEventRecordId, $"Access denied: {ex.Message}");
        }
        catch (System.Runtime.InteropServices.COMException ex) when (IsConnectivityError(ex.HResult))
        {
            _logger.LogWarning("Cannot reach {Host} via WMI (HResult={HResult:X8}): {Message}",
                computer.Hostname, (uint)ex.HResult, ex.Message);
            return new CollectionResult(false, 0, 0, computer.LastEventRecordId, ex.Message);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Collection failed for {Host}: {Message}", computer.Hostname, ex.Message);
            return new CollectionResult(false, 0, 0, computer.LastEventRecordId, ex.Message);
        }
    }

    private async Task<List<WindowsEvent>> CollectFromLogAsync(
        Computer computer,
        ManagementScope scope,
        string logName,
        int[] eventIds,
        long lastRecordId,
        CancellationToken cancellationToken)
    {
        var events = new List<WindowsEvent>();
        if (eventIds.Length == 0) return events;

        var eventIdFilter = string.Join(" OR ", eventIds.Select(id => $"EventCode = {id}"));
        var recordFilter = lastRecordId > 0 ? $" AND RecordNumber > {lastRecordId}" : "";

        var query = $@"SELECT * FROM Win32_NTLogEvent
                      WHERE Logfile = '{EscapeWqlString(logName)}'
                      AND ({eventIdFilter}){recordFilter}";

        var options = new System.Management.EnumerationOptions
        {
            ReturnImmediately = false,
            Timeout = TimeSpan.FromSeconds(QueryTimeoutSeconds)
        };

        var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(query), options);

        await Task.Run(() =>
        {
            foreach (ManagementObject obj in searcher.Get())
            {
                if (cancellationToken.IsCancellationRequested || events.Count >= MaxEventsPerCollection)
                    break;

                try
                {
                    var evt = ParseWmiEvent(obj, computer, logName);
                    if (evt != null) events.Add(evt);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Error parsing WMI event object");
                }
                finally
                {
                    obj.Dispose();
                }
            }
        }, cancellationToken);

        return events;
    }

    private static WindowsEvent? ParseWmiEvent(ManagementObject obj, Computer computer, string logName)
    {
        var recordId = GetLong(obj, "RecordNumber");
        var eventId = GetInt(obj, "EventCode");
        if (eventId == 0) return null;

        var timeStr = GetString(obj, "TimeGenerated");
        var timeCreated = ParseWmiDateTime(timeStr) ?? DateTimeOffset.UtcNow;

        // WMI can return RecordNumber = 0 for some events; generate a stable hash-based ID
        // so deduplication doesn't collapse all zero-ID events into one record
        if (recordId == 0)
        {
            var seed = $"{computer.Id}:{logName}:{eventId}:{timeCreated.Ticks}";
            var h = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(seed));
            recordId = Math.Abs(BitConverter.ToInt64(h, 0));
        }

        var message = GetString(obj, "Message");
        var insertionStrings = GetStringArray(obj, "InsertionStrings");

        var evt = new WindowsEvent
        {
            ComputerId = computer.Id,
            EventId = eventId,
            LogName = logName,
            ProviderName = GetString(obj, "SourceName"),
            TimeCreated = timeCreated,
            CollectedAt = DateTimeOffset.UtcNow,
            Level = GetEventLevel(GetShort(obj, "Type")),
            RecordId = recordId,
            RawXml = message,
            ParsedData = insertionStrings.Any()
                ? JsonSerializer.Serialize(insertionStrings)
                : null
        };

        ExtractSecurityFields(evt, insertionStrings, message ?? string.Empty);
        return evt;
    }

    private static void ExtractSecurityFields(WindowsEvent evt, string[] fields, string message)
    {
        // Extract common security event fields from insertion strings
        switch (evt.EventId)
        {
            // 4624 An account was successfully logged on
            // 4625 An account failed to log on
            // 4648 A logon was attempted using explicit credentials
            // 4672 Special privileges assigned to new logon
            // Field order (indices 0-19+):
            //   0=SubjectUserSid, 1=SubjectUserName, 2=SubjectDomainName, 3=SubjectLogonId,
            //   4=TargetUserSid,  5=TargetUserName,  6=TargetDomainName,  7=TargetLogonId,
            //   8=LogonType,      9=LogonProcessName, 10=AuthPackage, 11=WorkstationName,
            //   12=LogonGuid,     13=TransmittedServices, 14=LmPackageName, 15=KeyLength,
            //   16=ProcessId,     17=ProcessName,    18=IpAddress,         19=IpPort
            case 4624:
            case 4625:
            case 4648:
            case 4672:
                evt.SubjectUserName   = Field(fields, 1)  ?? evt.SubjectUserName;
                evt.SubjectDomainName = Field(fields, 2)  ?? evt.SubjectDomainName;
                evt.TargetUserName    = Field(fields, 5)  ?? evt.TargetUserName;
                evt.TargetDomainName  = Field(fields, 6)  ?? evt.TargetDomainName;
                evt.LogonType         = Field(fields, 8)  ?? evt.LogonType;
                evt.WorkstationName   = Field(fields, 11) ?? evt.WorkstationName;
                evt.IpAddress         = Field(fields, 18) ?? evt.IpAddress;
                break;

            case 4688:
            case 4689:
                evt.SubjectUserName = Field(fields, 1) ?? evt.SubjectUserName;
                evt.ProcessName     = Field(fields, 5) ?? evt.ProcessName;
                evt.CommandLine     = Field(fields, 8) ?? evt.CommandLine;
                break;

            case 4104:
            case 4103:
                if (fields.Length > 2 && !string.IsNullOrEmpty(fields[2]))
                    evt.CommandLine = fields[2].Length > 4096 ? fields[2][..4096] : fields[2].Trim();
                break;

            case 4720:
            case 4726:
            case 4738:
                evt.TargetUserName  = Field(fields, 0) ?? evt.TargetUserName;
                evt.SubjectUserName = Field(fields, 4) ?? evt.SubjectUserName;
                break;

            // ── Sysmon events (Microsoft-Windows-Sysmon/Operational) ──────────
            // All Sysmon events: fields[0]=RuleName, fields[1]=UtcTime, then event-specific

            // EID 1: Process Create
            // [4]=Image, [10]=CommandLine, [12]=User
            case 1:
                evt.ProcessName     = Field(fields, 4)  ?? evt.ProcessName;
                evt.CommandLine     = Field(fields, 10) ?? evt.CommandLine;
                evt.SubjectUserName = Field(fields, 12) ?? evt.SubjectUserName;
                break;

            // EID 3: Network Connection
            // [4]=Image, [5]=User, [14]=DestinationIp, [15]=DestinationHostname
            case 3:
                evt.ProcessName     = Field(fields, 4)  ?? evt.ProcessName;
                evt.SubjectUserName = Field(fields, 5)  ?? evt.SubjectUserName;
                evt.IpAddress       = Field(fields, 14) ?? evt.IpAddress;
                evt.WorkstationName = Field(fields, 15) ?? evt.WorkstationName;
                break;

            // EID 7: Image Loaded (DLL)
            // [4]=Image, [6]=ImageLoaded, [12]=User
            case 7:
                evt.ProcessName     = Field(fields, 4)  ?? evt.ProcessName;
                evt.CommandLine     = Field(fields, 6)  ?? evt.CommandLine;
                evt.SubjectUserName = Field(fields, 12) ?? evt.SubjectUserName;
                break;

            // EID 8: CreateRemoteThread (Process Injection)
            // [4]=SourceImage, [7]=TargetImage, [12]=SourceUser, [13]=TargetUser
            case 8:
                evt.ProcessName     = Field(fields, 4)  ?? evt.ProcessName;
                evt.TargetUserName  = Field(fields, 7)  ?? evt.TargetUserName;
                evt.SubjectUserName = Field(fields, 12) ?? evt.SubjectUserName;
                break;

            // EID 10: ProcessAccess (credential dumping / LSASS)
            // [5]=SourceImage, [8]=TargetImage, [11]=SourceUser, [12]=TargetUser
            case 10:
                evt.ProcessName     = Field(fields, 5)  ?? evt.ProcessName;
                evt.TargetUserName  = Field(fields, 8)  ?? evt.TargetUserName;
                evt.SubjectUserName = Field(fields, 11) ?? evt.SubjectUserName;
                break;

            // EID 11: FileCreate
            // [4]=Image, [5]=TargetFilename, [7]=User
            case 11:
                evt.ProcessName     = Field(fields, 4) ?? evt.ProcessName;
                evt.CommandLine     = Field(fields, 5) ?? evt.CommandLine;
                evt.SubjectUserName = Field(fields, 7) ?? evt.SubjectUserName;
                break;

            // EID 12/13: RegistryEvent
            // [5]=Image, [6]=TargetObject, [7]=User
            case 12:
            case 13:
                evt.ProcessName     = Field(fields, 5) ?? evt.ProcessName;
                evt.CommandLine     = Field(fields, 6) ?? evt.CommandLine;
                evt.SubjectUserName = Field(fields, 7) ?? evt.SubjectUserName;
                break;

            // EID 17: Named Pipe Created
            // [4]=Image, [5]=PipeName, [6]=User
            case 17:
                evt.ProcessName     = Field(fields, 4) ?? evt.ProcessName;
                evt.CommandLine     = Field(fields, 5) ?? evt.CommandLine;
                evt.SubjectUserName = Field(fields, 6) ?? evt.SubjectUserName;
                break;

            // EID 22: DNS Query
            // [4]=QueryName (the DNS hostname), [7]=Image, [8]=User
            case 22:
                evt.IpAddress       = Field(fields, 4) ?? evt.IpAddress;
                evt.ProcessName     = Field(fields, 7) ?? evt.ProcessName;
                evt.SubjectUserName = Field(fields, 8) ?? evt.SubjectUserName;
                break;

            // EID 23: FileDelete
            // [4]=Image, [5]=TargetFilename, [7]=User
            case 23:
                evt.ProcessName     = Field(fields, 4) ?? evt.ProcessName;
                evt.CommandLine     = Field(fields, 5) ?? evt.CommandLine;
                evt.SubjectUserName = Field(fields, 7) ?? evt.SubjectUserName;
                break;

            // EID 25: ProcessTampering
            // [4]=Image, [5]=Type, [6]=User
            case 25:
                evt.ProcessName     = Field(fields, 4) ?? evt.ProcessName;
                evt.SubjectUserName = Field(fields, 6) ?? evt.SubjectUserName;
                break;
        }

        // Fallback: parse missing fields from formatted message text
        if (string.IsNullOrEmpty(evt.LogonType) && message.Contains("Logon Type:"))
        {
            var m = System.Text.RegularExpressions.Regex.Match(message, @"Logon Type:\s+(\d+)");
            if (m.Success) evt.LogonType = m.Groups[1].Value;
        }

        if (string.IsNullOrEmpty(evt.IpAddress) && message.Contains("Source Network Address:"))
        {
            var m = System.Text.RegularExpressions.Regex.Match(
                message, @"Source Network Address:\s+(\S+)");
            if (m.Success) evt.IpAddress = SanitizeFieldValue(m.Groups[1].Value);
        }

        if (string.IsNullOrEmpty(evt.WorkstationName) && message.Contains("Workstation Name:"))
        {
            var m = System.Text.RegularExpressions.Regex.Match(message, @"Workstation Name:\s+(\S+)");
            if (m.Success) evt.WorkstationName = SanitizeFieldValue(m.Groups[1].Value);
        }
    }

    private static string? Field(string[] fields, int index)
    {
        if (index >= fields.Length) return null;
        var v = SanitizeFieldValue(fields[index]);
        return string.IsNullOrEmpty(v) ? null : v;
    }

    private static string SanitizeFieldValue(string? value)
    {
        if (string.IsNullOrEmpty(value) || value == "-" || value == "N/A" || value == "%%1833")
            return string.Empty;
        return value.Replace("\0", "").Trim();
    }

    private static ConnectionOptions BuildConnectionOptions(Computer computer)
    {
        // Returns ConnectionOptions - uses current process credentials by default
        // Custom credentials handled via CollectionCredential
        return new ConnectionOptions
        {
            Authentication = AuthenticationLevel.PacketPrivacy,
            Impersonation = ImpersonationLevel.Impersonate,
            EnablePrivileges = true,
            Timeout = TimeSpan.FromSeconds(30)
        };
    }

    private static string GetString(ManagementObject obj, string property)
    {
        try { return obj[property]?.ToString() ?? string.Empty; }
        catch { return string.Empty; }
    }

    private static int GetInt(ManagementObject obj, string property)
    {
        try { return Convert.ToInt32(obj[property]); }
        catch { return 0; }
    }

    private static long GetLong(ManagementObject obj, string property)
    {
        try { return Convert.ToInt64(obj[property]); }
        catch { return 0; }
    }

    private static short GetShort(ManagementObject obj, string property)
    {
        try { return Convert.ToInt16(obj[property]); }
        catch { return 0; }
    }

    private static string[] GetStringArray(ManagementObject obj, string property)
    {
        try { return (string[])(obj[property] ?? Array.Empty<string>()); }
        catch { return Array.Empty<string>(); }
    }

    private static string GetEventLevel(short type) => type switch
    {
        1 => "Error",
        2 => "Warning",
        3 => "Information",
        4 => "Security Success",
        5 => "Security Failure",
        _ => "Unknown"
    };

    private static DateTimeOffset? ParseWmiDateTime(string? wmiTime)
    {
        if (string.IsNullOrEmpty(wmiTime)) return null;

        // WMI CIM format: yyyyMMddHHmmss.ffffff+000
        if (wmiTime.Length >= 14 && char.IsDigit(wmiTime[0]))
        {
            try
            {
                var year  = int.Parse(wmiTime[..4]);
                var month = int.Parse(wmiTime[4..6]);
                var day   = int.Parse(wmiTime[6..8]);
                var hour  = int.Parse(wmiTime[8..10]);
                var min   = int.Parse(wmiTime[10..12]);
                var sec   = int.Parse(wmiTime[12..14]);
                return new DateTimeOffset(year, month, day, hour, min, sec, TimeSpan.Zero);
            }
            catch { }
        }

        // ISO 8601 / RFC 3339 — used by Defender WMI classes (MSFT_MpThreatDetection)
        if (DateTimeOffset.TryParse(wmiTime, null,
                System.Globalization.DateTimeStyles.RoundtripKind, out var iso))
            return iso.ToUniversalTime();

        return null;
    }

    public async Task<List<WindowsEvent>> CollectDefenderEventsAsync(
        Computer computer,
        double hours,
        CancellationToken cancellationToken)
    {
        var events = new List<WindowsEvent>();
        var fromTime = DateTimeOffset.UtcNow.AddHours(-hours);

        try
        {
            var connectionOptions = BuildConnectionOptions(computer);
            var scope = new ManagementScope(
                $@"\\{computer.Hostname}\root\Microsoft\Windows\Defender",
                connectionOptions);

            await Task.Run(() => scope.Connect(), cancellationToken);
            if (!scope.IsConnected) return events;

            // Build ThreatID -> ThreatName lookup
            var threatNames = new Dictionary<ulong, (string name, int severity)>();
            await Task.Run(() =>
            {
                try
                {
                    using var ts = new ManagementObjectSearcher(scope,
                        new ObjectQuery("SELECT ThreatID, ThreatName, SeverityID FROM MSFT_MpThreat"));
                    foreach (ManagementObject t in ts.Get())
                    {
                        try
                        {
                            var tid = Convert.ToUInt64(t["ThreatID"] ?? 0UL);
                            var name = t["ThreatName"]?.ToString() ?? string.Empty;
                            var sev = Convert.ToInt32(t["SeverityID"] ?? 0);
                            if (tid > 0 && !string.IsNullOrEmpty(name))
                                threatNames[tid] = (name, sev);
                        }
                        catch { }
                        finally { t.Dispose(); }
                    }
                }
                catch { }
            }, cancellationToken);

            // Collect threat detections
            await Task.Run(() =>
            {
                try
                {
                    using var ds = new ManagementObjectSearcher(scope,
                        new ObjectQuery("SELECT * FROM MSFT_MpThreatDetection"));

                    foreach (ManagementObject obj in ds.Get())
                    {
                        if (cancellationToken.IsCancellationRequested) break;
                        try
                        {
                            var timeStr = obj["InitialDetectionTime"]?.ToString();
                            var detected = ParseWmiDateTime(timeStr);
                            if (detected == null || detected.Value < fromTime)
                            {
                                obj.Dispose();
                                continue;
                            }

                            var threatId = Convert.ToUInt64(obj["ThreatID"] ?? 0UL);
                            var (threatName, mpSeverity) = threatNames.TryGetValue(threatId, out var ti)
                                ? ti : ("Unknown", 2);
                            var statusId = Convert.ToInt32(obj["ThreatStatusID"] ?? 0);
                            var isRemediated = statusId is 1 or 2 or 3;

                            var detectionId = obj["DetectionID"]?.ToString() ?? Guid.NewGuid().ToString();
                            var idBytes = System.Text.Encoding.UTF8.GetBytes(detectionId);
                            var hashBytes = System.Security.Cryptography.SHA256.HashData(idBytes);
                            var recordId = Math.Abs(BitConverter.ToInt64(hashBytes, 0));

                            var wefSeverity = mpSeverity switch
                            {
                                5 => WEF.Core.Enums.Severity.Critical,
                                4 => WEF.Core.Enums.Severity.High,
                                2 => WEF.Core.Enums.Severity.Medium,
                                _ => WEF.Core.Enums.Severity.High
                            };

                            events.Add(new WindowsEvent
                            {
                                ComputerId = computer.Id,
                                EventId = isRemediated ? 1117 : 1116,
                                LogName = "Microsoft-Windows-Windows Defender/Operational",
                                ProviderName = "Windows Defender",
                                TimeCreated = detected.Value,
                                CollectedAt = DateTimeOffset.UtcNow,
                                Level = "Error",
                                Severity = wefSeverity,
                                ThreatCategory = WEF.Core.Enums.ThreatCategory.MalwareDetection,
                                SubjectUserName = obj["DomainUser"]?.ToString(),
                                ProcessName = obj["ProcessName"]?.ToString(),
                                RawXml = threatName,
                                RecordId = recordId,
                                IsAlerting = true,
                                MitreTechniqueId = "T1204",
                                MitreTactic = "Execution"
                            });
                        }
                        catch (Exception ex) { _logger.LogDebug(ex, "Error parsing MSFT_MpThreatDetection"); }
                        finally { obj.Dispose(); }
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "MSFT_MpThreatDetection query failed"); }
            }, cancellationToken);

            // Check real-time protection status via MSFT_MpComputerStatus
            await Task.Run(() =>
            {
                try
                {
                    using var ss = new ManagementObjectSearcher(scope,
                        new ObjectQuery("SELECT RealTimeProtectionEnabled, AntivirusEnabled FROM MSFT_MpComputerStatus"));

                    foreach (ManagementObject s in ss.Get())
                    {
                        try
                        {
                            var rtpEnabled = s["RealTimeProtectionEnabled"] as bool? ?? true;
                            var avEnabled = s["AntivirusEnabled"] as bool? ?? true;

                            if (!rtpEnabled || !avEnabled)
                            {
                                var eid = !rtpEnabled ? 5004 : 5001;
                                var idBytes = System.Text.Encoding.UTF8.GetBytes($"{computer.Id}:{eid}:status");
                                var hashBytes = System.Security.Cryptography.SHA256.HashData(idBytes);
                                events.Add(new WindowsEvent
                                {
                                    ComputerId = computer.Id,
                                    EventId = eid,
                                    LogName = "Microsoft-Windows-Windows Defender/Operational",
                                    ProviderName = "Windows Defender",
                                    TimeCreated = DateTimeOffset.UtcNow,
                                    CollectedAt = DateTimeOffset.UtcNow,
                                    Level = "Warning",
                                    Severity = WEF.Core.Enums.Severity.High,
                                    ThreatCategory = WEF.Core.Enums.ThreatCategory.DefenseEvasion,
                                    RawXml = !rtpEnabled ? "Real-time protection disabled" : "Antivirus disabled",
                                    RecordId = Math.Abs(BitConverter.ToInt64(hashBytes, 0)),
                                    IsAlerting = true
                                });
                            }
                        }
                        catch { }
                        finally { s.Dispose(); }
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "MSFT_MpComputerStatus query failed"); }
            }, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Defender WMI collection failed for {Host}: {Message}",
                computer.Hostname, ex.Message);
        }

        return events;
    }

    // Pull events for the last N hours.
    // Classic logs (no "/" in name): WMI Win32_NTLogEvent — works wherever WMI/DCOM is open.
    // Crimson channels (e.g. "Microsoft-Windows-*/Operational"): Windows EventLog API — requires
    // "Remote Event Log Management" firewall rule on the target, falls back gracefully if unavailable.
    public async Task<List<WindowsEvent>> CollectLastHoursAsync(
        Computer computer,
        IEnumerable<EventRule> activeRules,
        double hours,
        CancellationToken cancellationToken)
    {
        var collectedEvents = new List<WindowsEvent>();
        var fromTime = DateTimeOffset.UtcNow.AddHours(-hours);
        var wmiFrom = FormatWmiDateTime(fromTime);

        var logGroups = activeRules
            .GroupBy(r => r.LogSource ?? "Security")
            .ToDictionary(g => g.Key, g => g.Select(r => r.EventId).Distinct().ToArray());

        var classicLogs = logGroups.Where(kv => !kv.Key.Contains('/')).ToDictionary(k => k.Key, k => k.Value);
        var crimsonLogs = logGroups.Where(kv => kv.Key.Contains('/')).ToDictionary(k => k.Key, k => k.Value);

        // Classic logs via WMI (same transport as regular polling — already authorised)
        if (classicLogs.Count > 0)
        {
            try
            {
                var opts = BuildConnectionOptions(computer);
                var scope = new ManagementScope($@"\\{computer.Hostname}\root\cimv2", opts);
                await Task.Run(() => scope.Connect(), cancellationToken);
                if (scope.IsConnected)
                {
                    foreach (var (logName, eventIds) in classicLogs)
                    {
                        if (cancellationToken.IsCancellationRequested) break;
                        var evts = await CollectFromLogByTimeAsync(
                            computer, scope, logName, eventIds, wmiFrom, cancellationToken);
                        collectedEvents.AddRange(evts);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning("WMI pull failed for {Host}: {Message}", computer.Hostname, ex.Message);
            }
        }

        // Crimson channels via Windows EventLog API
        foreach (var (logName, eventIds) in crimsonLogs)
        {
            if (cancellationToken.IsCancellationRequested) break;
            try
            {
                var evts = await CollectFromLogByEvtApiAsync(
                    computer, logName, eventIds, fromTime, cancellationToken);
                collectedEvents.AddRange(evts);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogDebug("EVT API unavailable for {Host}/{Log}: {Message}",
                    computer.Hostname, logName, ex.Message);
            }
        }

        return collectedEvents;
    }

    private async Task<List<WindowsEvent>> CollectFromLogByTimeAsync(
        Computer computer,
        ManagementScope scope,
        string logName,
        int[] eventIds,
        string wmiFrom,
        CancellationToken cancellationToken)
    {
        var events = new List<WindowsEvent>();
        if (eventIds.Length == 0) return events;

        var eventIdFilter = string.Join(" OR ", eventIds.Select(id => $"EventCode = {id}"));
        var query = $@"SELECT * FROM Win32_NTLogEvent
                      WHERE Logfile = '{EscapeWqlString(logName)}'
                      AND ({eventIdFilter})
                      AND TimeGenerated >= '{wmiFrom}'";

        var options = new System.Management.EnumerationOptions
        {
            ReturnImmediately = false,
            Timeout = TimeSpan.FromSeconds(QueryTimeoutSeconds)
        };
        var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(query), options);

        await Task.Run(() =>
        {
            foreach (ManagementObject obj in searcher.Get())
            {
                if (cancellationToken.IsCancellationRequested || events.Count >= MaxEventsPerCollection) break;
                try
                {
                    var evt = ParseWmiEvent(obj, computer, logName);
                    if (evt != null) events.Add(evt);
                }
                catch (Exception ex) { _logger.LogDebug(ex, "Error parsing WMI event object"); }
                finally { obj.Dispose(); }
            }
        }, cancellationToken);

        return events;
    }

    // Windows EventLog API — reads Crimson channels that Win32_NTLogEvent cannot reach.
    private async Task<List<WindowsEvent>> CollectFromLogByEvtApiAsync(
        Computer computer,
        string logName,
        int[] eventIds,
        DateTimeOffset fromTime,
        CancellationToken cancellationToken)
    {
        var events = new List<WindowsEvent>();
        if (eventIds.Length == 0) return events;

        var fromUtc = fromTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z");
        var idClause = eventIds.Length == 1
            ? $"EventID={eventIds[0]}"
            : $"({string.Join(" or ", eventIds.Select(id => $"EventID={id}"))})";
        var xpath = $"*[System[{idClause} and TimeCreated[@SystemTime>='{fromUtc}']]]";

        var isLocal = string.Equals(computer.Hostname, Environment.MachineName,
                          StringComparison.OrdinalIgnoreCase)
                      || computer.Hostname is "localhost" or "127.0.0.1" or "::1";

        await Task.Run(() =>
        {
            System.Diagnostics.Eventing.Reader.EventLogSession? session = null;
            try
            {
                if (!isLocal)
                    session = new System.Diagnostics.Eventing.Reader.EventLogSession(
                        computer.Hostname, null, null, null,
                        System.Diagnostics.Eventing.Reader.SessionAuthentication.Default);

                var evtQuery = new System.Diagnostics.Eventing.Reader.EventLogQuery(
                    logName, System.Diagnostics.Eventing.Reader.PathType.LogName, xpath);
                if (session != null) evtQuery.Session = session;

                using var reader = new System.Diagnostics.Eventing.Reader.EventLogReader(evtQuery);
                System.Diagnostics.Eventing.Reader.EventRecord? rec;
                while ((rec = reader.ReadEvent()) != null)
                {
                    if (cancellationToken.IsCancellationRequested || events.Count >= MaxEventsPerCollection)
                    { rec.Dispose(); break; }
                    using (rec)
                    {
                        try
                        {
                            var evt = ParseEvtRecord(rec, computer, logName);
                            if (evt != null) events.Add(evt);
                        }
                        catch (Exception ex) { _logger.LogDebug(ex, "Error parsing EventRecord"); }
                    }
                }
            }
            finally { session?.Dispose(); }
        }, cancellationToken);

        return events;
    }

    private WindowsEvent? ParseEvtRecord(
        System.Diagnostics.Eventing.Reader.EventRecord record,
        Computer computer,
        string logName)
    {
        var eventId = record.Id;
        if (eventId == 0) return null;

        var timeCreated = record.TimeCreated.HasValue
            ? new DateTimeOffset(record.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero)
            : DateTimeOffset.UtcNow;

        // RecordId is sequential in the log — always present for standard channels
        var recordId = record.RecordId ?? 0L;
        if (recordId == 0)
        {
            // Stable fallback: hash of computer+log+eventId+time so dedup still works
            var seed = $"{computer.Id}:{logName}:{eventId}:{timeCreated.Ticks}";
            var h = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(seed));
            recordId = Math.Abs(BitConverter.ToInt64(h, 0));
        }

        string[] props = [];
        try { props = record.Properties.Select(p => p.Value?.ToString() ?? string.Empty).ToArray(); }
        catch { }

        string? message = null;
        try { message = record.FormatDescription(); } catch { }

        var level = record.Level switch
        {
            1 => "Critical",
            2 => "Error",
            3 => "Warning",
            4 => "Information",
            _ => "Informational"
        };

        var evt = new WindowsEvent
        {
            ComputerId = computer.Id,
            EventId = eventId,
            LogName = logName,
            ProviderName = record.ProviderName,
            TimeCreated = timeCreated,
            CollectedAt = DateTimeOffset.UtcNow,
            Level = level,
            RecordId = recordId,
            RawXml = message,
            ParsedData = props.Length > 0 ? JsonSerializer.Serialize(props) : null
        };

        ExtractSecurityFields(evt, props, message ?? string.Empty);
        return evt;
    }

    private static string FormatWmiDateTime(DateTimeOffset dt)
        => dt.ToUniversalTime().ToString("yyyyMMddHHmmss") + ".000000+000";

    private static string EscapeWqlString(string value)
        => value.Replace("'", "\\'").Replace("\\", "\\\\");

    private static bool IsConnectivityError(int hResult) => (uint)hResult is
        0x800706BA or  // RPC server unavailable
        0x800706BB or  // RPC server too busy
        0x800706BE or  // Remote procedure call failed
        0x80070005 or  // Access denied (network)
        0x8007000E or  // Out of memory / connection refused
        0x8004100C;    // WMI quota exceeded
}
