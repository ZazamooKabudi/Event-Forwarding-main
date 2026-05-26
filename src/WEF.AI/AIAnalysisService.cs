using Microsoft.Extensions.Logging;
using WEF.Core.Constants;
using WEF.Core.Enums;
using WEF.Core.Interfaces;
using WEF.Core.Models;

namespace WEF.AI;

/// <summary>
/// Fully offline, rule-based AI analysis engine. No internet required.
/// Uses structured knowledge of Windows security events, MITRE ATT&CK,
/// and threat intelligence to provide analyst-grade event explanations.
/// </summary>
public class AIAnalysisService : IAIAnalysisService
{
    private readonly ILogger<AIAnalysisService> _logger;
    private readonly CorrelationEngine _correlationEngine;
    private readonly ThreatDetector _threatDetector;

    public AIAnalysisService(
        ILogger<AIAnalysisService> logger,
        CorrelationEngine correlationEngine,
        ThreatDetector threatDetector)
    {
        _logger = logger;
        _correlationEngine = correlationEngine;
        _threatDetector = threatDetector;
    }

    public Task<AIAnalysisResult> AnalyzeEventAsync(
        WindowsEvent evt,
        EventRule? rule,
        CancellationToken cancellationToken)
    {
        try
        {
            var result = AnalyzeEvent(evt, rule);
            return Task.FromResult(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error analyzing event {EventId}", evt.EventId);
            return Task.FromResult(CreateDefaultAnalysis(evt));
        }
    }

    private AIAnalysisResult AnalyzeEvent(WindowsEvent evt, EventRule? rule)
    {
        var context = BuildEventContext(evt);
        var meaning = DetermineEventMeaning(evt, context);
        var trigger = DetermineWhatTriggeredIt(evt, context);
        var malicious = AssessMaliciousPotential(evt, context);
        var techniques = IdentifyAttackTechniques(evt, context);
        var falsePositives = IdentifyFalsePositives(evt, context);
        var investigation = BuildInvestigationSteps(evt, context);
        var remediation = BuildRemediationSteps(evt, context);
        var severity = DetermineSeverity(evt, context, rule);
        var confidence = CalculateConfidence(evt, context, malicious);
        var hunting = BuildThreatHuntingRecs(evt, context);
        var category = DetermineCategory(evt, context);

        MitreAttack.EventIdMappings.TryGetValue(evt.EventId, out var mitre);

        return new AIAnalysisResult(
            meaning,
            trigger,
            malicious,
            techniques,
            falsePositives,
            investigation,
            remediation,
            severity,
            confidence,
            hunting,
            category,
            rule?.MitreTactic ?? mitre.Tactic,
            rule?.MitreTechnique ?? mitre.Technique,
            rule?.MitreTechniqueId ?? mitre.TechniqueId);
    }

    private EventContext BuildEventContext(WindowsEvent evt)
    {
        var context = new EventContext
        {
            IsAdminAccount = IsLikelyAdminAccount(evt.SubjectUserName ?? evt.TargetUserName),
            IsServiceAccount = IsLikelyServiceAccount(evt.SubjectUserName ?? evt.TargetUserName),
            IsSystemAccount = IsSystemAccount(evt.SubjectUserName ?? evt.TargetUserName),
            HasExternalIp = !string.IsNullOrEmpty(evt.IpAddress) && IsExternalIp(evt.IpAddress),
            IsNetworkLogon = evt.LogonType is "3" or "8" or "10",
            IsInteractiveLogon = evt.LogonType is "2" or "10" or "11",
            IsRemoteInteractive = evt.LogonType == "10",
            IsServiceLogon = evt.LogonType == "5",
            IsBatchLogon = evt.LogonType == "4",
            HasSuspiciousCommandLine = ContainsSuspiciousKeywords(evt.CommandLine),
            HasObfuscatedScript = ContainsObfuscation(evt.CommandLine),
            IsLolBin = IsLivingOffTheLand(evt.ProcessName),
            IsHighRiskProcess = IsHighRiskProcessName(evt.ProcessName),
            IsSensitiveGroup = IsSensitiveSecurityGroup(evt.TargetUserName)
        };
        return context;
    }

    private string DetermineEventMeaning(WindowsEvent evt, EventContext ctx) => evt.EventId switch
    {
        4624 => $"A {GetLogonTypeDescription(evt.LogonType)} logon succeeded{FormatUser(evt.TargetUserName, evt.TargetDomainName)}{FormatSource(evt.IpAddress, evt.WorkstationName)}. This indicates an account successfully authenticated to this system.",
        4625 => $"A logon attempt failed{FormatUser(evt.TargetUserName, evt.TargetDomainName)}{FormatSource(evt.IpAddress, evt.WorkstationName)}. The system rejected the authentication request, which may indicate incorrect credentials, a disabled account, or an active attack.",
        4648 => $"Account '{evt.SubjectUserName}' authenticated to this system using explicitly specified credentials{FormatUser(evt.TargetUserName, evt.TargetDomainName)}. This occurs when using RunAs, token impersonation, or credential passing.",
        4672 => $"Account '{evt.SubjectUserName ?? evt.TargetUserName}' logged on with privileged access. Special privileges (such as SeDebugPrivilege, SeTcbPrivilege, or administrative rights) were assigned to the new logon session.",
        4625 + 4 => "Failed authentication attempt recorded.",
        4688 => $"A new process was created: '{SanitizeDisplay(evt.ProcessName)}'{(string.IsNullOrEmpty(evt.CommandLine) ? "" : $" with command line: '{TruncateDisplay(evt.CommandLine, 200)}'")}. Process was started by '{evt.SubjectUserName}'.",
        4104 => $"PowerShell executed a script block. {(ctx.HasObfuscatedScript ? "The script contains obfuscation indicators. " : "")}Script block logging captured the execution content for analysis.",
        4697 or 7045 => "A new Windows service was installed on this system. Services run with elevated privileges and persist across reboots, making them a common persistence mechanism for malware and threat actors.",
        4698 => $"A new scheduled task was created. Scheduled tasks execute automatically based on triggers and can be used for persistence, privilege escalation, or automated execution of malicious code.",
        4720 => $"A new user account '{evt.TargetUserName}' was created by '{evt.SubjectUserName}'. Unauthorized account creation provides attackers with persistent access and may indicate privilege escalation.",
        4732 => $"Account '{evt.TargetUserName}' was added to a local security group by '{evt.SubjectUserName}'. Adding accounts to privileged groups (especially Administrators) grants elevated access.",
        1102 => "The Windows Security audit log was cleared. This is a critical event indicating potential evidence destruction. Log clearing is a common anti-forensic technique used after a system compromise.",
        1116 => $"Windows Defender detected malware: '{GetMalwareName(evt.RawXml)}'. The antivirus engine identified a threat and has logged this detection event. Successful quarantine or removal status requires verification.",
        5001 or 5010 => "Windows Defender real-time protection was disabled. This is a significant defensive control bypass. Legitimate disabling typically occurs during software installation or maintenance with prior authorization.",
        5861 => "A WMI event subscription was created. WMI subscriptions allow code to execute persistently when specific conditions are met (events like user logon, timer expiry, etc.). This is a known advanced persistence technique.",
        4771 => $"Kerberos authentication pre-authentication failed for account '{evt.TargetUserName}'. This may indicate brute force attempts against Active Directory accounts.",
        4769 => $"A Kerberos service ticket was requested for '{evt.TargetUserName}'. High volumes of service ticket requests may indicate Kerberoasting - an attack to extract service account password hashes.",
        _ => MitreAttack.EventIdMappings.TryGetValue(evt.EventId, out var m)
            ? $"Windows Event ID {evt.EventId} was triggered: {m.Description}"
            : $"Windows Event ID {evt.EventId} occurred on this system."
    };

    private string DetermineWhatTriggeredIt(WindowsEvent evt, EventContext ctx) => evt.EventId switch
    {
        4624 => $"Windows LSASS generated this event upon successful authentication. The authentication protocol used was {(evt.EventId == 4624 ? GetAuthProtocol(evt) : "unknown")}.",
        4625 => "LSASS generated this event after the authentication subsystem rejected the presented credentials. This occurs after every failed password attempt.",
        4648 => "This event is generated when a process calls LogonUser() or CreateProcessWithLogonW() with explicit credentials rather than using the current user's token.",
        4688 => "The Windows kernel generates this event when CreateProcess() is called. Process creation auditing must be enabled in audit policy for this event to appear.",
        4697 or 7045 => "The Service Control Manager (SCM) generated this event when ChangeServiceConfig() or CreateService() API was called to install a new service binary.",
        4104 => "PowerShell's Script Block Logging feature captured this event as the PowerShell engine was about to execute the script block. This requires ScriptBlockLogging to be enabled in Group Policy.",
        5861 => "The WMI service generated this event when BindingFilter, BindingConsumer, or FilterToConsumerBinding objects were created in the WMI repository.",
        1102 => "This event was generated by the Windows Security event log infrastructure when ClearEventLog() API was called, or when using the Windows Event Viewer 'Clear Log' function.",
        1116 => "Windows Defender's real-time protection engine triggered this event when its signature database matched a file, process, or behavior against known malware patterns.",
        _ => "This event was generated by the Windows Event Logging infrastructure in response to the described system activity."
    };

    private bool AssessMaliciousPotential(WindowsEvent evt, EventContext ctx)
    {
        return evt.EventId switch
        {
            1102 or 104 => true,
            5001 or 5010 or 5012 => true,
            5861 => true,
            4625 => false, // Single failure not necessarily malicious
            4648 => ctx.IsNetworkLogon || ctx.IsAdminAccount,
            4688 => ctx.IsLolBin || ctx.HasSuspiciousCommandLine || ctx.HasObfuscatedScript,
            4104 => ctx.HasObfuscatedScript || ctx.HasSuspiciousCommandLine,
            4697 or 7045 => !IsKnownGoodService(evt.ProcessName),
            4698 => true,
            4720 => !ctx.IsSystemAccount,
            4732 => ctx.IsSensitiveGroup,
            1116 or 1117 => true,
            4672 => ctx.HasExternalIp,
            _ => false
        };
    }

    private string[] IdentifyAttackTechniques(WindowsEvent evt, EventContext ctx)
    {
        var techniques = new List<string>();

        switch (evt.EventId)
        {
            case 4625:
                techniques.Add("T1110 - Brute Force: Password Guessing");
                if (ctx.IsNetworkLogon) techniques.Add("T1110.003 - Password Spraying");
                techniques.Add("T1078 - Valid Accounts (targeted)");
                break;

            case 4648:
                techniques.Add("T1550.002 - Pass the Hash");
                techniques.Add("T1078 - Valid Accounts");
                techniques.Add("T1021 - Remote Services");
                break;

            case 4688:
                if (ctx.IsLolBin) techniques.Add("T1218 - System Binary Proxy Execution (LOLBin)");
                if (ctx.HasSuspiciousCommandLine) techniques.Add("T1059 - Command and Scripting Interpreter");
                techniques.Add("T1106 - Native API");
                break;

            case 4104:
                techniques.Add("T1059.001 - PowerShell");
                if (ctx.HasObfuscatedScript) techniques.Add("T1027 - Obfuscated Files or Information");
                techniques.Add("T1086 - PowerShell (legacy)");
                break;

            case 4697 or 7045:
                techniques.Add("T1543.003 - Create or Modify System Process: Windows Service");
                techniques.Add("T1569.002 - System Services: Service Execution");
                break;

            case 4698:
                techniques.Add("T1053.005 - Scheduled Task/Job: Scheduled Task");
                break;

            case 5861:
                techniques.Add("T1546.003 - Event Triggered Execution: Windows Management Instrumentation");
                techniques.Add("T1047 - Windows Management Instrumentation");
                break;

            case 1102:
                techniques.Add("T1070.001 - Indicator Removal: Clear Windows Event Logs");
                techniques.Add("T1070 - Indicator Removal on Host");
                break;

            case 5001 or 5010:
                techniques.Add("T1562.001 - Impair Defenses: Disable or Modify Tools");
                techniques.Add("T1562 - Impair Defenses");
                break;

            case 4771:
                techniques.Add("T1110 - Brute Force");
                techniques.Add("T1558.003 - Kerberoasting");
                break;

            case 4769:
                techniques.Add("T1558.003 - Steal or Forge Kerberos Tickets: Kerberoasting");
                break;

            case 4720:
                techniques.Add("T1136.001 - Create Account: Local Account");
                techniques.Add("T1136.002 - Create Account: Domain Account");
                break;

            case 4732:
                techniques.Add("T1098 - Account Manipulation");
                techniques.Add("T1078.002 - Valid Accounts: Domain Accounts");
                break;
        }

        if (!techniques.Any() && MitreAttack.EventIdMappings.TryGetValue(evt.EventId, out var m))
            techniques.Add($"{m.TechniqueId} - {m.Technique}");

        return techniques.ToArray();
    }

    private string[] IdentifyFalsePositives(WindowsEvent evt, EventContext ctx) => evt.EventId switch
    {
        4625 => new[] {
            "User forgetting their password after a recent change",
            "Cached credentials on a mobile device before password sync",
            "Service account with outdated credentials configured",
            "Application with hardcoded or stale credentials",
            "VPN client reconnecting with expired credentials"
        },
        4648 => new[] {
            "Administrator using RunAs to perform privileged operations",
            "Remote management tools (PsExec, RSAT) with explicit credentials",
            "Software installation requiring elevated privileges",
            "Password manager auto-filling credentials",
            "Batch processing scripts using specific service accounts"
        },
        4688 => new[] {
            "Legitimate administrative scripts and tools",
            "Software updates spawning child processes",
            "Scheduled maintenance tasks",
            "Security scanning tools",
            "Development and build processes"
        },
        4697 or 7045 => new[] {
            "Software installation creating legitimate services",
            "SCCM, Puppet, Chef, or Ansible deploying services",
            "Security product installation",
            "Windows Update adding system components",
            "IT team running approved installation scripts"
        },
        4104 => new[] {
            "IT automation and configuration management",
            "Remote management using PowerShell remoting",
            "Software deployment via PowerShell scripts",
            "Log collection and monitoring agents",
            "Security tools using PowerShell for scanning"
        },
        1102 => new[] {
            "Authorized security testing or audit log management",
            "Scheduled log archival (very uncommon for Security log)",
            "Security team performing authorized maintenance",
            "NOTE: This event is almost always suspicious and warrants investigation"
        },
        _ => new[] {
            "Authorized administrative activity",
            "Automated system maintenance",
            "Software updates and patching",
            "Security tool operations",
            "Compliance and audit scanning"
        }
    };

    private string[] BuildInvestigationSteps(WindowsEvent evt, EventContext ctx) => evt.EventId switch
    {
        4625 => new[] {
            "Count total failures from same source IP in last 5 minutes",
            "Check if failures target multiple accounts (password spray) or single account (brute force)",
            "Verify if failures are followed by successful 4624 logon from same source",
            "Identify the FailureReason field value (wrong password, expired account, etc.)",
            "Check source IP reputation and geographic location",
            "Review firewall logs for connection patterns from this IP",
            "Determine if the targeted account is privileged (admin, service account)"
        },
        4648 => new[] {
            "Identify which account was used as explicit credentials",
            "Determine if the credential belongs to a privileged account",
            "Review the calling process - was it legitimate (runas, PSExec) or unknown?",
            "Check for successful logon events (4624) on target systems using same credentials",
            "Correlate with network connection events to trace lateral movement",
            "Compare timestamp with authorized change management window"
        },
        4688 => new[] {
            "Review the full command line for suspicious parameters or downloads",
            "Identify the parent process - what spawned this process?",
            "Check if the binary path is in an unusual location (temp, appdata)",
            "Verify binary hash against known-good inventory or VirusTotal",
            "Review subsequent child processes spawned by this process",
            "Check for network connections made by this process",
            ctx.IsLolBin ? "Legitimate LOLBin - analyze specific parameters and context carefully" : "Check if process is in approved software inventory"
        },
        4104 => new[] {
            "Review full script block text for malicious indicators",
            "Search for: base64 encoded content, download commands, AMSI bypass",
            "Identify the parent process that invoked PowerShell",
            "Check execution policy setting at time of execution",
            "Correlate with network events for C2 communication attempts",
            "Look for file creation events following script execution",
            ctx.HasObfuscatedScript ? "PRIORITY: Script contains obfuscation - deobfuscate and analyze" : "Check if script is signed and from trusted source"
        },
        1102 => new[] {
            "CRITICAL: Determine who cleared the log (SubjectUserName field)",
            "Check time gap in Security log events immediately before this event",
            "Review System log Event 104 for correlation",
            "Check if any security events were forwarded to SIEM before clearing",
            "Look for VSS shadow copies for forensic recovery of cleared events",
            "Review all privileged logon events (4672) before log clearing",
            "Check for other anti-forensic indicators (timestamp manipulation, file deletion)",
            "Escalate immediately to incident response if clearing was unauthorized"
        },
        _ => new[] {
            "Review all events on this computer within ±15 minutes",
            "Identify user context and verify authorization",
            "Check frequency of this event type for anomalies",
            "Correlate with active alerts and incidents",
            "Review network connections during event timeframe",
            "Check if event follows another suspicious event pattern"
        }
    };

    private string[] BuildRemediationSteps(WindowsEvent evt, EventContext ctx) => evt.EventId switch
    {
        4625 => new[] {
            "Block source IP at firewall if attack pattern confirmed",
            "Enable account lockout policy if not already configured",
            "Alert user if legitimate failed attempts detected",
            "Reset password if compromise is suspected",
            "Enable MFA for targeted accounts if not already enabled"
        },
        1102 => new[] {
            "Preserve all remaining system evidence immediately",
            "Isolate the system from the network",
            "Recover cleared events from SIEM or forwarded copies",
            "Initiate full incident response procedure",
            "Review all privileged sessions before the clearing event",
            "Conduct full malware scan of the system",
            "Consider complete system reimaging if compromise is confirmed"
        },
        5001 or 5010 => new[] {
            "Re-enable Windows Defender immediately",
            "Perform full system scan after re-enabling",
            "Identify why protection was disabled",
            "Review process that disabled protection",
            "Check for malware installed during protection gap",
            "Enable tamper protection to prevent future disabling"
        },
        4697 or 7045 => new[] {
            "Immediately stop and disable the suspicious service",
            "Document service binary path and hash",
            "Scan service binary with multiple AV engines",
            "Review service account permissions",
            "Check for related persistence mechanisms",
            "If malicious, initiate incident response"
        },
        _ => new[] {
            "Determine if activity was authorized",
            "If unauthorized, block source and reset affected credentials",
            "Conduct scope assessment for lateral movement",
            "Apply least privilege principle to prevent recurrence",
            "Document findings and update detection rules"
        }
    };

    private Severity DetermineSeverity(WindowsEvent evt, EventContext ctx, EventRule? rule)
    {
        if (rule != null) return rule.Severity;

        return evt.EventId switch
        {
            1102 or 104 => Severity.Critical,
            5001 or 5010 => Severity.Critical,
            5861 => Severity.High,
            4697 or 7045 => Severity.High,
            1116 or 1117 => Severity.High,
            4698 => Severity.High,
            4720 => Severity.High,
            4726 => Severity.High,
            4732 => ctx.IsSensitiveGroup ? Severity.High : Severity.Medium,
            4648 => ctx.IsAdminAccount ? Severity.High : Severity.Medium,
            4672 => ctx.HasExternalIp ? Severity.High : Severity.Medium,
            4625 => Severity.Low,
            4771 => Severity.Medium,
            4104 => ctx.HasObfuscatedScript ? Severity.High : Severity.Medium,
            _ => Severity.Informational
        };
    }

    private double CalculateConfidence(WindowsEvent evt, EventContext ctx, bool isMalicious)
    {
        if (!isMalicious) return 0.2;

        double base_confidence = 0.5;

        base_confidence += evt.EventId switch
        {
            1102 => 0.45,
            5001 or 5010 => 0.40,
            5861 => 0.35,
            4697 or 7045 => 0.25,
            _ => 0.0
        };

        if (ctx.HasObfuscatedScript) base_confidence += 0.20;
        if (ctx.IsLolBin && ctx.HasSuspiciousCommandLine) base_confidence += 0.15;
        if (ctx.HasExternalIp) base_confidence += 0.10;
        if (ctx.IsAdminAccount && ctx.IsNetworkLogon) base_confidence += 0.10;

        return Math.Min(1.0, base_confidence);
    }

    private string[] BuildThreatHuntingRecs(WindowsEvent evt, EventContext ctx) => evt.EventId switch
    {
        4625 => new[] {
            "Hunt: 4625 count > 5 per source IP within 5-min window → brute force",
            "Hunt: 4625 against > 3 unique accounts from same IP → password spray",
            "Hunt: 4625 followed by 4624 from same source within 1 hour → successful brute force",
            "Hunt: 4625 with LogonType=3 outside business hours",
            "Baseline: Establish normal failure count per source to detect anomalies"
        },
        4104 => new[] {
            "Hunt: PowerShell events containing IEX, Invoke-Expression, DownloadString",
            "Hunt: Base64-encoded commands in ScriptBlockText",
            "Hunt: AMSI bypass strings: amsiContext, amsiBuffer, AmsiScanBuffer",
            "Hunt: Mimikatz keywords: sekurlsa, logonpasswords, dcsync",
            "Hunt: BloodHound keywords: Invoke-BloodHound, SharpHound",
            "Hunt: PowerShell spawned from non-standard parents: Word, Excel, Outlook"
        },
        4688 => new[] {
            "Hunt: cmd.exe or powershell.exe spawned by Office applications",
            "Hunt: Process creation from temp directories or user profile",
            "Hunt: LOLBins with unusual parent processes or arguments",
            "Hunt: Encoded PowerShell commands: -enc or -EncodedCommand flag",
            "Hunt: Process chains: WScript → cmd → PowerShell → network connection"
        },
        _ => new[] {
            "Establish frequency baseline for this event type",
            "Hunt for this event combined with high-severity events on same host",
            "Look for temporal clustering of this event type",
            "Correlate with network anomalies in same timeframe",
            "Review MITRE ATT&CK data sources for detection ideas"
        }
    };

    private ThreatCategory DetermineCategory(WindowsEvent evt, EventContext ctx) => evt.EventId switch
    {
        4625 or 4771 or 4776 => ThreatCategory.BruteForce,
        4648 or 1149 or 21 or 25 => ThreatCategory.LateralMovement,
        4672 or 4732 or 4728 => ThreatCategory.PrivilegeEscalation,
        4697 or 7045 or 4698 or 5861 or 4720 => ThreatCategory.Persistence,
        4104 or 400 or 4103 => ThreatCategory.PowerShellAbuse,
        5001 or 5010 or 1102 or 104 => ThreatCategory.DefenseEvasion,
        1116 or 1117 => ThreatCategory.MalwareDetection,
        4688 when ctx.IsLolBin => ThreatCategory.LOLBin,
        4688 => ThreatCategory.Execution,
        5857 or 5861 => ThreatCategory.WmiAbuse,
        6416 => ThreatCategory.UsbThreat,
        _ => ThreatCategory.None
    };

    public Task<CorrelationResult> CorrelateEventsAsync(
        IEnumerable<WindowsEvent> events,
        CancellationToken cancellationToken)
        => _correlationEngine.CorrelateAsync(events, cancellationToken);

    public Task<ThreatDetectionResult> DetectThreatsAsync(
        long computerId,
        TimeSpan window,
        CancellationToken cancellationToken)
        => _threatDetector.DetectAsync(computerId, window, cancellationToken);

    // --- Helpers ---

    private static AIAnalysisResult CreateDefaultAnalysis(WindowsEvent evt)
        => new(
            $"Windows Event ID {evt.EventId} occurred.",
            "Generated by Windows Event Logging subsystem.",
            false,
            Array.Empty<string>(),
            Array.Empty<string>(),
            new[] { "Review event details", "Check surrounding events" },
            new[] { "Verify if authorized activity" },
            Severity.Informational,
            0.1,
            Array.Empty<string>(),
            ThreatCategory.None);

    private static bool IsLikelyAdminAccount(string? username)
        => !string.IsNullOrEmpty(username) &&
           (username.Contains("admin", StringComparison.OrdinalIgnoreCase) ||
            username.Contains("administrator", StringComparison.OrdinalIgnoreCase) ||
            username.StartsWith("adm_", StringComparison.OrdinalIgnoreCase));

    private static bool IsLikelyServiceAccount(string? username)
        => !string.IsNullOrEmpty(username) &&
           (username.Contains("svc_", StringComparison.OrdinalIgnoreCase) ||
            username.Contains("service", StringComparison.OrdinalIgnoreCase) ||
            username.StartsWith("sa_", StringComparison.OrdinalIgnoreCase));

    private static bool IsSystemAccount(string? username)
        => !string.IsNullOrEmpty(username) &&
           (username.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) ||
            username.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase) ||
            username.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase) ||
            username.EndsWith("$", StringComparison.OrdinalIgnoreCase));

    private static bool IsExternalIp(string ip)
    {
        if (string.IsNullOrEmpty(ip) || ip == "-" || ip == "::1" || ip == "127.0.0.1")
            return false;
        // Simplified RFC1918 check
        return !ip.StartsWith("10.") && !ip.StartsWith("192.168.") &&
               !ip.StartsWith("172.16.") && !ip.StartsWith("172.17.") &&
               !ip.StartsWith("172.18.") && !ip.StartsWith("172.19.") &&
               !ip.StartsWith("172.2") && !ip.StartsWith("172.30.") &&
               !ip.StartsWith("172.31.") && !ip.StartsWith("169.254.");
    }

    private static bool ContainsSuspiciousKeywords(string? cmdLine)
    {
        if (string.IsNullOrEmpty(cmdLine)) return false;
        var lower = cmdLine.ToLowerInvariant();
        return lower.Contains("invoke-mimikatz") || lower.Contains("invoke-bloodhound") ||
               lower.Contains("downloadstring") || lower.Contains("downloadfile") ||
               lower.Contains("webclient") || lower.Contains("net.webclient") ||
               lower.Contains("iex") || lower.Contains("invoke-expression") ||
               lower.Contains("-encodedcommand") || lower.Contains("-enc ") ||
               lower.Contains("bypass") || lower.Contains("hidden") ||
               lower.Contains("frombase64string") || lower.Contains("amsicontext") ||
               lower.Contains("sekurlsa") || lower.Contains("dcsync") ||
               lower.Contains("sharp") || lower.Contains("cobalt") ||
               lower.Contains("metasploit") || lower.Contains("meterpreter");
    }

    private static bool ContainsObfuscation(string? script)
    {
        if (string.IsNullOrEmpty(script)) return false;
        // Detect common PowerShell obfuscation patterns
        var tickCount = script.Count(c => c == '`');
        var caretCount = script.Count(c => c == '^');
        var quoteCount = script.Count(c => c == '\'');
        if (tickCount > 10 || caretCount > 10) return true;

        var lower = script.ToLowerInvariant();
        return lower.Contains("[convert]::frombase64string") ||
               lower.Contains("[system.text.encoding]") ||
               lower.Contains("[char]") ||
               lower.Contains("-join") ||
               System.Text.RegularExpressions.Regex.IsMatch(script,
                   @"[A-Za-z0-9+/]{50,}={0,2}", System.Text.RegularExpressions.RegexOptions.None,
                   TimeSpan.FromMilliseconds(100));
    }

    private static readonly HashSet<string> LolBins = new(StringComparer.OrdinalIgnoreCase)
    {
        "certutil.exe", "mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe",
        "rundll32.exe", "msiexec.exe", "odbcconf.exe", "mavinject.exe", "forfiles.exe",
        "pcalua.exe", "appsyncpublishingserver.exe", "bash.exe", "bginfo.exe",
        "bitsadmin.exe", "cmstp.exe", "csc.exe", "diskshadow.exe", "dnscmd.exe",
        "esentutl.exe", "expand.exe", "extrac32.exe", "findstr.exe", "ftp.exe",
        "gpscript.exe", "hh.exe", "ie4uinit.exe", "ieexec.exe", "infdefaultinstall.exe",
        "installutil.exe", "makecab.exe", "mavinject.exe", "microsoft.workflow.compiler.exe",
        "mmc.exe", "msconfig.exe", "msdt.exe", "msdeploy.exe", "netsh.exe",
        "nltest.exe", "presentationhost.exe", "print.exe", "printbrm.exe", "reg.exe",
        "regasm.exe", "regsvc.exe", "replace.exe", "rpcping.exe", "sc.exe",
        "scriptrunner.exe", "sfc.exe", "syncappvpublishingserver.exe", "winrm.cmd",
        "wmic.exe", "wab.exe", "xwizard.exe"
    };

    private static bool IsLivingOffTheLand(string? processName)
    {
        if (string.IsNullOrEmpty(processName)) return false;
        var name = Path.GetFileName(processName);
        return LolBins.Contains(name);
    }

    private static bool IsHighRiskProcessName(string? processName)
    {
        if (string.IsNullOrEmpty(processName)) return false;
        var lower = processName.ToLowerInvariant();
        return lower.Contains("mimikatz") || lower.Contains("bloodhound") ||
               lower.Contains("metasploit") || lower.Contains("meterpreter") ||
               lower.Contains("cobaltstrike") || lower.Contains("empire");
    }

    private static bool IsSensitiveSecurityGroup(string? groupName)
    {
        if (string.IsNullOrEmpty(groupName)) return false;
        var lower = groupName.ToLowerInvariant();
        return lower.Contains("administrator") || lower.Contains("domain admin") ||
               lower.Contains("enterprise admin") || lower.Contains("schema admin") ||
               lower.Contains("backup operator") || lower.Contains("account operator") ||
               lower.Contains("remote desktop") || lower.Contains("print operator");
    }

    private static bool IsKnownGoodService(string? serviceName)
        => string.IsNullOrEmpty(serviceName) || false; // Conservative - flag all new services

    private static string GetLogonTypeDescription(string? type) => type switch
    {
        "2" => "interactive",
        "3" => "network",
        "4" => "batch",
        "5" => "service",
        "7" => "unlock",
        "8" => "network cleartext",
        "9" => "new credentials",
        "10" => "remote interactive (RDP)",
        "11" => "cached interactive",
        _ => "unknown type"
    };

    private static string GetAuthProtocol(WindowsEvent evt)
        => evt.RawXml?.Contains("Kerberos") == true ? "Kerberos" :
           evt.RawXml?.Contains("NTLM") == true ? "NTLM" : "unknown";

    private static string GetMalwareName(string? xml)
        => string.IsNullOrEmpty(xml) ? "Unknown Threat" :
           System.Text.RegularExpressions.Regex.Match(xml, @"Threat Name:\s*(.+?)(?:\r|\n|$)")
               .Groups[1].Value.Trim().Replace("<", "").Replace(">", "");

    private static string FormatUser(string? user, string? domain)
        => string.IsNullOrEmpty(user) ? "" :
           string.IsNullOrEmpty(domain) ? $" for account '{user}'" :
           $" for account '{domain}\\{user}'";

    private static string FormatSource(string? ip, string? workstation)
        => string.IsNullOrEmpty(ip) && string.IsNullOrEmpty(workstation) ? "" :
           !string.IsNullOrEmpty(ip) ? $" from {ip}" :
           $" from workstation '{workstation}'";

    private static string SanitizeDisplay(string? value)
        => string.IsNullOrEmpty(value) ? "unknown" : Path.GetFileName(value);

    private static string TruncateDisplay(string? value, int maxLength)
        => string.IsNullOrEmpty(value) ? "" :
           value.Length <= maxLength ? value : value[..maxLength] + "...";

    private class EventContext
    {
        public bool IsAdminAccount { get; set; }
        public bool IsServiceAccount { get; set; }
        public bool IsSystemAccount { get; set; }
        public bool HasExternalIp { get; set; }
        public bool IsNetworkLogon { get; set; }
        public bool IsInteractiveLogon { get; set; }
        public bool IsRemoteInteractive { get; set; }
        public bool IsServiceLogon { get; set; }
        public bool IsBatchLogon { get; set; }
        public bool HasSuspiciousCommandLine { get; set; }
        public bool HasObfuscatedScript { get; set; }
        public bool IsLolBin { get; set; }
        public bool IsHighRiskProcess { get; set; }
        public bool IsSensitiveGroup { get; set; }
    }
}
