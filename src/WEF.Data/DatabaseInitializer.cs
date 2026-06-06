using Isopoh.Cryptography.Argon2;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using WEF.Core.Constants;
using WEF.Core.Enums;
using WEF.Core.Models;

namespace WEF.Data;

public class DatabaseInitializer
{
    private readonly ApplicationDbContext _db;
    private readonly ILogger<DatabaseInitializer> _logger;

    public DatabaseInitializer(ApplicationDbContext db, ILogger<DatabaseInitializer> logger)
    {
        _db = db;
        _logger = logger;
    }

    public async Task InitializeAsync()
    {
        _logger.LogInformation("Initializing database...");
        // EnsureCreated creates the full schema from EF models on first run.
        // For upgrades with schema changes, generate migrations:
        //   dotnet ef migrations add <Name> --project src/WEF.Data --startup-project src/WEF.Server
        // Then switch this line to: await _db.Database.MigrateAsync();
        await _db.Database.EnsureCreatedAsync();

        await SeedAdminUserAsync();
        await SeedDefaultConfigurationAsync();
        await SeedDefaultEventRulesAsync();
        await MigrateRetentionDefaultsAsync();
        await MigrateSysmonRulesAsync();
        await MigrateEventRuleFiltersAsync();
        await MigrateSysmonIncludeFiltersAsync();

        _logger.LogInformation("Database initialization complete.");
    }

    private async Task SeedAdminUserAsync()
    {
        if (await _db.Users.AnyAsync())
            return;

        var adminUser = new ApplicationUser
        {
            Username = "eventadmin",
            PasswordHash = HashPassword("qw12!@"),
            DisplayName = "Event Admin",
            Role = UserRole.SuperAdmin,
            IsActive = true,
            MustChangePassword = false,
            IsBuiltIn = true,
            CreatedBy = "SYSTEM"
        };

        _db.Users.Add(adminUser);
        await _db.SaveChangesAsync();
        _logger.LogInformation("Default admin user created: eventadmin");
    }

    private async Task SeedDefaultConfigurationAsync()
    {
        var defaults = new Dictionary<string, (string Value, string Description, string Category)>
        {
            ["polling.default_interval_seconds"] = ("30", "Default polling interval in seconds", "Collection"),
            ["polling.interval_seconds"] = ("30", "Event collection polling interval in seconds", "Collection"),
            ["polling.defender_startup_days"] = ("3", "Days of Defender event history to pull on startup", "Collection"),
            ["polling.max_parallel"] = ("50", "Maximum parallel polling tasks", "Collection"),
            ["polling.backoff_multiplier"] = ("2", "Backoff multiplier on consecutive failures", "Collection"),
            ["polling.max_backoff_seconds"] = ("3600", "Maximum backoff in seconds", "Collection"),
            ["polling.timeout_seconds"] = ("60", "Collection timeout per computer in seconds", "Collection"),
            ["ai.enabled"] = ("true", "Enable AI analysis engine", "AI"),
            ["ai.confidence_threshold"] = ("0.5", "Minimum confidence score to generate alert", "AI"),
            ["ai.auto_correlate"] = ("true", "Enable automatic event correlation", "AI"),
            ["dedup.window_seconds"] = ("300", "Deduplication window in seconds", "Collection"),
            ["dedup.max_duplicates"] = ("10", "Maximum duplicates before suppression", "Collection"),
            ["alerts.auto_assign"] = ("false", "Auto-assign alerts to on-call analyst", "Alerts"),
            ["alerts.email_notify"] = ("false", "Email notifications for critical alerts", "Alerts"),
            ["retention.events_days"] = ("90", "Event retention period in days", "Retention"),
            ["retention.alerts_days"] = ("365", "Alert retention period in days", "Retention"),
            ["retention.audit_days"] = ("30", "Audit log retention period in days", "Retention"),
            ["retention.syslog_days"] = ("30", "Syslog entry retention period in days", "Retention"),
            ["auth.session_timeout_minutes"] = ("480", "Session timeout in minutes", "Security"),
            ["auth.max_failed_logins"] = ("5", "Maximum failed login attempts before lockout", "Security"),
            ["auth.lockout_minutes"] = ("30", "Account lockout duration in minutes", "Security"),
            ["auth.password_expiry_days"] = ("90", "Password expiry in days (0 = never)", "Security"),
            ["ui.theme"] = ("dark", "Default UI theme (dark/light)", "UI"),
            ["ui.accent_color"] = ("#00d4ff", "UI accent color", "UI"),
            ["ui.refresh_interval_seconds"] = ("10", "Dashboard auto-refresh interval", "UI"),
            ["report.enabled"] = ("false", "Enable scheduled summary report generation", "Reports"),
            ["report.interval_days"] = ("1", "Report generation interval in days (also controls period covered)", "Reports"),
            ["report.output_path"] = (@"C:\Reports\WEF", "Folder where report files are saved", "Reports"),
        };

        foreach (var (key, (value, desc, category)) in defaults)
        {
            if (!await _db.SystemConfigurations.AnyAsync(c => c.Key == key))
            {
                _db.SystemConfigurations.Add(new SystemConfiguration
                {
                    Key = key,
                    Value = value,
                    Description = desc,
                    Category = category
                });
            }
        }

        await _db.SaveChangesAsync();
    }

    private async Task MigrateRetentionDefaultsAsync()
    {
        // Reduce legacy 730-day audit retention to 30 days on existing DBs
        var auditRetention = await _db.SystemConfigurations
            .FirstOrDefaultAsync(c => c.Key == "retention.audit_days");
        if (auditRetention != null && auditRetention.Value == "730")
        {
            auditRetention.Value = "30";
            await _db.SaveChangesAsync();
            _logger.LogInformation("Migrated retention.audit_days from 730 to 30");
        }

        // Add syslog retention entry if missing
        if (!await _db.SystemConfigurations.AnyAsync(c => c.Key == "retention.syslog_days"))
        {
            _db.SystemConfigurations.Add(new SystemConfiguration
            {
                Key = "retention.syslog_days",
                Value = "30",
                Description = "Syslog entry retention period in days",
                Category = "Retention"
            });
            await _db.SaveChangesAsync();
        }
    }

    private async Task SeedDefaultEventRulesAsync()
    {
        if (await _db.EventRules.AnyAsync(r => r.IsBuiltIn))
            return;

        var rules = BuildDefaultRules();
        _db.EventRules.AddRange(rules);
        await _db.SaveChangesAsync();
        _logger.LogInformation("Seeded {Count} default event rules", rules.Count);
    }

    private static List<EventRule> BuildDefaultRules()
    {
        var rules = new List<EventRule>();

        foreach (var (eventId, mapping) in MitreAttack.EventIdMappings)
        {
            var (severity, generates, threshold) = GetEventDefaults(eventId);

            rules.Add(new EventRule
            {
                EventId = eventId,
                Name = GetEventName(eventId),
                Description = mapping.Description,
                ThreatExplanation = GetThreatExplanation(eventId),
                LogSource = GetLogSource(eventId),
                Severity = severity,
                ThreatCategory = GetThreatCategory(eventId),
                MitreTactic = mapping.Tactic,
                MitreTechnique = mapping.Technique,
                MitreTechniqueId = mapping.TechniqueId,
                IsEnabled = true,
                IsBuiltIn = true,
                GeneratesAlert = generates,
                ExcludeFilter = GetExcludeFilter(eventId),
                ThresholdCount = threshold,
                ThresholdWindowSeconds = threshold.HasValue ? 300 : null,
                RecommendedAction = GetRecommendedAction(eventId),
                AiInvestigationHints = GetInvestigationHints(eventId),
                FalsePositiveCauses = GetFalsePositiveCauses(eventId),
                ThreatHuntingHints = GetThreatHuntingHints(eventId),
                RiskScore = GetRiskScore(eventId),
                GroupName = GetGroupName(eventId),
                CreatedBy = "SYSTEM"
            });
        }

        return rules;
    }

    // Accounts excluded from alerting for specific event IDs.
    // Comma-separated; supports prefix* and *suffix wildcards.
    // *$ = machine accounts (computer accounts always end with $)
    private static string? GetExcludeFilter(int eventId) => eventId switch
    {
        // 4672: Special Privileges Assigned — suppress for built-in system accounts and machine accounts.
        // Real threat: domain user or unknown account gaining special privileges unexpectedly.
        4672 => "SYSTEM,LOCAL SERVICE,NETWORK SERVICE,*$",

        // 4624/4634/4647: Normal logon/logoff — only alert on explicitly suspicious combinations,
        // suppress noise from system accounts to reduce false positives.
        4624 or 4634 or 4647 => "SYSTEM,LOCAL SERVICE,NETWORK SERVICE,*$",

        _ => null
    };

    private static (Severity Severity, bool GeneratesAlert, int? Threshold) GetEventDefaults(int eventId) => eventId switch
    {
        1102 or 104 => (Severity.Critical, true, null),
        4625 => (Severity.Medium, true, 5),
        4771 => (Severity.Medium, true, 5),
        4776 => (Severity.Medium, true, 3),
        4672 => (Severity.Medium, true, null),
        4648 => (Severity.Medium, true, null),
        4697 or 7045 => (Severity.High, true, null),
        4698 or 4699 => (Severity.High, true, null),
        5001 or 5010 => (Severity.Critical, true, null),
        1116 or 1117 => (Severity.High, true, null),
        5859 or 5861 => (Severity.High, true, null),
        4720 or 4726 => (Severity.High, true, null),
        4732 or 4728 => (Severity.Medium, true, null),
        4104 => (Severity.Medium, true, null),
        6416 => (Severity.Low, false, null),
        4624 => (Severity.Informational, false, null),
        4634 or 4647 => (Severity.Informational, false, null),
        6008 or 7031 or 7034 => (Severity.Medium, true, null),
        _ => (Severity.Low, false, null)
    };

    private static string GetEventName(int eventId) => eventId switch
    {
        4624 => "Successful Logon",
        4625 => "Failed Logon Attempt",
        4634 => "Account Logoff",
        4647 => "User Initiated Logoff",
        4648 => "Logon with Explicit Credentials",
        4672 => "Privileged Account Logon",
        4768 => "Kerberos TGT Request",
        4769 => "Kerberos Service Ticket Request",
        4771 => "Kerberos Pre-Authentication Failed",
        4776 => "NTLM Authentication Attempt",
        4720 => "User Account Created",
        4722 => "User Account Enabled",
        4725 => "User Account Disabled",
        4726 => "User Account Deleted",
        4728 => "Member Added to Global Group",
        4729 => "Member Removed from Global Group",
        4732 => "Member Added to Local Admin Group",
        4733 => "Member Removed from Local Group",
        4738 => "User Account Modified",
        4688 => "Process Creation",
        4689 => "Process Termination",
        400  => "PowerShell Engine Started",
        403  => "PowerShell Engine Stopped",
        4103 => "PowerShell Module Logging",
        4104 => "PowerShell Script Block Executed",
        4105 => "PowerShell Script Block Started",
        4106 => "PowerShell Script Block Stopped",
        1116 => "Defender Malware Detected",
        1117 => "Defender Malware Action Taken",
        5001 => "Defender Real-Time Protection Disabled",
        5004 => "Defender Configuration Changed",
        5010 => "Defender Antivirus Disabled",
        5012 => "Defender Scanning Disabled",
        4697 => "Service Installed",
        7045 => "New Service Installed",
        7036 => "Service State Changed",
        4698 => "Scheduled Task Created",
        4699 => "Scheduled Task Deleted",
        4700 => "Scheduled Task Enabled",
        4701 => "Scheduled Task Disabled",
        4702 => "Scheduled Task Modified",
        1149 => "RDP Authentication Successful",
        21   => "RDP Session Logon",
        24   => "RDP Session Disconnect",
        25   => "RDP Session Reconnect",
        39   => "RDP Session Active",
        40   => "RDP Disconnect by Other",
        6416 => "External Device Plug-In",
        4663 => "Object Access Attempt",
        5857 => "WMI Activity Detected",
        5858 => "WMI Operation Error",
        5859 => "WMI Filter Registered",
        5860 => "WMI Consumer Registered",
        5861 => "WMI Subscription Created",
        4656 => "Object Handle Opened",
        4658 => "Object Handle Closed",
        5152 => "Firewall Packet Blocked",
        5156 => "Firewall Connection Allowed",
        5157 => "Firewall Connection Blocked",
        1102 => "Security Audit Log Cleared",
        104  => "System Event Log Cleared",
        6008 => "Unexpected System Shutdown",
        7031 => "Service Crashed",
        7034 => "Service Exited Unexpectedly",
        5140 => "Network Share Accessed",
        5145 => "Network Share File Access Check",
        19   => "Update Installation Started",
        20   => "Update Installation Completed",
        43   => "Windows Update Started",
        24577 => "BitLocker Encryption Started",
        24588 => "BitLocker Recovery Key Accessed",
        24620 => "BitLocker Status Changed",
        _ => $"Event ID {eventId}"
    };

    private static string GetLogSource(int eventId) => eventId switch
    {
        400 or 403 or 4103 or 4104 or 4105 or 4106 => "Windows PowerShell",
        1116 or 1117 or 5001 or 5004 or 5010 or 5012 => "Microsoft-Windows-Windows Defender/Operational",
        7036 or 7045 or 7031 or 7034 => "System",
        1149 or 21 or 24 or 25 or 39 or 40 => "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
        6416 => "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
        5857 or 5858 or 5859 or 5860 or 5861 => "Microsoft-Windows-WMI-Activity/Operational",
        5152 or 5156 or 5157 => "Security",
        104 => "System",
        6008 => "System",
        19 or 20 or 43 => "System",
        24577 or 24588 or 24620 => "Microsoft-Windows-BitLocker/BitLocker Management",
        _ => "Security"
    };

    private static WEF.Core.Enums.ThreatCategory GetThreatCategory(int eventId) => eventId switch
    {
        4625 or 4771 or 4776 => ThreatCategory.BruteForce,
        4624 or 4648 or 1149 or 21 => ThreatCategory.LateralMovement,
        4672 or 4732 or 4728 => ThreatCategory.PrivilegeEscalation,
        4720 or 4697 or 7045 or 4698 or 5859 or 5861 => ThreatCategory.Persistence,
        1116 or 1117 => ThreatCategory.MalwareDetection,
        5001 or 5010 or 1102 or 104 => ThreatCategory.DefenseEvasion,
        4104 or 400 or 4103 => ThreatCategory.PowerShellAbuse,
        4688 => ThreatCategory.Execution,
        5857 or 5858 or 5861 => ThreatCategory.WmiAbuse,
        6416 => ThreatCategory.UsbThreat,
        6008 or 7031 or 7034 => ThreatCategory.None,
        _ => ThreatCategory.None
    };

    private static string GetGroupName(int eventId) => eventId switch
    {
        4624 or 4625 or 4634 or 4647 or 4648 or 4672 or 4768 or 4769 or 4771 or 4776 => "Authentication",
        4720 or 4722 or 4725 or 4726 or 4728 or 4729 or 4732 or 4733 or 4738 => "Account Management",
        4688 or 4689 => "Process Execution",
        400 or 403 or 4103 or 4104 or 4105 or 4106 => "PowerShell",
        1116 or 1117 or 5001 or 5004 or 5010 or 5012 => "Windows Defender",
        4697 or 7045 or 7036 => "Services",
        4698 or 4699 or 4700 or 4701 or 4702 => "Scheduled Tasks",
        1149 or 21 or 24 or 25 or 39 or 40 => "Remote Desktop",
        6416 or 4663 => "USB & File Access",
        5857 or 5858 or 5859 or 5860 or 5861 => "WMI",
        4656 or 4658 => "Object Access",
        5152 or 5156 or 5157 => "Firewall",
        1102 or 104 or 6008 or 7031 or 7034 => "System Tampering",
        5140 or 5145 => "Network Shares",
        19 or 20 or 43 => "Windows Update",
        24577 or 24588 or 24620 => "BitLocker",
        _ => "Other"
    };

    private static double GetRiskScore(int eventId) => eventId switch
    {
        1102 or 104 => 9.5,
        5001 or 5010 => 9.0,
        4697 or 7045 => 8.5,
        5861 => 8.5,
        4698 => 7.5,
        1116 or 1117 => 8.0,
        4720 => 7.5,
        4726 => 7.0,
        4732 => 7.0,
        4728 => 6.5,
        4625 => 4.0,
        4771 => 5.0,
        4648 => 6.0,
        4672 => 6.0,
        4104 => 6.5,
        6416 => 4.5,
        6008 => 5.0,
        _ => 3.0
    };

    private static string GetThreatExplanation(int eventId) => eventId switch
    {
        4625 => "Failed logon events are primary indicators of brute force attacks, credential stuffing, or password spraying campaigns. Multiple failures from a single source or against multiple accounts suggest automated attack tooling.",
        1102 => "CRITICAL: The security audit log was cleared. This is a strong indicator of an attacker attempting to cover their tracks after a compromise. Immediate investigation and incident response is required.",
        4697 => "A new service was installed. Malware, ransomware, and APT groups commonly install persistent services to maintain access. Legitimate software installation should be correlated with change management records.",
        5861 => "A WMI event subscription was created. WMI subscriptions are a powerful persistence mechanism used by advanced threat actors. The subscription will execute code whenever the triggering condition is met, surviving reboots.",
        4104 => "PowerShell script block was executed. Script block logging captures the actual script content. Threat actors use PowerShell for living-off-the-land attacks, downloading payloads, lateral movement, and credential dumping.",
        4648 => "Explicit credentials were used during logon, indicating RunAs or credential passing. This pattern is common in lateral movement where an attacker uses harvested credentials to authenticate to other systems.",
        1116 => "Windows Defender detected malware. The detection should trigger immediate investigation to determine scope, initial infection vector, and whether the threat was successfully contained or requires additional remediation.",
        4672 => "Special privileges were assigned to a new logon. This event appears for accounts with administrative or other elevated privileges. Unexpected privileged logons may indicate privilege escalation or compromised admin accounts.",
        4768 => "Kerberos TGT was requested. In combination with other events, this may indicate AS-REP roasting (targeting accounts without Kerberos pre-auth) or reconnaissance of the Active Directory environment.",
        4769 => "Kerberos service ticket was requested. A high volume of service ticket requests may indicate Kerberoasting - an attack that extracts service account hashes for offline cracking.",
        _ => MitreAttack.EventIdMappings.TryGetValue(eventId, out var m) ? m.Description : $"Windows Event ID {eventId} was triggered."
    };

    private static string GetRecommendedAction(int eventId) => eventId switch
    {
        1102 => "1. Preserve system state immediately\n2. Isolate affected system\n3. Check for other tampering indicators\n4. Review backup event logs\n5. Escalate to incident response\n6. Identify who cleared logs and why\n7. Check for concurrent attack activity",
        4625 => "1. Identify source IP and targeted account\n2. Check for brute force pattern (many failures in short window)\n3. Verify if account is locked\n4. Block source IP if malicious\n5. Review successful logons after failures",
        4697 or 7045 => "1. Identify service binary path\n2. Verify against approved software inventory\n3. Check service account privileges\n4. Scan binary with AV\n5. Compare with change management records",
        5861 => "1. Immediately remove WMI subscription\n2. Identify the subscription payload\n3. Scan for additional persistence mechanisms\n4. Review all recent WMI activity\n5. Isolate system if compromise confirmed",
        4104 => "1. Review full script content in event data\n2. Check for obfuscation or encoding\n3. Identify calling process\n4. Correlate with network activity\n5. Block if malicious and review execution policy",
        1116 => "1. Review detection details\n2. Verify quarantine/removal was successful\n3. Identify infection vector\n4. Check lateral movement from this host\n5. Scan related systems\n6. Update detection signatures",
        _ => "1. Investigate event context and related events\n2. Verify if activity is authorized\n3. Check user/system risk profile\n4. Escalate if suspicious\n5. Document findings"
    };

    private static string GetInvestigationHints(int eventId) => eventId switch
    {
        4625 => "• Count failures per source IP, per targeted account, and per time window\n• Look for password spray pattern: many accounts, low failure count each\n• Check if failures are followed by 4624 success from same source\n• Review FailureReason field for authentication type\n• Correlate with 4771 and 4776 for Kerberos/NTLM failures",
        4104 => "• Examine ScriptBlockText for base64 encoding, compression, or obfuscation\n• Search for: IEX, Invoke-Expression, DownloadString, WebClient, Reflection\n• Check parent process that invoked PowerShell\n• Correlate with network events for C2 communication\n• Look for AMSI bypass attempts",
        4648 => "• Identify what account was used as explicit credential\n• Check if credential is a domain admin or service account\n• Correlate source process - legitimate use should come from known tools\n• Compare with 4624 events on target system\n• Pattern of 4648 followed by lateral movement events is high confidence attack",
        1102 => "• Check who cleared the log (SubjectUserName)\n• Review Windows Security forward logs if configured\n• Look for offline forensic evidence in VSS snapshots\n• Timeline gap in events indicates cleared log period\n• Check System log for Event 104 at same time",
        _ => "• Review surrounding events in ±5 minute window\n• Identify the user and source system context\n• Check frequency and pattern of this event\n• Correlate with alerts on same computer\n• Review network connections during event time"
    };

    private static string GetFalsePositiveCauses(int eventId) => eventId switch
    {
        4625 => "• User forgetting password after change\n• Locked account with cached credentials retrying\n• Service account with changed password not updated\n• Application using wrong credentials\n• User testing credentials after policy change",
        4697 or 7045 => "• Software installation or update\n• System management tools (SCCM, Puppet, Ansible)\n• Security tools adding services\n• Administrative scripts\n• Backup and monitoring agents",
        4104 => "• Administrative PowerShell scripts\n• Software installation using PowerShell\n• Remote management tools\n• Configuration management (DSC)\n• Log collection and monitoring scripts",
        4648 => "• RunAs for legitimate administrative tasks\n• Application using service account credentials\n• Remote management tools\n• Password managers\n• Batch processing with specific credentials",
        1102 => "• Security audit policy testing\n• Scheduled log rotation (very rare for Security log)\n• Security team performing authorized clearing\n• This event almost always warrants investigation",
        _ => "• Authorized administrative activity\n• Automated system processes\n• Software updates and maintenance\n• Security tool operations\n• Policy compliance checks"
    };

    private static string GetThreatHuntingHints(int eventId) => eventId switch
    {
        4625 => "Hunt query: Events where 4625 count > 5 per source IP within 5 minutes, grouped by TargetUserName. Also look for 4625 against multiple accounts from same source (password spray).",
        4104 => "Hunt query: PowerShell events containing: Invoke-Mimikatz, Invoke-BloodHound, SharpHound, AMSI, Reflection.Assembly, [Convert]::FromBase64String, or DownloadString. Look for encoded commands: -enc or -EncodedCommand.",
        4697 or 7045 => "Hunt query: New services with binary paths in user directories (%temp%, %appdata%, %userprofile%). Cross-reference with file creation events. Services running as SYSTEM with non-standard names.",
        5861 => "Hunt query: All WMI subscriptions active in the environment. Compare against known-good baseline. Any subscription with CommandLineEventConsumer or ActiveScriptEventConsumer is high risk.",
        1102 => "Hunt query: Correlate all 1102 events with logon events in prior 24 hours on same machine. Look for privileged access followed by log clearing. Check backup/SIEM for the cleared events.",
        _ => "• Build baseline of normal event patterns for this event type\n• Look for statistical anomalies in frequency or source\n• Correlate with other IOC events on same hosts/users\n• Review MITRE ATT&CK for detection suggestions"
    };

    private async Task MigrateEventRuleFiltersAsync()
    {
        // Apply ExcludeFilter to existing built-in rules that previously had none.
        var updates = new Dictionary<int, string>
        {
            [4672] = "SYSTEM,LOCAL SERVICE,NETWORK SERVICE,*$",
            [4624] = "SYSTEM,LOCAL SERVICE,NETWORK SERVICE,*$",
            [4634] = "SYSTEM,LOCAL SERVICE,NETWORK SERVICE,*$",
            [4647] = "SYSTEM,LOCAL SERVICE,NETWORK SERVICE,*$",
        };

        var changed = false;
        foreach (var (eventId, filter) in updates)
        {
            var rule = await _db.EventRules.FirstOrDefaultAsync(r => r.EventId == eventId && r.IsBuiltIn);
            if (rule != null && string.IsNullOrEmpty(rule.ExcludeFilter))
            {
                rule.ExcludeFilter = filter;
                changed = true;
            }
        }

        if (changed)
        {
            await _db.SaveChangesAsync();
            _logger.LogInformation("Applied ExcludeFilter to noisy built-in event rules");
        }
    }

    private async Task MigrateSysmonRulesAsync()
    {
        if (await _db.EventRules.AnyAsync(r => r.LogSource == "Microsoft-Windows-Sysmon/Operational"))
            return;

        const string eid1Filter =
            "powershell.exe,pwsh.exe,cmd.exe,wscript.exe,cscript.exe,mshta.exe," +
            "rundll32.exe,regsvr32.exe,certutil.exe,bitsadmin.exe,psexec.exe,wmiprvse.exe";

        const string eid3Filter =
            "powershell.exe,pwsh.exe,cmd.exe,python.exe,java.exe," +
            "rundll32.exe,regsvr32.exe,mshta.exe,AnyDesk.exe,TeamViewer.exe,PsExec.exe";

        var sysmonRules = new[]
        {
            (Id: 1,  Name: "Sysmon: Process Created",              Severity: Severity.Low,           Alert: false, Risk: 3.0, Tactic: "Execution",          Technique: "Command and Scripting Interpreter",      TechId: "T1059",     Cat: ThreatCategory.Execution,         Filter: (string?)eid1Filter),
            (Id: 3,  Name: "Sysmon: Network Connection",           Severity: Severity.Low,           Alert: false, Risk: 3.0, Tactic: "Command and Control", Technique: "Application Layer Protocol",             TechId: "T1071",     Cat: ThreatCategory.CommandAndControl, Filter: (string?)eid3Filter),
            (Id: 8,  Name: "Sysmon: Remote Thread Created",        Severity: Severity.High,          Alert: true,  Risk: 8.5, Tactic: "Defense Evasion",    Technique: "Process Injection",                      TechId: "T1055",     Cat: ThreatCategory.PrivilegeEscalation, Filter: (string?)null),
            (Id: 10, Name: "Sysmon: Process Access",               Severity: Severity.High,          Alert: true,  Risk: 8.0, Tactic: "Credential Access",   Technique: "OS Credential Dumping",                  TechId: "T1003",     Cat: ThreatCategory.CredentialDumping, Filter: (string?)null),
            (Id: 11, Name: "Sysmon: File Created",                 Severity: Severity.Low,           Alert: false, Risk: 2.0, Tactic: "Persistence",         Technique: "Boot or Logon Autostart Execution",      TechId: "T1547",     Cat: ThreatCategory.None,              Filter: (string?)null),
            (Id: 13, Name: "Sysmon: Registry Value Set",           Severity: Severity.Medium,        Alert: false, Risk: 5.0, Tactic: "Persistence",         Technique: "Modify Registry",                        TechId: "T1112",     Cat: ThreatCategory.Persistence,       Filter: (string?)null),
            (Id: 22, Name: "Sysmon: DNS Query",                    Severity: Severity.Low,           Alert: false, Risk: 2.0, Tactic: "Command and Control", Technique: "Application Layer Protocol: DNS",         TechId: "T1071.004", Cat: ThreatCategory.CommandAndControl, Filter: (string?)null),
            (Id: 23, Name: "Sysmon: File Deleted",                 Severity: Severity.Medium,        Alert: false, Risk: 5.0, Tactic: "Defense Evasion",    Technique: "Indicator Removal",                      TechId: "T1070",     Cat: ThreatCategory.DefenseEvasion,    Filter: (string?)null),
            (Id: 25, Name: "Sysmon: Process Tampering",            Severity: Severity.Critical,      Alert: true,  Risk: 9.0, Tactic: "Defense Evasion",    Technique: "Process Injection",                      TechId: "T1055",     Cat: ThreatCategory.DefenseEvasion,    Filter: (string?)null),
        };

        foreach (var r in sysmonRules)
        {
            _db.EventRules.Add(new EventRule
            {
                EventId          = r.Id,
                Name             = r.Name,
                LogSource        = "Microsoft-Windows-Sysmon/Operational",
                Severity         = r.Severity,
                ThreatCategory   = r.Cat,
                MitreTactic      = r.Tactic,
                MitreTechnique   = r.Technique,
                MitreTechniqueId = r.TechId,
                IsEnabled        = true,
                IsBuiltIn        = true,
                GeneratesAlert   = r.Alert,
                IncludeFilter    = r.Filter,
                RiskScore        = r.Risk,
                GroupName        = "Sysmon",
                CreatedBy        = "SYSTEM"
            });
        }

        await _db.SaveChangesAsync();
        _logger.LogInformation("Seeded Sysmon event rules");
    }

    private async Task MigrateSysmonIncludeFiltersAsync()
    {
        // Apply IncludeFilter to existing Sysmon rules that were seeded without one.
        // EID 1 and 3 are high-volume; only collect events from known-suspicious processes.
        var updates = new Dictionary<int, string>
        {
            [1] = "powershell.exe,pwsh.exe,cmd.exe,wscript.exe,cscript.exe,mshta.exe," +
                  "rundll32.exe,regsvr32.exe,certutil.exe,bitsadmin.exe,psexec.exe,wmiprvse.exe",
            [3] = "powershell.exe,pwsh.exe,cmd.exe,python.exe,java.exe," +
                  "rundll32.exe,regsvr32.exe,mshta.exe,AnyDesk.exe,TeamViewer.exe,PsExec.exe",
        };

        var changed = false;
        foreach (var (eventId, filter) in updates)
        {
            var rule = await _db.EventRules.FirstOrDefaultAsync(
                r => r.EventId == eventId &&
                     r.LogSource == "Microsoft-Windows-Sysmon/Operational" &&
                     r.IsBuiltIn);
            if (rule != null && string.IsNullOrEmpty(rule.IncludeFilter))
            {
                rule.IncludeFilter = filter;
                changed = true;
            }
        }

        if (changed)
        {
            await _db.SaveChangesAsync();
            _logger.LogInformation("Applied IncludeFilter to Sysmon EID 1 and EID 3 rules");
        }
    }

    public static string HashPassword(string password)
    {
        var config = new Argon2Config
        {
            Type = Argon2Type.DataIndependentAddressing,
            Version = Argon2Version.Nineteen,
            TimeCost = 4,
            MemoryCost = 65536,
            Lanes = 4,
            Threads = 4,
            Password = System.Text.Encoding.UTF8.GetBytes(password),
            Salt = RandomBytes(16),
            HashLength = 32
        };

        using var argon2 = new Argon2(config);
        using var hash = argon2.Hash();
        return config.EncodeString(hash.Buffer);
    }

    private static byte[] RandomBytes(int count)
    {
        var bytes = new byte[count];
        System.Security.Cryptography.RandomNumberGenerator.Fill(bytes);
        return bytes;
    }
}
