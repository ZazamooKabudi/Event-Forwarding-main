using Microsoft.Extensions.Logging;
using WEF.Core.Enums;
using WEF.Core.Interfaces;
using WEF.Core.Models;

namespace WEF.AI;

public class CorrelationEngine
{
    private readonly ILogger<CorrelationEngine> _logger;

    private static readonly Dictionary<string, CorrelationPattern> Patterns = new()
    {
        ["brute_force_success"] = new("Brute Force Followed by Success",
            ThreatCategory.BruteForce,
            "Multiple failed logons followed by a successful logon from the same source",
            0.90),

        ["lateral_movement_chain"] = new("Lateral Movement Chain",
            ThreatCategory.LateralMovement,
            "Network logon followed by privilege use and service installation",
            0.85),

        ["persistence_installation"] = new("Persistence Mechanism Installed",
            ThreatCategory.Persistence,
            "New service or scheduled task created following suspicious logon",
            0.80),

        ["credential_dump"] = new("Credential Dumping Pattern",
            ThreatCategory.CredentialDumping,
            "PowerShell execution with LSASS access patterns",
            0.85),

        ["defense_evasion"] = new("Defense Evasion Sequence",
            ThreatCategory.DefenseEvasion,
            "Log clearing preceded by privilege escalation and suspicious activity",
            0.95),

        ["powershell_attack"] = new("PowerShell Attack Chain",
            ThreatCategory.PowerShellAbuse,
            "Encoded or suspicious PowerShell execution with network activity",
            0.80),

        ["ransomware_indicators"] = new("Ransomware Behavioral Pattern",
            ThreatCategory.Ransomware,
            "Mass file access combined with shadow copy deletion and high CPU",
            0.75),

        ["account_takeover"] = new("Account Takeover Pattern",
            ThreatCategory.UnauthorizedAccess,
            "Failed logons followed by success from different source, then privilege escalation",
            0.85),

        ["wmi_persistence"] = new("WMI Persistence Installation",
            ThreatCategory.WmiAbuse,
            "WMI subscription created following suspicious logon",
            0.90),

        ["admin_tool_abuse"] = new("Suspicious Admin Tool Abuse",
            ThreatCategory.LOLBin,
            "LOLBin execution chain from non-admin context",
            0.70)
    };

    public CorrelationEngine(ILogger<CorrelationEngine> logger)
    {
        _logger = logger;
    }

    public Task<CorrelationResult> CorrelateAsync(
        IEnumerable<WindowsEvent> events,
        CancellationToken cancellationToken)
    {
        var eventList = events.OrderBy(e => e.TimeCreated).ToList();
        if (eventList.Count < 2)
            return Task.FromResult(new CorrelationResult(false, Array.Empty<string>(),
                Array.Empty<ThreatCategory>(), 0));

        var detectedPatterns = new List<string>();
        var categories = new HashSet<ThreatCategory>();
        double maxRisk = 0;

        // Check each pattern
        if (DetectBruteForceWithSuccess(eventList, out var bfDetails))
        {
            detectedPatterns.Add(bfDetails);
            categories.Add(ThreatCategory.BruteForce);
            maxRisk = Math.Max(maxRisk, 8.5);
        }

        if (DetectLateralMovementChain(eventList, out var lmDetails))
        {
            detectedPatterns.Add(lmDetails);
            categories.Add(ThreatCategory.LateralMovement);
            maxRisk = Math.Max(maxRisk, 8.0);
        }

        if (DetectPersistenceAfterLogon(eventList, out var perDetails))
        {
            detectedPatterns.Add(perDetails);
            categories.Add(ThreatCategory.Persistence);
            maxRisk = Math.Max(maxRisk, 7.5);
        }

        if (DetectDefenseEvasion(eventList, out var defDetails))
        {
            detectedPatterns.Add(defDetails);
            categories.Add(ThreatCategory.DefenseEvasion);
            maxRisk = Math.Max(maxRisk, 9.5);
        }

        if (DetectPowerShellAttackChain(eventList, out var psDetails))
        {
            detectedPatterns.Add(psDetails);
            categories.Add(ThreatCategory.PowerShellAbuse);
            maxRisk = Math.Max(maxRisk, 7.5);
        }

        if (DetectWmiPersistence(eventList, out var wmiDetails))
        {
            detectedPatterns.Add(wmiDetails);
            categories.Add(ThreatCategory.WmiAbuse);
            maxRisk = Math.Max(maxRisk, 8.0);
        }

        var detected = detectedPatterns.Any();
        var summary = detected
            ? $"Detected {detectedPatterns.Count} correlated attack pattern(s): {string.Join("; ", detectedPatterns)}"
            : null;

        return Task.FromResult(new CorrelationResult(
            detected,
            detectedPatterns.ToArray(),
            categories.ToArray(),
            maxRisk,
            summary));
    }

    private static bool DetectBruteForceWithSuccess(List<WindowsEvent> events, out string details)
    {
        details = string.Empty;
        var failures = events.Where(e => e.EventId == 4625).ToList();
        var successes = events.Where(e => e.EventId == 4624).ToList();

        if (failures.Count < 5) return false;

        // Group failures by source IP
        var byIp = failures
            .Where(f => !string.IsNullOrEmpty(f.IpAddress))
            .GroupBy(f => f.IpAddress!)
            .Where(g => g.Count() >= 5);

        foreach (var ipGroup in byIp)
        {
            var lastFailure = ipGroup.Max(f => f.TimeCreated);
            var hasSuccess = successes.Any(s =>
                s.IpAddress == ipGroup.Key &&
                s.TimeCreated > lastFailure &&
                (s.TimeCreated - lastFailure).TotalMinutes < 60);

            if (hasSuccess)
            {
                details = $"Brute force from {ipGroup.Key}: {ipGroup.Count()} failures followed by successful logon";
                return true;
            }
        }

        // Password spray detection: many accounts, few failures each
        var byTarget = failures.GroupBy(f => f.TargetUserName).ToList();
        if (byTarget.Count >= 5 && byTarget.All(g => g.Count() <= 3))
        {
            var sources = failures.Select(f => f.IpAddress).Distinct().Count();
            details = $"Password spray pattern: {failures.Count} failures across {byTarget.Count} accounts from {sources} source(s)";
            return true;
        }

        return false;
    }

    private static bool DetectLateralMovementChain(List<WindowsEvent> events, out string details)
    {
        details = string.Empty;

        var networkLogons = events.Where(e => e.EventId == 4624 && e.LogonType == "3").ToList();
        var explicitCreds = events.Where(e => e.EventId == 4648).ToList();
        var privLogons = events.Where(e => e.EventId == 4672).ToList();
        var serviceInstalls = events.Where(e => e.EventId is 4697 or 7045).ToList();

        if (networkLogons.Any() && explicitCreds.Any() && serviceInstalls.Any())
        {
            details = $"Lateral movement chain: network logon → explicit credentials → service installation ({serviceInstalls.Count} service(s))";
            return true;
        }

        if (networkLogons.Count >= 3 && privLogons.Any())
        {
            var uniqueSources = networkLogons.Select(l => l.IpAddress).Distinct().Count();
            details = $"Lateral movement: {networkLogons.Count} network logons from {uniqueSources} source(s) with privilege escalation";
            return true;
        }

        return false;
    }

    private static bool DetectPersistenceAfterLogon(List<WindowsEvent> events, out string details)
    {
        details = string.Empty;

        var suspiciousLogons = events.Where(e =>
            e.EventId == 4648 ||
            (e.EventId == 4624 && e.LogonType == "3")).ToList();

        var persistenceEvents = events.Where(e =>
            e.EventId is 4697 or 7045 or 4698 or 5861).ToList();

        if (!suspiciousLogons.Any() || !persistenceEvents.Any()) return false;

        var lastLogon = suspiciousLogons.Max(l => l.TimeCreated);
        var persistAfterLogon = persistenceEvents
            .Where(p => p.TimeCreated > lastLogon &&
                        (p.TimeCreated - lastLogon).TotalMinutes < 30)
            .ToList();

        if (persistAfterLogon.Any())
        {
            var types = persistAfterLogon.Select(e => e.EventId switch
            {
                4697 or 7045 => "service",
                4698 => "scheduled task",
                5861 => "WMI subscription",
                _ => "unknown"
            }).Distinct();

            details = $"Persistence installed after suspicious logon: {string.Join(", ", types)}";
            return true;
        }

        return false;
    }

    private static bool DetectDefenseEvasion(List<WindowsEvent> events, out string details)
    {
        details = string.Empty;

        var logCleared = events.Any(e => e.EventId is 1102 or 104);
        var defenderDisabled = events.Any(e => e.EventId is 5001 or 5010 or 5012);

        if (logCleared && defenderDisabled)
        {
            details = "Critical defense evasion: Defender disabled AND audit log cleared in same session";
            return true;
        }

        if (logCleared)
        {
            var precedingActivity = events.Where(e =>
                e.EventId != 1102 && e.EventId != 104 &&
                events.Any(lc => (lc.EventId is 1102 or 104) &&
                                 lc.TimeCreated > e.TimeCreated &&
                                 (lc.TimeCreated - e.TimeCreated).TotalHours < 1));

            if (precedingActivity.Any())
            {
                details = $"Log clearing following {precedingActivity.Count()} security events - high confidence evidence destruction";
                return true;
            }
        }

        return false;
    }

    private static bool DetectPowerShellAttackChain(List<WindowsEvent> events, out string details)
    {
        details = string.Empty;

        var psEvents = events.Where(e => e.EventId is 4103 or 4104 or 400).ToList();
        if (!psEvents.Any()) return false;

        var obfuscated = psEvents.Any(e =>
            ContainsObfuscationIndicators(e.CommandLine) ||
            ContainsObfuscationIndicators(e.RawXml));

        var suspiciousKeywords = psEvents.Any(e =>
            ContainsMaliciousKeywords(e.CommandLine) ||
            ContainsMaliciousKeywords(e.RawXml));

        var followedByPersistence = events.Any(e =>
            e.EventId is 4697 or 7045 or 4698 or 5861 &&
            psEvents.Any(ps => e.TimeCreated > ps.TimeCreated));

        if (obfuscated && suspiciousKeywords)
        {
            details = "PowerShell attack chain: obfuscated script with malicious keywords detected";
            return true;
        }

        if (suspiciousKeywords && followedByPersistence)
        {
            details = "PowerShell attack chain: suspicious PowerShell followed by persistence mechanism";
            return true;
        }

        return false;
    }

    private static bool DetectWmiPersistence(List<WindowsEvent> events, out string details)
    {
        details = string.Empty;

        var wmiSubscription = events.Where(e => e.EventId is 5859 or 5860 or 5861).ToList();
        if (!wmiSubscription.Any()) return false;

        var precedingLogon = events.Any(e =>
            e.EventId is 4624 or 4648 &&
            wmiSubscription.Any(w => w.TimeCreated > e.TimeCreated &&
                                     (w.TimeCreated - e.TimeCreated).TotalMinutes < 60));

        if (precedingLogon)
        {
            details = $"WMI persistence: {wmiSubscription.Count} WMI subscription event(s) following logon activity";
            return true;
        }

        if (wmiSubscription.Any(e => e.EventId == 5861))
        {
            details = "WMI persistence: WMI event subscription created (high confidence persistence mechanism)";
            return true;
        }

        return false;
    }

    private static bool ContainsObfuscationIndicators(string? text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        var lower = text.ToLowerInvariant();
        return lower.Contains("-enc") || lower.Contains("frombase64") ||
               lower.Contains("-nop") || lower.Contains("-windowstyle hidden") ||
               text.Count(c => c == '`') > 10;
    }

    private static bool ContainsMaliciousKeywords(string? text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        var lower = text.ToLowerInvariant();
        return lower.Contains("mimikatz") || lower.Contains("invoke-expression") ||
               lower.Contains("downloadstring") || lower.Contains("sekurlsa") ||
               lower.Contains("bloodhound") || lower.Contains("sharphound") ||
               lower.Contains("amsibypass") || lower.Contains("invoke-shellcode");
    }

    private record CorrelationPattern(
        string Name,
        ThreatCategory Category,
        string Description,
        double Confidence);
}
