using Microsoft.Extensions.Logging;
using WEF.Core.Enums;
using WEF.Core.Interfaces;
using WEF.Core.Models;
using WEF.Data;
using Microsoft.EntityFrameworkCore;

namespace WEF.AI;

public class ThreatDetector
{
    private readonly ILogger<ThreatDetector> _logger;
    private readonly IServiceProvider _serviceProvider;

    public ThreatDetector(ILogger<ThreatDetector> logger, IServiceProvider serviceProvider)
    {
        _logger = logger;
        _serviceProvider = serviceProvider;
    }

    public async Task<ThreatDetectionResult> DetectAsync(
        long computerId,
        TimeSpan window,
        CancellationToken cancellationToken)
    {
        using var scope = Microsoft.Extensions.DependencyInjection
            .ServiceProviderServiceExtensions.CreateScope(_serviceProvider);
        var db = scope.ServiceProvider.GetService(typeof(ApplicationDbContext)) as ApplicationDbContext;
        if (db == null) return new ThreatDetectionResult(Array.Empty<ThreatIndicator>(), 0);

        var since = DateTimeOffset.UtcNow - window;
        var events = await db.WindowsEvents
            .Where(e => e.ComputerId == computerId && e.TimeCreated >= since)
            .OrderBy(e => e.TimeCreated)
            .ToListAsync(cancellationToken);

        if (!events.Any())
            return new ThreatDetectionResult(Array.Empty<ThreatIndicator>(), 0);

        var indicators = new List<ThreatIndicator>();

        indicators.AddRange(DetectBruteForce(events));
        indicators.AddRange(DetectLateralMovement(events));
        indicators.AddRange(DetectPersistence(events));
        indicators.AddRange(DetectCredentialDumping(events));
        indicators.AddRange(DetectDefenseEvasion(events));
        indicators.AddRange(DetectPowerShellAbuse(events));
        indicators.AddRange(DetectRansomwareIndicators(events));
        indicators.AddRange(DetectEventTampering(events));

        var overallRisk = indicators.Any()
            ? indicators.Max(i => i.Confidence) * 10.0
            : 0;

        var summary = indicators.Any()
            ? $"Detected {indicators.Count} threat indicator(s) on computer {computerId}: " +
              string.Join(", ", indicators.Select(i => i.Category.ToString()).Distinct())
            : "No active threat indicators detected in analysis window";

        return new ThreatDetectionResult(indicators, overallRisk, summary);
    }

    private static IEnumerable<ThreatIndicator> DetectBruteForce(List<WindowsEvent> events)
    {
        var failures = events.Where(e => e.EventId is 4625 or 4771 or 4776).ToList();
        if (failures.Count < 5) yield break;

        // Group by source IP
        var byIp = failures.Where(f => !string.IsNullOrEmpty(f.IpAddress))
                           .GroupBy(f => f.IpAddress!);

        foreach (var group in byIp.Where(g => g.Count() >= 10))
        {
            var timeSpan = group.Max(e => e.TimeCreated) - group.Min(e => e.TimeCreated);
            var rate = timeSpan.TotalSeconds > 0 ? group.Count() / timeSpan.TotalSeconds : group.Count();

            if (rate > 0.5) // More than 1 failure per 2 seconds
            {
                yield return new ThreatIndicator(
                    ThreatCategory.BruteForce,
                    $"Rapid authentication failures from {group.Key}: {group.Count()} failures in {timeSpan.TotalMinutes:F1} minutes",
                    Math.Min(0.95, 0.5 + rate * 0.1),
                    group.Select(e => e.RecordId.ToString()).ToArray(),
                    "T1110 - Brute Force");
            }
        }

        // Password spray: many accounts, few failures each
        var byAccount = failures.GroupBy(f => f.TargetUserName).ToList();
        if (byAccount.Count >= 5 && byAccount.Average(g => g.Count()) < 3)
        {
            yield return new ThreatIndicator(
                ThreatCategory.BruteForce,
                $"Password spray detected: {failures.Count} failures across {byAccount.Count} accounts",
                0.80,
                failures.Select(e => e.RecordId.ToString()).Take(20).ToArray(),
                "T1110.003 - Password Spraying");
        }
    }

    private static IEnumerable<ThreatIndicator> DetectLateralMovement(List<WindowsEvent> events)
    {
        var networkLogons = events.Where(e => e.EventId == 4624 && e.LogonType == "3").ToList();
        var rdpSessions = events.Where(e => e.EventId is 1149 or 21).ToList();
        var explicitCreds = events.Where(e => e.EventId == 4648).ToList();

        // Multiple network logons from different sources
        var uniqueSources = networkLogons.Select(l => l.IpAddress).Distinct().Count();
        if (networkLogons.Count >= 3 && uniqueSources >= 2)
        {
            yield return new ThreatIndicator(
                ThreatCategory.LateralMovement,
                $"Multiple network logons from {uniqueSources} different sources ({networkLogons.Count} total)",
                0.65,
                networkLogons.Select(e => e.RecordId.ToString()).Take(20).ToArray(),
                "T1021 - Remote Services");
        }

        // Explicit credential use (RunAs/Pass-the-Hash indicator)
        if (explicitCreds.Count >= 3)
        {
            yield return new ThreatIndicator(
                ThreatCategory.LateralMovement,
                $"Elevated credential use: {explicitCreds.Count} explicit credential logons detected",
                0.70,
                explicitCreds.Select(e => e.RecordId.ToString()).ToArray(),
                "T1550.002 - Pass the Hash");
        }
    }

    private static IEnumerable<ThreatIndicator> DetectPersistence(List<WindowsEvent> events)
    {
        var services = events.Where(e => e.EventId is 4697 or 7045).ToList();
        var tasks = events.Where(e => e.EventId is 4698).ToList();
        var wmi = events.Where(e => e.EventId is 5859 or 5861).ToList();
        var accounts = events.Where(e => e.EventId == 4720).ToList();

        if (services.Any())
            yield return new ThreatIndicator(
                ThreatCategory.Persistence,
                $"New service(s) installed: {services.Count} service installation event(s)",
                0.75,
                services.Select(e => e.RecordId.ToString()).ToArray(),
                "T1543.003 - Windows Service");

        if (tasks.Any())
            yield return new ThreatIndicator(
                ThreatCategory.Persistence,
                $"Scheduled task(s) created: {tasks.Count} new task(s)",
                0.70,
                tasks.Select(e => e.RecordId.ToString()).ToArray(),
                "T1053.005 - Scheduled Task");

        if (wmi.Any())
            yield return new ThreatIndicator(
                ThreatCategory.Persistence,
                $"WMI subscription activity: {wmi.Count} WMI filter/consumer event(s)",
                0.85,
                wmi.Select(e => e.RecordId.ToString()).ToArray(),
                "T1546.003 - WMI Event Subscription");

        if (accounts.Any())
            yield return new ThreatIndicator(
                ThreatCategory.Persistence,
                $"New user account(s) created: {accounts.Count}",
                0.70,
                accounts.Select(e => e.RecordId.ToString()).ToArray(),
                "T1136 - Create Account");
    }

    private static IEnumerable<ThreatIndicator> DetectCredentialDumping(List<WindowsEvent> events)
    {
        var psEvents = events.Where(e =>
            e.EventId is 4103 or 4104 &&
            (ContainsCredDumpKeywords(e.CommandLine) || ContainsCredDumpKeywords(e.RawXml)))
            .ToList();

        if (psEvents.Any())
            yield return new ThreatIndicator(
                ThreatCategory.CredentialDumping,
                $"PowerShell credential dumping keywords detected in {psEvents.Count} event(s)",
                0.88,
                psEvents.Select(e => e.RecordId.ToString()).ToArray(),
                "T1003 - OS Credential Dumping");
    }

    private static IEnumerable<ThreatIndicator> DetectDefenseEvasion(List<WindowsEvent> events)
    {
        var logCleared = events.Where(e => e.EventId is 1102 or 104).ToList();
        var defenderOff = events.Where(e => e.EventId is 5001 or 5010 or 5012 or 5004).ToList();

        if (logCleared.Any())
            yield return new ThreatIndicator(
                ThreatCategory.DefenseEvasion,
                $"Security log cleared {logCleared.Count} time(s) - critical evidence destruction indicator",
                0.95,
                logCleared.Select(e => e.RecordId.ToString()).ToArray(),
                "T1070.001 - Clear Windows Event Logs");

        if (defenderOff.Any())
            yield return new ThreatIndicator(
                ThreatCategory.DefenseEvasion,
                $"Windows Defender disabled/modified: {defenderOff.Count} Defender configuration event(s)",
                0.85,
                defenderOff.Select(e => e.RecordId.ToString()).ToArray(),
                "T1562.001 - Disable or Modify Tools");
    }

    private static IEnumerable<ThreatIndicator> DetectPowerShellAbuse(List<WindowsEvent> events)
    {
        var psEvents = events.Where(e => e.EventId is 4103 or 4104 or 400).ToList();
        if (!psEvents.Any()) yield break;

        var obfuscated = psEvents.Where(e =>
            ContainsObfuscation(e.CommandLine) || ContainsObfuscation(e.RawXml)).ToList();

        var malicious = psEvents.Where(e =>
            ContainsMaliciousPS(e.CommandLine) || ContainsMaliciousPS(e.RawXml)).ToList();

        if (obfuscated.Any())
            yield return new ThreatIndicator(
                ThreatCategory.PowerShellAbuse,
                $"Obfuscated PowerShell detected in {obfuscated.Count} script block(s)",
                0.82,
                obfuscated.Select(e => e.RecordId.ToString()).ToArray(),
                "T1059.001 - PowerShell");

        if (malicious.Any())
            yield return new ThreatIndicator(
                ThreatCategory.PowerShellAbuse,
                $"Malicious PowerShell keywords in {malicious.Count} script block(s)",
                0.90,
                malicious.Select(e => e.RecordId.ToString()).ToArray(),
                "T1059.001 - PowerShell");
    }

    private static IEnumerable<ThreatIndicator> DetectRansomwareIndicators(List<WindowsEvent> events)
    {
        var shadowDelete = events.Where(e =>
            e.EventId == 4688 &&
            (ContainsText(e.CommandLine, "shadowcopy") || ContainsText(e.CommandLine, "vssadmin") ||
             ContainsText(e.CommandLine, "wbadmin") || ContainsText(e.CommandLine, "bcdedit"))).ToList();

        var massFileAccess = events.Where(e => e.EventId is 4663 or 4656).ToList();

        if (shadowDelete.Any())
        {
            yield return new ThreatIndicator(
                ThreatCategory.Ransomware,
                $"Shadow copy deletion attempt detected ({shadowDelete.Count} event(s)) - critical ransomware indicator",
                0.90,
                shadowDelete.Select(e => e.RecordId.ToString()).ToArray(),
                "T1490 - Inhibit System Recovery");
        }

        if (massFileAccess.Count > 1000)
        {
            yield return new ThreatIndicator(
                ThreatCategory.Ransomware,
                $"Mass file access detected: {massFileAccess.Count} file access events - possible ransomware encryption activity",
                0.65,
                massFileAccess.Select(e => e.RecordId.ToString()).Take(20).ToArray(),
                "T1486 - Data Encrypted for Impact");
        }
    }

    private static IEnumerable<ThreatIndicator> DetectEventTampering(List<WindowsEvent> events)
    {
        var unexpectedShutdowns = events.Where(e => e.EventId == 6008).ToList();
        var serviceCrashes = events.Where(e => e.EventId is 7031 or 7034).ToList();

        if (unexpectedShutdowns.Count >= 2)
            yield return new ThreatIndicator(
                ThreatCategory.EventTampering,
                $"Multiple unexpected shutdowns: {unexpectedShutdowns.Count} events - possible crash injection or forced reboot",
                0.60,
                unexpectedShutdowns.Select(e => e.RecordId.ToString()).ToArray(),
                "T1529 - System Shutdown/Reboot");
    }

    private static bool ContainsCredDumpKeywords(string? text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        var lower = text.ToLowerInvariant();
        return lower.Contains("mimikatz") || lower.Contains("sekurlsa") ||
               lower.Contains("logonpasswords") || lower.Contains("lsass") ||
               lower.Contains("ntds") || lower.Contains("procdump") ||
               lower.Contains("invoke-dcsync") || lower.Contains("dcsync");
    }

    private static bool ContainsObfuscation(string? text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        var lower = text.ToLowerInvariant();
        return lower.Contains("-enc") || lower.Contains("frombase64string") ||
               lower.Contains("-nop") || text.Count(c => c == '`') > 10;
    }

    private static bool ContainsMaliciousPS(string? text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        var lower = text.ToLowerInvariant();
        return lower.Contains("invoke-shellcode") || lower.Contains("amsibypass") ||
               lower.Contains("reflectiveloader") || lower.Contains("shellcode") ||
               lower.Contains("bloodhound") || lower.Contains("sharphound") ||
               lower.Contains("invoke-mimikatz") || lower.Contains("empire") ||
               lower.Contains("downloadstring") || lower.Contains("webclient");
    }

    private static bool ContainsText(string? text, string keyword)
        => !string.IsNullOrEmpty(text) &&
           text.Contains(keyword, StringComparison.OrdinalIgnoreCase);
}
