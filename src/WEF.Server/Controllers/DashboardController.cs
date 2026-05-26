using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Core.Enums;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/dashboard")]
[Authorize(Policy = RbacPolicies.RequireViewer)]
public class DashboardController : ControllerBase
{
    private readonly ApplicationDbContext _db;

    public DashboardController(ApplicationDbContext db) => _db = db;

    [HttpGet("soc")]
    public async Task<IActionResult> GetSoc()
    {
        var now = DateTimeOffset.UtcNow;
        var last24h = now.AddHours(-24);
        var last1h = now.AddHours(-1);

        var totalComputers = await _db.Computers.CountAsync(c => c.IsActive);
        var onlineComputers = await _db.Computers.CountAsync(c => c.IsActive && c.Status == ComputerStatus.Online);
        var offlineComputers = await _db.Computers.CountAsync(c => c.IsActive && c.Status == ComputerStatus.Offline);
        var highRiskComputers = await _db.Computers.CountAsync(c => c.IsActive && c.RiskScore >= 7.0);

        var newAlerts = await _db.Alerts.CountAsync(a => a.Status == AlertStatus.New);
        var criticalAlerts = await _db.Alerts.CountAsync(a => a.Severity == Severity.Critical && a.Status == AlertStatus.New);
        var highAlerts = await _db.Alerts.CountAsync(a => a.Severity == Severity.High && a.Status == AlertStatus.New);
        var alertsLast24h = await _db.Alerts.CountAsync(a => a.CreatedAt >= last24h);
        var alertsLast1h = await _db.Alerts.CountAsync(a => a.CreatedAt >= last1h);

        var eventsLast24h = await _db.WindowsEvents.CountAsync(e => e.TimeCreated >= last24h);
        var eventsLast1h = await _db.WindowsEvents.CountAsync(e => e.TimeCreated >= last1h);

        var recentCritical = await _db.Alerts
            .Include(a => a.Computer)
            .Where(a => a.Severity >= Severity.High && a.Status == AlertStatus.New)
            .OrderByDescending(a => a.CreatedAt)
            .Take(10)
            .Select(a => new
            {
                id = a.Id, title = a.Title, severity = a.Severity.ToString(),
                host = a.Computer != null ? a.Computer.Hostname : null,
                category = a.ThreatCategory.ToString(), time = a.CreatedAt
            })
            .ToListAsync();

        var topRiskyHosts = await _db.Computers
            .Where(c => c.IsActive)
            .OrderByDescending(c => c.RiskScore)
            .Take(10)
            .Select(c => new { id = c.Id, hostname = c.Hostname, riskScore = c.RiskScore, status = c.Status.ToString(), alertCount = c.AlertCount, criticalAlertCount = c.CriticalAlertCount })
            .ToListAsync();

        var threatCategories = await _db.Alerts
            .Where(a => a.CreatedAt >= last24h && a.ThreatCategory != ThreatCategory.None)
            .GroupBy(a => a.ThreatCategory)
            .Select(g => new { category = g.Key.ToString(), count = g.Count() })
            .OrderByDescending(g => g.count).Take(10).ToListAsync();

        var recentCriticalEvents = await _db.WindowsEvents
            .Include(e => e.Computer)
            .Where(e => e.TimeCreated >= last24h && (e.Severity == Severity.Critical || e.Severity == Severity.High))
            .OrderByDescending(e => e.TimeCreated)
            .Take(10)
            .Select(e => new
            {
                id = e.Id,
                eventId = e.EventId,
                timeCreated = e.TimeCreated,
                hostname = e.Computer != null ? e.Computer.Hostname : null,
                severity = e.Severity.ToString(),
                logName = e.LogName,
                providerName = e.ProviderName,
                category = e.ThreatCategory.ToString(),
                mitreTactic = e.MitreTactic,
                subjectUser = e.SubjectUserName,
                targetUser = e.TargetUserName
            })
            .ToListAsync();

        var dcReceived = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= last24h && e.SubsystemType == WEF.Core.Enums.SyslogSubsystem.DeviceControl);
        var dcMatched = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= last24h && e.SubsystemType == WEF.Core.Enums.SyslogSubsystem.DeviceControl && e.MatchedRuleId != null);
        var avReceived = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= last24h && e.SubsystemType == WEF.Core.Enums.SyslogSubsystem.AntiVirus);
        var avMatched = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= last24h && e.SubsystemType == WEF.Core.Enums.SyslogSubsystem.AntiVirus && e.MatchedRuleId != null);

        return Ok(new
        {
            computers = new { total = totalComputers, online = onlineComputers, offline = offlineComputers, highRisk = highRiskComputers },
            alerts = new { newAlerts, criticalAlerts, highAlerts, last24h = alertsLast24h, lastHour = alertsLast1h },
            events = new { last24h = eventsLast24h, lastHour = eventsLast1h },
            threatCategories,
            recentCritical,
            recentCriticalEvents,
            topRiskyHosts,
            syslog = new
            {
                deviceControl = new { received = dcReceived, matched = dcMatched },
                antiVirus = new { received = avReceived, matched = avMatched }
            },
            generatedAt = now
        });
    }

    [HttpGet("threat")]
    public async Task<IActionResult> GetThreat()
    {
        var now = DateTimeOffset.UtcNow;
        var last24h = now.AddHours(-24);

        var criticalThreats = await _db.Alerts.CountAsync(a => a.Severity == Severity.Critical && a.Status == AlertStatus.New);
        var highThreats = await _db.Alerts.CountAsync(a => a.Severity == Severity.High && a.Status == AlertStatus.New);
        var attackChains = await _db.Alerts.CountAsync(a => a.IsCorrelated && a.CreatedAt >= last24h);
        var compromisedHosts = await _db.Computers.CountAsync(c => c.RiskScore >= 8.0);
        var uniqueAttackerIps = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= last24h && e.IpAddress != null && e.IpAddress != "-" && e.IpAddress != "::1" && e.IpAddress != "127.0.0.1")
            .Select(e => e.IpAddress).Distinct().CountAsync();

        var topThreatCategories = await _db.Alerts
            .Where(a => a.CreatedAt >= last24h && a.ThreatCategory != ThreatCategory.None)
            .GroupBy(a => a.ThreatCategory)
            .Select(g => new { category = g.Key.ToString(), count = g.Count() })
            .OrderByDescending(g => g.count).Take(8).ToListAsync();

        var mitreTactics = await _db.Alerts
            .Where(a => a.CreatedAt >= last24h && a.MitreTactic != null)
            .GroupBy(a => a.MitreTactic)
            .Select(g => new { tactic = g.Key, count = g.Count() })
            .OrderByDescending(g => g.count).Take(8).ToListAsync();

        var topTargets = await _db.Computers
            .Where(c => c.IsActive && c.AlertCount > 0)
            .OrderByDescending(c => c.RiskScore)
            .Take(10)
            .Select(c => new
            {
                hostname = c.Hostname,
                alertCount = c.AlertCount,
                riskScore = (int)c.RiskScore,
                lastAlert = c.UpdatedAt
            })
            .ToListAsync();

        var topAttackerIps = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= last24h && e.IpAddress != null && e.IpAddress != "-" && e.EventId == 4625)
            .GroupBy(e => e.IpAddress)
            .Select(g => new
            {
                ipAddress = g.Key,
                eventCount = g.Count(),
                hostsHit = g.Select(e => e.ComputerId).Distinct().Count(),
                topCategory = "BruteForce"
            })
            .OrderByDescending(g => g.eventCount).Take(10).ToListAsync();

        return Ok(new { criticalThreats, highThreats, attackChains, compromisedHosts, uniqueAttackerIps, topThreatCategories, mitreTactics, topTargets, topAttackerIps });
    }

    [HttpGet("infrastructure")]
    public async Task<IActionResult> GetInfrastructure()
    {
        var all = await _db.Computers.Where(c => c.IsActive).ToListAsync();

        var totalSystems = all.Count;
        var online = all.Count(c => c.Status == ComputerStatus.Online);
        var offline = all.Count(c => c.Status == ComputerStatus.Offline);
        var collecting = all.Count(c => c.CollectionState == CollectionState.Active);
        var collectionErrors = all.Count(c => c.CollectionState == CollectionState.Error || c.ConsecutiveFailures >= 3);
        var avgLatencyMs = all.Where(c => c.LastPingLatencyMs > 0).Select(c => c.LastPingLatencyMs).DefaultIfEmpty(0).Average();
        var pingOk = all.Count(c => c.PingStatus == PingStatus.Reachable);
        var wmiOk = all.Count(c => c.WmiAvailable);
        var winrmOk = all.Count(c => c.WinRmAvailable);

        var osDistribution = all
            .Where(c => !string.IsNullOrEmpty(c.OperatingSystem))
            .GroupBy(c => ShortenOs(c.OperatingSystem!))
            .Select(g => new { os = g.Key, count = g.Count() })
            .OrderByDescending(g => g.count).ToList();

        var offlineSystems = all
            .Where(c => c.Status == ComputerStatus.Offline)
            .OrderByDescending(c => c.ConsecutiveFailures)
            .Take(50)
            .Select(c => new { hostname = c.Hostname, lastSeen = c.LastSeenAt, consecutiveFailures = c.ConsecutiveFailures, domain = c.Domain })
            .ToList();

        return Ok(new { totalSystems, online, offline, collecting, collectionErrors, avgLatencyMs = (int)avgLatencyMs, pingOk, wmiOk, winrmOk, osDistribution, offlineSystems });
    }

    [HttpGet("user-activity")]
    public async Task<IActionResult> GetUserActivity([FromQuery] int hours = 24)
    {
        hours = Math.Clamp(hours, 1, 168);
        var from = DateTimeOffset.UtcNow.AddHours(-hours);

        var totalLogons = await _db.WindowsEvents.CountAsync(e => e.EventId == 4624 && e.TimeCreated >= from);
        var failedLogons = await _db.WindowsEvents.CountAsync(e => e.EventId == 4625 && e.TimeCreated >= from);
        var privilegedLogons = await _db.WindowsEvents.CountAsync(e => e.EventId == 4672 && e.TimeCreated >= from);
        var uniqueUsers = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= from && e.SubjectUserName != null)
            .Select(e => e.SubjectUserName).Distinct().CountAsync();
        var accountChanges = await _db.WindowsEvents
            .CountAsync(e => e.TimeCreated >= from && (e.EventId == 4720 || e.EventId == 4722 || e.EventId == 4723 || e.EventId == 4724 || e.EventId == 4725 || e.EventId == 4726 || e.EventId == 4738));
        var lockedAccounts = await _db.WindowsEvents
            .CountAsync(e => e.EventId == 4740 && e.TimeCreated >= from);

        var topFailedUsers = await _db.WindowsEvents
            .Where(e => e.EventId == 4625 && e.TimeCreated >= from && e.TargetUserName != null)
            .GroupBy(e => e.TargetUserName)
            .Select(g => new
            {
                username = g.Key,
                failCount = g.Count(),
                hostCount = g.Select(e => e.ComputerId).Distinct().Count(),
                lastAttempt = g.Max(e => e.TimeCreated)
            })
            .OrderByDescending(g => g.failCount).Take(10).ToListAsync();

        var topFailedIps = await _db.WindowsEvents
            .Where(e => e.EventId == 4625 && e.TimeCreated >= from && e.IpAddress != null && e.IpAddress != "-")
            .GroupBy(e => e.IpAddress)
            .Select(g => new
            {
                ipAddress = g.Key,
                failCount = g.Count(),
                targetCount = g.Select(e => e.ComputerId).Distinct().Count(),
                lastSeen = g.Max(e => e.TimeCreated)
            })
            .OrderByDescending(g => g.failCount).Take(10).ToListAsync();

        var recentPrivilegedLogons = await _db.WindowsEvents
            .Include(e => e.Computer)
            .Where(e => e.EventId == 4672 && e.TimeCreated >= from)
            .OrderByDescending(e => e.TimeCreated)
            .Take(20)
            .Select(e => new { timeCreated = e.TimeCreated, username = e.SubjectUserName, hostname = e.Computer != null ? e.Computer.Hostname : null })
            .ToListAsync();

        var recentAccountChanges = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= from && (e.EventId == 4720 || e.EventId == 4722 || e.EventId == 4723 || e.EventId == 4724 || e.EventId == 4725 || e.EventId == 4726 || e.EventId == 4738))
            .OrderByDescending(e => e.TimeCreated)
            .Take(20)
            .Select(e => new { timeCreated = e.TimeCreated, eventId = e.EventId, targetUser = e.TargetUserName, subjectUser = e.SubjectUserName })
            .ToListAsync();

        return Ok(new { totalLogons, failedLogons, privilegedLogons, uniqueUsers, accountChanges, lockedAccounts, topFailedUsers, topFailedIps, recentPrivilegedLogons, recentAccountChanges });
    }

    [HttpGet("defender")]
    public async Task<IActionResult> GetDefender([FromQuery] int hours = 24)
    {
        hours = Math.Clamp(hours, 1, 720);
        var from = DateTimeOffset.UtcNow.AddHours(-hours);

        var malwareDetections = await _db.WindowsEvents.CountAsync(e => e.TimeCreated >= from && (e.EventId == 1116 || e.EventId == 1117));
        var defenderDisabledEvents = await _db.WindowsEvents.CountAsync(e => e.TimeCreated >= from && (e.EventId == 5001 || e.EventId == 5004 || e.EventId == 5010 || e.EventId == 5012));
        var scansCompleted = await _db.WindowsEvents.CountAsync(e => e.TimeCreated >= from && e.EventId == 1001);
        var hostsWithDetection = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= from && (e.EventId == 1116 || e.EventId == 1117))
            .Select(e => e.ComputerId).Distinct().CountAsync();
        var threatsRemediated = await _db.WindowsEvents.CountAsync(e => e.TimeCreated >= from && e.EventId == 1117);

        var recentDetections = await _db.WindowsEvents
            .Include(e => e.Computer)
            .Where(e => e.TimeCreated >= from && (e.EventId == 1116 || e.EventId == 1117))
            .OrderByDescending(e => e.TimeCreated).Take(20)
            .Select(e => new
            {
                timeCreated = e.TimeCreated,
                hostname = e.Computer != null ? e.Computer.Hostname : null,
                threatName = e.RawXml,
                action = e.EventId == 1117 ? "Remediated" : "Detected"
            })
            .ToListAsync();

        var tamperEvents = await _db.WindowsEvents
            .Include(e => e.Computer)
            .Where(e => e.TimeCreated >= from && (e.EventId == 5001 || e.EventId == 5004 || e.EventId == 5010 || e.EventId == 5012))
            .OrderByDescending(e => e.TimeCreated).Take(20)
            .Select(e => new
            {
                timeCreated = e.TimeCreated,
                hostname = e.Computer != null ? e.Computer.Hostname : null,
                eventId = e.EventId,
                username = e.SubjectUserName
            })
            .ToListAsync();

        var threatFamilies = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= from && (e.EventId == 1116 || e.EventId == 1117)
                        && e.RawXml != null && e.RawXml != "Unknown")
            .GroupBy(e => e.RawXml)
            .Select(g => new
            {
                familyName = g.Key,
                count = g.Count(),
                hostsAffected = g.Select(e => e.ComputerId).Distinct().Count()
            })
            .OrderByDescending(g => g.count)
            .Take(10)
            .ToListAsync();

        return Ok(new { malwareDetections, defenderDisabledEvents, scansCompleted, hostsWithDetection, threatsRemediated, recentDetections, tamperEvents, threatFamilies });
    }

    [HttpGet("risk-heatmap")]
    public async Task<IActionResult> GetRiskHeatmap([FromQuery] string groupBy = "host")
    {
        var now = DateTimeOffset.UtcNow;
        var last24h = now.AddHours(-24);

        var computers = await _db.Computers.Where(c => c.IsActive).ToListAsync();
        var eventCounts = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= last24h)
            .GroupBy(e => e.ComputerId)
            .Select(g => new { computerId = g.Key, count = g.Count() })
            .ToListAsync();
        var eventCountDict = eventCounts.ToDictionary(e => e.computerId, e => e.count);

        List<object> cells;

        if (groupBy == "ou")
        {
            cells = computers
                .GroupBy(c => string.IsNullOrEmpty(c.OrganizationalUnit) ? "Unknown OU" : c.OrganizationalUnit.Split(',')[0].Replace("OU=", ""))
                .Select(g => (object)new
                {
                    label = g.Key,
                    riskScore = (int)g.Average(c => c.RiskScore),
                    alertCount = g.Sum(c => c.AlertCount),
                    eventCount = g.Sum(c => eventCountDict.GetValueOrDefault(c.Id, 0)),
                    isOnline = g.Any(c => c.Status == ComputerStatus.Online)
                })
                .ToList();
        }
        else if (groupBy == "domain")
        {
            cells = computers
                .GroupBy(c => c.Domain ?? "WORKGROUP")
                .Select(g => (object)new
                {
                    label = g.Key,
                    riskScore = (int)g.Average(c => c.RiskScore),
                    alertCount = g.Sum(c => c.AlertCount),
                    eventCount = g.Sum(c => eventCountDict.GetValueOrDefault(c.Id, 0)),
                    isOnline = g.Any(c => c.Status == ComputerStatus.Online)
                })
                .ToList();
        }
        else
        {
            cells = computers
                .Select(c => (object)new
                {
                    label = c.Hostname,
                    riskScore = (int)c.RiskScore,
                    alertCount = c.AlertCount,
                    eventCount = eventCountDict.GetValueOrDefault(c.Id, 0),
                    isOnline = c.Status == ComputerStatus.Online
                })
                .ToList();
        }

        return Ok(cells);
    }

    private static string ShortenOs(string os)
    {
        if (os.Contains("Server 2022")) return "Windows Server 2022";
        if (os.Contains("Server 2019")) return "Windows Server 2019";
        if (os.Contains("Server 2016")) return "Windows Server 2016";
        if (os.Contains("Server 2012")) return "Windows Server 2012";
        if (os.Contains("11")) return "Windows 11";
        if (os.Contains("10")) return "Windows 10";
        if (os.Contains("7")) return "Windows 7";
        return os.Length > 25 ? os[..25] : os;
    }
}
