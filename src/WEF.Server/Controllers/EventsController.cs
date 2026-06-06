using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Collection.Engine;
using WEF.Core;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Policy = RbacPolicies.RequireViewer)]
public class EventsController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ILogger<EventsController> _logger;

    public EventsController(ApplicationDbContext db, ILogger<EventsController> logger)
    {
        _db = db;
        _logger = logger;
    }

    [HttpGet]
    public async Task<IActionResult> GetEvents(
        [FromQuery] long? computerId,
        [FromQuery] int? eventId,
        [FromQuery] Severity? severity,
        [FromQuery] ThreatCategory? threatCategory,
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] string? user,
        [FromQuery] string? ipAddress,
        [FromQuery] bool? isAlerting,
        [FromQuery] string? search,
        [FromQuery] string? logName,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 100)
    {
        pageSize = Math.Clamp(pageSize, 1, 1000);
        page = Math.Max(1, page);

        var query = _db.WindowsEvents
            .Include(e => e.Computer)
            .Where(e => !e.IsSuppressed)
            .AsQueryable();

        if (!string.IsNullOrWhiteSpace(logName))
            query = query.Where(e => e.LogName == logName.Trim());

        if (computerId.HasValue)
            query = query.Where(e => e.ComputerId == computerId.Value);

        if (eventId.HasValue)
            query = query.Where(e => e.EventId == eventId.Value);

        if (severity.HasValue)
            query = query.Where(e => e.Severity >= severity.Value);

        if (threatCategory.HasValue && threatCategory.Value != ThreatCategory.None)
            query = query.Where(e => e.ThreatCategory == threatCategory.Value);

        if (from.HasValue)
            query = query.Where(e => e.TimeCreated >= from.Value);

        if (to.HasValue)
            query = query.Where(e => e.TimeCreated <= to.Value);

        if (!string.IsNullOrWhiteSpace(user))
            query = query.Where(e =>
                (e.SubjectUserName != null && e.SubjectUserName.Contains(user.Trim())) ||
                (e.TargetUserName != null && e.TargetUserName.Contains(user.Trim())));

        if (!string.IsNullOrWhiteSpace(ipAddress))
            query = query.Where(e => e.IpAddress != null && e.IpAddress.Contains(ipAddress.Trim()));

        if (isAlerting.HasValue)
            query = query.Where(e => e.IsAlerting == isAlerting.Value);

        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            // Full-text search across key fields (SQLite FTS via EF)
            query = query.Where(e =>
                (e.SubjectUserName != null && e.SubjectUserName.Contains(s)) ||
                (e.TargetUserName != null && e.TargetUserName.Contains(s)) ||
                (e.IpAddress != null && e.IpAddress.Contains(s)) ||
                (e.ProcessName != null && e.ProcessName.Contains(s)) ||
                (e.CommandLine != null && e.CommandLine.Contains(s)));
        }

        var total = await query.CountAsync();
        var events = await query
            .OrderByDescending(e => e.TimeCreated)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(e => new
            {
                id = e.Id,
                eventId = e.EventId,
                computerId = e.ComputerId,
                computerHostname = e.Computer != null ? e.Computer.Hostname : null,
                logName = e.LogName,
                timeCreated = e.TimeCreated,
                collectedAt = e.CollectedAt,
                severity = e.Severity.ToString(),
                threatCategory = e.ThreatCategory.ToString(),
                subjectUserName = e.SubjectUserName,
                subjectDomainName = e.SubjectDomainName,
                targetUserName = e.TargetUserName,
                targetDomainName = e.TargetDomainName,
                logonType = e.LogonType,
                ipAddress = e.IpAddress,
                workstationName = e.WorkstationName,
                processName = e.ProcessName,
                commandLine = e.CommandLine,
                mitreTactic = e.MitreTactic,
                mitreTechnique = e.MitreTechnique,
                mitreTechniqueId = e.MitreTechniqueId,
                isAlerting = e.IsAlerting,
                isDeduplicated = e.IsDeduplicated,
                duplicateCount = e.DuplicateCount,
                aiConfidence = e.AiConfidenceScore,
                recordId = e.RecordId
            })
            .ToListAsync();

        return Ok(new { total, page, pageSize, data = events });
    }

    [HttpGet("{id:long}")]
    public async Task<IActionResult> GetById(long id)
    {
        var evt = await _db.WindowsEvents
            .Include(e => e.Computer)
            .FirstOrDefaultAsync(e => e.Id == id);

        if (evt == null) return NotFound();

        return Ok(new
        {
            id = evt.Id,
            eventId = evt.EventId,
            computerId = evt.ComputerId,
            computerHostname = evt.Computer?.Hostname,
            logName = evt.LogName,
            providerName = evt.ProviderName,
            timeCreated = evt.TimeCreated,
            collectedAt = evt.CollectedAt,
            level = evt.Level,
            task = evt.Task,
            severity = evt.Severity.ToString(),
            threatCategory = evt.ThreatCategory.ToString(),
            subjectUserName = evt.SubjectUserName,
            subjectDomainName = evt.SubjectDomainName,
            targetUserName = evt.TargetUserName,
            targetDomainName = evt.TargetDomainName,
            logonType = evt.LogonType,
            ipAddress = evt.IpAddress,
            workstationName = evt.WorkstationName,
            processName = evt.ProcessName,
            commandLine = evt.CommandLine,
            rawXml = evt.RawXml,
            parsedData = evt.ParsedData,
            mitreTactic = evt.MitreTactic,
            mitreTechnique = evt.MitreTechnique,
            mitreTechniqueId = evt.MitreTechniqueId,
            aiAnalysis = evt.AiAnalysis,
            aiConfidence = evt.AiConfidenceScore,
            isAlerting = evt.IsAlerting,
            isDeduplicated = evt.IsDeduplicated,
            duplicateCount = evt.DuplicateCount,
            isSuppressed = evt.IsSuppressed,
            alertId = evt.AlertId,
            recordId = evt.RecordId
        });
    }

    [HttpGet("volume")]
    public async Task<IActionResult> GetVolume(
        [FromQuery] int hours = 24,
        [FromQuery] long? computerId = null)
    {
        hours = Math.Clamp(hours, 1, 168);
        var from = DateTimeOffset.UtcNow.AddHours(-hours);

        var query = _db.WindowsEvents.Where(e => e.TimeCreated >= from);
        if (computerId.HasValue)
            query = query.Where(e => e.ComputerId == computerId.Value);

        // Load to memory first — SQLite cannot extract Year/Month/Day/Hour from stored ticks in SQL
        var rows = await query
            .Select(e => new { e.TimeCreated, e.Severity, e.IsAlerting })
            .ToListAsync();

        var data = rows
            .GroupBy(e => new
            {
                e.TimeCreated.UtcDateTime.Year,
                e.TimeCreated.UtcDateTime.Month,
                e.TimeCreated.UtcDateTime.Day,
                e.TimeCreated.UtcDateTime.Hour
            })
            .Select(g => new
            {
                hour = new DateTimeOffset(g.Key.Year, g.Key.Month, g.Key.Day, g.Key.Hour, 0, 0, TimeSpan.Zero),
                count = g.Count(),
                criticalCount = g.Count(e => e.Severity == Severity.Critical),
                highCount = g.Count(e => e.Severity == Severity.High),
                alertingCount = g.Count(e => e.IsAlerting)
            })
            .OrderBy(d => d.hour.Ticks)
            .ToList();

        return Ok(data);
    }

    [HttpGet("top-threats")]
    public async Task<IActionResult> GetTopThreats([FromQuery] int hours = 24)
    {
        hours = Math.Clamp(hours, 1, 168);
        var from = DateTimeOffset.UtcNow.AddHours(-hours);

        var threats = await _db.WindowsEvents
            .Where(e => e.TimeCreated >= from && e.ThreatCategory != ThreatCategory.None)
            .GroupBy(e => new { e.ThreatCategory, e.EventId })
            .Select(g => new
            {
                category = g.Key.ThreatCategory.ToString(),
                eventId = g.Key.EventId,
                count = g.Count(),
                computers = g.Select(e => e.ComputerId).Distinct().Count()
            })
            .OrderByDescending(t => t.count)
            .Take(20)
            .ToListAsync();

        return Ok(threats);
    }

    [HttpPost("pull")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> PullLastSixHours(
        [FromServices] WmiEventCollector wmiCollector)
    {
        // Use CancellationToken.None throughout — we must not cancel on client disconnect,
        // otherwise collected events are lost when the UI times out.
        var computers = await _db.Computers
            .Where(c => c.IsActive && c.IsManaged &&
                        c.CollectionState != CollectionState.Disabled &&
                        c.CollectionState != CollectionState.Paused)
            .ToListAsync(CancellationToken.None);

        if (!computers.Any())
            return Ok(new { computersPolled = 0, newEvents = 0, message = "No active managed computers" });

        var activeRules = await _db.EventRules
            .Where(r => r.IsEnabled)
            .ToListAsync(CancellationToken.None);

        if (!activeRules.Any())
            return Ok(new { computersPolled = 0, newEvents = 0, message = "No enabled event rules" });

        var rulesByKey = activeRules
            .GroupBy(r => (r.EventId, r.LogSource))
            .ToDictionary(g => g.Key, g => g.First());

        var totalNew = 0;
        var polled = 0;
        var errors = 0;

        using var outerCts = new CancellationTokenSource(TimeSpan.FromMinutes(5));

        foreach (var computer in computers)
        {
            try
            {
                using var perCts = CancellationTokenSource.CreateLinkedTokenSource(outerCts.Token);
                perCts.CancelAfter(TimeSpan.FromSeconds(60));

                // CollectLastHoursAsync handles all log types (classic WMI + Crimson via EventLogReader)
                // including Defender (Microsoft-Windows-Windows Defender/Operational)
                var events = await wmiCollector.CollectLastHoursAsync(computer, activeRules, 6, perCts.Token);
                polled++;

                if (events.Count == 0) continue;

                var recordIds = events.Select(e => e.RecordId).Distinct().ToList();
                var existingIds = (await _db.WindowsEvents
                    .Where(e => e.ComputerId == computer.Id && recordIds.Contains(e.RecordId))
                    .Select(e => e.RecordId)
                    .ToListAsync(CancellationToken.None)).ToHashSet();

                var newEvents = events.Where(e => !existingIds.Contains(e.RecordId)).ToList();
                if (newEvents.Count == 0) continue;

                var filteredEvents = new List<WindowsEvent>(newEvents.Count);
                foreach (var evt in newEvents)
                {
                    var rule = rulesByKey.TryGetValue((evt.EventId, evt.LogName), out var r1) ? r1
                        : activeRules.FirstOrDefault(r => r.EventId == evt.EventId);
                    if (rule != null)
                    {
                        if (!EventRuleHelper.MatchesIncludeFilter(evt, rule)) continue;
                        evt.Severity = rule.Severity;
                        evt.ThreatCategory = rule.ThreatCategory;
                        evt.MitreTechniqueId = rule.MitreTechniqueId;
                        evt.MitreTactic = rule.MitreTactic;
                        evt.MitreTechnique = rule.MitreTechnique;
                        evt.IsAlerting = EventRuleHelper.ShouldAlert(evt, rule);
                    }
                    evt.IsSuppressed = false;
                    evt.IsDeduplicated = false;
                    filteredEvents.Add(evt);
                }
                newEvents = filteredEvents;

                _db.WindowsEvents.AddRange(newEvents);
                totalNew += newEvents.Count;
            }
            catch (OperationCanceledException)
            {
                errors++;
                _logger.LogWarning("Pull timeout for {Host}", computer.Hostname);
            }
            catch (Exception ex)
            {
                errors++;
                _logger.LogWarning("Pull failed for {Host}: {Message}", computer.Hostname, ex.Message);
            }
        }

        if (totalNew > 0)
            await _db.SaveChangesAsync(CancellationToken.None);

        return Ok(new
        {
            computersPolled = polled,
            newEvents = totalNew,
            errors,
            message = $"Pulled {totalNew} new events from {polled} computers" +
                      (errors > 0 ? $" ({errors} errors)" : "")
        });
    }

}
