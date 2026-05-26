using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Policy = RbacPolicies.RequireViewer)]
public class AlertsController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ILogger<AlertsController> _logger;

    public AlertsController(ApplicationDbContext db, ILogger<AlertsController> logger)
    {
        _db = db;
        _logger = logger;
    }

    [HttpGet]
    public async Task<IActionResult> GetAlerts(
        [FromQuery] AlertStatus? status,
        [FromQuery] Severity? severity,
        [FromQuery] long? computerId,
        [FromQuery] string? assignedTo,
        [FromQuery] ThreatCategory? threatCategory,
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] bool? unassigned,
        [FromQuery] string? search,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50)
    {
        pageSize = Math.Clamp(pageSize, 1, 500);

        var query = _db.Alerts.Include(a => a.Computer).AsQueryable();

        if (!string.IsNullOrWhiteSpace(search))
            query = query.Where(a => a.Title.Contains(search) || (a.Description != null && a.Description.Contains(search)));
        if (status.HasValue)
            query = query.Where(a => a.Status == status.Value);
        if (severity.HasValue)
            query = query.Where(a => a.Severity >= severity.Value);
        if (computerId.HasValue)
            query = query.Where(a => a.ComputerId == computerId.Value);
        if (!string.IsNullOrWhiteSpace(assignedTo))
            query = query.Where(a => a.AssignedTo == assignedTo.Trim());
        if (threatCategory.HasValue && threatCategory.Value != ThreatCategory.None)
            query = query.Where(a => a.ThreatCategory == threatCategory.Value);
        if (from.HasValue)
            query = query.Where(a => a.CreatedAt >= from.Value);
        if (to.HasValue)
            query = query.Where(a => a.CreatedAt <= to.Value);
        if (unassigned == true)
            query = query.Where(a => a.AssignedTo == null);

        var total = await query.CountAsync();
        var alerts = await query
            .OrderByDescending(a => a.Severity)
            .ThenByDescending(a => a.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(a => new
            {
                id = a.Id,
                title = a.Title,
                severity = a.Severity.ToString(),
                status = a.Status.ToString(),
                threatCategory = a.ThreatCategory.ToString(),
                computerHostname = a.Computer != null ? a.Computer.Hostname : null,
                computerId = a.ComputerId,
                subjectUser = a.SubjectUser,
                targetUser = a.TargetUser,
                mitreTactic = a.MitreTactic,
                mitreTechniqueId = a.MitreTechniqueId,
                riskScore = a.RiskScore,
                aiConfidence = a.AiConfidenceScore,
                assignedTo = a.AssignedTo,
                createdAt = a.CreatedAt,
                updatedAt = a.UpdatedAt,
                acknowledgedAt = a.AcknowledgedAt,
                isCorrelated = a.IsCorrelated,
                relatedEventCount = a.RelatedEventCount
            })
            .ToListAsync();

        return Ok(new { total, page, pageSize, data = alerts });
    }

    [HttpGet("{id:long}")]
    public async Task<IActionResult> GetById(long id)
    {
        var alert = await _db.Alerts
            .Include(a => a.Computer)
            .Include(a => a.EventRule)
            .Include(a => a.Comments)
            .FirstOrDefaultAsync(a => a.Id == id);

        if (alert == null) return NotFound();

        var relatedEvents = await _db.WindowsEvents
            .Where(e => e.AlertId == id)
            .OrderByDescending(e => e.TimeCreated)
            .Take(50)
            .Select(e => new
            {
                id = e.Id,
                eventId = e.EventId,
                time = e.TimeCreated,
                severity = e.Severity.ToString()
            })
            .ToListAsync();

        return Ok(new
        {
            id = alert.Id,
            title = alert.Title,
            description = alert.Description,
            severity = alert.Severity.ToString(),
            status = alert.Status.ToString(),
            threatCategory = alert.ThreatCategory.ToString(),
            computer = alert.Computer != null ? new { id = alert.Computer.Id, hostname = alert.Computer.Hostname } : null,
            ruleName = alert.EventRule?.Name,
            subjectUser = alert.SubjectUser,
            targetUser = alert.TargetUser,
            ipAddress = alert.IpAddress,
            mitreTactic = alert.MitreTactic,
            mitreTechnique = alert.MitreTechnique,
            mitreTechniqueId = alert.MitreTechniqueId,
            riskScore = alert.RiskScore,
            aiAnalysis = alert.AiAnalysis,
            aiRecommendedActions = alert.AiRecommendedActions,
            aiThreatHunting = alert.AiThreatHunting,
            aiConfidence = alert.AiConfidenceScore,
            assignedTo = alert.AssignedTo,
            acknowledgedBy = alert.AcknowledgedBy,
            resolvedBy = alert.ResolvedBy,
            resolutionNotes = alert.ResolutionNotes,
            createdAt = alert.CreatedAt,
            acknowledgedAt = alert.AcknowledgedAt,
            resolvedAt = alert.ResolvedAt,
            isCorrelated = alert.IsCorrelated,
            correlationId = alert.CorrelationId,
            relatedEventCount = alert.RelatedEventCount,
            relatedEvents,
            comments = alert.Comments.OrderBy(c => c.CreatedAt).Select(c => new
            {
                id = c.Id,
                author = c.AuthorUsername,
                content = c.Content,
                createdAt = c.CreatedAt
            })
        });
    }

    [HttpPost("{id:long}/acknowledge")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> Acknowledge(long id, [FromBody] AlertActionRequest? request = null)
    {
        var alert = await _db.Alerts.FindAsync(id);
        if (alert == null) return NotFound();

        if (alert.Status != AlertStatus.New && alert.Status != AlertStatus.Investigating)
            return BadRequest(new { error = $"Alert is already {alert.Status}" });

        alert.Status = AlertStatus.Acknowledged;
        alert.AcknowledgedBy = User.Identity?.Name;
        alert.AcknowledgedAt = DateTimeOffset.UtcNow;

        if (!string.IsNullOrWhiteSpace(request?.AssignTo))
            alert.AssignedTo = request.AssignTo.Trim();

        await _db.SaveChangesAsync();
        return Ok(new { message = "Alert acknowledged" });
    }

    [HttpPost("{id:long}/resolve")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> Resolve(long id, [FromBody] ResolveAlertRequest request)
    {
        var alert = await _db.Alerts.FindAsync(id);
        if (alert == null) return NotFound();

        alert.Status = AlertStatus.Resolved;
        alert.ResolvedBy = User.Identity?.Name;
        alert.ResolvedAt = DateTimeOffset.UtcNow;
        alert.ResolutionNotes = request.Notes?.Trim()[..Math.Min(request.Notes?.Trim().Length ?? 0, 2048)];
        await _db.SaveChangesAsync();

        return Ok(new { message = "Alert resolved" });
    }

    [HttpPost("{id:long}/false-positive")]
    [Authorize(Policy = RbacPolicies.RequireSeniorAnalyst)]
    public async Task<IActionResult> MarkFalsePositive(long id, [FromBody] ResolveAlertRequest request)
    {
        var alert = await _db.Alerts.FindAsync(id);
        if (alert == null) return NotFound();

        alert.Status = AlertStatus.FalsePositive;
        alert.ResolvedBy = User.Identity?.Name;
        alert.ResolvedAt = DateTimeOffset.UtcNow;
        alert.ResolutionNotes = request.Notes?.Trim();
        await _db.SaveChangesAsync();

        return Ok(new { message = "Alert marked as false positive" });
    }

    [HttpPost("{id:long}/assign")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> Assign(long id, [FromBody] AlertActionRequest request)
    {
        var alert = await _db.Alerts.FindAsync(id);
        if (alert == null) return NotFound();

        alert.AssignedTo = request.AssignTo?.Trim();
        await _db.SaveChangesAsync();

        return Ok(new { message = $"Alert assigned to {alert.AssignedTo}" });
    }

    [HttpPost("{id:long}/comments")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> AddComment(long id, [FromBody] AddCommentRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Content))
            return BadRequest(new { error = "Comment content required" });

        var alert = await _db.Alerts.FindAsync(id);
        if (alert == null) return NotFound();

        var comment = new AlertComment
        {
            AlertId = id,
            AuthorUsername = User.Identity?.Name ?? "unknown",
            Content = request.Content.Trim()[..Math.Min(request.Content.Trim().Length, 4096)]
        };

        _db.AlertComments.Add(comment);
        await _db.SaveChangesAsync();

        return CreatedAtAction(nameof(GetById), new { id },
            new { id = comment.Id, author = comment.AuthorUsername, content = comment.Content, createdAt = comment.CreatedAt });
    }

    [HttpGet("summary")]
    public async Task<IActionResult> GetSummary()
    {
        var newAlerts = await _db.Alerts.CountAsync(a => a.Status == AlertStatus.New);
        var critical = await _db.Alerts.CountAsync(a => a.Severity == Severity.Critical && a.Status == AlertStatus.New);
        var high = await _db.Alerts.CountAsync(a => a.Severity == Severity.High && a.Status == AlertStatus.New);
        var unassigned = await _db.Alerts.CountAsync(a =>
            a.Status == AlertStatus.New && a.AssignedTo == null);

        var today = DateTimeOffset.UtcNow.Date;
        var todayCount = await _db.Alerts.CountAsync(a => a.CreatedAt >= today);

        var byCategory = await _db.Alerts
            .Where(a => a.Status == AlertStatus.New || a.Status == AlertStatus.Acknowledged)
            .GroupBy(a => a.ThreatCategory)
            .Select(g => new { Category = g.Key.ToString(), Count = g.Count() })
            .ToListAsync();

        return Ok(new { newAlerts, critical, high, unassigned, todayCount, byCategory });
    }
}

public record AlertActionRequest(string? AssignTo = null);
public record ResolveAlertRequest(string? Notes = null);
public record AddCommentRequest(string Content = "");
