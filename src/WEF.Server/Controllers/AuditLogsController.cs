using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Core.Enums;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/audit-logs")]
[Authorize(Policy = RbacPolicies.RequireAdmin)]
public class AuditLogsController : ControllerBase
{
    private readonly ApplicationDbContext _db;

    public AuditLogsController(ApplicationDbContext db) => _db = db;

    [HttpGet]
    public async Task<IActionResult> GetAuditLogs(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50,
        [FromQuery] string? action = null,
        [FromQuery] string? username = null,
        [FromQuery] bool? successOnly = null,
        [FromQuery] DateTimeOffset? from = null,
        [FromQuery] DateTimeOffset? to = null)
    {
        pageSize = Math.Clamp(pageSize, 10, 200);
        page = Math.Max(1, page);

        var query = _db.AuditLogs.AsQueryable();

        if (!string.IsNullOrWhiteSpace(action) && Enum.TryParse<AuditAction>(action, true, out var parsedAction))
            query = query.Where(l => l.Action == parsedAction);

        if (!string.IsNullOrWhiteSpace(username))
            query = query.Where(l => l.Username != null && l.Username.Contains(username));

        if (successOnly.HasValue)
            query = query.Where(l => l.Success == successOnly.Value);

        if (from.HasValue)
            query = query.Where(l => l.Timestamp >= from.Value);

        if (to.HasValue)
            query = query.Where(l => l.Timestamp <= to.Value);

        var total = await query.CountAsync();

        var logs = await query
            .OrderByDescending(l => l.Timestamp)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(l => new
            {
                l.Id,
                action = l.Action.ToString(),
                l.Username,
                l.IpAddress,
                l.ResourceType,
                l.ResourceId,
                l.Details,
                l.OldValue,
                l.NewValue,
                l.Success,
                l.ErrorMessage,
                l.Timestamp,
                l.UserAgent,
                l.CorrelationId
            })
            .ToListAsync();

        return Ok(new
        {
            total,
            page,
            pageSize,
            pages = (int)Math.Ceiling(total / (double)pageSize),
            logs
        });
    }

    [HttpGet("actions")]
    public IActionResult GetActions() =>
        Ok(Enum.GetNames<AuditAction>().OrderBy(n => n));

    [HttpGet("summary")]
    public async Task<IActionResult> GetSummary([FromQuery] int hours = 24)
    {
        hours = Math.Clamp(hours, 1, 720);
        var from = DateTimeOffset.UtcNow.AddHours(-hours);

        var total = await _db.AuditLogs.CountAsync(l => l.Timestamp >= from);
        var failures = await _db.AuditLogs.CountAsync(l => l.Timestamp >= from && !l.Success);
        var uniqueUsers = await _db.AuditLogs
            .Where(l => l.Timestamp >= from && l.Username != null)
            .Select(l => l.Username).Distinct().CountAsync();

        var byAction = await _db.AuditLogs
            .Where(l => l.Timestamp >= from)
            .GroupBy(l => l.Action)
            .Select(g => new { action = g.Key.ToString(), count = g.Count() })
            .OrderByDescending(g => g.count)
            .Take(10)
            .ToListAsync();

        var recentFailures = await _db.AuditLogs
            .Where(l => l.Timestamp >= from && !l.Success)
            .OrderByDescending(l => l.Timestamp)
            .Take(10)
            .Select(l => new
            {
                l.Id,
                action = l.Action.ToString(),
                l.Username,
                l.IpAddress,
                l.ErrorMessage,
                l.Timestamp
            })
            .ToListAsync();

        return Ok(new { total, failures, uniqueUsers, byAction, recentFailures });
    }
}
