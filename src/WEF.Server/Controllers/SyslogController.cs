using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Collection.Engine;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/syslog")]
[Authorize(Policy = RbacPolicies.RequireViewer)]
public class SyslogController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly SyslogListenerService _listener;

    public SyslogController(ApplicationDbContext db, SyslogListenerService listener)
    {
        _db = db;
        _listener = listener;
    }

    // ─── Status ──────────────────────────────────────────────────────────────

    [HttpGet("status")]
    public IActionResult GetStatus() => Ok(new
    {
        isListening = _listener.IsListening,
        listenerError = _listener.ListenerError,
        totalReceived = _listener.TotalReceived,
        totalMatched = _listener.TotalMatched,
        totalFilesWritten = _listener.TotalFilesWritten,
        lastReceivedAt = _listener.LastReceivedAt
    });

    // ─── Rules ───────────────────────────────────────────────────────────────

    [HttpGet("rules")]
    public async Task<IActionResult> GetRules([FromQuery] string subsystem = "DeviceControl")
    {
        if (!Enum.TryParse<SyslogSubsystem>(subsystem, true, out var sub))
            return BadRequest("Invalid subsystem");

        var rules = await _db.SyslogRules
            .Where(r => r.SubsystemType == sub)
            .OrderBy(r => r.Priority)
            .ToListAsync();

        return Ok(rules);
    }

    [HttpPost("rules")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> CreateRule([FromBody] SyslogRuleRequest req)
    {
        if (!Enum.TryParse<SyslogSubsystem>(req.SubsystemType, true, out var sub))
            return BadRequest("Invalid subsystem");

        var rule = new SyslogRule
        {
            SubsystemType = sub,
            Name = req.Name,
            Description = req.Description,
            Keywords = req.Keywords ?? string.Empty,
            RequireAllKeywords = req.RequireAllKeywords,
            FileContentPrefix = req.FileContentPrefix,
            OutputPath = req.OutputPath,
            FileNamePrefix = req.FileNamePrefix,
            IsEnabled = req.IsEnabled,
            Priority = req.Priority,
            ContinueMatching = req.ContinueMatching,
            CreatedBy = User.Identity?.Name
        };

        _db.SyslogRules.Add(rule);
        await _db.SaveChangesAsync();
        _listener.InvalidateRuleCache();

        return CreatedAtAction(nameof(GetRules), new { subsystem = req.SubsystemType }, rule);
    }

    [HttpPut("rules/{id:long}")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> UpdateRule(long id, [FromBody] SyslogRuleRequest req)
    {
        var rule = await _db.SyslogRules.FindAsync(id);
        if (rule == null) return NotFound();

        rule.Name = req.Name;
        rule.Description = req.Description;
        rule.Keywords = req.Keywords ?? string.Empty;
        rule.RequireAllKeywords = req.RequireAllKeywords;
        rule.FileContentPrefix = req.FileContentPrefix;
        rule.OutputPath = req.OutputPath;
        rule.FileNamePrefix = req.FileNamePrefix;
        rule.IsEnabled = req.IsEnabled;
        rule.Priority = req.Priority;
        rule.ContinueMatching = req.ContinueMatching;
        rule.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync();
        _listener.InvalidateRuleCache();

        return Ok(rule);
    }

    [HttpDelete("rules/{id:long}")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> DeleteRule(long id)
    {
        var rule = await _db.SyslogRules.FindAsync(id);
        if (rule == null) return NotFound();

        _db.SyslogRules.Remove(rule);
        await _db.SaveChangesAsync();
        _listener.InvalidateRuleCache();

        return NoContent();
    }

    // ─── Events ──────────────────────────────────────────────────────────────

    [HttpGet("events")]
    public async Task<IActionResult> GetEvents(
        [FromQuery] string? subsystem = null,
        [FromQuery] bool? matchedOnly = null,
        [FromQuery] string? sourceIp = null,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50)
    {
        pageSize = Math.Clamp(pageSize, 10, 200);
        page = Math.Max(1, page);

        var q = _db.SyslogEntries.AsQueryable();

        if (!string.IsNullOrEmpty(subsystem) && Enum.TryParse<SyslogSubsystem>(subsystem, true, out var sub))
            q = q.Where(e => e.SubsystemType == sub);

        if (matchedOnly == true)
            q = q.Where(e => e.MatchedRuleId != null);

        if (!string.IsNullOrEmpty(sourceIp))
            q = q.Where(e => e.SourceIp == sourceIp);

        var total = await q.CountAsync();
        var events = await q
            .OrderByDescending(e => e.ReceivedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(e => new
            {
                e.Id, subsystem = e.SubsystemType.ToString(),
                e.SourceIp, e.SourcePort, e.ReceivedAt,
                e.Hostname, e.AppName,
                e.SyslogFacility, e.SyslogSeverityLevel,
                e.Message, e.RawMessage,
                e.MatchedRuleId, e.WasWrittenToFile,
                e.OutputFilePath, e.ProcessingError
            })
            .ToListAsync();

        return Ok(new
        {
            total,
            page,
            pageSize,
            pages = (int)Math.Ceiling(total / (double)pageSize),
            events
        });
    }

    // ─── Stats ────────────────────────────────────────────────────────────────

    [HttpGet("stats")]
    public async Task<IActionResult> GetStats([FromQuery] int hours = 24)
    {
        hours = Math.Clamp(hours, 1, 720);
        var from = DateTimeOffset.UtcNow.AddHours(-hours);

        var dcTotal = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= from && e.SubsystemType == SyslogSubsystem.DeviceControl);
        var dcMatched = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= from && e.SubsystemType == SyslogSubsystem.DeviceControl && e.MatchedRuleId != null);
        var dcFiles = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= from && e.SubsystemType == SyslogSubsystem.DeviceControl && e.WasWrittenToFile);

        var avTotal = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= from && e.SubsystemType == SyslogSubsystem.AntiVirus);
        var avMatched = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= from && e.SubsystemType == SyslogSubsystem.AntiVirus && e.MatchedRuleId != null);
        var avFiles = await _db.SyslogEntries.CountAsync(e => e.ReceivedAt >= from && e.SubsystemType == SyslogSubsystem.AntiVirus && e.WasWrittenToFile);

        var dcRules = await _db.SyslogRules.CountAsync(r => r.SubsystemType == SyslogSubsystem.DeviceControl && r.IsEnabled);
        var avRules = await _db.SyslogRules.CountAsync(r => r.SubsystemType == SyslogSubsystem.AntiVirus && r.IsEnabled);

        return Ok(new
        {
            deviceControl = new { total = dcTotal, matched = dcMatched, filesWritten = dcFiles, activeRules = dcRules },
            antiVirus = new { total = avTotal, matched = avMatched, filesWritten = avFiles, activeRules = avRules }
        });
    }
}

public record SyslogRuleRequest(
    string SubsystemType,
    string Name,
    string? Description,
    string? Keywords,
    bool RequireAllKeywords,
    string? FileContentPrefix,
    string OutputPath,
    string? FileNamePrefix,
    bool IsEnabled,
    int Priority,
    bool ContinueMatching);
