using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/event-rules")]
[Authorize]
public class EventRulesController : ControllerBase
{
    private readonly ApplicationDbContext _db;

    public EventRulesController(ApplicationDbContext db) => _db = db;

    [HttpGet]
    [Authorize(Policy = RbacPolicies.RequireViewer)]
    public async Task<IActionResult> GetAll([FromQuery] bool? enabled = null, [FromQuery] string? search = null)
    {
        var query = _db.EventRules.AsQueryable();
        if (enabled.HasValue)
            query = query.Where(r => r.IsEnabled == enabled.Value);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            query = query.Where(r => r.Name.Contains(s) || r.EventId.ToString() == s ||
                (r.Description != null && r.Description.Contains(s)));
        }

        var rules = await query
            .OrderBy(r => r.LogSource).ThenBy(r => r.EventId)
            .Select(r => new {
                r.Id, r.Name, r.Description, r.EventId, r.LogSource,
                severity = r.Severity.ToString(),
                threatCategory = r.ThreatCategory.ToString(),
                r.MitreTechniqueId, r.MitreTactic, r.IsEnabled, r.IsBuiltIn,
                r.GeneratesAlert, r.RiskScore, r.TotalMatches, r.LastMatchedAt,
                r.CreatedAt, r.UpdatedAt
            })
            .ToListAsync();

        return Ok(rules);
    }

    [HttpGet("{id:long}")]
    [Authorize(Policy = RbacPolicies.RequireViewer)]
    public async Task<IActionResult> GetById(long id)
    {
        var rule = await _db.EventRules.FindAsync(id);
        if (rule == null) return NotFound();
        return Ok(new {
            rule.Id, rule.Name, rule.Description, rule.EventId, rule.LogSource,
            severity = rule.Severity.ToString(),
            threatCategory = rule.ThreatCategory.ToString(),
            rule.MitreTechniqueId, rule.MitreTactic, rule.IsEnabled, rule.IsBuiltIn,
            rule.GeneratesAlert, rule.RiskScore
        });
    }

    [HttpPost]
    [Authorize(Policy = RbacPolicies.RequireAdmin)]
    public async Task<IActionResult> Create([FromBody] EventRuleRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Name))
            return BadRequest(new { error = "Name is required" });
        if (req.EventId is <= 0 or > 99999)
            return BadRequest(new { error = "Event ID must be between 1 and 99999" });

        var rule = new EventRule
        {
            Name = req.Name.Trim(),
            Description = req.Description?.Trim(),
            EventId = req.EventId,
            LogSource = string.IsNullOrWhiteSpace(req.LogSource) ? "Security" : req.LogSource.Trim(),
            Severity = Enum.TryParse<Severity>(req.Severity, true, out var sev) ? sev : Severity.Medium,
            ThreatCategory = Enum.TryParse<ThreatCategory>(req.ThreatCategory, true, out var cat) ? cat : ThreatCategory.None,
            MitreTechniqueId = req.MitreTechniqueId?.Trim(),
            MitreTactic = req.MitreTactic?.Trim(),
            IsEnabled = req.IsEnabled,
            GeneratesAlert = req.GeneratesAlert,
            RiskScore = Math.Clamp(req.RiskScore, 0, 10),
            IsBuiltIn = false,
            CreatedBy = User.Identity?.Name ?? "system",
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.EventRules.Add(rule);
        await _db.SaveChangesAsync();
        return Created($"/api/event-rules/{rule.Id}", new { rule.Id });
    }

    [HttpPut("{id:long}")]
    [Authorize(Policy = RbacPolicies.RequireAdmin)]
    public async Task<IActionResult> Update(long id, [FromBody] EventRuleRequest req)
    {
        var rule = await _db.EventRules.FindAsync(id);
        if (rule == null) return NotFound();
        if (string.IsNullOrWhiteSpace(req.Name))
            return BadRequest(new { error = "Name is required" });

        rule.Name = req.Name.Trim();
        rule.Description = req.Description?.Trim();
        rule.EventId = req.EventId;
        rule.LogSource = string.IsNullOrWhiteSpace(req.LogSource) ? "Security" : req.LogSource.Trim();
        rule.Severity = Enum.TryParse<Severity>(req.Severity, true, out var sev) ? sev : Severity.Medium;
        rule.ThreatCategory = Enum.TryParse<ThreatCategory>(req.ThreatCategory, true, out var cat) ? cat : ThreatCategory.None;
        rule.MitreTechniqueId = req.MitreTechniqueId?.Trim();
        rule.MitreTactic = req.MitreTactic?.Trim();
        rule.IsEnabled = req.IsEnabled;
        rule.GeneratesAlert = req.GeneratesAlert;
        rule.RiskScore = Math.Clamp(req.RiskScore, 0, 10);
        rule.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync();
        return Ok(new { rule.Id });
    }

    [HttpPatch("{id:long}/toggle")]
    [Authorize(Policy = RbacPolicies.RequireAdmin)]
    public async Task<IActionResult> Toggle(long id)
    {
        var rule = await _db.EventRules.FindAsync(id);
        if (rule == null) return NotFound();
        rule.IsEnabled = !rule.IsEnabled;
        rule.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync();
        return Ok(new { rule.Id, rule.IsEnabled });
    }

    [HttpDelete("{id:long}")]
    [Authorize(Policy = RbacPolicies.RequireAdmin)]
    public async Task<IActionResult> Delete(long id)
    {
        var rule = await _db.EventRules.FindAsync(id);
        if (rule == null) return NotFound();
        if (rule.IsBuiltIn)
            return BadRequest(new { error = "Built-in rules cannot be deleted. Disable them instead." });
        _db.EventRules.Remove(rule);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    public record EventRuleRequest(
        string Name,
        string? Description,
        int EventId,
        string? LogSource,
        string? Severity,
        string? ThreatCategory,
        string? MitreTechniqueId,
        string? MitreTactic,
        bool IsEnabled,
        bool GeneratesAlert,
        double RiskScore
    );
}
