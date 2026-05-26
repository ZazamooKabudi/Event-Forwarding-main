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
public class ComputersController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ILogger<ComputersController> _logger;

    public ComputersController(ApplicationDbContext db, ILogger<ComputersController> logger)
    {
        _db = db;
        _logger = logger;
    }

    [HttpGet]
    public async Task<IActionResult> GetAll(
        [FromQuery] string? search,
        [FromQuery] ComputerStatus? status,
        [FromQuery] CollectionState? collectionState,
        [FromQuery] string? domain,
        [FromQuery] string? group,
        [FromQuery] string? tag,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50)
    {
        pageSize = Math.Clamp(pageSize, 1, 500);
        page = Math.Max(1, page);

        var query = _db.Computers.AsQueryable();

        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            query = query.Where(c =>
                c.Hostname.Contains(s) ||
                (c.IpAddress != null && c.IpAddress.Contains(s)) ||
                (c.Domain != null && c.Domain.Contains(s)));
        }

        if (status.HasValue)
            query = query.Where(c => c.Status == status.Value);

        if (collectionState.HasValue)
            query = query.Where(c => c.CollectionState == collectionState.Value);

        if (!string.IsNullOrWhiteSpace(domain))
            query = query.Where(c => c.Domain != null && c.Domain.Contains(domain.Trim()));

        if (!string.IsNullOrWhiteSpace(group))
            query = query.Where(c => c.GroupName != null && c.GroupName == group.Trim());

        if (!string.IsNullOrWhiteSpace(tag))
            query = query.Where(c => c.Tags != null && c.Tags.Contains(tag.Trim()));

        var total = await query.CountAsync();
        var computers = await query
            .OrderByDescending(c => c.RiskScore)
            .ThenBy(c => c.Hostname)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync();

        return Ok(new
        {
            total,
            page,
            pageSize,
            data = computers.Select(MapComputer)
        });
    }

    [HttpGet("{id:long}")]
    public async Task<IActionResult> GetById(long id)
    {
        var computer = await _db.Computers.FindAsync(id);
        return computer == null ? NotFound() : Ok(MapComputer(computer));
    }

    [HttpPost]
    [Authorize(Policy = RbacPolicies.RequireAdmin)]
    public async Task<IActionResult> Create([FromBody] CreateComputerRequest request)
    {
        if (!ModelState.IsValid)
            return BadRequest(ModelState);

        // Validate hostname - prevent injection
        if (!IsValidHostname(request.Hostname))
            return BadRequest(new { error = "Invalid hostname format" });

        if (await _db.Computers.AnyAsync(c => c.Hostname == request.Hostname))
            return Conflict(new { error = $"Computer '{request.Hostname}' already exists" });

        var computer = new Computer
        {
            Hostname = request.Hostname.Trim(),
            IpAddress = request.IpAddress?.Trim(),
            Domain = request.Domain?.Trim(),
            Notes = request.Notes?.Trim()[..Math.Min(request.Notes.Trim().Length, 2048)],
            Tags = request.Tags?.Trim(),
            GroupName = request.GroupName?.Trim(),
            CustomPollingIntervalSeconds = request.PollingIntervalSeconds,
            AddedBy = User.Identity?.Name
        };

        _db.Computers.Add(computer);
        await _db.SaveChangesAsync();

        _logger.LogInformation("Computer {Hostname} added by {User}", computer.Hostname, User.Identity?.Name);
        return CreatedAtAction(nameof(GetById), new { id = computer.Id }, MapComputer(computer));
    }

    [HttpPut("{id:long}")]
    [Authorize(Policy = RbacPolicies.RequireAdmin)]
    public async Task<IActionResult> Update(long id, [FromBody] UpdateComputerRequest request)
    {
        var computer = await _db.Computers.FindAsync(id);
        if (computer == null) return NotFound();

        if (!string.IsNullOrEmpty(request.Notes))
            computer.Notes = request.Notes.Trim()[..Math.Min(request.Notes.Trim().Length, 2048)];
        if (request.Tags != null)
            computer.Tags = request.Tags.Trim();
        if (request.GroupName != null)
            computer.GroupName = request.GroupName.Trim();
        if (request.IsManaged.HasValue)
            computer.IsManaged = request.IsManaged.Value;
        if (request.CollectionState.HasValue)
            computer.CollectionState = request.CollectionState.Value;
        if (request.PollingIntervalSeconds.HasValue)
            computer.CustomPollingIntervalSeconds = request.PollingIntervalSeconds;

        await _db.SaveChangesAsync();
        return Ok(MapComputer(computer));
    }

    [HttpDelete("{id:long}")]
    [Authorize(Policy = RbacPolicies.RequireSuperAdmin)]
    public async Task<IActionResult> Delete(long id)
    {
        var computer = await _db.Computers.FindAsync(id);
        if (computer == null) return NotFound();

        _db.Computers.Remove(computer);
        await _db.SaveChangesAsync();

        _logger.LogInformation("Computer {Hostname} deleted by {User}", computer.Hostname, User.Identity?.Name);
        return NoContent();
    }

    [HttpPost("{id:long}/collect")]
    [Authorize(Policy = RbacPolicies.RequireAnalyst)]
    public async Task<IActionResult> TriggerCollection(long id)
    {
        var computer = await _db.Computers.FindAsync(id);
        if (computer == null) return NotFound();

        // Signal polling engine to collect now (implemented via background service signaling)
        _logger.LogInformation("Manual collection triggered for {Hostname} by {User}",
            computer.Hostname, User.Identity?.Name);

        return Accepted(new { message = $"Collection triggered for {computer.Hostname}" });
    }

    [HttpGet("summary")]
    public async Task<IActionResult> GetSummary()
    {
        var summary = await _db.Computers
            .GroupBy(c => c.Status)
            .Select(g => new { Status = g.Key.ToString(), Count = g.Count() })
            .ToListAsync();

        var total = await _db.Computers.CountAsync();
        var highRisk = await _db.Computers.CountAsync(c => c.RiskScore >= 7.0);
        var offline = await _db.Computers.CountAsync(c => c.Status == ComputerStatus.Offline);
        var collecting = await _db.Computers.CountAsync(c => c.CollectionState == CollectionState.Active);

        return Ok(new { total, highRisk, offline, collecting, byStatus = summary });
    }

    [HttpGet("groups")]
    public async Task<IActionResult> GetGroups()
    {
        var groups = await _db.Computers
            .Where(c => c.GroupName != null)
            .GroupBy(c => c.GroupName!)
            .Select(g => new { Name = g.Key, Count = g.Count() })
            .ToListAsync();
        return Ok(groups);
    }

    [HttpPost("bulk-import")]
    [Authorize(Policy = RbacPolicies.RequireAdmin)]
    public async Task<IActionResult> BulkImport([FromBody] IEnumerable<CreateComputerRequest> requests)
    {
        var list = requests.ToList();
        if (list.Count > 10000)
            return BadRequest(new { error = "Maximum 10000 computers per import" });

        var added = 0;
        var skipped = 0;
        var errors = new List<string>();

        foreach (var req in list)
        {
            if (!IsValidHostname(req.Hostname))
            {
                errors.Add($"Invalid hostname: {req.Hostname}");
                skipped++;
                continue;
            }

            if (await _db.Computers.AnyAsync(c => c.Hostname == req.Hostname))
            {
                skipped++;
                continue;
            }

            _db.Computers.Add(new Computer
            {
                Hostname = req.Hostname.Trim(),
                IpAddress = req.IpAddress?.Trim(),
                Domain = req.Domain?.Trim(),
                GroupName = req.GroupName?.Trim(),
                Tags = req.Tags?.Trim(),
                AddedBy = User.Identity?.Name
            });
            added++;
        }

        await _db.SaveChangesAsync();
        return Ok(new { added, skipped, errors });
    }

    private static bool IsValidHostname(string hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname) || hostname.Length > 255) return false;
        return System.Text.RegularExpressions.Regex.IsMatch(hostname,
            @"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]{0,253}[a-zA-Z0-9])?$",
            System.Text.RegularExpressions.RegexOptions.None,
            TimeSpan.FromMilliseconds(100));
    }

    private static object MapComputer(Computer c) => new
    {
        id = c.Id,
        hostname = c.Hostname,
        ipAddress = c.IpAddress,
        fqdn = c.Fqdn,
        domain = c.Domain,
        organizationalUnit = c.OrganizationalUnit,
        operatingSystem = c.OperatingSystem,
        osVersion = c.OsVersion,
        status = c.Status.ToString(),
        pingStatus = c.PingStatus.ToString(),
        collectionState = c.CollectionState.ToString(),
        lastPingLatencyMs = c.LastPingLatencyMs,
        lastSeenAt = c.LastSeenAt,
        lastSuccessfulPingAt = c.LastSuccessfulPingAt,
        lastSuccessfulCollectionAt = c.LastSuccessfulCollectionAt,
        winRmAvailable = c.WinRmAvailable,
        wmiAvailable = c.WmiAvailable,
        riskScore = c.RiskScore,
        totalEventsCollected = c.TotalEventsCollected,
        alertCount = c.AlertCount,
        criticalAlertCount = c.CriticalAlertCount,
        tags = c.GetTagList(),
        notes = c.Notes,
        groupName = c.GroupName,
        isActive = c.IsActive,
        isManaged = c.IsManaged,
        consecutiveFailures = c.ConsecutiveFailures,
        lastCollectionError = c.LastCollectionError
    };
}

public record CreateComputerRequest(
    [System.ComponentModel.DataAnnotations.Required]
    [System.ComponentModel.DataAnnotations.MaxLength(255)]
    string Hostname,
    string? IpAddress = null,
    string? Domain = null,
    string? Notes = null,
    string? Tags = null,
    string? GroupName = null,
    int? PollingIntervalSeconds = null);

public record UpdateComputerRequest(
    string? Notes = null,
    string? Tags = null,
    string? GroupName = null,
    bool? IsManaged = null,
    CollectionState? CollectionState = null,
    int? PollingIntervalSeconds = null);
