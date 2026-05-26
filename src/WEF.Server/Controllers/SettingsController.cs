using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/settings")]
[Authorize]
public class SettingsController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly IConfiguration _config;
    private readonly ILogger<SettingsController> _logger;

    public SettingsController(ApplicationDbContext db, IConfiguration config, ILogger<SettingsController> logger)
    {
        _db = db;
        _config = config;
        _logger = logger;
    }

    [HttpGet]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> GetSettings()
    {
        var settings = await _db.SystemConfigurations
            .Where(s => !s.IsEncrypted)
            .OrderBy(s => s.Key)
            .Select(s => new { s.Key, s.Value, s.Description, s.Category })
            .ToListAsync();
        return Ok(settings);
    }

    [HttpPut]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> UpdateSettings([FromBody] Dictionary<string, string> updates)
    {
        if (updates == null || updates.Count == 0)
            return BadRequest(new { error = "No settings provided" });

        var username = User.Identity?.Name ?? "system";
        var changed = new List<string>();
        foreach (var (key, value) in updates)
        {
            var setting = await _db.SystemConfigurations.FirstOrDefaultAsync(s => s.Key == key);
            if (setting != null && !setting.IsEncrypted)
            {
                setting.Value = value;
                setting.UpdatedAt = DateTimeOffset.UtcNow;
                setting.UpdatedBy = username;
                changed.Add(key);
            }
        }

        if (changed.Count > 0)
        {
            _db.AuditLogs.Add(new AuditLog
            {
                Action = AuditAction.ConfigurationChanged,
                Username = username,
                IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
                ResourceType = "SystemConfiguration",
                Success = true,
                Details = $"Updated {changed.Count} setting(s): {string.Join(", ", changed)}"
            });
        }

        await _db.SaveChangesAsync();
        _logger.LogInformation("Settings updated by {User}: {Keys}", username, string.Join(", ", changed));
        return Ok(new { message = "Settings updated" });
    }

    // --- IP Range Discovery ---

    [HttpGet("ip-ranges")]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> GetIpRanges()
    {
        var setting = await _db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.ip_ranges");
        var autoScan = await _db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.auto_scan");
        var interval = await _db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.scan_interval_minutes");

        var ranges = ParseRangeList(setting?.Value);

        return Ok(new
        {
            ranges,
            autoScan = autoScan?.Value == "true",
            scanIntervalMinutes = int.TryParse(interval?.Value, out var m) ? m : 60
        });
    }

    [HttpPost("ip-ranges")]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> AddIpRange([FromBody] IpRangeRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Range))
            return BadRequest(new { error = "Range is required" });

        if (!IsValidRange(req.Range.Trim()))
            return BadRequest(new { error = "Invalid IP range format. Use CIDR (192.168.1.0/24), range (192.168.1.1-192.168.1.254), or single IP." });

        var setting = await GetOrCreateSetting("discovery.ip_ranges", "", "Comma-separated list of IP ranges to scan");
        var ranges = ParseRangeList(setting.Value).ToList();

        if (ranges.Contains(req.Range.Trim(), StringComparer.OrdinalIgnoreCase))
            return Conflict(new { error = "Range already exists" });

        ranges.Add(req.Range.Trim());
        setting.Value = string.Join(",", ranges);
        setting.UpdatedAt = DateTimeOffset.UtcNow;
        setting.UpdatedBy = User.Identity?.Name ?? "system";
        await _db.SaveChangesAsync();

        return Ok(new { ranges });
    }

    [HttpDelete("ip-ranges/{range}")]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> RemoveIpRange(string range)
    {
        var decoded = Uri.UnescapeDataString(range);
        var setting = await _db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.ip_ranges");

        if (setting == null) return NotFound();

        var ranges = ParseRangeList(setting.Value)
            .Where(r => !r.Equals(decoded, StringComparison.OrdinalIgnoreCase))
            .ToList();

        setting.Value = string.Join(",", ranges);
        setting.UpdatedAt = DateTimeOffset.UtcNow;
        setting.UpdatedBy = User.Identity?.Name ?? "system";
        await _db.SaveChangesAsync();

        return Ok(new { ranges });
    }

    [HttpPut("ip-ranges/config")]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> UpdateScanConfig([FromBody] ScanConfigRequest req)
    {
        var username = User.Identity?.Name ?? "system";
        await UpsertSetting("discovery.auto_scan", req.AutoScan ? "true" : "false", username);
        await UpsertSetting("discovery.scan_interval_minutes", req.ScanIntervalMinutes.ToString(), username);
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("ip-ranges/scan")]
    [Authorize(Policy = "RequireAdmin")]
    public IActionResult TriggerScan(
        [FromServices] WEF.Collection.Engine.IpRangeDiscoveryEngine engine)
    {
        engine.TriggerScan();
        return Accepted(new { message = "IP range scan triggered" });
    }

    [HttpGet("ip-ranges/last-scan")]
    public async Task<IActionResult> GetLastScan()
    {
        var lastScan = await _db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.last_scan_at");
        var discovered = await _db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.last_scan_discovered");
        var scanning = await _db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.scanning");

        return Ok(new
        {
            lastScanAt = lastScan?.Value,
            discovered = int.TryParse(discovered?.Value, out var d) ? d : 0,
            isScanning = scanning?.Value == "true"
        });
    }

    private static string[] ParseRangeList(string? value)
        => string.IsNullOrWhiteSpace(value)
            ? Array.Empty<string>()
            : value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static bool IsValidRange(string range)
    {
        if (System.Net.IPAddress.TryParse(range, out _)) return true;

        if (range.Contains('/'))
        {
            var parts = range.Split('/');
            return parts.Length == 2
                && System.Net.IPAddress.TryParse(parts[0], out _)
                && int.TryParse(parts[1], out var prefix)
                && prefix >= 0 && prefix <= 32;
        }

        if (range.Contains('-'))
        {
            var parts = range.Split('-');
            return parts.Length == 2
                && System.Net.IPAddress.TryParse(parts[0].Trim(), out _)
                && System.Net.IPAddress.TryParse(parts[1].Trim(), out _);
        }

        return false;
    }

    private async Task<WEF.Core.Models.SystemConfiguration> GetOrCreateSetting(
        string key, string defaultValue, string description)
    {
        var setting = await _db.SystemConfigurations.FirstOrDefaultAsync(s => s.Key == key);
        if (setting == null)
        {
            setting = new WEF.Core.Models.SystemConfiguration
            {
                Key = key,
                Value = defaultValue,
                Description = description,
                Category = "Discovery",
                UpdatedAt = DateTimeOffset.UtcNow,
                UpdatedBy = "SYSTEM"
            };
            _db.SystemConfigurations.Add(setting);
        }
        return setting;
    }

    private async Task UpsertSetting(string key, string value, string updatedBy)
    {
        var setting = await _db.SystemConfigurations.FirstOrDefaultAsync(s => s.Key == key);
        if (setting != null)
        {
            setting.Value = value;
            setting.UpdatedAt = DateTimeOffset.UtcNow;
            setting.UpdatedBy = updatedBy;
        }
        else
        {
            _db.SystemConfigurations.Add(new WEF.Core.Models.SystemConfiguration
            {
                Key = key, Value = value, Category = "Discovery",
                UpdatedAt = DateTimeOffset.UtcNow,
                UpdatedBy = updatedBy
            });
        }
    }

    // ─── Database Path ─────────────────────────────────────────────────────────

    [HttpGet("db-path")]
    [Authorize(Policy = "RequireAdmin")]
    public IActionResult GetDbPath()
    {
        var path = _config["Database:Path"] ?? @"C:\SQL_DB\Event-Forwarding\wef.db";
        return Ok(new { path });
    }

    [HttpPut("db-path")]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> UpdateDbPath([FromBody] DbPathRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Path))
            return BadRequest(new { error = "Path is required" });

        var appSettingsPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        if (!System.IO.File.Exists(appSettingsPath))
            return StatusCode(500, new { error = $"appsettings.json not found at {appSettingsPath}" });

        try
        {
            var json = await System.IO.File.ReadAllTextAsync(appSettingsPath);
            var node = System.Text.Json.Nodes.JsonNode.Parse(json)!;
            node["Database"]!["Path"] = req.Path.Trim();
            var opts = new JsonSerializerOptions { WriteIndented = true };
            await System.IO.File.WriteAllTextAsync(appSettingsPath, node.ToJsonString(opts));

            _db.AuditLogs.Add(new AuditLog
            {
                Action = AuditAction.ConfigurationChanged,
                Username = User.Identity?.Name,
                IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
                ResourceType = "DatabasePath",
                OldValue = _config["Database:Path"],
                NewValue = req.Path.Trim(),
                Success = true,
                Details = $"Database path changed to '{req.Path.Trim()}'"
            });
            await _db.SaveChangesAsync();

            _logger.LogInformation("Database path updated to {Path} by {User}", req.Path, User.Identity?.Name);
            return Ok(new { message = "Database path saved. Server restart required for the change to take effect.", requiresRestart = true });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to update database path");
            return StatusCode(500, new { error = $"Failed to update appsettings.json: {ex.Message}" });
        }
    }

    public record IpRangeRequest(string Range);
    public record ScanConfigRequest(bool AutoScan, int ScanIntervalMinutes);
    public record DbPathRequest(string Path);
}
