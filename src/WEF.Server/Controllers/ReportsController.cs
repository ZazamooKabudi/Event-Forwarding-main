using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Core.Models;
using WEF.Data;
using WEF.Server.Services;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/reports")]
[Authorize(Policy = "RequireAdmin")]
public class ReportsController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ReportGeneratorService _reportService;
    private readonly ILogger<ReportsController> _logger;

    public ReportsController(ApplicationDbContext db, ReportGeneratorService reportService, ILogger<ReportsController> logger)
    {
        _db = db;
        _reportService = reportService;
        _logger = logger;
    }

    [HttpGet("settings")]
    public async Task<IActionResult> GetSettings()
    {
        var rows = await _db.SystemConfigurations
            .Where(s => s.Key.StartsWith("report."))
            .ToListAsync();

        string? Get(string key) => rows.FirstOrDefault(s => s.Key == key)?.Value;

        return Ok(new
        {
            enabled = Get("report.enabled") == "true",
            intervalDays = int.TryParse(Get("report.interval_days"), out var d) ? d : 1,
            outputPath = Get("report.output_path") ?? @"C:\Reports\WEF",
            lastGeneratedAt = Get("report.last_generated_at")
        });
    }

    [HttpPut("settings")]
    public async Task<IActionResult> UpdateSettings([FromBody] ReportSettingsRequest req)
    {
        if (req.IntervalDays < 1 || req.IntervalDays > 365)
            return BadRequest(new { error = "Interval must be between 1 and 365 days" });

        if (string.IsNullOrWhiteSpace(req.OutputPath))
            return BadRequest(new { error = "Output path is required" });

        var username = User.Identity?.Name ?? "system";

        await ReportGeneratorService.UpsertAsync(_db, "report.enabled", req.Enabled ? "true" : "false");
        await ReportGeneratorService.UpsertAsync(_db, "report.interval_days", req.IntervalDays.ToString());
        await ReportGeneratorService.UpsertAsync(_db, "report.output_path", req.OutputPath.Trim());

        _db.AuditLogs.Add(new AuditLog
        {
            Action = WEF.Core.Enums.AuditAction.ConfigurationChanged,
            Username = username,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            ResourceType = "ReportSettings",
            Success = true,
            Details = $"Report settings updated: enabled={req.Enabled}, interval={req.IntervalDays}d, path={req.OutputPath}"
        });

        await _db.SaveChangesAsync();
        _logger.LogInformation("Report settings updated by {User}", username);
        return Ok(new { message = "Report settings saved" });
    }

    [HttpPost("generate")]
    public IActionResult GenerateNow()
    {
        _reportService.TriggerNow();
        _logger.LogInformation("Manual report generation triggered by {User}", User.Identity?.Name);
        return Accepted(new { message = "Report generation started. Check the output folder shortly." });
    }

    public record ReportSettingsRequest(bool Enabled, int IntervalDays, string? OutputPath);
}
