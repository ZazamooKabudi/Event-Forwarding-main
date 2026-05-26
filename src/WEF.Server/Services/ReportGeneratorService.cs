using Microsoft.EntityFrameworkCore;
using System.Text;
using WEF.Core.Enums;
using WEF.Data;

namespace WEF.Server.Services;

public class ReportGeneratorService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<ReportGeneratorService> _logger;
    private volatile bool _triggerNow;

    public ReportGeneratorService(IServiceScopeFactory scopeFactory, ILogger<ReportGeneratorService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    public void TriggerNow() => _triggerNow = true;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Wait 2 minutes after startup before first check
        await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                bool forced = _triggerNow;
                if (forced) _triggerNow = false;
                await GenerateIfDueAsync(forced, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Report generation cycle failed");
            }

            await Task.Delay(TimeSpan.FromHours(1), stoppingToken);
        }
    }

    private async Task GenerateIfDueAsync(bool force, CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var settings = await LoadSettingsAsync(db, ct);

        if (!settings.Enabled && !force) return;
        if (string.IsNullOrWhiteSpace(settings.OutputPath)) return;
        if (settings.IntervalDays <= 0) return;

        if (!force)
        {
            var elapsed = settings.LastGeneratedAt.HasValue
                ? (DateTimeOffset.UtcNow - settings.LastGeneratedAt.Value).TotalDays
                : double.MaxValue;
            if (elapsed < settings.IntervalDays) return;
        }

        var to = DateTimeOffset.UtcNow;
        var from = to.AddDays(-settings.IntervalDays);

        _logger.LogInformation("Generating report: {From:u} → {To:u}, path: {Path}",
            from, to, settings.OutputPath);

        var content = await BuildReportAsync(db, from, to, settings.IntervalDays, ct);
        var fileName = $"WEF_Report_{from:yyyyMMdd}_{to:yyyyMMdd_HHmm}.txt";
        var fullPath = Path.Combine(settings.OutputPath, fileName);

        Directory.CreateDirectory(settings.OutputPath);
        await File.WriteAllTextAsync(fullPath, content, Encoding.UTF8, ct);

        await UpsertAsync(db, "report.last_generated_at", to.ToString("O"));
        await db.SaveChangesAsync(ct);

        _logger.LogInformation("Report written: {Path}", fullPath);
    }

    private static async Task<ReportConfig> LoadSettingsAsync(ApplicationDbContext db, CancellationToken ct)
    {
        var rows = await db.SystemConfigurations
            .Where(s => s.Key.StartsWith("report."))
            .ToListAsync(ct);

        string? Get(string key) => rows.FirstOrDefault(s => s.Key == key)?.Value;

        return new ReportConfig(
            Get("report.enabled") == "true",
            int.TryParse(Get("report.interval_days"), out var d) ? d : 1,
            Get("report.output_path") ?? "",
            DateTimeOffset.TryParse(Get("report.last_generated_at"), out var dt) ? dt : null
        );
    }

    public static async Task UpsertAsync(ApplicationDbContext db, string key, string value)
    {
        var s = await db.SystemConfigurations.FirstOrDefaultAsync(x => x.Key == key);
        if (s != null)
        {
            s.Value = value;
            s.UpdatedAt = DateTimeOffset.UtcNow;
        }
        else
        {
            db.SystemConfigurations.Add(new WEF.Core.Models.SystemConfiguration
            {
                Key = key,
                Value = value,
                Category = "Reports",
                Description = key,
                UpdatedAt = DateTimeOffset.UtcNow,
                UpdatedBy = "SYSTEM"
            });
        }
    }

    private static async Task<string> BuildReportAsync(
        ApplicationDbContext db, DateTimeOffset from, DateTimeOffset to, int days, CancellationToken ct)
    {
        var sb = new StringBuilder();
        const string Sep = "================================================================================";
        const string Thin = "--------------------------------------------------------------------------------";

        sb.AppendLine(Sep);
        sb.AppendLine("  EVENT FORWARDING MONITOR — SUMMARY REPORT");
        sb.AppendLine(Sep);
        sb.AppendLine($"  Generated  : {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm} UTC");
        sb.AppendLine($"  Period     : {from:yyyy-MM-dd HH:mm} UTC  →  {to:yyyy-MM-dd HH:mm} UTC");
        sb.AppendLine($"  Span       : {days} day{(days == 1 ? "" : "s")}");
        sb.AppendLine(Sep);
        sb.AppendLine();

        // ── Windows Events ──────────────────────────────────────────────────────
        var totalEvents = await db.WindowsEvents
            .CountAsync(e => e.TimeCreated >= from && e.TimeCreated <= to, ct);

        var bySeverity = await db.WindowsEvents
            .Where(e => e.TimeCreated >= from && e.TimeCreated <= to)
            .GroupBy(e => e.Severity)
            .Select(g => new { Sev = g.Key, Count = g.Count() })
            .ToListAsync(ct);

        var topEventIds = await db.WindowsEvents
            .Where(e => e.TimeCreated >= from && e.TimeCreated <= to)
            .GroupBy(e => e.EventId)
            .Select(g => new { Id = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(10)
            .ToListAsync(ct);

        var topHosts = await db.WindowsEvents
            .Where(e => e.TimeCreated >= from && e.TimeCreated <= to)
            .Join(db.Computers, e => e.ComputerId, c => c.Id, (_, c) => c.Hostname)
            .GroupBy(h => h)
            .Select(g => new { Host = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(10)
            .ToListAsync(ct);

        sb.AppendLine(Thin);
        sb.AppendLine("  WINDOWS EVENTS");
        sb.AppendLine(Thin);
        sb.AppendLine($"  Total Events          {totalEvents,10:N0}");
        foreach (var sev in new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Informational })
        {
            var cnt = bySeverity.FirstOrDefault(s => s.Sev == sev)?.Count ?? 0;
            sb.AppendLine($"    {sev,-18}    {cnt,8:N0}");
        }

        if (topEventIds.Any())
        {
            sb.AppendLine();
            sb.AppendLine("  Top 10 Event IDs:");
            foreach (var ev in topEventIds)
                sb.AppendLine($"    {ev.Id,-8}              {ev.Count,8:N0}");
        }

        if (topHosts.Any())
        {
            sb.AppendLine();
            sb.AppendLine("  Top 10 Source Hosts:");
            foreach (var h in topHosts)
                sb.AppendLine($"    {(h.Host ?? "Unknown"),-30}  {h.Count,8:N0}");
        }
        sb.AppendLine();

        // ── Security Highlights ─────────────────────────────────────────────────
        var failedLogons  = await db.WindowsEvents.CountAsync(e => e.EventId == 4625 && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var lockouts      = await db.WindowsEvents.CountAsync(e => e.EventId == 4740 && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var privLogons    = await db.WindowsEvents.CountAsync(e => e.EventId == 4672 && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var logCleared    = await db.WindowsEvents.CountAsync(e => (e.EventId == 1102 || e.EventId == 104) && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var malware       = await db.WindowsEvents.CountAsync(e => (e.EventId == 1116 || e.EventId == 1117) && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var rdpAuth       = await db.WindowsEvents.CountAsync(e => (e.EventId == 1149 || e.EventId == 21) && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var newServices   = await db.WindowsEvents.CountAsync(e => (e.EventId == 4697 || e.EventId == 7045) && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var wmiSubs       = await db.WindowsEvents.CountAsync(e => (e.EventId == 5859 || e.EventId == 5861) && e.TimeCreated >= from && e.TimeCreated <= to, ct);
        var psScript      = await db.WindowsEvents.CountAsync(e => e.EventId == 4104 && e.TimeCreated >= from && e.TimeCreated <= to, ct);

        sb.AppendLine(Thin);
        sb.AppendLine("  SECURITY HIGHLIGHTS");
        sb.AppendLine(Thin);
        sb.AppendLine($"  Failed Logons (4625)          {failedLogons,8:N0}");
        sb.AppendLine($"  Account Lockouts (4740)        {lockouts,8:N0}");
        sb.AppendLine($"  Privileged Logons (4672)       {privLogons,8:N0}");
        sb.AppendLine($"  Audit Log Cleared (1102,104)   {logCleared,8:N0}");
        sb.AppendLine($"  Malware Detections (1116,1117) {malware,8:N0}");
        sb.AppendLine($"  RDP Connections (1149,21)      {rdpAuth,8:N0}");
        sb.AppendLine($"  New Services (4697,7045)       {newServices,8:N0}");
        sb.AppendLine($"  WMI Subscriptions (5859,5861)  {wmiSubs,8:N0}");
        sb.AppendLine($"  PowerShell Scripts (4104)      {psScript,8:N0}");
        sb.AppendLine();

        // ── Alerts ──────────────────────────────────────────────────────────────
        var newAlerts = await db.Alerts.CountAsync(a => a.CreatedAt >= from && a.CreatedAt <= to, ct);

        var newBySev = await db.Alerts
            .Where(a => a.CreatedAt >= from && a.CreatedAt <= to)
            .GroupBy(a => a.Severity)
            .Select(g => new { Sev = g.Key, Count = g.Count() })
            .ToListAsync(ct);

        var openAlerts = await db.Alerts.CountAsync(a =>
            a.Status == AlertStatus.New ||
            a.Status == AlertStatus.Acknowledged ||
            a.Status == AlertStatus.Investigating, ct);

        var resolvedAlerts = await db.Alerts.CountAsync(a =>
            (a.Status == AlertStatus.Resolved || a.Status == AlertStatus.FalsePositive) &&
            a.UpdatedAt >= from && a.UpdatedAt <= to, ct);

        sb.AppendLine(Thin);
        sb.AppendLine("  ALERTS");
        sb.AppendLine(Thin);
        sb.AppendLine($"  New This Period       {newAlerts,10:N0}");
        foreach (var sev in new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low })
        {
            var cnt = newBySev.FirstOrDefault(s => s.Sev == sev)?.Count ?? 0;
            sb.AppendLine($"    {sev,-18}    {cnt,8:N0}");
        }
        sb.AppendLine($"  Currently Open        {openAlerts,10:N0}");
        sb.AppendLine($"  Resolved This Period  {resolvedAlerts,10:N0}");
        sb.AppendLine();

        // ── Authentication Audit ─────────────────────────────────────────────────
        var loginOk   = await db.AuditLogs.CountAsync(a => a.Action == AuditAction.Login && a.Success && a.Timestamp >= from && a.Timestamp <= to, ct);
        var loginFail = await db.AuditLogs.CountAsync(a => a.Action == AuditAction.FailedLogin && a.Timestamp >= from && a.Timestamp <= to, ct);
        var pwdChange = await db.AuditLogs.CountAsync(a => a.Action == AuditAction.PasswordChange && a.Success && a.Timestamp >= from && a.Timestamp <= to, ct);
        var userNew   = await db.AuditLogs.CountAsync(a => a.Action == AuditAction.UserCreated && a.Timestamp >= from && a.Timestamp <= to, ct);
        var cfgChange = await db.AuditLogs.CountAsync(a => a.Action == AuditAction.ConfigurationChanged && a.Timestamp >= from && a.Timestamp <= to, ct);

        sb.AppendLine(Thin);
        sb.AppendLine("  AUTHENTICATION & USER MANAGEMENT AUDIT");
        sb.AppendLine(Thin);
        sb.AppendLine($"  Successful Logins      {loginOk,9:N0}");
        sb.AppendLine($"  Failed Logins          {loginFail,9:N0}");
        sb.AppendLine($"  Password Changes       {pwdChange,9:N0}");
        sb.AppendLine($"  User Accounts Created  {userNew,9:N0}");
        sb.AppendLine($"  Config Changes         {cfgChange,9:N0}");
        sb.AppendLine();

        // ── Device Control ───────────────────────────────────────────────────────
        var dcTotal   = await db.SyslogEntries.CountAsync(s => s.SubsystemType == SyslogSubsystem.DeviceControl && s.ReceivedAt >= from && s.ReceivedAt <= to, ct);
        var dcMatched = await db.SyslogEntries.CountAsync(s => s.SubsystemType == SyslogSubsystem.DeviceControl && s.MatchedRuleId != null && s.ReceivedAt >= from && s.ReceivedAt <= to, ct);
        var dcFiles   = await db.SyslogEntries.CountAsync(s => s.SubsystemType == SyslogSubsystem.DeviceControl && s.WasWrittenToFile && s.ReceivedAt >= from && s.ReceivedAt <= to, ct);
        var dcRules   = await db.SyslogRules.CountAsync(r => r.SubsystemType == SyslogSubsystem.DeviceControl && r.IsEnabled, ct);

        sb.AppendLine(Thin);
        sb.AppendLine("  DEVICE CONTROL  (UDP Syslog)");
        sb.AppendLine(Thin);
        sb.AppendLine($"  Received              {dcTotal,10:N0}");
        sb.AppendLine($"  Matched Rules         {dcMatched,10:N0}");
        sb.AppendLine($"  Files Written to SIEM {dcFiles,10:N0}");
        sb.AppendLine($"  Active Rules          {dcRules,10:N0}");
        sb.AppendLine();

        // ── Anti Virus ───────────────────────────────────────────────────────────
        var avTotal   = await db.SyslogEntries.CountAsync(s => s.SubsystemType == SyslogSubsystem.AntiVirus && s.ReceivedAt >= from && s.ReceivedAt <= to, ct);
        var avMatched = await db.SyslogEntries.CountAsync(s => s.SubsystemType == SyslogSubsystem.AntiVirus && s.MatchedRuleId != null && s.ReceivedAt >= from && s.ReceivedAt <= to, ct);
        var avFiles   = await db.SyslogEntries.CountAsync(s => s.SubsystemType == SyslogSubsystem.AntiVirus && s.WasWrittenToFile && s.ReceivedAt >= from && s.ReceivedAt <= to, ct);
        var avRules   = await db.SyslogRules.CountAsync(r => r.SubsystemType == SyslogSubsystem.AntiVirus && r.IsEnabled, ct);

        sb.AppendLine(Thin);
        sb.AppendLine("  ANTI VIRUS  (UDP Syslog)");
        sb.AppendLine(Thin);
        sb.AppendLine($"  Received              {avTotal,10:N0}");
        sb.AppendLine($"  Matched Rules         {avMatched,10:N0}");
        sb.AppendLine($"  Files Written to SIEM {avFiles,10:N0}");
        sb.AppendLine($"  Active Rules          {avRules,10:N0}");
        sb.AppendLine();

        sb.AppendLine(Sep);
        sb.AppendLine("  END OF REPORT");
        sb.AppendLine(Sep);

        return sb.ToString();
    }

    private record ReportConfig(bool Enabled, int IntervalDays, string OutputPath, DateTimeOffset? LastGeneratedAt);
}
