using Microsoft.EntityFrameworkCore;
using WEF.Data;

namespace WEF.Server.Services;

public class RetentionCleanupService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<RetentionCleanupService> _logger;

    public RetentionCleanupService(IServiceScopeFactory scopeFactory, ILogger<RetentionCleanupService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Wait 10 minutes after startup before first cleanup run
        await Task.Delay(TimeSpan.FromMinutes(10), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunCleanupAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Retention cleanup cycle failed");
            }

            await Task.Delay(TimeSpan.FromHours(24), stoppingToken);
        }
    }

    private async Task RunCleanupAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var auditDays = await GetSetting(db, "retention.audit_days", 30);
        var syslogDays = await GetSetting(db, "retention.syslog_days", 30);
        var eventDays = await GetSetting(db, "retention.events_days", 90);
        var alertDays = await GetSetting(db, "retention.alerts_days", 365);

        _logger.LogInformation("Starting retention cleanup (audit:{A}d, syslog:{S}d, events:{E}d, alerts:{Al}d)",
            auditDays, syslogDays, eventDays, alertDays);

        // Audit logs
        var auditCutoff = DateTimeOffset.UtcNow.AddDays(-auditDays);
        var deletedAudit = await db.AuditLogs
            .Where(a => a.Timestamp < auditCutoff)
            .ExecuteDeleteAsync(ct);
        if (deletedAudit > 0)
            _logger.LogInformation("Retention: deleted {N} audit logs older than {Days} days", deletedAudit, auditDays);

        // Syslog entries
        var syslogCutoff = DateTimeOffset.UtcNow.AddDays(-syslogDays);
        var deletedSyslog = await db.SyslogEntries
            .Where(s => s.ReceivedAt < syslogCutoff)
            .ExecuteDeleteAsync(ct);
        if (deletedSyslog > 0)
            _logger.LogInformation("Retention: deleted {N} syslog entries older than {Days} days", deletedSyslog, syslogDays);

        // Windows events
        var eventCutoff = DateTimeOffset.UtcNow.AddDays(-eventDays);
        var deletedEvents = await db.WindowsEvents
            .Where(e => e.TimeCreated < eventCutoff)
            .ExecuteDeleteAsync(ct);
        if (deletedEvents > 0)
            _logger.LogInformation("Retention: deleted {N} Windows events older than {Days} days", deletedEvents, eventDays);

        // Resolved/closed alerts
        var alertCutoff = DateTimeOffset.UtcNow.AddDays(-alertDays);
        var deletedAlerts = await db.Alerts
            .Where(a => a.UpdatedAt < alertCutoff &&
                (a.Status == WEF.Core.Enums.AlertStatus.Resolved ||
                 a.Status == WEF.Core.Enums.AlertStatus.FalsePositive ||
                 a.Status == WEF.Core.Enums.AlertStatus.Suppressed))
            .ExecuteDeleteAsync(ct);
        if (deletedAlerts > 0)
            _logger.LogInformation("Retention: deleted {N} closed alerts older than {Days} days", deletedAlerts, alertDays);
    }

    private static async Task<int> GetSetting(ApplicationDbContext db, string key, int defaultValue)
    {
        var setting = await db.SystemConfigurations
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.Key == key);
        return int.TryParse(setting?.Value, out var v) && v > 0 ? v : defaultValue;
    }
}
