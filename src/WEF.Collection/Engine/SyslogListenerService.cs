using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;

namespace WEF.Collection.Engine;

public class SyslogListenerService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<SyslogListenerService> _logger;
    private readonly int _port;
    private readonly int _maxEntries;

    // Status exposed for the API
    public bool IsListening { get; private set; }
    public string? ListenerError { get; private set; }
    public long TotalReceived { get; private set; }
    public long TotalMatched { get; private set; }
    public long TotalFilesWritten { get; private set; }
    public DateTimeOffset? LastReceivedAt { get; private set; }

    private List<SyslogRule> _ruleCache = new();
    private DateTimeOffset _cacheStamp = DateTimeOffset.MinValue;
    private const int CacheSeconds = 30;

    public SyslogListenerService(IServiceScopeFactory scopeFactory,
        ILogger<SyslogListenerService> logger, IConfiguration config)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _port = int.TryParse(config["Syslog:Port"], out var p) ? p : 514;
        _maxEntries = int.TryParse(config["Syslog:MaxEntriesToKeep"], out var m) ? m : 10000;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Syslog listener starting on UDP port {Port}", _port);

        UdpClient? udp = null;
        try
        {
            udp = new UdpClient(new IPEndPoint(IPAddress.Any, _port));
            IsListening = true;
            _logger.LogInformation("Syslog listener bound to UDP port {Port}", _port);
        }
        catch (SocketException ex)
        {
            ListenerError = $"Cannot bind UDP port {_port}: {ex.Message}";
            _logger.LogError(ex, "Syslog listener failed to bind UDP port {Port}", _port);
            return;
        }

        // Periodic cleanup task
        _ = CleanupLoopAsync(stoppingToken);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var result = await udp.ReceiveAsync(stoppingToken);
                    TotalReceived++;
                    LastReceivedAt = DateTimeOffset.UtcNow;
                    _ = ProcessDatagramAsync(result, stoppingToken);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Error receiving UDP datagram");
                    await Task.Delay(500, stoppingToken);
                }
            }
        }
        finally
        {
            udp.Dispose();
            IsListening = false;
            _logger.LogInformation("Syslog listener stopped");
        }
    }

    private async Task ProcessDatagramAsync(UdpReceiveResult result, CancellationToken ct)
    {
        try
        {
            var raw = Encoding.UTF8.GetString(result.Buffer).Trim('\0', '\r', '\n', ' ');
            if (string.IsNullOrEmpty(raw)) return;

            var sourceIp = result.RemoteEndPoint.Address.ToString();
            var sourcePort = result.RemoteEndPoint.Port;
            var parsed = ParseSyslog(raw);

            var rules = await GetRulesCachedAsync(ct);
            if (rules.Count == 0) return;

            SyslogRule? matchedRule = null;
            foreach (var rule in rules.OrderBy(r => r.Priority))
            {
                if (!MatchesKeywords(raw, rule)) continue;

                matchedRule = rule;
                string? filePath = null;
                bool written = false;
                string? error = null;

                try
                {
                    filePath = await WriteFileAsync(rule, raw, sourceIp, parsed);
                    written = true;
                    TotalFilesWritten++;
                }
                catch (Exception ex)
                {
                    error = ex.Message[..Math.Min(ex.Message.Length, 500)];
                    _logger.LogWarning(ex, "Failed to write syslog file for rule '{RuleName}'", rule.Name);
                }

                using (var scope = _scopeFactory.CreateScope())
                {
                    var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                    db.SyslogEntries.Add(new SyslogEntry
                    {
                        SubsystemType = rule.SubsystemType,
                        SourceIp = sourceIp,
                        SourcePort = sourcePort,
                        ReceivedAt = DateTimeOffset.UtcNow,
                        SyslogFacility = parsed.Facility,
                        SyslogSeverityLevel = parsed.SeverityLevel,
                        Hostname = parsed.Hostname,
                        AppName = parsed.AppName,
                        Message = parsed.Message?.Length > 4096 ? parsed.Message[..4096] : parsed.Message,
                        RawMessage = raw.Length > 8192 ? raw[..8192] : raw,
                        MatchedRuleId = rule.Id,
                        WasWrittenToFile = written,
                        OutputFilePath = filePath,
                        ProcessingError = error
                    });

                    try
                    {
                        await db.SaveChangesAsync(ct);

                        await db.SyslogRules
                            .Where(r => r.Id == rule.Id)
                            .ExecuteUpdateAsync(s => s
                                .SetProperty(r => r.MatchCount, r => r.MatchCount + 1)
                                .SetProperty(r => r.LastMatchAt, DateTimeOffset.UtcNow), ct);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Failed to persist syslog entry");
                    }
                }

                TotalMatched++;
                if (!rule.ContinueMatching) break;
            }

            // If no rule matched, store a brief unmatched record for visibility
            if (matchedRule == null)
            {
                using var scope = _scopeFactory.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                db.SyslogEntries.Add(new SyslogEntry
                {
                    SubsystemType = SyslogSubsystem.DeviceControl, // generic bucket for unmatched
                    SourceIp = sourceIp,
                    SourcePort = sourcePort,
                    ReceivedAt = DateTimeOffset.UtcNow,
                    SyslogFacility = parsed.Facility,
                    SyslogSeverityLevel = parsed.SeverityLevel,
                    Hostname = parsed.Hostname,
                    AppName = parsed.AppName,
                    Message = parsed.Message?.Length > 4096 ? parsed.Message[..4096] : parsed.Message,
                    RawMessage = raw.Length > 8192 ? raw[..8192] : raw,
                    WasWrittenToFile = false
                });
                try { await db.SaveChangesAsync(ct); } catch { }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error processing syslog datagram");
        }
    }

    private async Task<List<SyslogRule>> GetRulesCachedAsync(CancellationToken ct)
    {
        if ((DateTimeOffset.UtcNow - _cacheStamp).TotalSeconds < CacheSeconds)
            return _ruleCache;

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        _ruleCache = await db.SyslogRules.Where(r => r.IsEnabled)
            .OrderBy(r => r.Priority).ToListAsync(ct);
        _cacheStamp = DateTimeOffset.UtcNow;
        return _ruleCache;
    }

    public void InvalidateRuleCache() => _cacheStamp = DateTimeOffset.MinValue;

    private static bool MatchesKeywords(string message, SyslogRule rule)
    {
        if (string.IsNullOrWhiteSpace(rule.Keywords)) return true; // no keywords = match all

        var keywords = rule.Keywords
            .Split(new[] { ',', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(k => k.Length > 0).ToList();

        if (keywords.Count == 0) return true;

        return rule.RequireAllKeywords
            ? keywords.All(k => message.Contains(k, StringComparison.OrdinalIgnoreCase))
            : keywords.Any(k => message.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    private static async Task<string> WriteFileAsync(SyslogRule rule, string raw, string sourceIp, ParsedSyslog parsed)
    {
        Directory.CreateDirectory(rule.OutputPath);

        var prefix = string.IsNullOrWhiteSpace(rule.FileNamePrefix)
            ? rule.SubsystemType.ToString()
            : rule.FileNamePrefix;
        var ts = DateTimeOffset.UtcNow.ToString("yyyyMMdd_HHmmss_fff");
        var safeIp = sourceIp.Replace(':', '_').Replace('.', '_');
        var filePath = Path.Combine(rule.OutputPath, $"{prefix}_{ts}_{safeIp}.log");

        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(rule.FileContentPrefix))
        {
            sb.AppendLine(rule.FileContentPrefix);
            sb.AppendLine("---");
        }
        if (!string.IsNullOrEmpty(parsed.Hostname))
            sb.AppendLine($"HOSTNAME={parsed.Hostname}");
        if (!string.IsNullOrEmpty(parsed.AppName))
            sb.AppendLine($"APP={parsed.AppName}");
        sb.AppendLine($"SOURCE={sourceIp}");
        sb.AppendLine($"RECEIVED={DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss.fff} UTC");
        sb.AppendLine("---");
        sb.AppendLine(raw);

        await File.WriteAllTextAsync(filePath, sb.ToString(), Encoding.UTF8);
        return filePath;
    }

    private async Task CleanupLoopAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromHours(1), ct);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                var count = await db.SyslogEntries.CountAsync(ct);
                if (count > _maxEntries)
                {
                    var cutoff = await db.SyslogEntries
                        .OrderByDescending(e => e.ReceivedAt)
                        .Skip(_maxEntries - 1000)
                        .Select(e => e.ReceivedAt)
                        .FirstOrDefaultAsync(ct);

                    if (cutoff != default)
                    {
                        await db.SyslogEntries
                            .Where(e => e.ReceivedAt < cutoff)
                            .ExecuteDeleteAsync(ct);
                        _logger.LogInformation("Syslog cleanup: removed entries older than {Cutoff}", cutoff);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "Syslog cleanup error");
            }
            await Task.Delay(TimeSpan.FromHours(6), ct);
        }
    }

    // RFC 5424: <PRI>1 TIMESTAMP HOSTNAME APP PROCID MSGID SD MSG
    private static readonly Regex Rfc5424Re = new(
        @"^<(\d+)>1\s+\S+\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s*(.*)",
        RegexOptions.Compiled | RegexOptions.Singleline);

    // RFC 3164: <PRI>Mmm dd HH:mm:ss HOSTNAME TAG: MSG
    private static readonly Regex Rfc3164Re = new(
        @"^<(\d+)>\w{3}\s+\d+\s+[\d:]+\s+(\S+)\s+(.*)",
        RegexOptions.Compiled | RegexOptions.Singleline);

    private static ParsedSyslog ParseSyslog(string raw)
    {
        var r = new ParsedSyslog();

        var m = Rfc5424Re.Match(raw);
        if (m.Success)
        {
            var pri = int.TryParse(m.Groups[1].Value, out var p) ? p : 0;
            r.Facility = pri >> 3;
            r.SeverityLevel = pri & 7;
            r.Hostname = m.Groups[2].Value == "-" ? null : m.Groups[2].Value;
            r.AppName = m.Groups[3].Value == "-" ? null : m.Groups[3].Value;
            r.Message = m.Groups[4].Value.Trim();
            return r;
        }

        m = Rfc3164Re.Match(raw);
        if (m.Success)
        {
            var pri = int.TryParse(m.Groups[1].Value, out var p) ? p : 0;
            r.Facility = pri >> 3;
            r.SeverityLevel = pri & 7;
            r.Hostname = m.Groups[2].Value;
            r.Message = m.Groups[3].Value.Trim();
            return r;
        }

        r.Message = raw;
        return r;
    }

    private record ParsedSyslog
    {
        public int? Facility { get; set; }
        public int? SeverityLevel { get; set; }
        public string? Hostname { get; set; }
        public string? AppName { get; set; }
        public string? Message { get; set; }
    }
}
