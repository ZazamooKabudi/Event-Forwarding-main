using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;

namespace WEF.Collection.Engine;

public class IpRangeDiscoveryEngine : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<IpRangeDiscoveryEngine> _logger;
    private readonly SemaphoreSlim _pingSemaphore = new(64);
    private readonly SemaphoreSlim _triggerSignal = new(0, 1);

    public IpRangeDiscoveryEngine(IServiceScopeFactory scopeFactory, ILogger<IpRangeDiscoveryEngine> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    public void TriggerScan()
    {
        try { _triggerSignal.Release(); } catch (SemaphoreFullException) { }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("IP Range Discovery Engine started");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var (autoScan, intervalMinutes) = await GetScanConfigAsync();

                // Wait for either the interval or a manual trigger (fully async)
                var triggered = await _triggerSignal.WaitAsync(
                    TimeSpan.FromMinutes(Math.Max(1, intervalMinutes)),
                    stoppingToken).ConfigureAwait(false);

                if (stoppingToken.IsCancellationRequested) break;

                if (triggered || autoScan)
                    await RunDiscoveryScanAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in IP range discovery");
                await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false);
            }
        }

        _logger.LogInformation("IP Range Discovery Engine stopped");
    }

    private async Task RunDiscoveryScanAsync(CancellationToken cancellationToken)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var ranges = await GetIpRangesAsync(db);
        if (ranges.Length == 0) return;

        _logger.LogInformation("Starting IP range scan across {RangeCount} range(s)", ranges.Length);
        await SetScanningStatusAsync(db, true);

        var discovered = 0;
        try
        {
            var allIps = ranges.SelectMany(ExpandRange).Distinct().ToList();
            _logger.LogInformation("Scanning {IpCount} IP addresses", allIps.Count);

            var pingTasks = allIps.Select(ip => PingAndDiscoverAsync(ip, db, cancellationToken));
            var results = await Task.WhenAll(pingTasks);
            discovered = results.Count(r => r);

            await db.SaveChangesAsync(cancellationToken);
            _logger.LogInformation("IP scan complete. Discovered {Count} new hosts", discovered);
        }
        finally
        {
            await SetScanningStatusAsync(db, false, discovered);
        }
    }

    private async Task<bool> PingAndDiscoverAsync(
        string ip, ApplicationDbContext db, CancellationToken cancellationToken)
    {
        if (!await _pingSemaphore.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken))
            return false;

        try
        {
            using var ping = new Ping();
            PingReply reply;
            try
            {
                reply = await ping.SendPingAsync(ip, 1000);
            }
            catch
            {
                return false;
            }

            if (reply.Status != IPStatus.Success) return false;

            // Check if already known
            if (await db.Computers.AnyAsync(c => c.IpAddress == ip, cancellationToken))
                return false;

            // Try to resolve hostname
            var hostname = await TryResolveHostnameAsync(ip);
            if (string.IsNullOrEmpty(hostname)) hostname = ip;

            // Also check by hostname
            if (await db.Computers.AnyAsync(c => c.Hostname == hostname, cancellationToken))
            {
                // Update IP if hostname is known but IP wasn't recorded
                var existing = await db.Computers.FirstOrDefaultAsync(
                    c => c.Hostname == hostname, cancellationToken);
                if (existing != null && string.IsNullOrEmpty(existing.IpAddress))
                    existing.IpAddress = ip;
                return false;
            }

            var computer = new Computer
            {
                Hostname = hostname,
                IpAddress = ip,
                Status = ComputerStatus.Online,
                PingStatus = PingStatus.Reachable,
                LastPingLatencyMs = (int)reply.RoundtripTime,
                LastSuccessfulPingAt = DateTimeOffset.UtcNow,
                LastSeenAt = DateTimeOffset.UtcNow,
                CollectionState = CollectionState.NotStarted,
                IsManaged = true,
                AddedBy = "IP-Discovery"
            };

            db.Computers.Add(computer);
            _logger.LogInformation("Discovered new host: {Hostname} ({IP})", hostname, ip);
            return true;
        }
        finally
        {
            _pingSemaphore.Release();
        }
    }

    private static async Task<string?> TryResolveHostnameAsync(string ip)
    {
        try
        {
            var hostEntry = await Dns.GetHostEntryAsync(ip);
            return hostEntry.HostName;
        }
        catch
        {
            return null;
        }
    }

    private static IEnumerable<string> ExpandRange(string range)
    {
        range = range.Trim();

        if (range.Contains('/'))
            return ExpandCidr(range);

        if (range.Contains('-'))
            return ExpandDashRange(range);

        if (IPAddress.TryParse(range, out _))
            return new[] { range };

        return Array.Empty<string>();
    }

    private static IEnumerable<string> ExpandCidr(string cidr)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2) yield break;
        if (!IPAddress.TryParse(parts[0], out var baseIp)) yield break;
        if (!int.TryParse(parts[1], out var prefix) || prefix < 0 || prefix > 32) yield break;

        // Skip /0 and /1 - too large
        if (prefix < 8) yield break;

        var baseBytes = baseIp.GetAddressBytes();
        var baseInt = (uint)(baseBytes[0] << 24 | baseBytes[1] << 16 | baseBytes[2] << 8 | baseBytes[3]);
        var mask = prefix == 0 ? 0u : ~0u << (32 - prefix);
        var network = baseInt & mask;
        var broadcast = network | ~mask;

        // Skip first (network) and last (broadcast) for /31 and below
        var start = prefix <= 30 ? network + 1 : network;
        var end = prefix <= 30 ? broadcast - 1 : broadcast;

        // Safety limit: max 65534 hosts (/16)
        if (end - start > 65534) yield break;

        for (var i = start; i <= end; i++)
        {
            yield return $"{(i >> 24) & 0xFF}.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}";
        }
    }

    private static IEnumerable<string> ExpandDashRange(string range)
    {
        var parts = range.Split('-');
        if (parts.Length != 2) yield break;
        if (!IPAddress.TryParse(parts[0].Trim(), out var startIp)) yield break;
        if (!IPAddress.TryParse(parts[1].Trim(), out var endIp)) yield break;

        var startBytes = startIp.GetAddressBytes();
        var endBytes = endIp.GetAddressBytes();
        var start = (uint)(startBytes[0] << 24 | startBytes[1] << 16 | startBytes[2] << 8 | startBytes[3]);
        var end = (uint)(endBytes[0] << 24 | endBytes[1] << 16 | endBytes[2] << 8 | endBytes[3]);

        if (end < start || end - start > 65534) yield break;

        for (var i = start; i <= end; i++)
        {
            yield return $"{(i >> 24) & 0xFF}.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}";
        }
    }

    private async Task<(bool autoScan, int intervalMinutes)> GetScanConfigAsync()
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var configs = await db.SystemConfigurations
            .Where(c => c.Key == "discovery.auto_scan" || c.Key == "discovery.scan_interval_minutes")
            .ToListAsync();

        var autoScanVal = configs.FirstOrDefault(c => c.Key == "discovery.auto_scan")?.Value;
        var intervalVal = configs.FirstOrDefault(c => c.Key == "discovery.scan_interval_minutes")?.Value;

        var autoScan = autoScanVal == "true";
        var interval = int.TryParse(intervalVal, out var m) ? Math.Max(1, m) : 60;
        return (autoScan, interval);
    }

    private static async Task<string[]> GetIpRangesAsync(ApplicationDbContext db)
    {
        var setting = await db.SystemConfigurations
            .FirstOrDefaultAsync(s => s.Key == "discovery.ip_ranges");
        if (string.IsNullOrWhiteSpace(setting?.Value))
            return Array.Empty<string>();
        return setting.Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    private static async Task SetScanningStatusAsync(ApplicationDbContext db, bool scanning, int discovered = 0)
    {
        await UpsertConfig(db, "discovery.scanning", scanning ? "true" : "false");
        if (!scanning)
        {
            await UpsertConfig(db, "discovery.last_scan_at", DateTimeOffset.UtcNow.ToString("O"));
            await UpsertConfig(db, "discovery.last_scan_discovered", discovered.ToString());
        }
        await db.SaveChangesAsync();
    }

    private static async Task UpsertConfig(ApplicationDbContext db, string key, string value)
    {
        var cfg = await db.SystemConfigurations.FirstOrDefaultAsync(s => s.Key == key);
        if (cfg != null)
        {
            cfg.Value = value;
            cfg.UpdatedAt = DateTimeOffset.UtcNow;
        }
        else
        {
            db.SystemConfigurations.Add(new SystemConfiguration
            {
                Key = key, Value = value, Category = "Discovery",
                UpdatedAt = DateTimeOffset.UtcNow,
                UpdatedBy = "SYSTEM"
            });
        }
    }
}
