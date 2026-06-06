using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System.Collections.Concurrent;
using WEF.Core;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;

namespace WEF.Collection.Engine;

public class PollingEngine : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<PollingEngine> _logger;
    private readonly ConnectivityMonitor _connectivityMonitor;
    private readonly WmiEventCollector _wmiCollector;
    private readonly EventDeduplicator _deduplicator;

    private readonly ConcurrentDictionary<long, DateTimeOffset> _nextPollTime = new();
    private readonly ConcurrentDictionary<long, int> _backoffSeconds = new();
    private readonly SemaphoreSlim _pollSemaphore = new(20);

    private const double PollWindowMinutes = 5.0;
    private const double StartupWindowHours = 6.0;
    private const string DefenderLogName = "Microsoft-Windows-Windows Defender/Operational";

    private int _pollIntervalSeconds = 30;
    private int _defenderStartupDays = 3;
    private int _timeoutSeconds = 60;

    public bool IsRunning { get; private set; }

    public PollingEngine(
        IServiceScopeFactory scopeFactory,
        ILogger<PollingEngine> logger,
        ConnectivityMonitor connectivityMonitor,
        WmiEventCollector wmiCollector,
        EventDeduplicator deduplicator)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _connectivityMonitor = connectivityMonitor;
        _wmiCollector = wmiCollector;
        _deduplicator = deduplicator;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        IsRunning = true;
        _logger.LogInformation("WEF Polling Engine started");

        await LoadConfigurationAsync();

        // Initial pull on startup — collect last 6 hours before entering the regular cycle
        _ = Task.Run(() => StartupPullAsync(stoppingToken), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunPollCycleAsync(stoppingToken);
                await Task.Delay(TimeSpan.FromSeconds(_pollIntervalSeconds), stoppingToken);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in polling cycle");
                await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
            }
        }

        IsRunning = false;
        _logger.LogInformation("WEF Polling Engine stopped");
    }

    // Called once at startup — pulls last 6 hours for every managed computer.
    private async Task StartupPullAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Small delay so the HTTP server is fully ready before issuing WMI calls
            await Task.Delay(TimeSpan.FromSeconds(8), cancellationToken);

            _logger.LogInformation("Startup pull: collecting last {Hours}h for all computers", StartupWindowHours);

            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

            var computers = await db.Computers
                .Where(c => c.IsActive && c.IsManaged &&
                            c.CollectionState != CollectionState.Disabled &&
                            c.CollectionState != CollectionState.Paused)
                .ToListAsync(cancellationToken);

            if (!computers.Any()) return;

            var activeRules = await db.EventRules.Where(r => r.IsEnabled).ToListAsync(cancellationToken);

            var defenderRules = activeRules.Where(r => r.LogSource == DefenderLogName).ToList();
            var otherRules = activeRules.Where(r => r.LogSource != DefenderLogName).ToList();
            var defenderHours = _defenderStartupDays * 24.0;

            var totalSaved = 0;
            foreach (var computer in computers)
            {
                if (cancellationToken.IsCancellationRequested) break;
                try
                {
                    using var perCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    perCts.CancelAfter(TimeSpan.FromSeconds(120));

                    var events = await _wmiCollector.CollectLastHoursAsync(
                        computer, otherRules, StartupWindowHours, perCts.Token);

                    var defEvents = await _wmiCollector.CollectLastHoursAsync(
                        computer, defenderRules, defenderHours, perCts.Token);
                    events.AddRange(defEvents);

                    if (events.Count > 0)
                    {
                        using var saveScope = _scopeFactory.CreateScope();
                        var saveDb = saveScope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                        var saved = await StoreEventsAsync(computer, events, activeRules, saveDb, cancellationToken);
                        totalSaved += saved;
                        _logger.LogInformation("Startup pull: saved {Saved} events from {Host}", saved, computer.Hostname);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning("Startup pull failed for {Host}: {Message}", computer.Hostname, ex.Message);
                }
            }

            _logger.LogInformation("Startup pull complete — {Total} new events saved", totalSaved);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Startup pull encountered an error");
        }
    }

    private async Task RunPollCycleAsync(CancellationToken cancellationToken)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var now = DateTimeOffset.UtcNow;
        var computers = await db.Computers
            .Where(c => c.IsActive && c.IsManaged &&
                        c.CollectionState != CollectionState.Disabled &&
                        c.CollectionState != CollectionState.Paused)
            .ToListAsync(cancellationToken);

        var due = computers.Where(c =>
            !_nextPollTime.TryGetValue(c.Id, out var next) || now >= next).ToList();

        if (!due.Any()) return;

        _logger.LogDebug("Poll cycle: {Count} computers due", due.Count);

        // Each computer gets its own scope — DbContext is not thread-safe
        var tasks = due.Select(c => PollComputerAsync(c, cancellationToken));
        await Task.WhenAll(tasks);
    }

    private async Task PollComputerAsync(Computer computer, CancellationToken cancellationToken)
    {
        if (!await _pollSemaphore.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)) return;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(_timeoutSeconds));

        try
        {
            // 1. Connectivity check
            var connectivity = await _connectivityMonitor.CheckConnectivityAsync(computer, cts.Token);

            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

            // Reload fresh from DB to avoid tracking conflicts
            var dbComputer = await db.Computers.FindAsync(new object[] { computer.Id }, cts.Token);
            if (dbComputer == null) return;

            dbComputer.PingStatus = connectivity.Status;
            dbComputer.LastPingLatencyMs = connectivity.LatencyMs;
            dbComputer.WinRmAvailable = connectivity.WinRmAvailable;
            dbComputer.WmiAvailable = connectivity.WmiAvailable;

            if (connectivity.Status == PingStatus.Reachable)
            {
                dbComputer.LastSuccessfulPingAt = DateTimeOffset.UtcNow;
                dbComputer.LastSeenAt = DateTimeOffset.UtcNow;
                dbComputer.Status = ComputerStatus.Online;
            }
            else
            {
                dbComputer.Status = ComputerStatus.Offline;
                ApplyBackoff(computer.Id);
                ScheduleNextPoll(computer);
                await db.SaveChangesAsync(cancellationToken);
                return;
            }

            if (!connectivity.WmiAvailable && !connectivity.WinRmAvailable)
            {
                ApplyBackoff(computer.Id);
                ScheduleNextPoll(computer);
                await db.SaveChangesAsync(cancellationToken);
                return;
            }

            // 2. Collect last 5 minutes via time-based pull (lean — no RecordId tracking)
            dbComputer.LastCollectionAttemptAt = DateTimeOffset.UtcNow;
            dbComputer.CollectionState = CollectionState.Active;

            var activeRules = await db.EventRules.Where(r => r.IsEnabled).ToListAsync(cts.Token);

            var events = await _wmiCollector.CollectLastHoursAsync(
                dbComputer, activeRules, PollWindowMinutes / 60.0, cts.Token);

            // 3. Save with RecordId-based dedup — no content dedup (avoids suppressing real events)
            if (events.Count > 0)
            {
                var saved = await StoreEventsAsync(dbComputer, events, activeRules, db, cts.Token);
                dbComputer.TotalEventsCollected += saved;
                if (saved > 0)
                    _logger.LogDebug("Poll: saved {Saved} new events from {Host}", saved, dbComputer.Hostname);
            }

            dbComputer.LastSuccessfulCollectionAt = DateTimeOffset.UtcNow;
            dbComputer.ConsecutiveFailures = 0;
            dbComputer.CollectionState = CollectionState.Active;
            ResetBackoff(computer.Id);
            ScheduleNextPoll(computer);

            await db.SaveChangesAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogDebug("Poll timeout for {Host}", computer.Hostname);
            ApplyBackoff(computer.Id);
            ScheduleNextPoll(computer);
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Poll failed for {Host}: {Message}", computer.Hostname, ex.Message);
            ApplyBackoff(computer.Id);
            ScheduleNextPoll(computer);
        }
        finally
        {
            _pollSemaphore.Release();
        }
    }

    // Saves events to DB using RecordId-based dedup + content dedup.
    // The unique DB constraint on (ComputerId, RecordId) is the final safety net for
    // concurrent callers (startup pull vs first regular poll); the catch block handles that case.
    private async Task<int> StoreEventsAsync(
        Computer computer,
        List<WindowsEvent> events,
        List<EventRule> activeRules,
        ApplicationDbContext db,
        CancellationToken cancellationToken)
    {
        if (events.Count == 0) return 0;

        // 1. RecordId-based dedup: skip events already in the DB
        var recordIds = events.Select(e => e.RecordId).Distinct().ToList();
        var existingIds = (await db.WindowsEvents
            .Where(e => e.ComputerId == computer.Id && recordIds.Contains(e.RecordId))
            .Select(e => e.RecordId)
            .ToListAsync(cancellationToken)).ToHashSet();

        var newEvents = events.Where(e => !existingIds.Contains(e.RecordId)).ToList();
        if (newEvents.Count == 0) return 0;

        // 2. Content-based dedup: mark noisy repeated events within the 5-min window
        _deduplicator.ProcessBatch(newEvents);

        // 3. Apply rule classification + IncludeFilter (drop events not matching process allowlist)
        var rulesByKey = activeRules
            .GroupBy(r => (r.EventId, r.LogSource))
            .ToDictionary(g => g.Key, g => g.First());

        var filteredEvents = new List<WindowsEvent>(newEvents.Count);
        foreach (var evt in newEvents)
        {
            var rule = rulesByKey.TryGetValue((evt.EventId, evt.LogName), out var r1) ? r1
                     : activeRules.FirstOrDefault(r => r.EventId == evt.EventId);
            if (rule != null)
            {
                if (!EventRuleHelper.MatchesIncludeFilter(evt, rule)) continue;
                evt.Severity         = rule.Severity;
                evt.ThreatCategory   = rule.ThreatCategory;
                evt.MitreTechniqueId = rule.MitreTechniqueId;
                evt.MitreTactic      = rule.MitreTactic;
                evt.MitreTechnique   = rule.MitreTechnique;
                evt.IsAlerting       = EventRuleHelper.ShouldAlert(evt, rule);
            }
            filteredEvents.Add(evt);
        }
        newEvents = filteredEvents;

        try
        {
            db.WindowsEvents.AddRange(newEvents);
            await db.SaveChangesAsync(cancellationToken);
            return newEvents.Count;
        }
        catch (DbUpdateException ex) when (ex.InnerException?.Message?.Contains("UNIQUE") == true)
        {
            // Concurrent insert (startup pull vs regular poll) — retry one-by-one, skipping conflicts
            db.ChangeTracker.Clear();
            var saved = 0;
            foreach (var evt in newEvents)
            {
                try
                {
                    db.WindowsEvents.Add(evt);
                    await db.SaveChangesAsync(cancellationToken);
                    saved++;
                }
                catch (DbUpdateException)
                {
                    db.ChangeTracker.Clear();
                }
            }
            return saved;
        }
    }

    private void ScheduleNextPoll(Computer computer)
    {
        _nextPollTime[computer.Id] = DateTimeOffset.UtcNow.AddSeconds(_pollIntervalSeconds);
    }

    private void ApplyBackoff(long computerId)
    {
        var current = _backoffSeconds.GetOrAdd(computerId, _pollIntervalSeconds);
        var next = Math.Min(current * 2, 3600);
        _backoffSeconds[computerId] = next;
        _nextPollTime[computerId] = DateTimeOffset.UtcNow.AddSeconds(next);
    }

    private void ResetBackoff(long computerId)
    {
        _backoffSeconds.TryRemove(computerId, out _);
    }

    private async Task LoadConfigurationAsync()
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var configs = await db.SystemConfigurations
                .Where(c => c.Category == "Collection")
                .ToDictionaryAsync(c => c.Key, c => c.Value ?? string.Empty);

            if (configs.TryGetValue("polling.timeout_seconds", out var timeout)
                && int.TryParse(timeout, out var t))
                _timeoutSeconds = Math.Clamp(t, 10, 300);

            if (configs.TryGetValue("polling.interval_seconds", out var iv)
                && int.TryParse(iv, out var ivs))
                _pollIntervalSeconds = Math.Max(10, ivs);

            if (configs.TryGetValue("polling.defender_startup_days", out var dd)
                && int.TryParse(dd, out var dds))
                _defenderStartupDays = Math.Clamp(dds, 1, 30);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load polling configuration, using defaults");
        }
    }

    public async Task CollectFromComputerNowAsync(long computerId, CancellationToken cancellationToken)
    {
        _nextPollTime.TryRemove(computerId, out _);
        _backoffSeconds.TryRemove(computerId, out _);

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var computer = await db.Computers.FindAsync(new object[] { computerId }, cancellationToken);
        if (computer != null)
            await PollComputerAsync(computer, cancellationToken);
    }
}
