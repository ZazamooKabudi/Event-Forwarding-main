using Microsoft.Extensions.Logging;
using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using WEF.Core.Enums;
using WEF.Core.Interfaces;
using WEF.Core.Models;

namespace WEF.Collection.Engine;

public class ConnectivityMonitor
{
    private readonly ILogger<ConnectivityMonitor> _logger;
    private readonly ConcurrentDictionary<long, SemaphoreSlim> _pingLocks = new();

    private const int PingTimeoutMs = 3000;
    private const int WinRmPort = 5985;
    private const int WinRmSslPort = 5986;
    private const int WmiPort = 135;

    public ConnectivityMonitor(ILogger<ConnectivityMonitor> logger)
    {
        _logger = logger;
    }

    public async Task<PingResult> CheckConnectivityAsync(Computer computer, CancellationToken cancellationToken)
    {
        var semaphore = _pingLocks.GetOrAdd(computer.Id, _ => new SemaphoreSlim(1, 1));

        if (!await semaphore.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken))
            return new PingResult(PingStatus.Timeout, null, false, false, "Ping lock timeout");

        try
        {
            var target = !string.IsNullOrWhiteSpace(computer.IpAddress)
                ? computer.IpAddress
                : computer.Hostname;

            var pingResult = await PingHostAsync(target, cancellationToken);
            if (pingResult.Status != PingStatus.Reachable)
                return pingResult;

            var winRmTask = CheckPortAsync(target, WinRmPort, cancellationToken);
            var wmiTask = CheckPortAsync(target, WmiPort, cancellationToken);

            await Task.WhenAll(winRmTask, wmiTask);

            return new PingResult(
                PingStatus.Reachable,
                pingResult.LatencyMs,
                await winRmTask,
                await wmiTask);
        }
        catch (OperationCanceledException)
        {
            return new PingResult(PingStatus.Timeout, null, false, false, "Cancelled");
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Connectivity check failed for {Host}", computer.Hostname);
            return new PingResult(PingStatus.Unreachable, null, false, false, ex.Message);
        }
        finally
        {
            semaphore.Release();
        }
    }

    private static async Task<PingResult> PingHostAsync(string target, CancellationToken cancellationToken)
    {
        using var ping = new Ping();
        try
        {
            var reply = await ping.SendPingAsync(target, PingTimeoutMs);
            return reply.Status == IPStatus.Success
                ? new PingResult(PingStatus.Reachable, reply.RoundtripTime, false, false)
                : new PingResult(PingStatus.Unreachable, null, false, false, reply.Status.ToString());
        }
        catch
        {
            return new PingResult(PingStatus.Unreachable, null, false, false);
        }
    }

    private static async Task<bool> CheckPortAsync(string host, int port, CancellationToken cancellationToken)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(3));

            using var client = new System.Net.Sockets.TcpClient();
            await client.ConnectAsync(host, port, cts.Token);
            return client.Connected;
        }
        catch
        {
            return false;
        }
    }

    public async Task<IEnumerable<(Computer Computer, PingResult Result)>> BulkCheckAsync(
        IEnumerable<Computer> computers,
        int maxParallel = 50,
        CancellationToken cancellationToken = default)
    {
        var results = new ConcurrentBag<(Computer, PingResult)>();
        var semaphore = new SemaphoreSlim(maxParallel);

        var tasks = computers.Select(async computer =>
        {
            await semaphore.WaitAsync(cancellationToken);
            try
            {
                var result = await CheckConnectivityAsync(computer, cancellationToken);
                results.Add((computer, result));
            }
            finally
            {
                semaphore.Release();
            }
        });

        await Task.WhenAll(tasks);
        return results;
    }
}
