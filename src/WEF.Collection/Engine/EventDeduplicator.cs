using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using WEF.Core.Models;

namespace WEF.Collection.Engine;

public class EventDeduplicator
{
    private readonly ConcurrentDictionary<string, DedupEntry> _cache = new();
    private readonly TimeSpan _windowDuration;
    private readonly int _maxDuplicateThreshold;
    private DateTimeOffset _lastCleanup = DateTimeOffset.UtcNow;
    private const int CleanupIntervalSeconds = 300;

    public EventDeduplicator(int windowSeconds = 300, int maxDuplicates = 10)
    {
        _windowDuration = TimeSpan.FromSeconds(windowSeconds);
        _maxDuplicateThreshold = maxDuplicates;
    }

    public bool IsDuplicate(WindowsEvent evt, out int duplicateCount)
    {
        var hash = ComputeHash(evt);
        evt.DeduplicationHash = hash;

        var now = DateTimeOffset.UtcNow;
        var entry = _cache.GetOrAdd(hash, _ => new DedupEntry(now));

        lock (entry)
        {
            if (now - entry.FirstSeen > _windowDuration)
            {
                entry.FirstSeen = now;
                entry.Count = 1;
                duplicateCount = 0;
                return false;
            }

            entry.Count++;
            entry.LastSeen = now;
            duplicateCount = entry.Count - 1;
            return entry.Count > 1;
        }
    }

    public bool ShouldSuppress(WindowsEvent evt)
    {
        var hash = evt.DeduplicationHash ?? ComputeHash(evt);
        if (_cache.TryGetValue(hash, out var entry))
        {
            lock (entry) { return entry.Count > _maxDuplicateThreshold; }
        }
        return false;
    }

    public void ProcessBatch(IList<WindowsEvent> events)
    {
        MaybeCleanup();

        foreach (var evt in events)
        {
            evt.IsDeduplicated = IsDuplicate(evt, out var count);
            evt.DuplicateCount = count;
            evt.IsSuppressed = evt.IsDeduplicated && ShouldSuppress(evt);
        }
    }

    private static string ComputeHash(WindowsEvent evt)
    {
        var key = $"{evt.ComputerId}:{evt.EventId}:{evt.LogName}:{evt.SubjectUserName}:{evt.TargetUserName}:{evt.IpAddress}";
        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(key));
        return Convert.ToHexString(hashBytes)[..16];
    }

    private void MaybeCleanup()
    {
        var now = DateTimeOffset.UtcNow;
        if ((now - _lastCleanup).TotalSeconds < CleanupIntervalSeconds) return;
        _lastCleanup = now;

        foreach (var key in _cache.Keys.ToArray())
        {
            if (_cache.TryGetValue(key, out var entry))
            {
                lock (entry)
                {
                    if (now - entry.LastSeen > _windowDuration * 2)
                        _cache.TryRemove(key, out _);
                }
            }
        }
    }

    private class DedupEntry
    {
        public DateTimeOffset FirstSeen { get; set; }
        public DateTimeOffset LastSeen { get; set; }
        public int Count { get; set; } = 1;
        public DedupEntry(DateTimeOffset firstSeen) { FirstSeen = LastSeen = firstSeen; }
    }
}
