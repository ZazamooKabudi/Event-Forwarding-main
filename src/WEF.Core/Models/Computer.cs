using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class Computer
{
    public long Id { get; set; }

    [Required, MaxLength(255)]
    public string Hostname { get; set; } = string.Empty;

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    [MaxLength(255)]
    public string? Fqdn { get; set; }

    [MaxLength(255)]
    public string? Domain { get; set; }

    [MaxLength(512)]
    public string? DistinguishedName { get; set; }

    [MaxLength(512)]
    public string? OrganizationalUnit { get; set; }

    [MaxLength(256)]
    public string? OperatingSystem { get; set; }

    [MaxLength(64)]
    public string? OsVersion { get; set; }

    [MaxLength(128)]
    public string? ServicePack { get; set; }

    public ComputerStatus Status { get; set; } = ComputerStatus.Unknown;
    public PingStatus PingStatus { get; set; } = PingStatus.Unknown;
    public CollectionState CollectionState { get; set; } = CollectionState.NotStarted;

    public double? LastPingLatencyMs { get; set; }
    public DateTimeOffset? LastSeenAt { get; set; }
    public DateTimeOffset? LastSuccessfulPingAt { get; set; }
    public DateTimeOffset? LastSuccessfulCollectionAt { get; set; }
    public DateTimeOffset? LastCollectionAttemptAt { get; set; }

    public bool WinRmAvailable { get; set; }
    public bool WmiAvailable { get; set; }
    public bool IsActive { get; set; } = true;
    public bool IsManaged { get; set; } = true;

    public double RiskScore { get; set; }
    public int TotalEventsCollected { get; set; }
    public int AlertCount { get; set; }
    public int CriticalAlertCount { get; set; }

    [MaxLength(1024)]
    public string? Tags { get; set; }

    [MaxLength(2048)]
    public string? Notes { get; set; }

    [MaxLength(64)]
    public string? LastEventBookmark { get; set; }

    public long LastEventRecordId { get; set; }

    public int? CustomPollingIntervalSeconds { get; set; }

    [MaxLength(128)]
    public string? GroupName { get; set; }

    [MaxLength(128)]
    public string? CollectionCredentialAlias { get; set; }

    [MaxLength(512)]
    public string? LastCollectionError { get; set; }

    public int ConsecutiveFailures { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(128)]
    public string? AddedBy { get; set; }

    public bool IsAdDiscovered { get; set; }

    public string[] GetTagList() =>
        string.IsNullOrWhiteSpace(Tags)
            ? Array.Empty<string>()
            : Tags.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
