using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class AuditLog
{
    public long Id { get; set; }

    public AuditAction Action { get; set; }

    [MaxLength(128)]
    public string? Username { get; set; }

    [MaxLength(64)]
    public string? IpAddress { get; set; }

    [MaxLength(256)]
    public string? ResourceType { get; set; }

    [MaxLength(256)]
    public string? ResourceId { get; set; }

    [MaxLength(4096)]
    public string? Details { get; set; }

    [MaxLength(512)]
    public string? OldValue { get; set; }

    [MaxLength(512)]
    public string? NewValue { get; set; }

    public bool Success { get; set; } = true;

    [MaxLength(512)]
    public string? ErrorMessage { get; set; }

    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(512)]
    public string? UserAgent { get; set; }

    [MaxLength(256)]
    public string? CorrelationId { get; set; }
}

public class SystemConfiguration
{
    public long Id { get; set; }

    [Required, MaxLength(256)]
    public string Key { get; set; } = string.Empty;

    public string? Value { get; set; }

    [MaxLength(512)]
    public string? Description { get; set; }

    public bool IsEncrypted { get; set; }

    [MaxLength(64)]
    public string? Category { get; set; }

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(128)]
    public string? UpdatedBy { get; set; }
}

public class DomainConfiguration
{
    public long Id { get; set; }

    [Required, MaxLength(256)]
    public string DomainName { get; set; } = string.Empty;

    [MaxLength(512)]
    public string? LdapServer { get; set; }

    [MaxLength(512)]
    public string? LdapBaseDn { get; set; }

    [MaxLength(512)]
    public string? OuFilter { get; set; }

    [MaxLength(256)]
    public string? ServiceAccountUsername { get; set; }

    public string? ServiceAccountPasswordHash { get; set; }

    public bool UseSsl { get; set; }
    public int LdapPort { get; set; } = 389;

    public bool IsEnabled { get; set; } = true;
    public bool AutoRefreshInventory { get; set; } = true;
    public int RefreshIntervalMinutes { get; set; } = 60;

    public DateTimeOffset? LastDiscoveryAt { get; set; }
    public int DiscoveredComputerCount { get; set; }

    [MaxLength(512)]
    public string? LastDiscoveryError { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public class CollectionCredential
{
    public long Id { get; set; }

    [Required, MaxLength(128)]
    public string Alias { get; set; } = string.Empty;

    [MaxLength(256)]
    public string? Description { get; set; }

    [Required, MaxLength(256)]
    public string Username { get; set; } = string.Empty;

    [Required]
    public string EncryptedPassword { get; set; } = string.Empty;

    [MaxLength(256)]
    public string? Domain { get; set; }

    public bool IsDefault { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
