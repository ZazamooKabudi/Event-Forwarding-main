using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class ApplicationUser
{
    public long Id { get; set; }

    [Required, MaxLength(128)]
    public string Username { get; set; } = string.Empty;

    [Required]
    public string PasswordHash { get; set; } = string.Empty;

    [MaxLength(256)]
    public string? Email { get; set; }

    [MaxLength(256)]
    public string? DisplayName { get; set; }

    public UserRole Role { get; set; } = UserRole.Viewer;

    public bool IsActive { get; set; } = true;
    public bool MustChangePassword { get; set; } = true;
    public bool IsLockedOut { get; set; }

    public int FailedLoginAttempts { get; set; }
    public DateTimeOffset? LockoutEndAt { get; set; }

    public DateTimeOffset? LastLoginAt { get; set; }
    public DateTimeOffset? LastPasswordChangeAt { get; set; }
    public DateTimeOffset? PasswordExpiresAt { get; set; }

    [MaxLength(64)]
    public string? LastLoginIp { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(128)]
    public string? CreatedBy { get; set; }

    public string? RefreshToken { get; set; }
    public DateTimeOffset? RefreshTokenExpiresAt { get; set; }

    [MaxLength(512)]
    public string? Preferences { get; set; }

    public bool IsBuiltIn { get; set; }
}

public class UserSession
{
    public long Id { get; set; }
    public long UserId { get; set; }
    public ApplicationUser? User { get; set; }

    [Required, MaxLength(512)]
    public string SessionToken { get; set; } = string.Empty;

    [MaxLength(64)]
    public string? IpAddress { get; set; }

    [MaxLength(512)]
    public string? UserAgent { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public bool IsRevoked { get; set; }
}
