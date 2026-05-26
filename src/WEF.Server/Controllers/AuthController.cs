using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly JwtService _jwt;
    private readonly PasswordService _passwords;
    private readonly ILogger<AuthController> _logger;

    private const int MaxFailedAttempts = 5;
    private const int LockoutMinutes = 30;

    public AuthController(
        ApplicationDbContext db,
        JwtService jwt,
        PasswordService passwords,
        ILogger<AuthController> logger)
    {
        _db = db;
        _jwt = jwt;
        _passwords = passwords;
        _logger = logger;
    }

    [HttpPost("login")]
    [AllowAnonymous]
    public async Task<IActionResult> Login([FromBody] LoginRequest request)
    {
        if (!ModelState.IsValid)
            return BadRequest(ModelState);

        var username = request.Username?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(username))
            return Unauthorized(new { error = "Invalid credentials" });

        var ip = GetClientIp();
        var ua = Request.Headers["User-Agent"].FirstOrDefault();

        var user = await _db.Users
            .FirstOrDefaultAsync(u => u.Username.ToLower() == username && u.IsActive);

        if (user == null)
        {
            _passwords.HashPassword("dummy-password-to-prevent-timing-attack");
            _logger.LogWarning("Failed login attempt for unknown user {Username} from {IP}", username, ip);
            _db.AuditLogs.Add(new AuditLog
            {
                Action = AuditAction.FailedLogin,
                Username = username,
                IpAddress = ip,
                Success = false,
                ErrorMessage = "User not found",
                Details = $"Failed login: user '{username}' does not exist",
                UserAgent = ua
            });
            await _db.SaveChangesAsync();
            return Unauthorized(new { error = "Invalid credentials" });
        }

        if (user.IsLockedOut && user.LockoutEndAt > DateTimeOffset.UtcNow)
        {
            var remaining = (int)(user.LockoutEndAt!.Value - DateTimeOffset.UtcNow).TotalMinutes;
            _db.AuditLogs.Add(new AuditLog
            {
                Action = AuditAction.FailedLogin,
                Username = username,
                IpAddress = ip,
                Success = false,
                ErrorMessage = $"Account locked for {remaining} more minutes",
                Details = $"Login blocked: account locked until {user.LockoutEndAt:HH:mm}",
                UserAgent = ua
            });
            await _db.SaveChangesAsync();
            return Unauthorized(new { error = $"Account locked. Try again in {remaining} minutes." });
        }

        if (user.IsLockedOut && user.LockoutEndAt <= DateTimeOffset.UtcNow)
        {
            user.IsLockedOut = false;
            user.FailedLoginAttempts = 0;
        }

        if (!_passwords.VerifyPassword(request.Password ?? "", user.PasswordHash))
        {
            user.FailedLoginAttempts++;

            var locked = false;
            if (user.FailedLoginAttempts >= MaxFailedAttempts)
            {
                user.IsLockedOut = true;
                user.LockoutEndAt = DateTimeOffset.UtcNow.AddMinutes(LockoutMinutes);
                locked = true;
                _logger.LogWarning("Account {Username} locked after {Count} failures", username, user.FailedLoginAttempts);
            }

            _db.AuditLogs.Add(new AuditLog
            {
                Action = AuditAction.FailedLogin,
                Username = username,
                IpAddress = ip,
                ResourceType = "User",
                ResourceId = user.Id.ToString(),
                Success = false,
                ErrorMessage = "Invalid password",
                Details = locked
                    ? $"Failed login (attempt {user.FailedLoginAttempts}/{MaxFailedAttempts}) — account locked for {LockoutMinutes} min"
                    : $"Failed login attempt {user.FailedLoginAttempts}/{MaxFailedAttempts}",
                UserAgent = ua
            });

            await _db.SaveChangesAsync();
            _logger.LogWarning("Failed login for {Username} from {IP} (attempt {N})", username, ip, user.FailedLoginAttempts);
            return Unauthorized(new { error = "Invalid credentials" });
        }

        // Successful login
        user.FailedLoginAttempts = 0;
        user.IsLockedOut = false;
        user.LastLoginAt = DateTimeOffset.UtcNow;
        user.LastLoginIp = ip;

        var (token, expiry) = _jwt.GenerateAccessToken(user);
        var refreshToken = _jwt.GenerateRefreshToken();

        user.RefreshToken = refreshToken;
        user.RefreshTokenExpiresAt = _jwt.GetRefreshTokenExpiry();

        _db.AuditLogs.Add(new AuditLog
        {
            Action = AuditAction.Login,
            Username = username,
            IpAddress = ip,
            ResourceType = "User",
            ResourceId = user.Id.ToString(),
            Success = true,
            Details = $"Successful login — role: {user.Role}",
            UserAgent = ua
        });

        await _db.SaveChangesAsync();
        _logger.LogInformation("User {Username} logged in from {IP} (role: {Role})", username, ip, user.Role);

        return Ok(new LoginResponse(
            token,
            refreshToken,
            expiry,
            user.Username,
            user.DisplayName ?? user.Username,
            user.Role.ToString(),
            user.MustChangePassword));
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    public async Task<IActionResult> Refresh([FromBody] RefreshRequest request)
    {
        if (string.IsNullOrEmpty(request.RefreshToken))
            return BadRequest(new { error = "Refresh token required" });

        var user = await _db.Users.FirstOrDefaultAsync(u =>
            u.RefreshToken == request.RefreshToken &&
            u.RefreshTokenExpiresAt > DateTimeOffset.UtcNow &&
            u.IsActive);

        if (user == null)
            return Unauthorized(new { error = "Invalid or expired refresh token" });

        var (token, expiry) = _jwt.GenerateAccessToken(user);
        var refreshToken = _jwt.GenerateRefreshToken();

        user.RefreshToken = refreshToken;
        user.RefreshTokenExpiresAt = _jwt.GetRefreshTokenExpiry();
        await _db.SaveChangesAsync();

        return Ok(new { token, refreshToken, expiry });
    }

    [HttpPost("logout")]
    [Authorize]
    public async Task<IActionResult> Logout()
    {
        var userId = GetUserId();
        var username = User.Identity?.Name ?? "unknown";
        var ip = GetClientIp();

        var user = await _db.Users.FindAsync(userId);
        if (user != null)
        {
            user.RefreshToken = null;
            user.RefreshTokenExpiresAt = null;
        }

        _db.AuditLogs.Add(new AuditLog
        {
            Action = AuditAction.Logout,
            Username = username,
            IpAddress = ip,
            ResourceType = "User",
            ResourceId = userId.ToString(),
            Success = true,
            Details = $"User '{username}' logged out",
            UserAgent = Request.Headers["User-Agent"].FirstOrDefault()
        });

        await _db.SaveChangesAsync();
        _logger.LogInformation("User {Username} logged out from {IP}", username, ip);
        return Ok(new { message = "Logged out" });
    }

    [HttpPost("change-password")]
    [Authorize]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request)
    {
        if (!ModelState.IsValid)
            return BadRequest(ModelState);

        var userId = GetUserId();
        var user = await _db.Users.FindAsync(userId);
        if (user == null)
            return NotFound();

        if (!_passwords.VerifyPassword(request.CurrentPassword, user.PasswordHash))
        {
            _db.AuditLogs.Add(new AuditLog
            {
                Action = AuditAction.PasswordChange,
                Username = user.Username,
                IpAddress = GetClientIp(),
                ResourceType = "User",
                ResourceId = userId.ToString(),
                Success = false,
                ErrorMessage = "Current password incorrect"
            });
            await _db.SaveChangesAsync();
            return BadRequest(new { error = "Current password is incorrect" });
        }

        if (!_passwords.MeetsComplexityRequirements(request.NewPassword))
            return BadRequest(new { error = "New password does not meet complexity requirements (min 8 chars, uppercase, lowercase, and digit or special char)" });

        if (request.CurrentPassword == request.NewPassword)
            return BadRequest(new { error = "New password must differ from current password" });

        user.PasswordHash = _passwords.HashPassword(request.NewPassword);
        user.MustChangePassword = false;
        user.LastPasswordChangeAt = DateTimeOffset.UtcNow;
        user.PasswordExpiresAt = DateTimeOffset.UtcNow.AddDays(90);

        _db.AuditLogs.Add(new AuditLog
        {
            Action = AuditAction.PasswordChange,
            Username = user.Username,
            IpAddress = GetClientIp(),
            ResourceType = "User",
            ResourceId = userId.ToString(),
            Success = true,
            Details = "Password changed successfully"
        });

        await _db.SaveChangesAsync();
        _logger.LogInformation("Password changed for user {Username}", user.Username);
        return Ok(new { message = "Password changed successfully" });
    }

    [HttpGet("me")]
    [Authorize]
    public async Task<IActionResult> GetCurrentUser()
    {
        var userId = GetUserId();
        var user = await _db.Users.FindAsync(userId);
        if (user == null) return NotFound();

        return Ok(new
        {
            id = user.Id,
            username = user.Username,
            displayName = user.DisplayName,
            role = user.Role.ToString(),
            email = user.Email,
            mustChangePassword = user.MustChangePassword,
            lastLoginAt = user.LastLoginAt
        });
    }

    private long GetUserId()
    {
        var claim = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)
            ?? User.FindFirst(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub);
        return long.TryParse(claim?.Value, out var id) ? id : 0;
    }

    private string? GetClientIp()
        => HttpContext.Connection.RemoteIpAddress?.ToString();
}

public record LoginRequest(
    [System.ComponentModel.DataAnnotations.Required]
    [System.ComponentModel.DataAnnotations.MaxLength(128)]
    string? Username,
    [System.ComponentModel.DataAnnotations.Required]
    [System.ComponentModel.DataAnnotations.MaxLength(512)]
    string? Password);

public record LoginResponse(
    string Token,
    string RefreshToken,
    DateTimeOffset Expiry,
    string Username,
    string DisplayName,
    string Role,
    bool MustChangePassword);

public record RefreshRequest(string? RefreshToken);

public record ChangePasswordRequest(
    [System.ComponentModel.DataAnnotations.Required]
    string CurrentPassword,
    [System.ComponentModel.DataAnnotations.Required]
    [System.ComponentModel.DataAnnotations.MinLength(8)]
    string NewPassword);
