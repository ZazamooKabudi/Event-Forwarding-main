using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using WEF.Core.Enums;
using WEF.Core.Models;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/users")]
[Authorize(Policy = "RequireSuperAdmin")]
public class UsersController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly PasswordService _passwords;

    public UsersController(ApplicationDbContext db, PasswordService passwords)
    {
        _db = db;
        _passwords = passwords;
    }

    [HttpGet]
    public async Task<IActionResult> GetUsers()
    {
        var users = await _db.Users
            .OrderBy(u => u.Username)
            .Select(u => new
            {
                u.Id, u.Username, u.DisplayName, u.Email, Role = u.Role.ToString(),
                u.IsActive, u.IsLockedOut, u.MustChangePassword,
                u.LastLoginAt, u.CreatedAt
            })
            .ToListAsync();
        return Ok(users);
    }

    [HttpPost]
    public async Task<IActionResult> CreateUser([FromBody] CreateUserRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password))
            return BadRequest(new { error = "Username and password are required" });

        var normalized = req.Username.ToLowerInvariant().Trim();
        if (await _db.Users.AnyAsync(u => u.Username == normalized))
            return Conflict(new { error = "Username already exists" });

        if (!_passwords.MeetsComplexityRequirements(req.Password))
            return BadRequest(new { error = "Password does not meet complexity requirements (min 8 chars, upper+lower+digit/special)" });

        if (!Enum.TryParse<UserRole>(req.Role, out var role))
            return BadRequest(new { error = "Invalid role" });

        var user = new ApplicationUser
        {
            Username = normalized,
            DisplayName = req.DisplayName ?? req.Username,
            Email = req.Email,
            PasswordHash = _passwords.HashPassword(req.Password),
            Role = role,
            IsActive = true,
            MustChangePassword = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return Ok(new { user.Id });
    }

    [HttpPut("{id:long}")]
    public async Task<IActionResult> UpdateUser(long id, [FromBody] UpdateUserRequest req)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();

        if (!Enum.TryParse<UserRole>(req.Role, out var role))
            return BadRequest(new { error = "Invalid role" });

        // Prevent downgrading the only super admin
        if (user.Role == UserRole.SuperAdmin && role != UserRole.SuperAdmin)
        {
            var superAdminCount = await _db.Users.CountAsync(u => u.Role == UserRole.SuperAdmin && u.IsActive);
            if (superAdminCount <= 1)
                return BadRequest(new { error = "Cannot remove the last Super Admin" });
        }

        user.DisplayName = req.DisplayName ?? user.DisplayName;
        user.Email = req.Email ?? user.Email;
        user.Role = role;
        user.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("{id:long}/unlock")]
    public async Task<IActionResult> Unlock(long id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();

        user.IsLockedOut = false;
        user.FailedLoginAttempts = 0;
        user.LockoutEndAt = null;
        user.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("{id:long}/enable")]
    public async Task<IActionResult> Enable(long id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();
        user.IsActive = true;
        user.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("{id:long}/disable")]
    public async Task<IActionResult> Disable(long id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();

        var currentUserId = long.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "0");
        if (user.Id == currentUserId)
            return BadRequest(new { error = "Cannot disable your own account" });

        var superAdminCount = await _db.Users.CountAsync(u => u.Role == UserRole.SuperAdmin && u.IsActive);
        if (user.Role == UserRole.SuperAdmin && superAdminCount <= 1)
            return BadRequest(new { error = "Cannot disable the last Super Admin" });

        user.IsActive = false;
        user.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("{id:long}/reset-password")]
    public async Task<IActionResult> ResetPassword(long id, [FromBody] ResetPasswordRequest req)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();

        if (!_passwords.MeetsComplexityRequirements(req.NewPassword))
            return BadRequest(new { error = "Password does not meet complexity requirements" });

        user.PasswordHash = _passwords.HashPassword(req.NewPassword);
        user.MustChangePassword = true;
        user.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync();
        return Ok();
    }

    public record CreateUserRequest(string Username, string Password, string? DisplayName, string? Email, string Role);
    public record UpdateUserRequest(string? DisplayName, string? Email, string Role);
    public record ResetPasswordRequest(string NewPassword);
}
