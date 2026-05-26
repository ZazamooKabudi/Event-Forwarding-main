using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using WEF.Core.Models;

namespace WEF.Server.Security;

public class JwtService
{
    private readonly IConfiguration _config;
    private readonly byte[] _signingKey;
    private const int TokenExpiryMinutes = 480; // 8 hours
    private const int RefreshTokenExpiryDays = 7;

    public JwtService(IConfiguration config)
    {
        _config = config;
        var keyStr = config["Jwt:Key"] ?? throw new InvalidOperationException("JWT key not configured");
        _signingKey = Encoding.UTF8.GetBytes(keyStr);
    }

    public (string Token, DateTimeOffset Expiry) GenerateAccessToken(ApplicationUser user)
    {
        var expiry = DateTimeOffset.UtcNow.AddMinutes(TokenExpiryMinutes);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.UniqueName, user.Username),
            new(ClaimTypes.Role, user.Role.ToString()),
            new("role_level", ((int)user.Role).ToString()),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(JwtRegisteredClaimNames.Iat,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(),
                ClaimValueTypes.Integer64)
        };

        if (!string.IsNullOrEmpty(user.DisplayName))
            claims.Add(new("display_name", user.DisplayName));

        var credentials = new SigningCredentials(
            new SymmetricSecurityKey(_signingKey),
            SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: _config["Jwt:Issuer"] ?? "WEF",
            audience: _config["Jwt:Audience"] ?? "WEF-Client",
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: expiry.UtcDateTime,
            signingCredentials: credentials);

        return (new JwtSecurityTokenHandler().WriteToken(token), expiry);
    }

    public string GenerateRefreshToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(64);
        return Convert.ToBase64String(bytes);
    }

    public DateTimeOffset GetRefreshTokenExpiry()
        => DateTimeOffset.UtcNow.AddDays(RefreshTokenExpiryDays);

    public ClaimsPrincipal? ValidateToken(string token)
    {
        try
        {
            var handler = new JwtSecurityTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = _config["Jwt:Issuer"] ?? "WEF",
                ValidAudience = _config["Jwt:Audience"] ?? "WEF-Client",
                IssuerSigningKey = new SymmetricSecurityKey(_signingKey),
                ClockSkew = TimeSpan.FromMinutes(2)
            };

            return handler.ValidateToken(token, parameters, out _);
        }
        catch
        {
            return null;
        }
    }
}
