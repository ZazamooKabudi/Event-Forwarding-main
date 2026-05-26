using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.ProtectedBrowserStorage;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;

namespace WEF.Server.Services;

public class AuthService
{
    private readonly HttpClient _http;
    private readonly AuthenticationStateProvider _authProvider;

    public AuthService(HttpClient http, AuthenticationStateProvider authProvider)
    {
        _http = http;
        _authProvider = authProvider;
    }

    public async Task<(bool Success, bool MustChangePassword, string? Error)> LoginAsync(string username, string password)
    {
        try
        {
            var response = await _http.PostAsJsonAsync("/api/auth/login", new { username, password });
            if (!response.IsSuccessStatusCode)
            {
                try
                {
                    var err = await response.Content.ReadFromJsonAsync<ErrorResponse>();
                    return (false, false, err?.error ?? "Authentication failed");
                }
                catch
                {
                    return (false, false, $"Authentication failed (HTTP {(int)response.StatusCode})");
                }
            }

            LoginResult? result;
            try
            {
                result = await response.Content.ReadFromJsonAsync<LoginResult>();
            }
            catch (Exception ex)
            {
                return (false, false, $"Invalid server response: {ex.Message}");
            }
            if (result == null) return (false, false, "Invalid response");

            if (_authProvider is WEFAuthStateProvider provider)
                await provider.SetTokenAsync(result.token, result.refreshToken);

            return (true, result.mustChangePassword, null);
        }
        catch (Exception ex)
        {
            return (false, false, ex.Message);
        }
    }

    public async Task<(bool Success, string? Error)> ChangePasswordAsync(string current, string newPassword)
    {
        try
        {
            var response = await _http.PostAsJsonAsync("/api/auth/change-password",
                new { currentPassword = current, newPassword });

            if (response.IsSuccessStatusCode) return (true, null);

            var err = await response.Content.ReadFromJsonAsync<ErrorResponse>();
            return (false, err?.error ?? "Failed to change password");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public void Logout()
    {
        if (_authProvider is WEFAuthStateProvider provider)
            provider.ClearToken();
    }

    private record LoginResult(string token, string refreshToken, DateTimeOffset expiry,
        string username, string displayName, string role, bool mustChangePassword);
    private record ErrorResponse(string error);
}

public class WEFAuthStateProvider : AuthenticationStateProvider
{
    private readonly ProtectedSessionStorage _storage;
    private string? _token;
    private bool _initialized;
    private readonly ClaimsPrincipal _anonymous = new(new ClaimsIdentity());
    private const string TokenKey = "wef_jwt";

    public WEFAuthStateProvider(ProtectedSessionStorage storage)
    {
        _storage = storage;
    }

    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        if (!_initialized)
            return Task.FromResult(new AuthenticationState(_anonymous));
        return Task.FromResult(BuildAuthState());
    }

    // Called from AuthInitializer component after first render (JS interop available)
    public async Task InitializeFromStorageAsync()
    {
        if (_initialized) return;
        try
        {
            var result = await _storage.GetAsync<string>(TokenKey);
            _token = result.Success ? result.Value : null;
        }
        catch
        {
            _token = null;
        }
        _initialized = true;
        NotifyAuthenticationStateChanged(Task.FromResult(BuildAuthState()));
    }

    public async Task SetTokenAsync(string token, string refreshToken)
    {
        _token = token;
        _initialized = true;
        try { await _storage.SetAsync(TokenKey, token); } catch { }
        NotifyAuthenticationStateChanged(Task.FromResult(BuildAuthState()));
    }

    public void ClearToken()
    {
        _token = null;
        _ = TryClearStorageAsync();
        NotifyAuthenticationStateChanged(Task.FromResult(new AuthenticationState(_anonymous)));
    }

    private async Task TryClearStorageAsync()
    {
        try { await _storage.DeleteAsync(TokenKey); } catch { }
    }

    public string? GetToken() => _token;

    private AuthenticationState BuildAuthState()
    {
        if (string.IsNullOrEmpty(_token))
            return new AuthenticationState(_anonymous);
        try
        {
            var claims = ParseClaims(_token);
            var identity = new ClaimsIdentity(claims, "jwt");
            return new AuthenticationState(new ClaimsPrincipal(identity));
        }
        catch
        {
            return new AuthenticationState(_anonymous);
        }
    }

    private static IEnumerable<Claim> ParseClaims(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return Enumerable.Empty<Claim>();

        var payload = parts[1];
        var padded = payload.Length % 4 == 0 ? payload : payload + new string('=', 4 - payload.Length % 4);
        var json = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(
            padded.Replace('-', '+').Replace('_', '/')));

        var dict = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json);
        if (dict == null) return Enumerable.Empty<Claim>();

        return dict.Select(kv => new Claim(kv.Key, kv.Value.ToString()));
    }
}

// HTTP handler that injects JWT token into outgoing API requests
public class AuthTokenHandler : DelegatingHandler
{
    private readonly WEFAuthStateProvider _authProvider;

    public AuthTokenHandler(WEFAuthStateProvider authProvider)
    {
        _authProvider = authProvider;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var token = _authProvider.GetToken();
        if (!string.IsNullOrEmpty(token))
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        return await base.SendAsync(request, cancellationToken);
    }
}
