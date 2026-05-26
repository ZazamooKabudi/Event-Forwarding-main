namespace WEF.Server.Middleware;

public class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;

        // Prevent MIME type sniffing
        headers["X-Content-Type-Options"] = "nosniff";

        // Prevent clickjacking
        headers["X-Frame-Options"] = "DENY";

        // XSS protection (legacy browsers)
        headers["X-XSS-Protection"] = "1; mode=block";

        // Referrer policy
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin";

        // Content Security Policy - strict for this internal app
        headers["Content-Security-Policy"] =
            "default-src 'self'; " +
            "script-src 'self' 'unsafe-inline'; " +  // Required for Blazor
            "style-src 'self' 'unsafe-inline'; " +
            "img-src 'self' data:; " +
            "font-src 'self'; " +
            "connect-src 'self' ws: wss:; " +
            "frame-ancestors 'none'; " +
            "form-action 'self';";

        // Feature policy
        headers["Permissions-Policy"] =
            "geolocation=(), microphone=(), camera=(), usb=(), payment=()";

        // Prevent caching of sensitive pages
        if (!context.Request.Path.StartsWithSegments("/swagger"))
        {
            headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private";
            headers["Pragma"] = "no-cache";
        }

        // HSTS - force HTTPS if TLS is configured
        if (context.Request.IsHttps)
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";

        // Remove server identification
        context.Response.OnStarting(() =>
        {
            context.Response.Headers.Remove("Server");
            context.Response.Headers.Remove("X-Powered-By");
            context.Response.Headers.Remove("X-AspNet-Version");
            return Task.CompletedTask;
        });

        await _next(context);
    }
}

public class RateLimitingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<RateLimitingMiddleware> _logger;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, RateLimitEntry> _entries = new();

    // Login endpoint limits
    private const int LoginMaxAttempts = 10;
    private const int LoginWindowSeconds = 60;
    // API general limits
    private const int ApiMaxRequests = 1000;
    private const int ApiWindowSeconds = 60;

    public RateLimitingMiddleware(RequestDelegate next, ILogger<RateLimitingMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var ip = GetClientIp(context);
        var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";
        var isLoginEndpoint = path.Contains("/api/auth/login");

        var key = $"{ip}:{(isLoginEndpoint ? "login" : "api")}";
        var entry = _entries.GetOrAdd(key, _ => new RateLimitEntry());

        var now = DateTimeOffset.UtcNow;
        var windowSeconds = isLoginEndpoint ? LoginWindowSeconds : ApiWindowSeconds;
        var maxRequests = isLoginEndpoint ? LoginMaxAttempts : ApiMaxRequests;

        lock (entry)
        {
            if ((now - entry.WindowStart).TotalSeconds > windowSeconds)
            {
                entry.WindowStart = now;
                entry.Count = 0;
            }

            entry.Count++;

            if (entry.Count > maxRequests)
            {
                _logger.LogWarning("Rate limit exceeded for IP {IP} on {Path}", ip, path);
                context.Response.StatusCode = 429;
                context.Response.Headers["Retry-After"] = windowSeconds.ToString();
                return;
            }
        }

        await _next(context);
    }

    private static string GetClientIp(HttpContext context)
    {
        // Check forwarded headers only if configured (not blindly)
        return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    private class RateLimitEntry
    {
        public DateTimeOffset WindowStart { get; set; } = DateTimeOffset.UtcNow;
        public int Count { get; set; }
    }
}

public class AuditMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<AuditMiddleware> _logger;

    private static readonly HashSet<string> SensitivePaths = new(StringComparer.OrdinalIgnoreCase)
    {
        "/api/auth/login", "/api/auth/logout", "/api/auth/change-password",
        "/api/users", "/api/settings"
    };

    public AuditMiddleware(RequestDelegate next, ILogger<AuditMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? "";
        var isSensitive = SensitivePaths.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase));

        await _next(context);

        if (isSensitive)
        {
            var username = context.User?.Identity?.Name ?? "anonymous";
            var method = context.Request.Method;
            var status = context.Response.StatusCode;
            var ip = context.Connection.RemoteIpAddress?.ToString();

            _logger.LogInformation(
                "AUDIT: {Username} {Method} {Path} → {Status} from {IP}",
                username, method, path, status, ip);
        }
    }
}
