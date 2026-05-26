using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Serilog;
using System.Text;
using WEF.AI;
using WEF.Collection.Engine;
using WEF.Data;
using WEF.Server.Hubs;
using WEF.Server.Middleware;
using WEF.Server.Security;
using WEF.Server.Services;

// Bootstrap Serilog immediately for startup logging
Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .CreateBootstrapLogger();

try
{
    Log.Information("Starting Event Forwarding Monitor...");

    var builder = WebApplication.CreateBuilder(args);

    // --- Configure Serilog ---
    builder.Host.UseSerilog((ctx, cfg) =>
        cfg.ReadFrom.Configuration(ctx.Configuration));

    // --- Validate JWT key on startup ---
    var jwtKey = builder.Configuration["Jwt:Key"];
    if (string.IsNullOrEmpty(jwtKey) || jwtKey == "__CHANGE_THIS_ON_FIRST_RUN__")
    {
        var newKey = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(64));
        Log.Warning("JWT key not configured. Generating random key. Set Jwt:Key in appsettings.json for persistence.");
        builder.Configuration["Jwt:Key"] = newKey;
    }

    // --- Database ---
    var dbPath = builder.Configuration["Database:Path"]
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WEF", "data", "wef.db");
    Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);

    SQLitePCL.raw.SetProvider(new SQLitePCL.SQLite3Provider_e_sqlcipher());

    var encryptionService = new DatabaseEncryptionService(builder.Configuration,
        Microsoft.Extensions.Logging.Abstractions.NullLogger<DatabaseEncryptionService>.Instance);
    var connectionString = encryptionService.BuildConnectionString(dbPath);

    builder.Services.AddDbContext<ApplicationDbContext>(opts =>
        opts.UseSqlite(connectionString));
    builder.Services.AddScoped<DatabaseEncryptionService>();
    builder.Services.AddScoped<DatabaseInitializer>();

    // --- Authentication & Authorization ---
    var signingKey = new SymmetricSecurityKey(
        Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"]!));

    builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
        .AddJwtBearer(opts =>
        {
            opts.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = builder.Configuration["Jwt:Issuer"],
                ValidAudience = builder.Configuration["Jwt:Audience"],
                IssuerSigningKey = signingKey,
                ClockSkew = TimeSpan.FromMinutes(2)
            };

            // Allow JWT via query string for SignalR
            opts.Events = new JwtBearerEvents
            {
                OnMessageReceived = ctx =>
                {
                    var accessToken = ctx.Request.Query["access_token"];
                    var path = ctx.HttpContext.Request.Path;
                    if (!string.IsNullOrEmpty(accessToken) && path.StartsWithSegments("/hubs"))
                        ctx.Token = accessToken;
                    return Task.CompletedTask;
                }
            };
        });

    builder.Services.AddAuthorization(opts => opts.AddRbacPolicies());

    // --- Blazor Auth & UI Services ---
    builder.Services.AddScoped<WEFAuthStateProvider>();
    builder.Services.AddScoped<AuthenticationStateProvider>(sp => sp.GetRequiredService<WEFAuthStateProvider>());
    builder.Services.AddScoped<AuthService>();
    builder.Services.AddScoped<ThemeService>();
    // HTTP client for Blazor components (calls this server's own API, per-circuit)
    var serverBaseUrl = builder.Configuration["Server:BaseUrl"] ?? "http://localhost:5199";
    builder.Services.AddScoped<HttpClient>(sp =>
    {
        var authProvider = sp.GetRequiredService<WEFAuthStateProvider>();
        var handler = new AuthTokenHandler(authProvider) { InnerHandler = new HttpClientHandler() };
        return new HttpClient(handler)
        {
            BaseAddress = new Uri(serverBaseUrl.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromMinutes(5)
        };
    });

    // --- Core Services ---
    builder.Services.AddSingleton<JwtService>();
    builder.Services.AddScoped<PasswordService>();

    // --- AI Engine ---
    builder.Services.AddSingleton<CorrelationEngine>();
    builder.Services.AddSingleton<ThreatDetector>();
    builder.Services.AddScoped<AIAnalysisService>();

    // --- Collection Engine ---
    builder.Services.AddSingleton<ConnectivityMonitor>();
    builder.Services.AddSingleton<WmiEventCollector>();
    builder.Services.AddSingleton<EventDeduplicator>(sp =>
        new EventDeduplicator(windowSeconds: 300, maxDuplicates: 10));
    builder.Services.AddHostedService<PollingEngine>();
    builder.Services.AddSingleton<WEF.Collection.Engine.IpRangeDiscoveryEngine>();
    builder.Services.AddHostedService(sp => sp.GetRequiredService<WEF.Collection.Engine.IpRangeDiscoveryEngine>());

    // --- Retention Cleanup ---
    builder.Services.AddHostedService<WEF.Server.Services.RetentionCleanupService>();

    // --- Scheduled Reports ---
    builder.Services.AddSingleton<WEF.Server.Services.ReportGeneratorService>();
    builder.Services.AddHostedService(sp => sp.GetRequiredService<WEF.Server.Services.ReportGeneratorService>());

    // --- Syslog Listener (Device Control + Anti Virus) ---
    builder.Services.AddSingleton<WEF.Collection.Engine.SyslogListenerService>();
    builder.Services.AddHostedService(sp => sp.GetRequiredService<WEF.Collection.Engine.SyslogListenerService>());

    // --- SignalR ---
    builder.Services.AddSignalR(opts =>
    {
        opts.EnableDetailedErrors = builder.Environment.IsDevelopment();
        opts.ClientTimeoutInterval = TimeSpan.FromMinutes(5);
        opts.KeepAliveInterval = TimeSpan.FromSeconds(30);
    });
    builder.Services.AddScoped<EventNotificationService>();

    // --- Controllers & Blazor ---
    builder.Services.AddControllers(opts =>
    {
        opts.Filters.Add<ValidateModelFilter>();
    })
    .AddJsonOptions(opts =>
    {
        opts.JsonSerializerOptions.DefaultIgnoreCondition =
            System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull;
    });

    builder.Services.AddRazorPages();
    builder.Services.AddServerSideBlazor(opts =>
    {
        opts.DetailedErrors = builder.Environment.IsDevelopment();
    });

    // --- Swagger (development only) ---
    if (builder.Environment.IsDevelopment())
    {
        builder.Services.AddEndpointsApiExplorer();
        builder.Services.AddSwaggerGen(c =>
        {
            c.SwaggerDoc("v1", new() { Title = "Event Forwarding Monitor API", Version = "v1" });
            c.AddSecurityDefinition("Bearer", new Microsoft.OpenApi.Models.OpenApiSecurityScheme
            {
                Type = Microsoft.OpenApi.Models.SecuritySchemeType.Http,
                Scheme = "bearer",
                BearerFormat = "JWT"
            });
        });
    }

    // --- CORS (disabled for pure on-premise) ---
    // No CORS needed - single-origin app

    // --- Data Protection ---
    builder.Services.AddDataProtection()
        .SetApplicationName("Event-Forwarding-Monitor");

    // --- Health Checks ---
    builder.Services.AddHealthChecks();

    // ===================================
    var app = builder.Build();
    // ===================================

    // --- Initialize database ---
    using (var scope = app.Services.CreateScope())
    {
        var initializer = scope.ServiceProvider.GetRequiredService<DatabaseInitializer>();
        await initializer.InitializeAsync();
        Log.Information("Database initialization complete");
    }

    // --- Middleware pipeline ---
    app.UseMiddleware<SecurityHeadersMiddleware>();
    app.UseMiddleware<RateLimitingMiddleware>();
    app.UseMiddleware<AuditMiddleware>();

    if (app.Environment.IsDevelopment())
    {
        app.UseSwagger();
        app.UseSwaggerUI();
    }

    // Always register API exception handler — returns JSON for /api routes
    // and logs all unhandled exceptions regardless of environment
    app.UseExceptionHandler(errApp =>
    {
        errApp.Run(async context =>
        {
            var ex = context.Features.Get<Microsoft.AspNetCore.Diagnostics.IExceptionHandlerFeature>()?.Error;
            Log.Error(ex, "Unhandled exception on {Method} {Path}",
                context.Request.Method, context.Request.Path);

            context.Response.StatusCode = 500;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsJsonAsync(new
            {
                error = "An internal server error occurred",
                detail = app.Environment.IsDevelopment() ? ex?.Message : null
            });
        });
    });

    app.UseStaticFiles();
    app.UseRouting();

    app.UseAuthentication();
    app.UseAuthorization();

    // --- Endpoints ---
    app.MapControllers();
    app.MapHub<EventHub>("/hubs/events");
    app.MapBlazorHub();
    app.MapFallbackToPage("/_Host");
    app.MapHealthChecks("/health");

    Log.Information("Event Forwarding Monitor started on port 5199");
    Log.Information("Default credentials: eventadmin / (set on first login)");
    Log.Information("WARNING: Change the default password immediately after first login!");

    await app.RunAsync();
}
catch (Exception ex)
{
    Log.Fatal(ex, "WEF Server failed to start");
    throw;
}
finally
{
    Log.CloseAndFlush();
}

// Action filter for model validation
public class ValidateModelFilter : Microsoft.AspNetCore.Mvc.Filters.IActionFilter
{
    public void OnActionExecuting(Microsoft.AspNetCore.Mvc.Filters.ActionExecutingContext context)
    {
        if (!context.ModelState.IsValid)
            context.Result = new Microsoft.AspNetCore.Mvc.BadRequestObjectResult(context.ModelState);
    }

    public void OnActionExecuted(Microsoft.AspNetCore.Mvc.Filters.ActionExecutedContext context) { }
}
