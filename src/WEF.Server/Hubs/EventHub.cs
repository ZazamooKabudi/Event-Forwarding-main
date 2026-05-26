using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;
using WEF.Core.Models;

namespace WEF.Server.Hubs;

[Authorize]
public class EventHub : Hub
{
    private readonly ILogger<EventHub> _logger;

    public EventHub(ILogger<EventHub> logger)
    {
        _logger = logger;
    }

    public override async Task OnConnectedAsync()
    {
        var username = Context.User?.Identity?.Name ?? "unknown";
        _logger.LogInformation("SignalR client connected: {Username} ({ConnectionId})",
            username, Context.ConnectionId);
        await base.OnConnectedAsync();
    }

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        _logger.LogInformation("SignalR client disconnected: {ConnectionId}", Context.ConnectionId);
        await base.OnDisconnectedAsync(exception);
    }

    public async Task JoinComputerGroup(string computerId)
    {
        await Groups.AddToGroupAsync(Context.ConnectionId, $"computer-{computerId}");
    }

    public async Task LeaveComputerGroup(string computerId)
    {
        await Groups.RemoveFromGroupAsync(Context.ConnectionId, $"computer-{computerId}");
    }
}

public class EventNotificationService
{
    private readonly IHubContext<EventHub> _hubContext;

    public EventNotificationService(IHubContext<EventHub> hubContext)
    {
        _hubContext = hubContext;
    }

    public async Task NotifyNewEventAsync(WindowsEvent evt)
    {
        var payload = new
        {
            id = evt.Id,
            eventId = evt.EventId,
            computerId = evt.ComputerId,
            timeCreated = evt.TimeCreated,
            severity = evt.Severity.ToString(),
            threatCategory = evt.ThreatCategory.ToString(),
            subjectUser = evt.SubjectUserName,
            targetUser = evt.TargetUserName,
            isAlerting = evt.IsAlerting,
            mitreTechnique = evt.MitreTechniqueId
        };

        await _hubContext.Clients.All.SendAsync("NewEvent", payload);
        await _hubContext.Clients.Group($"computer-{evt.ComputerId}")
            .SendAsync("ComputerEvent", payload);
    }

    public async Task NotifyNewAlertAsync(Alert alert)
    {
        var payload = new
        {
            id = alert.Id,
            title = alert.Title,
            severity = alert.Severity.ToString(),
            status = alert.Status.ToString(),
            computerId = alert.ComputerId,
            createdAt = alert.CreatedAt,
            riskScore = alert.RiskScore,
            threatCategory = alert.ThreatCategory.ToString(),
            mitreTechnique = alert.MitreTechniqueId
        };

        await _hubContext.Clients.All.SendAsync("NewAlert", payload);
    }

    public async Task NotifyComputerStatusChangeAsync(long computerId, string status, double? latencyMs)
    {
        await _hubContext.Clients.All.SendAsync("ComputerStatusChange", new
        {
            computerId,
            status,
            latencyMs,
            timestamp = DateTimeOffset.UtcNow
        });
    }

    public async Task NotifyDashboardUpdateAsync(object dashboardData)
    {
        await _hubContext.Clients.All.SendAsync("DashboardUpdate", dashboardData);
    }
}
