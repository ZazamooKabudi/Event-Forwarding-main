using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using WEF.Data;
using WEF.Server.Security;

namespace WEF.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Policy = RbacPolicies.RequireViewer)]
public class SysmonController : ControllerBase
{
    private const string SysmonLog = "Microsoft-Windows-Sysmon/Operational";
    private readonly ApplicationDbContext _db;

    public SysmonController(ApplicationDbContext db) => _db = db;

    [HttpGet("status")]
    public async Task<IActionResult> GetStatus()
    {
        var computers = await _db.Computers
            .Where(c => c.IsActive)
            .Select(c => new { c.Id, c.Hostname, c.IpAddress, LastSeen = c.LastSeenAt })
            .ToListAsync();

        var tasks = computers.Select(async c =>
        {
            var installed = await Task.Run(() => CheckSysmonInstalled(c.Hostname));
            return new
            {
                computerId = c.Id,
                hostname   = c.Hostname,
                ipAddress  = c.IpAddress,
                lastSeen   = c.LastSeen,
                installed
            };
        });

        var results = await Task.WhenAll(tasks);
        return Ok(results);
    }

    private static bool CheckSysmonInstalled(string hostname)
    {
        try
        {
            var isLocal = string.Equals(hostname, Environment.MachineName,
                              StringComparison.OrdinalIgnoreCase)
                          || hostname is "localhost" or "127.0.0.1" or "::1";

            if (isLocal)
            {
                using var cfg = new System.Diagnostics.Eventing.Reader.EventLogConfiguration(SysmonLog);
                return cfg.IsEnabled;
            }

            using var session = new System.Diagnostics.Eventing.Reader.EventLogSession(
                hostname, null, null, null,
                System.Diagnostics.Eventing.Reader.SessionAuthentication.Default);
            using var cfg2 = new System.Diagnostics.Eventing.Reader.EventLogConfiguration(SysmonLog, session);
            return cfg2.IsEnabled;
        }
        catch
        {
            return false;
        }
    }
}
