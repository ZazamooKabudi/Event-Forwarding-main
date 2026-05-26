using Microsoft.AspNetCore.Authorization;
using WEF.Core.Enums;

namespace WEF.Server.Security;

public static class RbacPolicies
{
    public const string RequireViewer = "RequireViewer";
    public const string RequireAnalyst = "RequireAnalyst";
    public const string RequireSeniorAnalyst = "RequireSeniorAnalyst";
    public const string RequireAdmin = "RequireAdmin";
    public const string RequireSuperAdmin = "RequireSuperAdmin";

    public static void AddRbacPolicies(this AuthorizationOptions options)
    {
        options.AddPolicy(RequireViewer, p =>
            p.RequireAuthenticatedUser()
             .RequireAssertion(ctx => GetRoleLevel(ctx) >= (int)UserRole.Viewer));

        options.AddPolicy(RequireAnalyst, p =>
            p.RequireAuthenticatedUser()
             .RequireAssertion(ctx => GetRoleLevel(ctx) >= (int)UserRole.Analyst));

        options.AddPolicy(RequireSeniorAnalyst, p =>
            p.RequireAuthenticatedUser()
             .RequireAssertion(ctx => GetRoleLevel(ctx) >= (int)UserRole.SeniorAnalyst));

        options.AddPolicy(RequireAdmin, p =>
            p.RequireAuthenticatedUser()
             .RequireAssertion(ctx => GetRoleLevel(ctx) >= (int)UserRole.Admin));

        options.AddPolicy(RequireSuperAdmin, p =>
            p.RequireAuthenticatedUser()
             .RequireAssertion(ctx => GetRoleLevel(ctx) >= (int)UserRole.SuperAdmin));
    }

    private static int GetRoleLevel(AuthorizationHandlerContext ctx)
    {
        var levelClaim = ctx.User.FindFirst("role_level")?.Value;
        return int.TryParse(levelClaim, out var level) ? level : -1;
    }
}
