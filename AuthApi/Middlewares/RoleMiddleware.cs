namespace AuthApi.Middlewares;

// =====================================================
// 3. Autorisation : as-tu le DROIT ?
// - les routes /api/admin/... exigent le rôle "admin"
// - pas le bon rôle -> 403 Forbidden (court-circuit)
// (on sait déjà QUI est l'utilisateur grâce à context.User)
// =====================================================
public class RoleMiddleware
{
    private readonly RequestDelegate _next;

    public RoleMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments("/api/admin"))
        {
            await _next(context);
            return;
        }

        Console.WriteLine("    3. Role - aller (rôle admin requis)");

        if (!context.User.IsInRole("admin"))
        {
            Console.WriteLine($"    3. Role - {context.User.Identity?.Name} n'est pas admin, next pas appelé");
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsync("403 - Accès interdit : rôle admin requis");
            return;
        }

        await _next(context);
        Console.WriteLine("    3. Role - retour");
    }
}

public static class RoleMiddlewareExtensions
{
    public static IApplicationBuilder UseRoleAdmin(this IApplicationBuilder app)
        => app.UseMiddleware<RoleMiddleware>();
}
