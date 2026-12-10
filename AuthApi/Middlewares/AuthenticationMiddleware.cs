using System.Security.Claims;
using AuthApi.Securite;

namespace AuthApi.Middlewares;

// =====================================================
// 2. Authentification : QUI es-tu ?
// - lit l'en-tête  Authorization: Bearer <token>
// - valide le JWT (signature + expiration)
// - OK      -> context.User = l'utilisateur, puis next
// - pas OK  -> 401 Unauthorized (court-circuit)
// =====================================================
public class AuthenticationMiddleware
{
    private readonly RequestDelegate _next;

    // routes accessibles sans token
    private static readonly string[] RoutesPubliques = { "/api/login", "/api/public" };

    public AuthenticationMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (RoutesPubliques.Any(r => context.Request.Path.StartsWithSegments(r)))
        {
            await _next(context);
            return;
        }

        Console.WriteLine("  2. Authentication - aller");

        string? entete = context.Request.Headers.Authorization;
        if (entete is null || !entete.StartsWith("Bearer "))
        {
            await Refuser(context, "token manquant");
            return;
        }

        string token = entete["Bearer ".Length..];
        ClaimsPrincipal? utilisateur = JwtService.Valider(token, out string raison);
        if (utilisateur is null)
        {
            await Refuser(context, raison);
            return;
        }

        context.User = utilisateur;
        Console.WriteLine($"  2. Authentication - {utilisateur.Identity!.Name} ({utilisateur.FindFirstValue(ClaimTypes.Role)})");

        await _next(context);
        Console.WriteLine("  2. Authentication - retour");
    }

    private static async Task Refuser(HttpContext context, string raison)
    {
        Console.WriteLine($"  2. Authentication - refusé : {raison}, next pas appelé");
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsync($"401 - Non authentifié : {raison}");
    }
}

public static class AuthenticationMiddlewareExtensions
{
    public static IApplicationBuilder UseJwtAuthentication(this IApplicationBuilder app)
        => app.UseMiddleware<AuthenticationMiddleware>();
}
