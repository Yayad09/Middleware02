// =====================================================
// API : authentification (JWT) et autorisation (rôles)
// Pipeline : 1. Logger -> 2. Authentication -> 3. Role -> 4. Endpoints
// =====================================================
using System.Diagnostics;
using System.Security.Claims;
using AuthApi.Donnees;
using AuthApi.Middlewares;
using AuthApi.Securite;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// 1. Logger (inline)
app.Use(async (context, next) =>
{
    var chrono = Stopwatch.StartNew();
    Console.WriteLine($"1. Logger - aller : {context.Request.Method} {context.Request.Path}");

    await next(context);

    Console.WriteLine($"1. Logger - retour, Status {context.Response.StatusCode}, {chrono.ElapsedMilliseconds} ms");
    Console.WriteLine();
});

// 2. Qui es-tu ? (401)
app.UseJwtAuthentication();

// 3. As-tu le droit ? (403)
app.UseRoleAdmin();

// ---------- 4. Endpoints ----------

// Login : usager + mot de passe -> JWT
app.MapPost("/api/login", (LoginRequete req) =>
{
    Utilisateur? u = Utilisateurs.Trouver(req.NomUtilisateur);

    // même 401 si l'usager n'existe pas ou si le mot de passe est faux
    if (u is null || !PasswordHasher.Verifier(req.MotDePasse, u.HashMotDePasse))
        return Results.Unauthorized();

    string token = JwtService.CreerToken(u);
    return Results.Ok(new LoginReponse(token, (int)JwtService.Duree.TotalSeconds));
});

// Public : aucun token
app.MapGet("/api/public", () => "Accès libre");

// Profil : n'importe quel utilisateur connecté
app.MapGet("/api/profil", (ClaimsPrincipal user) =>
{
    Console.WriteLine($"      4. Endpoint - profil de {user.Identity!.Name}");
    return Results.Ok(new
    {
        nom = user.Identity.Name,
        role = user.FindFirstValue(ClaimTypes.Role)
    });
});

// Admin : seulement le rôle admin (vérifié par RoleMiddleware)
app.MapGet("/api/admin/utilisateurs", () =>
{
    Console.WriteLine("      4. Endpoint - liste des utilisateurs (admin)");
    return Results.Ok(Utilisateurs.Tous.Select(u => new { u.NomUtilisateur, u.Role }));
});

app.Run();

record LoginRequete(string NomUtilisateur, string MotDePasse);
record LoginReponse(string Token, int ExpireDansSecondes);
