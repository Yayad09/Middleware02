namespace AuthApi.Donnees;

public record Utilisateur(string NomUtilisateur, string HashMotDePasse, string Role);

// =====================================================
// "Base de données" en mémoire.
// Seuls les HASH sont stockés, jamais les mots de passe.
//   alice / Admin123!  -> admin
//   bob   / Bob2026!   -> utilisateur
// =====================================================
public static class Utilisateurs
{
    public static readonly List<Utilisateur> Tous = new()
    {
        new("alice", "LWRaQ+XN2N+R4CSEGAXGcQ==:tyyhEM7aJqINuqxiarbGk3RbO3FnfF//Uwb10QQMUk4=", "admin"),
        new("bob",   "8xe1CgdYVR7axcxGANK4kA==:s7dowuDokTUqHRq8lLKXpRYeMSQAMILfg77crFVZvwI=", "utilisateur"),
    };

    public static Utilisateur? Trouver(string nom) =>
        Tous.FirstOrDefault(u => u.NomUtilisateur.Equals(nom, StringComparison.OrdinalIgnoreCase));
}
