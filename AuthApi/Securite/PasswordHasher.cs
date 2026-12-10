using System.Security.Cryptography;

namespace AuthApi.Securite;

// =====================================================
// Hachage des mots de passe (PBKDF2 + sel)
// - On ne stocke JAMAIS un mot de passe en clair.
// - On stocke "sel:hash" (en Base64).
// - Pour vérifier : on refait le hash avec le même sel et on compare.
// =====================================================
public static class PasswordHasher
{
    private const int Iterations = 100_000;
    private const int TailleHash = 32; // 256 bits

    public static string Hacher(string motDePasse)
    {
        byte[] sel = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(motDePasse, sel, Iterations, HashAlgorithmName.SHA256, TailleHash);
        return $"{Convert.ToBase64String(sel)}:{Convert.ToBase64String(hash)}";
    }

    public static bool Verifier(string motDePasse, string stocke)
    {
        string[] parties = stocke.Split(':');
        byte[] sel = Convert.FromBase64String(parties[0]);
        byte[] hashAttendu = Convert.FromBase64String(parties[1]);

        byte[] hashCalcule = Rfc2898DeriveBytes.Pbkdf2(motDePasse, sel, Iterations, HashAlgorithmName.SHA256, TailleHash);

        // comparaison en temps constant (évite les attaques par mesure du temps)
        return CryptographicOperations.FixedTimeEquals(hashCalcule, hashAttendu);
    }
}
