using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthApi.Donnees;

namespace AuthApi.Securite;

// =====================================================
// JWT (JSON Web Token) signé en HMAC-SHA256 (HS256)
//
//   xxxxx.yyyyy.zzzzz
//   header.payload.signature   (chaque partie en Base64Url)
//
// - header    : {"alg":"HS256","typ":"JWT"}
// - payload   : les "claims" -> qui (sub), rôle, émis (iat), expire (exp)
// - signature : HMACSHA256(header + "." + payload, CLE_SECRETE)
//
// Le payload est LISIBLE par tout le monde (Base64 n'est pas du chiffrement).
// La signature empêche de le MODIFIER sans connaître la clé secrète.
// Format standard : vous pouvez coller le token sur https://jwt.io
// =====================================================
public static class JwtService
{
    // En vrai : dans une variable d'environnement ou un coffre-fort (jamais dans Git)
    private static readonly byte[] CleSecrete =
        Encoding.UTF8.GetBytes("cle-secrete-du-cours-a-changer-en-production-2026!");

    public static readonly TimeSpan Duree = TimeSpan.FromMinutes(15);

    public static string CreerToken(Utilisateur u)
    {
        var header = new { alg = "HS256", typ = "JWT" };

        long maintenant = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var payload = new
        {
            sub = u.NomUtilisateur,
            role = u.Role,
            iat = maintenant,                                   // émis à
            exp = maintenant + (long)Duree.TotalSeconds         // expire à
        };

        string h = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(header));
        string p = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
        string s = Signer($"{h}.{p}");

        return $"{h}.{p}.{s}";
    }

    // Retourne l'utilisateur (ClaimsPrincipal) si le token est valide, sinon null + la raison.
    public static ClaimsPrincipal? Valider(string token, out string raison)
    {
        string[] parties = token.Split('.');
        if (parties.Length != 3)
        {
            raison = "format invalide";
            return null;
        }

        // 1. La signature correspond-elle au header + payload reçus ?
        string signatureAttendue = Signer($"{parties[0]}.{parties[1]}");
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(signatureAttendue),
                Encoding.ASCII.GetBytes(parties[2])))
        {
            raison = "signature invalide (token modifié ?)";
            return null;
        }

        // 2. Le token est-il expiré ?
        using JsonDocument doc = JsonDocument.Parse(Base64UrlDecode(parties[1]));
        JsonElement claims = doc.RootElement;

        long exp = claims.GetProperty("exp").GetInt64();
        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= exp)
        {
            raison = "token expiré";
            return null;
        }

        // 3. OK : on construit l'identité (le même objet que context.User dans ASP.NET)
        var identite = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, claims.GetProperty("sub").GetString()!),
            new Claim(ClaimTypes.Role, claims.GetProperty("role").GetString()!)
        }, authenticationType: "Jwt");

        raison = "ok";
        return new ClaimsPrincipal(identite);
    }

    private static string Signer(string donnees)
    {
        byte[] signature = HMACSHA256.HashData(CleSecrete, Encoding.UTF8.GetBytes(donnees));
        return Base64UrlEncode(signature);
    }

    // Base64Url = Base64 sans '=' avec '-' et '_' (utilisable dans une URL / un en-tête)
    public static string Base64UrlEncode(byte[] octets) =>
        Convert.ToBase64String(octets).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Base64UrlDecode(string texte)
    {
        string b64 = texte.Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        return Convert.FromBase64String(b64);
    }
}
