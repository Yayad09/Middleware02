// =====================================================
// Client console : se connecter avec usager + mot de passe,
// puis appeler l'API avec le token JWT reçu.
// Lancez d'abord AuthApi (http://localhost:5000).
// =====================================================
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

var http = new HttpClient { BaseAddress = new Uri("http://localhost:5000") };

// ---------- 1. Connexion ----------
Console.WriteLine("=== Connexion ===");
Console.Write("Usager       : ");
string nom = Console.ReadLine() ?? "";
Console.Write("Mot de passe : ");
string motDePasse = LireMotDePasse();

HttpResponseMessage rep = await http.PostAsJsonAsync("/api/login",
    new { nomUtilisateur = nom, motDePasse });

if (!rep.IsSuccessStatusCode)
{
    Console.WriteLine($"Connexion refusée ({(int)rep.StatusCode}). Usager ou mot de passe invalide.");
    return;
}

LoginReponse login = (await rep.Content.ReadFromJsonAsync<LoginReponse>())!;
string token = login.Token;

Console.WriteLine($"\nConnecté ! Token valide {login.ExpireDansSecondes / 60} minutes :");
Console.WriteLine(token);
AfficherContenuToken(token);

// À partir d'ici, CHAQUE requête envoie :  Authorization: Bearer <token>
http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

// ---------- 2. Menu ----------
while (true)
{
    Console.WriteLine("\n1. Mon profil              GET /api/profil");
    Console.WriteLine("2. Liste des utilisateurs  GET /api/admin/utilisateurs");
    Console.WriteLine("3. Route publique          GET /api/public");
    Console.WriteLine("4. Voir le contenu du token");
    Console.WriteLine("5. Tricher : se donner le rôle admin dans le token");
    Console.WriteLine("0. Quitter");
    Console.Write("> ");

    switch (Console.ReadLine())
    {
        case "1": await Appeler("/api/profil"); break;
        case "2": await Appeler("/api/admin/utilisateurs"); break;
        case "3": await Appeler("/api/public"); break;
        case "4": AfficherContenuToken(token); break;
        case "5":
            string faux = FalsifierRole(token, "admin");
            Console.WriteLine("Token modifié (role = admin), signature d'origine conservée :");
            AfficherContenuToken(faux);
            await Appeler("/api/admin/utilisateurs", faux);
            break;
        case "0": return;
        case null: return; // fin de l'entrée
    }
}

// ---------- Fonctions ----------

async Task Appeler(string url, string? autreToken = null)
{
    var requete = new HttpRequestMessage(HttpMethod.Get, url);
    if (autreToken is not null)
        requete.Headers.Authorization = new AuthenticationHeaderValue("Bearer", autreToken);

    HttpResponseMessage r = await http.SendAsync(requete);
    string corps = await r.Content.ReadAsStringAsync();
    Console.WriteLine($"-> {(int)r.StatusCode} {r.StatusCode} : {corps}");
}

// Le payload d'un JWT n'est PAS chiffré : n'importe qui peut le lire.
static void AfficherContenuToken(string jwt)
{
    string payload = Encoding.UTF8.GetString(Base64UrlDecode(jwt.Split('.')[1]));
    using JsonDocument doc = JsonDocument.Parse(payload);
    Console.WriteLine($"Payload : {payload}");

    long exp = doc.RootElement.GetProperty("exp").GetInt64();
    Console.WriteLine($"Expire  : {DateTimeOffset.FromUnixTimeSeconds(exp).ToLocalTime():HH:mm:ss}");
}

// Modifie le rôle dans le payload SANS pouvoir refaire la signature (on n'a pas la clé).
static string FalsifierRole(string jwt, string nouveauRole)
{
    string[] parties = jwt.Split('.');

    var claims = JsonSerializer.Deserialize<Dictionary<string, object>>(Base64UrlDecode(parties[1]))!;
    claims["role"] = nouveauRole;

    string payload = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(claims));
    return $"{parties[0]}.{payload}.{parties[2]}";
}

static string LireMotDePasse()
{
    if (Console.IsInputRedirected) return Console.ReadLine() ?? "";

    var sb = new StringBuilder();
    ConsoleKeyInfo touche;
    while ((touche = Console.ReadKey(intercept: true)).Key != ConsoleKey.Enter)
    {
        if (touche.Key == ConsoleKey.Backspace && sb.Length > 0)
        {
            sb.Length--;
            Console.Write("\b \b");
        }
        else if (!char.IsControl(touche.KeyChar))
        {
            sb.Append(touche.KeyChar);
            Console.Write('*');
        }
    }
    Console.WriteLine();
    return sb.ToString();
}

static string Base64UrlEncode(byte[] octets) =>
    Convert.ToBase64String(octets).TrimEnd('=').Replace('+', '-').Replace('/', '_');

static byte[] Base64UrlDecode(string texte)
{
    string b64 = texte.Replace('-', '+').Replace('_', '/');
    b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
    return Convert.FromBase64String(b64);
}

record LoginReponse(string Token, int ExpireDansSecondes);
