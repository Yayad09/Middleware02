# AuthExercise – JWT, middlewares et client console

TP ASP.NET Core : authentification (401) et autorisation (403) avec deux middlewares en classe, un vrai token JWT signé HS256 et des mots de passe hachés (PBKDF2 + sel).

- `AuthApi` : l'API (http://localhost:5000)
- `AuthClient` : client console (login puis menu)
- `Exercice_Auth_JWT.docx` : énoncé complété (tableau des tests + questions)

Lancer :

```
dotnet run --project AuthApi
dotnet run --project AuthClient
```

Comptes : `alice / Admin123!` (admin), `bob / Bob2026!` (utilisateur).
