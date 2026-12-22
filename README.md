# Monuvias API — Backend V2 (comptes + crédits)

Backend Node.js déployé sur Railway, connecté au dépôt GitHub `monuvias-api`.
Base PostgreSQL Railway (`DATABASE_URL` via référence `${{Postgres.DATABASE_URL}}`).

## Endpoints

| Route | Méthode | Auth | Rôle |
|---|---|---|---|
| `/health` | GET | — | État du service + base (`db: ok`) |
| `/auth/register` | POST | — | Crée un compte, 3 crédits offerts, renvoie un jeton |
| `/auth/login` | POST | — | Connexion, renvoie un jeton + solde |
| `/me` | GET | Bearer | Profil + solde + pass actif |
| `/credits/reward` | POST | Bearer | +1 crédit (vidéo récompensée — vérification serveur AdMob à ajouter ensuite) |
| `/passes/activate` | POST | Bearer | Active un pass `day`/`week`/`month` (mode test, `ALLOW_MANUAL_PASSES=true` uniquement) |
| `/analyze` | POST | Bearer si `AUTH_REQUIRED=true` | Analyse photo (démo tant que l'IA n'est pas branchée), décompte crédit/pass |

## Variables Railway

- `ALLOW_DEMO=true` — réponses de démonstration tant que l'IA n'est pas branchée
- `AUTH_REQUIRED=false` — passer à `true` quand l'app Android enverra le jeton
- `ALLOW_MANUAL_PASSES=true` — **dev uniquement**, à repasser à `false` avant les vrais paiements
- `JWT_SECRET` — secret long et aléatoire (sessions)
- `DATABASE_URL` — référence `${{Postgres.DATABASE_URL}}`

## Mot de passe oublié (Brevo)

1. L'app appelle `POST /auth/forgot-password` avec `{email, language}`.
2. Le serveur crée un code à 6 chiffres, le stocke haché en base et l'envoie via l'API transactionnelle Brevo.
3. L'utilisateur saisit le code et son nouveau mot de passe dans l'app.
4. L'app appelle `POST /auth/reset-password` avec `{email, code, newPassword, language}`.

## Prochaines étapes

1. Brancher l'IA (clé côté Railway) dans `/analyze`.
2. App Android : vérification AdMob actionnée par l'app, stockage du jeton, affichage du solde.
3. AdMob (vidéo récompensée) : remplacer le bouton de test actuel par une vraie pub vérifiée côté serveur.
4. Google Play Billing : vérification des achats côté serveur avant activation des pass.
