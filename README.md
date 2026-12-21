# Monuvias API — Backend (Railway + GitHub)

Service Node.js minimal qui servira de backend à l'application Android **Monuvias** :
il recevra les photos, appellera le service d'IA (clé API côté serveur, jamais dans l'application) et renverra une fiche touristique structurée.

## Endpoints

| Route | Méthode | Réponse |
|---|---|---|
| `/` ou `/health` | GET | `{ "ok": true, "service": "Monuvias API", ... }` |
| `/analyze` | POST | Analyse de la photo (mode démo tant que `ALLOW_DEMO=true`, puis vraie IA) |

### Exemple d'appel `/analyze`

```json
{
  "language": "fr",
  "imageBase64": "....photo encodée en base64...."
}
```

Réponse (mode démo) :

```json
{
  "ok": true,
  "demo": true,
  "type": "lieu",
  "title": "Analyse de démonstration",
  "summary": "...",
  "touristInfo": { "openingHours": "À vérifier", "location": "À confirmer", "officialLink": null },
  "confidence": null,
  "receivedBytes": 123456,
  "language": "fr"
}
```

## Déploiement Railway (depuis le téléphone)

1. Crée un dépôt GitHub **privé** `monuvias-api` et y téléverse ces fichiers (`server.js`, `package.json`, `.gitignore`, `.env.example`, `README.md`).
2. Sur **railway.com**, inscris-toi via GitHub → **New Project** → **Deploy from GitHub repository** → choisis `monuvias-api`.
3. Dans le service, onglet **Variables**, ajoute `ALLOW_DEMO=true`.
4. Ouvre l'URL fournie (`https://monuvias-api-....up.railway.app/health`) : elle doit afficher `{ "ok": true, ... }`.
5. Chaque push sur GitHub redéploie automatiquement.

## Prochaines étapes

- Brancher la vraie IA : variable `GEMINI_API_KEY` côté Railway (fournie par le client), appel au modèle vision dans `/analyze`.
- Réponse structurée réelle : type, titre, résumé, horaires sourcés, lien officiel, confiance.
- Domaine personnalisé (`api.monuvias.fr`) quand le domaine .fr du client sera prêt.
