// Monuvias API — serveur minimal (étape 1 : mise en ligne sur Railway)
// Dépendances : aucune (Node.js natif) — démarrage simple et fiable.

const http = require("http");

const PORT = process.env.PORT || 3000;
const HOST = "0.0.0.0"; // obligatoire sur Railway
const ALLOW_DEMO = process.env.ALLOW_DEMO === "true";
const VERSION = "0.1.0";

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    const MAX_BYTES = 15 * 1024 * 1024; // 15 Mo max (photo compressée)
    req.on("data", (chunk) => {
      data += chunk;
      if (data.length > MAX_BYTES) {
        reject(new Error("Payload trop volumineux (max 15 Mo)"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch (e) {
        reject(new Error("JSON invalide"));
      }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (req.method === "OPTIONS") {
    return sendJson(res, 204, {});
  }

  // --- Vérification de santé (Railway / tests) ---
  if (req.method === "GET" && (url.pathname === "/health" || url.pathname === "/")) {
    return sendJson(res, 200, {
      ok: true,
      service: "Monuvias API",
      version: VERSION,
      status: "ok",
    });
  }

  // --- Analyse d'une photo (mode démo tant que l'IA n'est pas branchée) ---
  if (req.method === "POST" && url.pathname === "/analyze") {
    try {
      const payload = await readBody(req);
      const imageBase64 = typeof payload.imageBase64 === "string" ? payload.imageBase64 : "";
      const receivedBytes = imageBase64 ? Math.round((imageBase64.length * 3) / 4) : 0;

      if (!ALLOW_DEMO) {
        return sendJson(res, 503, {
          ok: false,
          code: "AI_NOT_CONFIGURED",
          message: "Le service d'analyse IA n'est pas encore configuré (clé API manquante côté serveur).",
        });
      }

      return sendJson(res, 200, {
        ok: true,
        demo: true,
        type: "lieu",
        title: "Analyse de démonstration",
        summary:
          "Le backend Monuvias a bien reçu la photo. La vraie identification touristique sera branchée à l'étape suivante (clé IA côté serveur).",
        touristInfo: {
          openingHours: "À vérifier",
          location: "À confirmer",
          officialLink: null,
        },
        confidence: null,
        receivedBytes,
        language: payload.language || "fr",
      });
    } catch (e) {
      return sendJson(res, 400, { ok: false, code: "BAD_REQUEST", message: e.message });
    }
  }

  return sendJson(res, 404, { ok: false, code: "NOT_FOUND", message: "Route introuvable" });
});

server.listen(PORT, HOST, () => {
  console.log(`Monuvias API démarrée sur ${HOST}:${PORT} (version ${VERSION})`);
});
