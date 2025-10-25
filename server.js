// server.js
const express = require("express");
const fs = require("fs");
const path = require("path");
const helmet = require("helmet");
const cors = require("cors");
const fetch = require("node-fetch"); // npm install node-fetch@2
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 80; // Listen on public HTTP port


// Safe absolute path for ACME challenges
const CHALLENGE_BASE = path.resolve("dnschallenges", ".well-known", "acme-challenge");

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "64kb" }));

// Ensure directory exists
fs.mkdirSync(CHALLENGE_BASE, { recursive: true });

// Health check
app.get("/health", (req, res) => res.json({ ok: true, status: "ACME server healthy" }));

// --------------------- Save challenge file ---------------------
app.post("/api/save-challenge", async (req, res) => {
  try {
    const { token, keyAuthorization } = req.body || {};
    if (!token || !keyAuthorization) return res.status(400).json({ error: "Missing token/keyAuthorization" });

    const safeFile = path.basename(token);
    const filePath = path.join(CHALLENGE_BASE, safeFile);

    await fs.promises.mkdir(path.dirname(filePath), { recursive: true });
    await fs.promises.writeFile(filePath, keyAuthorization, { encoding: "utf8", flag: "w" });

    const challengeUrl = `${req.protocol}://${req.get("host")}/.well-known/acme-challenge/${safeFile}`;
    console.log(`✅ Challenge saved: ${challengeUrl}`);

    res.json({ ok: true, path: `/.well-known/acme-challenge/${safeFile}`, url: challengeUrl });
  } catch (err) {
    console.error("❌ Save challenge error:", err);
    res.status(500).json({ error: err.message || "Failed to save challenge file." });
  }
});

// --------------------- Fetch ACME Nonce ---------------------
// Let frontend request a nonce from server (browser cannot access LE directly)
app.get("/api/fetch-nonce", async (req, res) => {
  try {
    const directoryUrl = "https://acme-staging-v02.api.letsencrypt.org/directory";
    const response = await fetch(directoryUrl, { method: "HEAD" });
    const nonce = response.headers.get("replay-nonce");
    if (!nonce) throw new Error("Failed to fetch replay-nonce");
    res.json({ nonce });
  } catch (err) {
    console.error("❌ Nonce fetch error:", err);
    res.status(500).json({ error: err.message });
  }
});

// --------------------- Serve ACME challenge files ---------------------
app.use(
  "/.well-known",
  express.static(path.join("dnschallenges", ".well-known"), {
    dotfiles: "deny",
    etag: false,
    cacheControl: false,
  })
);

// --------------------- Serve React build (if exists) ---------------------
const clientBuildPath = path.join(__dirname, "client", "build");
if (fs.existsSync(clientBuildPath)) {
  app.use(express.static(clientBuildPath));
  app.get("*", (req, res) => res.sendFile(path.join(clientBuildPath, "index.html")));
}

app.listen(PORT, () => {
  console.log(`✅ ACME challenge server running on port ${PORT}`);
  console.log(`📂 Serving challenge files from: ${CHALLENGE_BASE}`);
});
