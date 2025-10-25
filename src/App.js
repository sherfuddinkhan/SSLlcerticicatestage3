// src/App.js
import React, { useState, useEffect, useCallback } from "react";

/* ----------------------------- Utilities ----------------------------- */
const toBase64url = (input) => {
  let bytes;
  if (typeof input === "string") bytes = new TextEncoder().encode(input);
  else if (ArrayBuffer.isView(input) || input instanceof ArrayBuffer)
    bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : new Uint8Array(input.buffer || input);
  else throw new Error("Invalid input type");

  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize)
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));

  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const copyToClipboard = async (text) => {
  try {
    await navigator.clipboard.writeText(text);
    alert("Copied to clipboard!");
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    alert("Copied (fallback)");
  }
};

/* ---------------------------- Crypto Helpers -------------------------- */
const pemToArrayBuffer = (pem) => {
  const b64 = pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
};

const importPrivateKeyFromPem = async (pem) => {
  const buffer = pemToArrayBuffer(pem);
  return crypto.subtle.importKey("pkcs8", buffer, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["sign"]);
};

const exportJwkPublicParts = async (key) => {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  return { kty: jwk.kty, n: jwk.n, e: jwk.e };
};

const computeJwkThumbprint = async (jwk) => {
  const canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return toBase64url(hash);
};

const sha256Base64url = async (str) => {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return toBase64url(hash);
};

/* ------------------------------ React App ----------------------------- */
export default function App() {
  const [accountKeyPem, setAccountKeyPem] = useState("");
  const [keyThumbprint, setKeyThumbprint] = useState("");
  const [token, setToken] = useState("");
  const [keyAuthorization, setKeyAuthorization] = useState("");
  const [dnsTxtRecordValue, setDnsTxtRecordValue] = useState("");
  const [domain, setDomain] = useState("");
  const [accountUrl, setAccountUrl] = useState("");
  const [authUrl, setAuthUrl] = useState("");
  const [challUrl, setChallUrl] = useState("");
  const [challengeType, setChallengeType] = useState("http-01");
  const [statusLog, setStatusLog] = useState([]);
  const [polling, setPolling] = useState(false);

  const log = useCallback((msg, err = false) => {
    const time = new Date().toLocaleTimeString();
    setStatusLog((s) => [...s, `${time} ${err ? "❌" : "✅"} ${msg}`]);
  }, []);

  useEffect(() => {
    if (token && keyThumbprint) {
      const ka = `${token}.${keyThumbprint}`;
      setKeyAuthorization(ka);
      sha256Base64url(ka).then(setDnsTxtRecordValue);
    } else {
      setKeyAuthorization("");
      setDnsTxtRecordValue("");
    }
  }, [token, keyThumbprint]);

  /* ------------------- Compute Thumbprint ------------------- */
  const computeThumbprint = async () => {
    try {
      const priv = await importPrivateKeyFromPem(accountKeyPem);
      const pub = await exportJwkPublicParts(priv);
      const thumb = await computeJwkThumbprint(pub);
      setKeyThumbprint(thumb);
      log("Computed thumbprint: " + thumb);
    } catch (e) {
      log("Error computing thumbprint: " + e.message, true);
    }
  };

  /* ------------------- Save Challenge File ------------------- */
  const saveChallengeFile = async () => {
    if (!token || !keyAuthorization) return log("Missing token/keyAuth", true);
    try {
      const res = await fetch("http://106.215.170.192/api/save-challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, keyAuthorization }),
      });
      const j = await res.json();
      if (!res.ok) throw new Error(j.error || "Unknown error");
      log(`Challenge saved at ${j.path}`);
    } catch (e) {
      log("Save error: " + e.message, true);
    }
  };

  /* ------------------- Helper: Fetch Nonce ------------------- */
  const fetchNonce = async () => {
    const directoryUrl = "https://acme-staging-v02.api.letsencrypt.org/directory";
    const res = await fetch(directoryUrl, { method: "HEAD" });
    const nonce = res.headers.get("Replay-Nonce");
    if (!nonce) throw new Error("Failed to obtain Replay-Nonce");
    return nonce;
  };

  /* ------------------- Trigger Challenge ------------------- */
  const triggerChallenge = async () => {
    if (!challUrl || !accountUrl || !accountKeyPem) {
      return log("Missing challenge or account URL or key", true);
    }

    try {
      log("Requesting fresh nonce...");
      const nonce = await fetchNonce();
      log("Fetched nonce: " + nonce);

      log("Triggering challenge validation...");

      const protectedHeader = {
        alg: "RS256",
        kid: accountUrl,
        nonce,
        url: challUrl,
      };

      const payload64 = toBase64url("{}");
      const protected64 = toBase64url(JSON.stringify(protectedHeader));

      const signer = await importPrivateKeyFromPem(accountKeyPem);
      const sigBuffer = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        signer,
        new TextEncoder().encode(`${protected64}.${payload64}`)
      );
      const signature64 = toBase64url(sigBuffer);

      const body = JSON.stringify({
        protected: protected64,
        payload: payload64,
        signature: signature64,
      });

      const res = await fetch(challUrl, {
        method: "POST",
        headers: { "Content-Type": "application/jose+json" },
        body,
      });

      const j = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(j.detail || "Challenge trigger failed");
      log("Challenge triggered successfully.");
    } catch (err) {
      log("Trigger failed: " + err.message, true);
    }
  };

  /* ------------------- Poll Authorization ------------------- */
  const pollAuthorization = async () => {
    if (!authUrl) return log("Missing authorization URL", true);

    setPolling(true);
    log("Polling authorization status...");
    try {
      let done = false;
      while (!done) {
        const res = await fetch(authUrl);
        const data = await res.json();

        log(`Status: ${data.status}`);
        if (data.status === "valid") {
          log("🎉 Authorization valid!");
          done = true;
        } else if (data.status === "invalid") {
          log("❌ Authorization failed");
          done = true;
        } else {
          await new Promise((r) => setTimeout(r, 5000)); // wait 5s
        }
      }
    } catch (err) {
      log("Polling error: " + err.message, true);
    } finally {
      setPolling(false);
    }
  };

  /* ------------------- Commands ------------------- */
  const bashCommand = `mkdir -p .well-known/acme-challenge && echo -n "${keyAuthorization}" > .well-known/acme-challenge/${token}`;
  const psCommand = `New-Item -ItemType Directory -Force -Path ".well-known\\acme-challenge" ; Set-Content -Path ".well-known\\acme-challenge\\${token}" -Value "${keyAuthorization}"`;
  const shellCmd = navigator.platform.startsWith("Win") ? psCommand : bashCommand;

  /* ------------------- UI ------------------- */
  return (
    <div style={{ padding: 20, fontFamily: "sans-serif", background: "#f9fafc", minHeight: "100vh" }}>
      <h1 style={{ color: "#3f51b5" }}>ACME Certificate Challenge Helper</h1>

      <h2>1️⃣ Load Account Key</h2>
      <textarea
        value={accountKeyPem}
        onChange={(e) => setAccountKeyPem(e.target.value)}
        placeholder="-----BEGIN PRIVATE KEY-----..."
        style={{ width: "100%", height: 120 }}
      />
      <button onClick={computeThumbprint}>Compute Thumbprint</button>
      <p><b>Thumbprint:</b> {keyThumbprint}</p>

      <h2>2️⃣ Challenge Parameters</h2>
      <input placeholder="Domain" value={domain} onChange={(e) => setDomain(e.target.value)} style={{ width: "100%" }} />
      <input placeholder="Token" value={token} onChange={(e) => setToken(e.target.value)} style={{ width: "100%" }} />
      <input placeholder="Account URL (KID)" value={accountUrl} onChange={(e) => setAccountUrl(e.target.value)} style={{ width: "100%" }} />
      <input placeholder="Auth URL" value={authUrl} onChange={(e) => setAuthUrl(e.target.value)} style={{ width: "100%" }} />
      <input placeholder="Challenge URL" value={challUrl} onChange={(e) => setChallUrl(e.target.value)} style={{ width: "100%" }} />

      <h2>3️⃣ Select Challenge Type</h2>
      <label><input type="radio" checked={challengeType === "http-01"} onChange={() => setChallengeType("http-01")} /> HTTP-01</label>
      <label style={{ marginLeft: 20 }}><input type="radio" checked={challengeType === "dns-01"} onChange={() => setChallengeType("dns-01")} /> DNS-01</label>

      {challengeType === "http-01" ? (
        <div>
          <p><b>File URL:</b> http://{domain}/.well-known/acme-challenge/{token}</p>
          <p><b>Content:</b> {keyAuthorization}</p>
          <pre style={{ background: "#eee", padding: 10 }}>{shellCmd}</pre>
          <button onClick={() => copyToClipboard(shellCmd)}>Copy Command</button>
          <button onClick={saveChallengeFile}>Save to Server</button>
        </div>
      ) : (
        <div>
          <p><b>DNS TXT Record:</b> _acme-challenge.{domain}</p>
          <p><b>Value:</b> {dnsTxtRecordValue}</p>
        </div>
      )}

      <h2>4️⃣ Challenge Operations</h2>
      <button onClick={triggerChallenge}>Trigger Validation</button>
      <button onClick={pollAuthorization} disabled={polling}>
        {polling ? "Polling..." : "Poll Authorization"}
      </button>

      <h2>🪵 Logs</h2>
      <div style={{ background: "#000", color: "#0f0", padding: 10, height: 200, overflowY: "auto" }}>
        {statusLog.map((l, i) => <div key={i}>{l}</div>)}
      </div>
    </div>
  );
}
