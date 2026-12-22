// Push hub: one admin, many apps. Each app lives in its own Firebase project.
// The hub stores each project's service-account key ENCRYPTED (AES-256-GCM) in its own Realtime Database.
// Keys are decrypted only in memory, only when needed.

const crypto = require("crypto");
const express = require("express");
const admin = require("firebase-admin");

// ---------- configuration (all from environment variables) ----------
const need = (name) => {
  const v = (process.env[name] || "").trim();
  if (!v) { console.error(`Missing environment variable ${name}`); process.exit(1); }
  return v;
};
const ADMIN_USERNAME = need("ADMIN_USERNAME");
const ADMIN_PASSWORD_HASH = need("ADMIN_PASSWORD_HASH");      // from: npm run make-password
if (!/^[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/.test(ADMIN_PASSWORD_HASH)) {
  console.error("ADMIN_PASSWORD_HASH has the wrong format. Regenerate it with: npm run make-password -- \"your-password\" and paste the whole output, nothing else.");
  process.exit(1);
}
const SESSION_SECRET = need("SESSION_SECRET");               // any long random string
const ENCRYPTION_KEY = Buffer.from(need("HUB_ENCRYPTION_KEY"), "base64"); // 32 random bytes, base64
if (ENCRYPTION_KEY.length !== 32) { console.error("HUB_ENCRYPTION_KEY must decode to 32 bytes."); process.exit(1); }
const HUB_DB_URL = need("HUB_DATABASE_URL");                 // hub's own Realtime Database URL
const HUB_KEY = JSON.parse(need("HUB_SERVICE_ACCOUNT_JSON")); // key for the HUB's own project (stores registry)
const PORT = Number(process.env.PORT) || 10000;
const SESSION_MS = 8 * 60 * 60 * 1000;

const hubApp = admin.initializeApp({ credential: admin.credential.cert(HUB_KEY), databaseURL: HUB_DB_URL }, "hub");
const hubDb = hubApp.database();

// ---------- crypto helpers ----------
function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", ENCRYPTION_KEY, iv);
  const ct = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64");
}
function decrypt(b64) {
  const buf = Buffer.from(b64, "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", ENCRYPTION_KEY, buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString("utf8");
}
function checkPassword(pw) {
  const [saltB64, hashB64] = ADMIN_PASSWORD_HASH.split(":");
  if (!saltB64 || !hashB64) return false;
  const expected = Buffer.from(hashB64, "base64");
  const actual = crypto.scryptSync(pw, Buffer.from(saltB64, "base64"), expected.length);
  return crypto.timingSafeEqual(expected, actual);
}
const sign = (v) => crypto.createHmac("sha256", SESSION_SECRET).update(v).digest("base64url");

// ---------- session (signed cookie) ----------
function makeSession() {
  const exp = Date.now() + SESSION_MS;
  const body = `${ADMIN_USERNAME}.${exp}`;
  return `${body}.${sign(body)}`;
}
function safeEqual(a, b) {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function validSession(token) {
  if (!token) return false;
  const i = token.lastIndexOf(".");
  if (i < 0) return false;
  const body = token.slice(0, i), mac = token.slice(i + 1);
  if (!safeEqual(mac, sign(body))) return false;
  const j = body.lastIndexOf(".");
  const user = body.slice(0, j), exp = Number(body.slice(j + 1));
  return safeEqual(user, ADMIN_USERNAME) && Date.now() < exp;
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach((p) => {
    const [k, ...v] = p.trim().split("=");
    if (k) out[k] = decodeURIComponent(v.join("="));
  });
  return out;
}
function requireAdmin(req, res, next) {
  if (validSession(parseCookies(req).hub)) return next();
  return res.redirect("/login");
}

// ---------- validation ----------
const PKG_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const TOPIC_RE = /^[a-zA-Z0-9-_.~%]{1,200}$/;
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ---------- per-app Firebase clients (cached in memory) ----------
const appCache = new Map();
function firebaseFor(appRow) {
  if (appCache.has(appRow.id)) return appCache.get(appRow.id);
  const key = JSON.parse(decrypt(appRow.secret));
  const inst = admin.initializeApp({ credential: admin.credential.cert(key) }, `app_${appRow.id}`);
  appCache.set(appRow.id, inst);
  return inst;
}
async function loadApps() {
  const snap = await hubDb.ref("hub/apps").once("value");
  const list = [];
  snap.forEach((c) => list.push({ id: c.key, ...c.val() }));
  return list;
}

// ---------- web app ----------
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1); // Render sits behind a proxy; this makes req.ip the real client
app.use(express.urlencoded({ extended: false, limit: "200kb" }));
app.use((req, res, next) => {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "same-origin");
  res.setHeader("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src https: data:; form-action 'self'; frame-ancestors 'none'");
  next();
});
// Forms may only be posted from this site (blocks cross-site form posts).
app.use((req, res, next) => {
  if (req.method !== "POST") return next();
  // Browsers say whether a request came from this site. Same-origin forms are always fine.
  const sfs = req.headers["sec-fetch-site"];
  if (sfs === "same-origin" || sfs === "none") return next();
  // Behind Render's proxy the public host is in x-forwarded-host; fall back to host.
  const siteHost = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim();
  const origin = req.headers.origin;
  if (origin) {
    let originHost = null;
    try { originHost = new URL(origin).host; } catch { originHost = null; }
    if (originHost !== siteHost) {
      return res.status(403).type("html").send(page("Blocked",
        `<h1>Form blocked</h1><p class="err">This form was sent from another address (${esc(origin)}).</p>
         <p>Open <a href="https://${esc(siteHost)}/login">https://${esc(siteHost)}/login</a> directly in the browser and try again.</p>`));
    }
  }
  next();
});

const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>
body{font-family:system-ui,sans-serif;max-width:760px;margin:24px auto;padding:0 16px;color:#222}
h1{font-size:22px} fieldset{border:1px solid #ddd;border-radius:8px;margin:16px 0;padding:12px}
input,textarea,select{width:100%;box-sizing:border-box;padding:8px;margin:4px 0 10px;border:1px solid #bbb;border-radius:6px}
button{background:#e8590c;color:#fff;border:0;border-radius:6px;padding:10px 16px;cursor:pointer}
.danger{background:#d93025}.muted{color:#777;font-size:13px}.card{border:1px solid #ddd;border-radius:8px;padding:10px;margin:8px 0}
.ok{color:#137333}.err{color:#b3261e}</style></head><body>${body}</body></html>`;

app.get("/login", (req, res) => {
  if (validSession(parseCookies(req).hub)) return res.redirect("/");
  res.send(page("Login", `<h1>Push hub login</h1>
  <form method="post" action="/login"><label>Username<input name="username" required></label>
  <label>Password<input type="password" name="password" required></label><button>Login</button></form>`));
});
const attempts = new Map();
app.post("/login", async (req, res) => {
  const ip = req.ip;
  const rec = attempts.get(ip) || { n: 0, until: 0 };
  if (Date.now() < rec.until) return res.status(429).send("Too many attempts. Wait 15 minutes.");
  const okUser = req.body.username === ADMIN_USERNAME;
  const okPass = okUser && checkPassword(String(req.body.password || ""));
  if (!okPass) {
    rec.n += 1;
    if (rec.n >= 5) { rec.until = Date.now() + 15 * 60 * 1000; rec.n = 0; }
    attempts.set(ip, rec);
    return res.status(401).send(page("Login", `<p class="err">Wrong username or password.</p><a href="/login">Try again</a>`));
  }
  attempts.delete(ip);
  res.setHeader("Set-Cookie", `hub=${encodeURIComponent(makeSession())}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}`);
  res.redirect("/");
});
app.post("/logout", (req, res) => {
  res.setHeader("Set-Cookie", "hub=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
  res.redirect("/login");
});

app.get("/", requireAdmin, async (req, res) => {
  const apps = await loadApps();
  const rows = apps.map((a) => `<div class="card"><b>${esc(a.displayName || a.packageName)}</b><br>
    <span class="muted">${esc(a.packageName)} · project ${esc(a.projectId)}</span><br>
    <span class="muted">Topics: ${esc((a.topics || []).join(", ")) || "none"}</span><br><br>
    <a href="/apps/${esc(a.id)}/google-services.json">Download google-services.json</a>
    <form method="post" action="/apps/${esc(a.id)}/delete" onsubmit="return confirm('Remove this app from the hub?')" style="display:inline">
    <button class="danger">Remove</button></form></div>`).join("") || `<p class="muted">No apps yet.</p>`;
  const options = apps.map((a) => `<option value="${esc(a.id)}">${esc(a.displayName || a.packageName)} (${esc(a.packageName)})</option>`).join("");
  res.send(page("Push hub", `<h1>Push hub</h1>
  <form method="post" action="/logout" style="float:right"><button>Logout</button></form>
  <fieldset><legend>Add an app</legend>
  <form method="post" action="/apps">
    <label>Package name<input name="packageName" placeholder="com.example.myapp" required></label>
    <label>Display name<input name="displayName" required></label>
    <label>Topics (comma separated)<input name="topics" placeholder="news,offers" required></label>
    <label>Service account JSON of that app's Firebase project<textarea name="serviceAccount" rows="5" required></textarea></label>
    <p class="muted">Use a key from the app's own project. Its project_id must match. The key is stored encrypted.</p>
    <button>Add app</button></form></fieldset>
  <h2>Apps</h2>${rows}
  <fieldset><legend>Send notification</legend>
  ${apps.length ? `<form method="post" action="/send">
    <label>App<select name="appId">${options}</select></label>
    <label>Topic<input name="topic" required placeholder="must be one of the app's topics"></label>
    <label>Title<input name="title" required></label>
    <label>Message<textarea name="message" rows="3" required></textarea></label>
    <label>Image URL (optional)<input name="image" type="url"></label>
    <label>Project ID (optional, opens that project in the app)<input name="projectId"></label>
    <button>Send</button></form>` : `<p class="muted">Add an app first.</p>`}
  </fieldset>`));
});

app.post("/apps", requireAdmin, async (req, res) => {
  const packageName = String(req.body.packageName || "").trim();
  const displayName = String(req.body.displayName || "").trim().slice(0, 80);
  const topics = String(req.body.topics || "").split(",").map((t) => t.trim()).filter(Boolean);
  let key;
  try { key = JSON.parse(String(req.body.serviceAccount || "")); } catch { return res.status(400).send(page("Error", `<p class="err">Service account is not valid JSON.</p><a href="/">Back</a>`)); }

  if (!PKG_RE.test(packageName)) return res.status(400).send(page("Error", `<p class="err">Invalid package name.</p><a href="/">Back</a>`));
  if (!topics.length || topics.some((t) => !TOPIC_RE.test(t))) return res.status(400).send(page("Error", `<p class="err">Invalid topic list.</p><a href="/">Back</a>`));
  if (!key.project_id || !key.private_key || !key.client_email) return res.status(400).send(page("Error", `<p class="err">That is not a service account key.</p><a href="/">Back</a>`));

  // Make sure the Android app exists in that Firebase project; create it if not.
  let note = "App registered.";
  try {
    const inst = admin.initializeApp({ credential: admin.credential.cert(key) }, `check_${Date.now()}`);
    const pm = admin.projectManagement(inst);
    const existing = await pm.listAndroidApps();
    let found = false;
    for (const a of existing) {
      const meta = await a.getMetadata();
      if (meta.packageName === packageName) found = true;
    }
    if (!found) {
      await pm.createAndroidApp(packageName, displayName || packageName);
      note = "Android app created in that Firebase project.";
    } else {
      note = "Android app already exists in that Firebase project.";
    }
    await inst.delete();
  } catch (e) {
    return res.status(400).send(page("Error", `<p class="err">Could not access that Firebase project: ${esc(e.message)}</p><p class="muted">Give the service account Editor or Firebase Admin role on that project.</p><a href="/">Back</a>`));
  }

  await hubDb.ref("hub/apps").push({
    packageName, displayName, projectId: key.project_id, topics,
    secret: encrypt(JSON.stringify(key)), createdAt: Date.now(),
  });
  res.send(page("Added", `<p class="ok">${esc(note)}</p><a href="/">Back</a>`));
});

app.post("/apps/:id/delete", requireAdmin, async (req, res) => {
  await hubDb.ref(`hub/apps/${req.params.id}`).remove();
  appCache.delete(req.params.id);
  res.redirect("/");
});

app.get("/apps/:id/google-services.json", requireAdmin, async (req, res) => {
  const snap = await hubDb.ref(`hub/apps/${req.params.id}`).once("value");
  if (!snap.exists()) return res.status(404).send("Not found");
  try {
    const row = { id: req.params.id, ...snap.val() };
    const inst = firebaseFor(row);
    const pm = admin.projectManagement(inst);
    const list = await pm.listAndroidApps();
    for (const a of list) {
      const meta = await a.getMetadata();
      if (meta.packageName === row.packageName) {
        const cfg = await a.getConfig();
        res.setHeader("Content-Type", "application/json");
        res.setHeader("Content-Disposition", 'attachment; filename="google-services.json"');
        return res.send(cfg);
      }
    }
    res.status(404).send("App not found in its Firebase project.");
  } catch (e) {
    res.status(500).send("Could not fetch config: " + esc(e.message));
  }
});

app.post("/send", requireAdmin, async (req, res) => {
  const appId = String(req.body.appId || "");
  const topic = String(req.body.topic || "").trim();
  const title = String(req.body.title || "").trim().slice(0, 100);
  const message = String(req.body.message || "").trim().slice(0, 200);
  const image = String(req.body.image || "").trim();
  const projectId = String(req.body.projectId || "").trim().slice(0, 100);

  const snap = await hubDb.ref(`hub/apps/${appId}`).once("value");
  if (!snap.exists()) return res.status(404).send(page("Error", `<p class="err">Unknown app.</p>`));
  const row = { id: appId, ...snap.val() };
  if (!row.topics.includes(topic)) return res.status(400).send(page("Error", `<p class="err">That topic is not registered for this app.</p><a href="/">Back</a>`));
  if (!title || !message) return res.status(400).send(page("Error", `<p class="err">Title and message are required.</p><a href="/">Back</a>`));
  if (image && !/^https:\/\//.test(image)) return res.status(400).send(page("Error", `<p class="err">Image must be an https URL.</p><a href="/">Back</a>`));

  const hist = hubDb.ref("hub/history").push();
  try {
    const messageId = await admin.messaging(firebaseFor(row)).send({
      topic,
      // "body" and "message" carry the same text, so apps that read either key show it correctly.
      data: { title, body: message, message, image, projectId, id: hist.key },
      android: { priority: "high", restrictedPackageName: row.packageName },
    });
    await hist.set({ appId, packageName: row.packageName, topic, title, status: "sent", messageId, at: Date.now() });
    res.send(page("Sent", `<p class="ok">Sent to topic "${esc(topic)}" of ${esc(row.packageName)}.</p><a href="/">Back</a>`));
  } catch (e) {
    await hist.set({ appId, packageName: row.packageName, topic, title, status: "failed: " + String(e.message || e.code).slice(0, 200), at: Date.now() });
    res.status(500).send(page("Failed", `<p class="err">Send failed: ${esc(e.message)}</p><a href="/">Back</a>`));
  }
});

app.get("/health", (req, res) => res.json({ ok: true }));
app.get("/", (req, res) => res.redirect("/login"));

app.listen(PORT, "0.0.0.0", () => console.log(`Push hub running on port ${PORT}`));
