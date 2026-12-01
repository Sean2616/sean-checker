// ============================================================
// Sean Gmail Checker — Public Server Backend (Vercel Serverless)
// Fitur:
//   - Server-Side Hidden API Keys (SONJJ_API_KEY / GMAILCHECK_API_KEY)
//   - Multi-Key Auto Rotation & Quota Cooldown (pisah koma: key1,key2,key3)
//   - Rate Limit Per IP untuk Pengunjung Publik (Anti-Spam/Kuras Kuota)
//   - Mode Owner / Admin Bypass Tanpa Limit (ADMIN_PASSWORD)
// ============================================================

const crypto = require("crypto");

const RESULT_CACHE_TTL_MS = 15 * 60 * 1000;
const KEY_COOLDOWN_MS = 45 * 60 * 1000;
const IP_WINDOW_MS = 60 * 60 * 1000; // 1 jam

const DEFAULT_PUBLIC_MAX_PER_RUN = Number(process.env.PUBLIC_MAX_PER_CHECK) || 15;
const DEFAULT_PUBLIC_HOURLY_LIMIT = Number(process.env.PUBLIC_HOURLY_LIMIT) || 30;
const OWNER_MAX_PER_RUN = 500;

const emailCache = new Map();     // email -> { at, result }
const keyCooldownUntil = new Map(); // keyHash -> timestamp
const ipUsageMap = new Map();     // ip -> { resetAt, used }
let roundRobinIdx = 0;

function send(res, status, obj) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(obj));
}

function getClientIp(req) {
  const xf = req.headers && (req.headers["x-forwarded-for"] || req.headers["x-real-ip"]);
  if (xf) return String(xf).split(",")[0].trim();
  return (req.socket && req.socket.remoteAddress) || "127.0.0.1";
}

function getIpQuotaState(ip) {
  const now = Date.now();
  let rec = ipUsageMap.get(ip);
  if (!rec || now >= rec.resetAt) {
    rec = { resetAt: now + IP_WINDOW_MS, used: 0 };
    ipUsageMap.set(ip, rec);
  }
  if (ipUsageMap.size > 5000) {
    for (const [k, v] of ipUsageMap.entries()) {
      if (now >= v.resetAt) ipUsageMap.delete(k);
    }
  }
  return {
    used: rec.used,
    limit: DEFAULT_PUBLIC_HOURLY_LIMIT,
    remaining: Math.max(0, DEFAULT_PUBLIC_HOURLY_LIMIT - rec.used),
    resetAt: rec.resetAt
  };
}

function consumeIpQuota(ip, count) {
  const state = getIpQuotaState(ip);
  const rec = ipUsageMap.get(ip);
  if (rec) rec.used += count;
  return getIpQuotaState(ip);
}

function parseKeyList(rawEnv) {
  return String(rawEnv || "")
    .split(/[\s,;]+/)
    .map((k) => k.trim())
    .filter(Boolean);
}

function getConfiguredPools(ownerTempKey) {
  const sonjjKeys = parseKeyList(process.env.SONJJ_API_KEY || process.env.SONJJ_API_KEYS);
  const gcKeys = parseKeyList(process.env.GMAILCHECK_API_KEY || process.env.GMAILCHECK_API_KEYS);
  if (ownerTempKey) sonjjKeys.unshift(ownerTempKey);
  return { sonjjKeys, gcKeys };
}

function hashShort(str) {
  return crypto.createHash("sha256").update(String(str)).digest("hex").slice(0, 12);
}

function isKeyAvailable(key) {
  const until = keyCooldownUntil.get(hashShort(key)) || 0;
  return Date.now() >= until;
}

function markKeyExhausted(key) {
  keyCooldownUntil.set(hashShort(key), Date.now() + KEY_COOLDOWN_MS);
}

function safeEqualPassword(input, expected) {
  if (!input || !expected) return false;
  const a = Buffer.from(String(input));
  const b = Buffer.from(String(expected));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isOwnerAuthorized(ownerPassword) {
  const envPass = process.env.ADMIN_PASSWORD || "";
  if (!envPass) return false;
  return safeEqualPassword(String(ownerPassword || ""), envPass);
}

async function fetchJsonWithTimeout(url, opts, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 20000);
  try {
    const r = await fetch(url, { ...opts, signal: ctrl.signal });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch (e) { json = null; }
    return { ok: r.ok, status: r.status, json };
  } finally {
    clearTimeout(timer);
  }
}

function mapAccountStatus(rawStatus) {
  const s = String(rawStatus || "").trim().toLowerCase();
  if (!s) return { status: "error", label: "ERROR", detail: "Respons kosong dari server pengecek" };

  if (s === "ok" || s === "live" || s === "good" || s === "active" || s === "exist" || s === "valid" || s === "deliverable") {
    return { status: "live", label: "LIVE", detail: "Akun Gmail aktif & normal" };
  }
  if (s.includes("verify") || s.includes("verif") || s.includes("phone") || s.includes("challenge") || s.includes("2fa") || s === "locked_verify") {
    return { status: "verify", label: "VERIFY", detail: "Akun hidup tetapi meminta verifikasi keamanan / No. HP" };
  }
  if (s.includes("disable") || s.includes("banned") || s.includes("suspend") || s.includes("deactivat") || s.includes("block")) {
    return { status: "disabled", label: "DISABLED", detail: "Akun telah dinonaktifkan / ke-banned oleh Google" };
  }
  if (s.includes("notexist") || s.includes("not_exist") || s.includes("unregistered") || s.includes("notfound") || s.includes("not_found") || s === "die" || s === "nonexistent") {
    return { status: "unregistered", label: "UNREGISTERED", detail: "Alamat email belum terdaftar di Google" };
  }
  if (s.includes("disposable") || s.includes("risk")) {
    return { status: "disabled", label: "DISPOSABLE", detail: "Email terdeteksi sementara / berisiko" };
  }
  return { status: "error", label: s.toUpperCase(), detail: `Status: ${rawStatus}` };
}

function pickSonjjEndpoint(email) {
  const domain = (email.split("@")[1] || "").toLowerCase();
  if (domain === "gmail.com" || domain === "googlemail.com") {
    return { path: "/v1/check_gmail/", typeLabel: "Gmail" };
  }
  if (domain === "outlook.com" || domain === "hotmail.com" || domain === "live.com" || domain === "msn.com") {
    return { path: "/v1/check_microsoft/", typeLabel: "Microsoft" };
  }
  return { path: "/v1/check_email/", typeLabel: "Email" };
}

// Cek 1 email via pool Sonjj dengan auto-failover antar API Key
async function checkEmailWithSonjjPool(email, sonjjKeys) {
  const cached = emailCache.get(email);
  if (cached && Date.now() - cached.at < RESULT_CACHE_TTL_MS) {
    return { ...cached.result, cached: true };
  }

  const activeKeys = sonjjKeys.filter(isKeyAvailable);
  const candidates = activeKeys.length > 0 ? activeKeys : sonjjKeys;
  const startOffset = roundRobinIdx++;
  const { path, typeLabel } = pickSonjjEndpoint(email);
  const url = `https://app.sonjj.com${path}?email=${encodeURIComponent(email)}`;

  let lastErrorMsg = "Kuota server pengecek harian sedang penuh, coba beberapa saat lagi.";

  for (let attempt = 0; attempt < candidates.length; attempt++) {
    const key = candidates[(startOffset + attempt) % candidates.length];
    const res = await fetchJsonWithTimeout(
      url,
      {
        method: "GET",
        headers: { "X-Api-Key": key, Accept: "application/json" }
      },
      20000
    );

    if (res.status === 401 || res.status === 403 || res.status === 402 || res.status === 429) {
      markKeyExhausted(key);
      lastErrorMsg = res.status === 401 || res.status === 403
        ? "API Key server belum valid / perlu diperbarui oleh Admin."
        : "Kuota pengecekan gratis server saat ini sedang habis, silakan coba lagi nanti.";
      continue;
    }

    if (!res.ok || !res.json) {
      lastErrorMsg = `Server pengecek sedang sibuk (HTTP ${res.status}).`;
      continue;
    }

    const rawSt = res.json.status || res.json.state || res.json.result || "";
    const mapped = mapAccountStatus(rawSt);
    const result = {
      email,
      status: mapped.status,
      label: mapped.label,
      provider: res.json.type || typeLabel,
      detail: mapped.detail
    };

    if (mapped.status !== "error") {
      if (emailCache.size > 5000) emailCache.clear();
      emailCache.set(email, { at: Date.now(), result });
    }
    return result;
  }

  return { fatalPoolExhausted: true, message: lastErrorMsg };
}

// Fallback ke pool GmailCheck.live bila dikonfigurasi
async function checkBatchWithGmailCheckPool(emails, gcKeys) {
  const results = {};
  const uncached = [];
  for (const em of emails) {
    const hit = emailCache.get(em);
    if (hit && Date.now() - hit.at < RESULT_CACHE_TTL_MS) {
      results[em] = { ...hit.result, cached: true };
    } else {
      uncached.push(em);
    }
  }
  if (!uncached.length) return { ok: true, results };

  const activeKeys = gcKeys.filter(isKeyAvailable);
  const candidates = activeKeys.length > 0 ? activeKeys : gcKeys;

  for (const key of candidates) {
    const res = await fetchJsonWithTimeout(
      "https://gmailcheck.live/api/integration/check",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": key, Accept: "application/json" },
        body: JSON.stringify({ provider: "gmail", emails: uncached })
      },
      60000
    );

    if (res.status === 401 || res.status === 403 || res.status === 402 || res.status === 429) {
      markKeyExhausted(key);
      continue;
    }
    if (!res.ok || !res.json) continue;

    const rawItems = Array.isArray(res.json.results) ? res.json.results : (Array.isArray(res.json.data) ? res.json.data : null);
    if (rawItems) {
      for (const item of rawItems) {
        if (!item || !item.email) continue;
        const em = String(item.email).toLowerCase();
        const mapped = mapAccountStatus(item.status || item.state || item.result);
        const r = { email: em, status: mapped.status, label: mapped.label, provider: "Gmail", detail: item.message || mapped.detail };
        results[em] = r;
        if (r.status !== "error") emailCache.set(em, { at: Date.now(), result: r });
      }
    } else if (res.json.results && typeof res.json.results === "object") {
      for (const [emKey, val] of Object.entries(res.json.results)) {
        const em = emKey.toLowerCase();
        const rawSt = typeof val === "string" ? val : (val && (val.status || val.state));
        const mapped = mapAccountStatus(rawSt);
        const r = { email: em, status: mapped.status, label: mapped.label, provider: "Gmail", detail: mapped.detail };
        results[em] = r;
        if (r.status !== "error") emailCache.set(em, { at: Date.now(), result: r });
      }
    }
    return { ok: true, results };
  }

  return { fatalPoolExhausted: true, message: "Kuota pengecekan server saat ini sedang penuh. Silakan coba beberapa saat lagi." };
}

module.exports = async function handler(req, res) {
  const ip = getClientIp(req);

  if (req.method === "GET") {
    const { sonjjKeys, gcKeys } = getConfiguredPools("");
    const quota = getIpQuotaState(ip);
    return send(res, 200, {
      ok: true,
      serverReady: sonjjKeys.length > 0 || gcKeys.length > 0,
      hasAdminPassword: Boolean(process.env.ADMIN_PASSWORD),
      publicMaxPerRun: DEFAULT_PUBLIC_MAX_PER_RUN,
      ownerMaxPerRun: OWNER_MAX_PER_RUN,
      quota
    });
  }

  if (req.method !== "POST") {
    return send(res, 405, { message: "Gunakan method GET atau POST." });
  }

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch (e) { body = null; }
  }
  if (!body || typeof body !== "object") {
    try {
      const raw = await new Promise((resolve, reject) => {
        let s = "";
        req.on("data", (c) => { s += c; if (s.length > 200000) req.destroy(); });
        req.on("end", () => resolve(s));
        req.on("error", reject);
      });
      body = JSON.parse(raw || "{}");
    } catch (e) {
      body = null;
    }
  }

  if (!body || typeof body !== "object") {
    return send(res, 400, { message: "Payload JSON tidak valid." });
  }

  // Endpoint verifikasi login Mode Owner
  if (body.action === "verify_owner") {
    if (!process.env.ADMIN_PASSWORD) {
      // Mode dev lokal bila ADMIN_PASSWORD belum diset di env: izinkan jika mengisi dev key langsung
      if (body.ownerTempKey && String(body.ownerTempKey).trim().length >= 8) {
        return send(res, 200, { ok: true, isOwner: true, mode: "local_temp_key" });
      }
      return send(res, 400, { ok: false, message: "ADMIN_PASSWORD belum diatur di Environment Variables Vercel." });
    }
    if (isOwnerAuthorized(body.ownerPassword)) {
      return send(res, 200, { ok: true, isOwner: true });
    }
    return send(res, 401, { ok: false, message: "Password Owner salah!" });
  }

  if (!Array.isArray(body.emails)) {
    return send(res, 400, { message: "Daftar emails[] diperlukan." });
  }

  const isOwner = isOwnerAuthorized(body.ownerPassword) || (!process.env.ADMIN_PASSWORD && Boolean(body.ownerTempKey && String(body.ownerTempKey).trim().length >= 8));
  const ownerTempKey = isOwner ? String(body.ownerTempKey || "").trim() : "";
  const { sonjjKeys, gcKeys } = getConfiguredPools(ownerTempKey);

  if (sonjjKeys.length === 0 && gcKeys.length === 0) {
    return send(res, 503, {
      code: "SERVER_KEY_NOT_CONFIGURED",
      message: "Server belum dihubungkan ke API Key (set SONJJ_API_KEY di Vercel Environment Variables, atau buka 🔒 Mode Owner di bawah untuk tes lokal)."
    });
  }

  const maxBatch = isOwner ? 15 : Math.min(15, DEFAULT_PUBLIC_MAX_PER_RUN);
  const emails = Array.from(
    new Set(
      body.emails
        .map((e) => String(e || "").trim().toLowerCase())
        .filter((e) => e && e.includes("@"))
    )
  ).slice(0, maxBatch);

  if (emails.length === 0) {
    return send(res, 200, { ok: true, results: {}, quota: getIpQuotaState(ip) });
  }

  // Cek kuota per jam khusus pengunjung publik (email yang sudah ada di cache tidak memotong kuota!)
  const uncachedCount = emails.filter((em) => {
    const hit = emailCache.get(em);
    return !(hit && Date.now() - hit.at < RESULT_CACHE_TTL_MS);
  }).length;

  if (!isOwner && uncachedCount > 0) {
    const quota = getIpQuotaState(ip);
    if (quota.remaining <= 0) {
      const minsLeft = Math.max(1, Math.ceil((quota.resetAt - Date.now()) / 60000));
      return send(res, 429, {
        code: "IP_RATE_LIMIT",
        message: `Batas pengecekan gratis kamu (${quota.limit} email/jam) sudah habis. Silakan coba lagi dalam ±${minsLeft} menit.`,
        quota
      });
    }
    if (uncachedCount > quota.remaining) {
      emails.splice(quota.remaining);
    }
  }

  const results = {};
  let fatalMessage = null;

  if (sonjjKeys.length > 0) {
    let idx = 0;
    const concurrency = Math.min(3, emails.length);
    const workers = Array.from({ length: concurrency }, async () => {
      while (idx < emails.length && !fatalMessage) {
        const em = emails[idx++];
        try {
          const r = await checkEmailWithSonjjPool(em, sonjjKeys);
          if (r.fatalPoolExhausted) {
            fatalMessage = r.message;
            break;
          }
          results[em] = r;
        } catch (e) {
          results[em] = {
            email: em,
            status: "error",
            label: "TIMEOUT",
            provider: "Gmail",
            detail: "Server pengecek sedang sibuk, silakan coba lagi"
          };
        }
      }
    });
    await Promise.all(workers);
  }

  // Jika Sonjj habis/tidak diset dan ada GmailCheck.live key, fallback otomatis
  if ((sonjjKeys.length === 0 || fatalMessage) && gcKeys.length > 0) {
    const remaining = emails.filter((em) => !results[em]);
    if (remaining.length > 0) {
      const gcOut = await checkBatchWithGmailCheckPool(remaining, gcKeys);
      if (!gcOut.fatalPoolExhausted && gcOut.results) {
        Object.assign(results, gcOut.results);
        fatalMessage = null;
      } else if (gcOut.fatalPoolExhausted) {
        fatalMessage = gcOut.message;
      }
    }
  }

  if (fatalMessage && Object.keys(results).length === 0) {
    return send(res, 503, { code: "UPSTREAM_EXHAUSTED", message: fatalMessage, quota: getIpQuotaState(ip) });
  }

  const billedCount = Object.values(results).filter((r) => r && !r.cached && r.status !== "error").length;
  const updatedQuota = (!isOwner && billedCount > 0) ? consumeIpQuota(ip, billedCount) : getIpQuotaState(ip);

  return send(res, 200, {
    ok: true,
    isOwner,
    results,
    warning: fatalMessage,
    quota: updatedQuota
  });
};
