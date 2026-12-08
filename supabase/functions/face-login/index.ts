// QXNET 纯人脸登录：服务端比对 1:N 人脸 -> 校验卡密许可 -> 一次性签发 Supabase 会话
// 不返回 session / access_token，只返回短时效 token_hash，由前端 verifyOtp 建立会话。

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
const FACE_THRESHOLD = 0.6;
const MAX_ATTEMPTS_PER_MINUTE = 10;
const WINDOW_MS = 60_000;

const ALLOWED_ORIGINS = new Set([
  "https://qxnet.de5.net",
  "https://www.qxnet.de5.net",
  "https://qwertyuio12378.github.io",
  "https://qxnet.cc.cd",
  "https://www.qxnet.cc.cd",
  "http://localhost:3000",
  "http://localhost:5500",
  "http://127.0.0.1:3000",
  "http://127.0.0.1:5500",
]);

function corsHeaders(origin: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function json(body: unknown, status: number, origin: string | null): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders(origin),
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

async function sha256Hex(value: string): Promise<string> {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function serviceHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "apikey": SERVICE_KEY,
    "Authorization": `Bearer ${SERVICE_KEY}`,
    ...extra,
  };
}

async function rest(path: string, init: RequestInit = {}): Promise<Response> {
  return await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    ...init,
    headers: serviceHeaders({
      "Content-Type": "application/json",
      ...(init.headers as Record<string, string> || {}),
    }),
  });
}

type FaceRow = {
  user_id?: string | null;
  email?: string | null;
  face_data?: { descriptor?: unknown } | null;
};

type Candidate = {
  user_id: string;
  email: string;
  distance: number;
};

function parseDescriptor(value: unknown): number[] | null {
  if (!Array.isArray(value) || value.length !== 128) return null;
  const out: number[] = [];
  for (const raw of value) {
    const n = typeof raw === "number" ? raw : Number(raw);
    if (!Number.isFinite(n) || Math.abs(n) > 3) return null;
    out.push(n);
  }
  return out;
}

function distance(a: number[], b: number[]): number {
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    const d = a[i] - b[i];
    sum += d * d;
  }
  return Math.sqrt(sum);
}

function cardExpired(value: unknown): boolean {
  if (value === null || value === undefined || value === "") return false;
  const ts = Date.parse(String(value));
  if (!Number.isFinite(ts)) return true;
  return ts <= Date.now();
}

async function findAuthUser(userId: string, email: string): Promise<Record<string, unknown> | null> {
  if (userId) {
    const res = await fetch(`${SUPABASE_URL}/auth/v1/admin/users/${encodeURIComponent(userId)}`, {
      headers: serviceHeaders(),
    });
    if (res.ok) return await res.json();
  }
  // user_faces.user_id 缺失或 Auth 用户 ID 变更时，按邮箱兜底查一次
  const listRes = await fetch(`${SUPABASE_URL}/auth/v1/admin/users?page=1&per_page=1000`, {
    headers: serviceHeaders(),
  });
  if (!listRes.ok) return null;
  const list = await listRes.json();
  const users = Array.isArray(list?.users) ? list.users : [];
  const lower = email.toLowerCase();
  return users.find((u: Record<string, unknown>) => String(u.email || "").toLowerCase() === lower) || null;
}

async function hasCardAccess(user: Record<string, unknown>): Promise<boolean> {
  const userId = String(user.id || "");
  const email = String(user.email || "").toLowerCase();
  const select = "select=id,card_key,type,used,bound_email,bound_user_id,expires_at";
  const byBinding = await rest(
    `cards?${select}&used=eq.true&or=(bound_user_id.eq.${encodeURIComponent(userId)},bound_email.eq.${encodeURIComponent(email)})&limit=20`,
  );
  if (byBinding.ok) {
    const rows = await byBinding.json();
    if (Array.isArray(rows)) {
      for (const row of rows) {
        if (row?.used === true && !cardExpired(row.expires_at)) return true;
      }
    }
  }

  const meta = (user.user_metadata || {}) as Record<string, unknown>;
  const cardKey = String(meta.card_key || "").trim();
  if (!cardKey) return false;

  const byKey = await rest(
    `cards?${select}&card_key=eq.${encodeURIComponent(cardKey)}&used=eq.true&limit=20`,
  );
  if (!byKey.ok) return false;
  const rows = await byKey.json();
  if (!Array.isArray(rows)) return false;
  for (const row of rows) {
    if (row?.used !== true || cardExpired(row.expires_at)) continue;
    const boundUser = String(row.bound_user_id || "");
    const boundEmail = String(row.bound_email || "").toLowerCase();
    if (boundUser && boundUser !== userId) continue;
    if (boundEmail && boundEmail !== email) continue;
    return true;
  }
  return false;
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && !ALLOWED_ORIGINS.has(origin)) {
    return json({ ok: false, error: "来源不允许" }, 403, origin);
  }

  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }
  if (req.method !== "POST") {
    return json({ ok: false, error: "Method not allowed" }, 405, origin);
  }

  if (!SUPABASE_URL || !SERVICE_KEY) {
    console.error("face_login_missing_env");
    return json({ ok: false, error: "服务未配置" }, 500, origin);
  }

  const contentType = req.headers.get("content-type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return json({ ok: false, error: "请求格式错误" }, 415, origin);
  }

  let body: Record<string, unknown>;
  try {
    const raw = await req.text();
    if (raw.length > 20_000) return json({ ok: false, error: "请求过大" }, 413, origin);
    body = JSON.parse(raw);
  } catch {
    return json({ ok: false, error: "请求格式错误" }, 400, origin);
  }

  const descriptor = parseDescriptor(body.descriptor);
  if (!descriptor) {
    return json({ ok: false, error: "人脸特征无效，请重新扫描" }, 400, origin);
  }
  const deviceId = typeof body.device_id === "string" ? body.device_id.slice(0, 120) : "";

  const ip = (req.headers.get("x-forwarded-for") || "").split(",")[0].trim()
    || req.headers.get("x-real-ip")
    || "unknown";
  const salt = Deno.env.get("FACE_LOGIN_SALT") || SERVICE_KEY;
  const ipHash = await sha256Hex(`${ip}|${salt}`);

  try {
    // 每个 IP 每分钟限 10 次，失败尝试也计数
    const since = new Date(Date.now() - WINDOW_MS).toISOString();
    const countRes = await rest(
      `face_login_attempts?select=id&ip_hash=eq.${encodeURIComponent(ipHash)}&created_at=gte.${encodeURIComponent(since)}`,
      { headers: { "Prefer": "count=exact", "Range": "0-0" } },
    );
    if (!countRes.ok) throw new Error(`rate_check_${countRes.status}`);
    const contentRange = countRes.headers.get("content-range") || "0-0/0";
    const total = Number(contentRange.split("/")[1] || "0");
    if (Number.isFinite(total) && total >= MAX_ATTEMPTS_PER_MINUTE) {
      return json({ ok: false, error: "尝试过于频繁，请稍后再试" }, 429, origin);
    }
    await rest("face_login_attempts", {
      method: "POST",
      headers: { "Prefer": "return=minimal" },
      body: JSON.stringify({ ip_hash: ipHash }),
    });

    const facesRes = await rest("user_faces?select=user_id,email,face_data&limit=5000");
    if (!facesRes.ok) throw new Error(`faces_${facesRes.status}`);
    const faces = await facesRes.json();
    if (!Array.isArray(faces) || faces.length === 0) {
      return json({ ok: false, error: "人脸库为空，请先录入人脸" }, 401, origin);
    }

    const candidates: Candidate[] = [];
    for (const row of faces as FaceRow[]) {
      const desc = parseDescriptor(row?.face_data?.descriptor);
      if (!desc || !row?.email) continue;
      candidates.push({
        user_id: String(row.user_id || ""),
        email: String(row.email).toLowerCase(),
        distance: distance(descriptor, desc),
      });
    }
    candidates.sort((a, b) => a.distance - b.distance);
    const best = candidates[0];
    if (!best || best.distance > FACE_THRESHOLD) {
      return json({ ok: false, error: "未识别人脸，请正对镜头重试" }, 401, origin);
    }
    const second = candidates[1];
    if (second && second.distance <= FACE_THRESHOLD && second.distance - best.distance < 0.03) {
      return json({ ok: false, error: "人脸特征不够唯一，请调整光线后重试" }, 409, origin);
    }

    const user = await findAuthUser(best.user_id, best.email);
    if (!user) {
      return json({ ok: false, error: "人脸已识别，但账号不存在" }, 401, origin);
    }
    const bannedUntil = user.banned_until ? Date.parse(String(user.banned_until)) : 0;
    if (Number.isFinite(bannedUntil) && bannedUntil > Date.now()) {
      return json({ ok: false, error: "账号已被封禁" }, 403, origin);
    }
    if (user.deleted_at) {
      return json({ ok: false, error: "账号不可用" }, 403, origin);
    }
    if (!(await hasCardAccess(user))) {
      return json({ ok: false, error: "当前账号未开通 QXNET 页面访问权限" }, 403, origin);
    }

    const linkRes = await fetch(`${SUPABASE_URL}/auth/v1/admin/generate_link`, {
      method: "POST",
      headers: serviceHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ type: "magiclink", email: user.email }),
    });
    const linkText = await linkRes.text();
    if (!linkRes.ok) {
      console.error("face_login_generate_link_failed", linkRes.status, linkText.slice(0, 300));
      return json({ ok: false, error: "登录凭证签发失败，请稍后重试" }, 502, origin);
    }
    let link: Record<string, unknown> = {};
    try {
      link = JSON.parse(linkText);
    } catch {
      return json({ ok: false, error: "登录凭证签发失败，请稍后重试" }, 502, origin);
    }
    const properties = (link.properties || {}) as Record<string, unknown>;
    const tokenHash = String(link.hashed_token || properties.hashed_token || "");
    if (!tokenHash) {
      console.error("face_login_missing_hashed_token", Object.keys(link).join(","));
      return json({ ok: false, error: "登录凭证签发失败，请稍后重试" }, 502, origin);
    }

    console.log("face_login_ok", { user_id: user.id, distance: Number(best.distance.toFixed(4)), device_id: deviceId || null });
    return json({ ok: true, token_hash: tokenHash, type: "magiclink", expires_in: 300 }, 200, origin);
  } catch (err) {
    console.error("face_login_error", err instanceof Error ? err.message : String(err));
    return json({ ok: false, error: "人脸登录服务暂不可用，请稍后重试" }, 503, origin);
  }
});
