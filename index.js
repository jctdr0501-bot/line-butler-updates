// 家裡的智能管家 — Cloudflare Worker
// 角色：接收 LINE Webhook、驗證簽章、白名單、指令佇列（D1）。
// 真正控制 HA 的是家裡的本機小幫手（輪詢領指令），Worker 不連進家裡、不開對外入口進區網。
// 密鑰只放 Cloudflare secrets：LINE_CHANNEL_SECRET、LINE_CHANNEL_ACCESS_TOKEN、POLL_SECRET。

const LINE_API_DEFAULT = "https://api.line.me";
// LINE replyToken 大約 1 分鐘內有效；超過就改 Push（Push 扣免費額度，reply 不扣）。
const REPLY_TOKEN_MAX_AGE_MS = 50_000;
const MAX_WHITELIST = 2; // 使用者 + 太太
const CLAIM_TIMEOUT_MS = 120_000; // 小幫手領走後逾時未回報，指令回到佇列

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

// 常數時間比較，避免用回應時間猜密鑰
function timingSafeEqual(a, b) {
  const ea = new TextEncoder().encode(String(a ?? ""));
  const eb = new TextEncoder().encode(String(b ?? ""));
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

function base64FromBytes(bytes) {
  let s = "";
  for (const byte of bytes) s += String.fromCharCode(byte);
  return btoa(s);
}

export async function hmacSha256Base64(secret, bodyText) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(bodyText));
  return base64FromBytes(new Uint8Array(sig));
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// 綁定碼正規化：去掉空白、轉大寫，讓使用者打「482 913」也能對上
export function normalizeBindCode(text) {
  return String(text ?? "").replace(/\s+/g, "").toUpperCase();
}

async function lineApi(env, path, payload) {
  const base = env.LINE_API_BASE || LINE_API_DEFAULT;
  const res = await fetch(`${base}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}`,
    },
    body: JSON.stringify(payload),
  });
  return res;
}

// 圖文選單用：GET/DELETE 與圖片上傳（api-data）走同一把 channel access token
async function lineApiRaw(env, method, path, body, contentType) {
  const isData = path.startsWith("/v2/bot/richmenu/") && path.endsWith("/content");
  const base = isData
    ? (env.LINE_API_DATA_BASE || env.LINE_API_BASE || "https://api-data.line.me")
    : (env.LINE_API_BASE || LINE_API_DEFAULT);
  const headers = { authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}` };
  if (contentType) headers["content-type"] = contentType;
  return fetch(`${base}${path}`, { method, headers, body });
}

export const RICH_MENU_NAME = "家裡管家四格選單";
// 舊三格選單也要清掉，避免新舊兩個打架（預設綁新四格後舊的刪掉）
export const RICH_MENU_OLD_NAMES = ["家裡管家三格選單", RICH_MENU_NAME];
export function richMenuObject() {
  const cell = (x, y, label, text) => ({
    bounds: { x, y, width: 1250, height: 843 },
    action: { type: "message", label, text },
  });
  return {
    size: { width: 2500, height: 1686 },
    selected: true,
    name: RICH_MENU_NAME,
    chatBarText: "管家選單",
    areas: [
      cell(0, 0, "家裡狀況", "家裡狀況"),
      cell(1250, 0, "全屋關燈", "全屋關燈"),
      // 掃地格是切換鍵：小幫手依掃地機目前狀態決定開始清掃或回充
      cell(0, 843, "掃地機器人清掃", "掃地機器人清掃"),
      cell(1250, 843, "自動化狀態", "自動化狀態"),
    ],
  };
}

async function replyText(env, replyToken, text) {
  if (!replyToken) return false;
  try {
    const res = await lineApi(env, "/v2/bot/message/reply", {
      replyToken,
      messages: [{ type: "text", text: String(text).slice(0, 4900) }],
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function pushText(env, userId, text) {
  try {
    const res = await lineApi(env, "/v2/bot/message/push", {
      to: userId,
      messages: [{ type: "text", text: String(text).slice(0, 4900) }],
    });
    return res.ok;
  } catch {
    return false;
  }
}

function checkPollAuth(request, env) {
  const header = request.headers.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  return Boolean(env.POLL_SECRET) && timingSafeEqual(token, env.POLL_SECRET);
}

async function handleWebhook(request, env) {
  const bodyText = await request.text();
  const signature = request.headers.get("x-line-signature") || "";
  if (!env.LINE_CHANNEL_SECRET) return json({ error: "not configured" }, 500);
  const expected = await hmacSha256Base64(env.LINE_CHANNEL_SECRET.trim(), bodyText);
  if (!timingSafeEqual(signature, expected)) return json({ error: "bad signature" }, 401);

  let payload;
  try {
    payload = JSON.parse(bodyText);
  } catch {
    return json({ error: "bad json" }, 400);
  }

  const now = Date.now();
  for (const event of payload.events || []) {
    if (event.type !== "message" || event.message?.type !== "text") continue;
    const userId = event.source?.userId;
    const text = String(event.message.text || "").trim();
    if (!userId || !text) continue;

    // 1) 綁定碼：小幫手本機產生、註冊雜湊到這裡；同一組碼最多綁 2 個人，之後失效
    const codeHash = await sha256Hex(normalizeBindCode(text));
    const bindRow = await env.DB.prepare(
      "SELECT code_hash, expires_at, uses FROM bind_codes WHERE code_hash = ?",
    ).bind(codeHash).first();
    if (bindRow && bindRow.expires_at > now && bindRow.uses < MAX_WHITELIST) {
      const already = await env.DB.prepare(
        "SELECT user_id FROM whitelist WHERE user_id = ?",
      ).bind(userId).first();
      const countRow = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM whitelist",
      ).first();
      if (already) {
        await replyText(env, event.replyToken, "你已經綁定過了，可以直接下指令。傳「幫助」看指令清單。");
      } else if (countRow.n >= MAX_WHITELIST) {
        await replyText(env, event.replyToken, "綁定名額已滿（2 人），這組綁定碼不能再用了。");
      } else {
        await env.DB.prepare(
          "INSERT INTO whitelist (user_id, bound_at) VALUES (?, ?)",
        ).bind(userId, now).run();
        await env.DB.prepare(
          "UPDATE bind_codes SET uses = uses + 1 WHERE code_hash = ?",
        ).bind(codeHash).run();
        await replyText(env, event.replyToken, "綁定成功！之後傳「幫助」看可以下哪些指令，例如「家裡狀況」「客廳燈關」。");
      }
      continue;
    }

    // 2) 非白名單一律忽略（不回覆、不入佇列）
    const allowed = await env.DB.prepare(
      "SELECT user_id FROM whitelist WHERE user_id = ?",
    ).bind(userId).first();
    if (!allowed) continue;

    // 3) 白名單指令進佇列，等本機小幫手輪詢領走
    await env.DB.prepare(
      "INSERT INTO commands (user_id, reply_token, text, status, created_at) VALUES (?, ?, ?, 'pending', ?)",
    ).bind(userId, event.replyToken || "", text, now).run();
  }
  return json({ ok: true });
}

// 長輪詢：小幫手送 waitMs 時，Worker 掛著等指令進來才回（最多 15 秒），
// 訊息不用等下一輪 3 秒輪詢才被領走，也不用每秒打 Worker 吃共用額度。
// 掛等期間每 500ms 查一次 D1；清理查詢節流到每分鐘一次，
// 不再每輪 poll 都寫 D1（舊版每 3 秒兩次寫入，一天五萬多次）。
let lastPollCleanupAt = 0;
async function handlePoll(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  const body = await request.json().catch(() => ({}));
  const waitMs = Math.max(0, Math.min(15_000, Number(body.waitMs) || 0));
  const deadline = Date.now() + waitMs;
  for (;;) {
    const now = Date.now();
    if (now - lastPollCleanupAt >= 60_000) {
      lastPollCleanupAt = now;
      // 領走太久沒回報的指令放回佇列（小幫手當機重開後還能處理）
      await env.DB.prepare(
        "UPDATE commands SET status = 'pending', claimed_at = NULL WHERE status = 'claimed' AND claimed_at < ?",
      ).bind(now - CLAIM_TIMEOUT_MS).run();
      // 清掉 7 天前的已完成紀錄，佇列表不無限長大
      await env.DB.prepare(
        "DELETE FROM commands WHERE status IN ('done','failed') AND created_at < ?",
      ).bind(now - 7 * 24 * 3600 * 1000).run();
    }
    const row = await env.DB.prepare(
      "SELECT id, user_id, text, created_at FROM commands WHERE status = 'pending' ORDER BY id ASC LIMIT 1",
    ).first();
    if (row) {
      await env.DB.prepare(
        "UPDATE commands SET status = 'claimed', claimed_at = ? WHERE id = ? AND status = 'pending'",
      ).bind(now, row.id).run();
      return json({ command: { id: row.id, userId: row.user_id, text: row.text, createdAt: row.created_at } });
    }
    const remain = deadline - Date.now();
    if (remain <= 0) return json({ command: null });
    await new Promise((r) => setTimeout(r, Math.min(500, remain)));
  }
}

async function handleResult(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  const body = await request.json().catch(() => ({}));
  const id = Number(body.id);
  const text = String(body.text || "").trim();
  if (!id || !text) return json({ error: "id and text required" }, 400);
  const row = await env.DB.prepare(
    "SELECT id, user_id, reply_token, created_at, status FROM commands WHERE id = ?",
  ).bind(id).first();
  if (!row) return json({ error: "command not found" }, 404);
  if (row.status === "done") return json({ ok: true, via: "already-done" });

  let via = "none";
  const age = Date.now() - row.created_at;
  if (age <= REPLY_TOKEN_MAX_AGE_MS && (await replyText(env, row.reply_token, text))) {
    via = "reply"; // 免費
  } else if (await pushText(env, row.user_id, text)) {
    via = "push"; // replyToken 過期或失敗才用，扣免費額度 1 則
  }
  await env.DB.prepare(
    "UPDATE commands SET status = ?, result_text = ?, finished_at = ? WHERE id = ?",
  ).bind(via === "none" ? "failed" : "done", text, Date.now(), id).run();
  return json({ ok: via !== "none", via });
}

async function handleNotify(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  const body = await request.json().catch(() => ({}));
  const text = String(body.text || "").trim();
  if (!text) return json({ error: "text required" }, 400);
  // 指定單人推播（LINE 檢查更新完成/失敗回報只給下指令的人）：
  // userId 必須在白名單（已綁定）內，不在白名單一律不推、回 403。
  const userId = String(body.userId || "").trim();
  if (userId) {
    const allowed = await env.DB.prepare(
      "SELECT user_id FROM whitelist WHERE user_id = ?",
    ).bind(userId).first();
    if (!allowed) return json({ ok: false, sent: 0, error: "user not in whitelist" }, 403);
    const ok = await pushText(env, userId, text);
    return json({ ok, sent: ok ? 1 : 0 });
  }
  const { results } = await env.DB.prepare("SELECT user_id FROM whitelist").all();
  const ids = (results || []).map((r) => r.user_id);
  if (ids.length === 0) return json({ ok: false, sent: 0, error: "whitelist empty" });
  // multicast 一次推給白名單兩人（每人扣 1 則免費額度）
  let ok = false;
  try {
    const res = await lineApi(env, "/v2/bot/message/multicast", {
      to: ids,
      messages: [{ type: "text", text: text.slice(0, 4900) }],
    });
    ok = res.ok;
  } catch {
    ok = false;
  }
  return json({ ok, sent: ok ? ids.length : 0 });
}

// 建立四格圖文選單（2x2）並綁定為所有人的預設選單。
// 小幫手把選單圖（PNG base64）送來，Worker 用 channel token 呼叫 LINE API：
// 刪舊同名選單（防重複）-> 建立 -> 上傳圖 -> 設為預設。
async function handleRichMenuSetup(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  if (!env.LINE_CHANNEL_ACCESS_TOKEN) return json({ error: "LINE token not configured" }, 500);
  const body = await request.json().catch(() => ({}));
  const imageBase64 = String(body.imageBase64 || "");
  if (!imageBase64 || imageBase64.length > 2_000_000) {
    return json({ error: "imageBase64 required (PNG, <=1.5MB)" }, 400);
  }
  let imageBytes;
  try {
    imageBytes = Uint8Array.from(atob(imageBase64), (c) => c.charCodeAt(0));
  } catch {
    return json({ error: "imageBase64 invalid" }, 400);
  }
  // PNG 簽名檢查，避免把亂七八糟的東西送去 LINE
  if (imageBytes.length < 8 || imageBytes[0] !== 0x89 || imageBytes[1] !== 0x50) {
    return json({ error: "image must be PNG" }, 400);
  }

  // 先刪舊選單（舊三格與同名四格），重跑 setup 不會堆一堆、新舊不打架
  try {
    const listRes = await lineApiRaw(env, "GET", "/v2/bot/richmenu/list");
    if (listRes.ok) {
      const list = await listRes.json().catch(() => ({}));
      for (const menu of list.richmenus || []) {
        if (RICH_MENU_OLD_NAMES.includes(menu.name) && menu.richMenuId) {
          await lineApiRaw(env, "DELETE", `/v2/bot/richmenu/${menu.richMenuId}`);
        }
      }
    }
  } catch { /* 列不出來就直接建新的，不擋 */ }

  const createRes = await lineApi(env, "/v2/bot/richmenu", richMenuObject());
  if (!createRes.ok) {
    return json({ error: "create rich menu failed", status: createRes.status }, 502);
  }
  const created = await createRes.json().catch(() => ({}));
  const richMenuId = created.richMenuId;
  if (!richMenuId) return json({ error: "create rich menu: no id" }, 502);

  const uploadRes = await lineApiRaw(env, "POST", `/v2/bot/richmenu/${richMenuId}/content`, imageBytes, "image/png");
  if (!uploadRes.ok) {
    return json({ error: "upload rich menu image failed", status: uploadRes.status, richMenuId }, 502);
  }
  const bindRes = await lineApiRaw(env, "POST", `/v2/bot/user/all/richmenu/${richMenuId}`);
  if (!bindRes.ok) {
    return json({ error: "bind rich menu failed", status: bindRes.status, richMenuId }, 502);
  }
  return json({ ok: true, richMenuId, name: RICH_MENU_NAME });
}

// 查目前預設圖文選單是否已是正確四格（小幫手啟動自動確認用）。
async function handleRichMenuStatus(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  if (!env.LINE_CHANNEL_ACCESS_TOKEN) return json({ error: "LINE token not configured" }, 500);
  const defRes = await lineApiRaw(env, "GET", "/v2/bot/user/all/richmenu");
  if (defRes.status === 404) return json({ ok: true, exists: false, correct: false });
  if (!defRes.ok) return json({ error: "get default rich menu failed", status: defRes.status }, 502);
  const def = await defRes.json().catch(() => ({}));
  const richMenuId = def.richMenuId || "";
  if (!richMenuId) return json({ ok: true, exists: false, correct: false });
  const menuRes = await lineApiRaw(env, "GET", `/v2/bot/richmenu/${richMenuId}`);
  if (!menuRes.ok) return json({ ok: true, exists: true, correct: false, richMenuId });
  const menu = await menuRes.json().catch(() => ({}));
  const texts = (menu.areas || []).map((a) => a.action?.text);
  const correct = menu.name === RICH_MENU_NAME &&
    JSON.stringify(texts) === JSON.stringify(["家裡狀況", "全屋關燈", "掃地機器人清掃", "自動化狀態"]);
  return json({ ok: true, exists: true, correct, richMenuId, name: menu.name || "" });
}

// --- AI 腦（Workers AI 免費額度）：只負責聽懂自然說法、輸出結構化意圖 ---
// 真正執行由本機小幫手照白名單做並回讀；AI 不能直接碰 HA、不能宣稱已執行。
// 模型選 GLM-4.7-Flash：中文/多語理解好、支援 function calling、
// Neurons 用量低（5500/36400 每 M tokens），在免費目錄內、非付費限定模型。
export const AI_MODEL = "@cf/zai-org/glm-4.7-flash";
const AI_INTENTS = new Set([
  "answer", "set_holiday", "cancel_holiday", "batch_automation",
  "single_automation", "group_automation", "query_status", "clarify",
  "device_control",
]);
const AI_CATEGORIES = new Set(["curtain", "ac", "vacuum"]);
const AI_DEVICE_CATEGORIES = new Set([
  "light", "strip", "curtain", "ac", "dehumidifier", "vacuum", "tv", "scene", "range_hood",
  "washer", "dryer",
]);
const AI_AC_MODES = new Set(["cool", "heat", "dry", "fan_only", "auto", "off"]);
const AI_VACUUM_ACTIONS = new Set(["start", "pause", "resume", "stop", "return", "locate", "status"]);
const AI_QUERIES = new Set([
  "home", "automation", "holiday", "group", "lights", "strip", "curtain",
  "ac", "dehumidifier", "vacuum", "tv", "water", "lock", "scene", "range_hood",
  "climate", "temperature", "humidity", "washer", "dryer", "laundry",
]);
const AI_ALLOWED_KEYS = new Set([
  "intent", "answer", "question", "start_date", "end_date", "categories",
  "on", "automation_name", "group_name", "query", "needs_confirmation",
  "category", "zone", "mode", "temp", "scene_name", "vacuum_action",
]);

function aiDateOk(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(s || ""))) return false;
  const d = new Date(s + "T00:00:00Z");
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

// validateAiIntent 白名單驗證：意圖不在清單、多餘欄位、型別不對一律不通過。
export function validateAiIntent(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  for (const k of Object.keys(raw)) if (!AI_ALLOWED_KEYS.has(k)) return null;
  if (!AI_INTENTS.has(raw.intent)) return null;
  const out = { intent: raw.intent };
  if (raw.needs_confirmation !== undefined) {
    if (typeof raw.needs_confirmation !== "boolean") return null;
    out.needs_confirmation = raw.needs_confirmation;
  }
  switch (raw.intent) {
    case "answer": {
      const a = String(raw.answer || "").trim();
      if (!a || a.length > 300) return null;
      // AI 不得宣稱已執行任何事（執行與回報只准小幫手固定模板）
      if (/(已|已經)(幫你)?(關閉|開啟|打開|關掉|設定|取消|執行|完成)/.test(a)) return null;
      if (/(關好了|開好了|完成了|設定好了|取消了|執行了|幫你關|幫你開)/.test(a)) return null;
      out.answer = a;
      break;
    }
    case "clarify": {
      const q = String(raw.question || "").trim();
      if (!q || q.length > 160) return null;
      out.question = q;
      break;
    }
    case "set_holiday": {
      if (!aiDateOk(raw.start_date) || !aiDateOk(raw.end_date)) return null;
      if (raw.end_date < raw.start_date) return null;
      out.start_date = raw.start_date;
      out.end_date = raw.end_date;
      break;
    }
    case "cancel_holiday":
      break;
    case "batch_automation": {
      if (!Array.isArray(raw.categories) || raw.categories.length === 0) return null;
      const cats = [...new Set(raw.categories)];
      if (cats.some((c) => !AI_CATEGORIES.has(c))) return null;
      if (typeof raw.on !== "boolean") return null;
      out.categories = cats;
      out.on = raw.on;
      break;
    }
    case "single_automation": {
      const name = String(raw.automation_name || "").trim();
      if (!name || name.length > 80 || typeof raw.on !== "boolean") return null;
      out.automation_name = name;
      out.on = raw.on;
      break;
    }
    case "group_automation": {
      const name = String(raw.group_name || "").trim();
      if (!name || name.length > 40 || typeof raw.on !== "boolean") return null;
      out.group_name = name;
      out.on = raw.on;
      break;
    }
    case "device_control": {
      const category = String(raw.category || "");
      if (!AI_DEVICE_CATEGORIES.has(category)) return null;
      out.category = category;
      const zone = String(raw.zone || "").trim();
      if (zone.length > 20) return null;
      if (zone) out.zone = zone;
      if (raw.on !== undefined) {
        if (typeof raw.on !== "boolean") return null;
        out.on = raw.on;
      }
      if (category === "ac") {
        if (raw.mode !== undefined) {
          if (!AI_AC_MODES.has(raw.mode)) return null;
          out.mode = raw.mode;
        }
        if (raw.temp !== undefined) {
          if (typeof raw.temp !== "number" || raw.temp < 16 || raw.temp > 30) return null;
          out.temp = raw.temp;
        }
        if (out.on === undefined && !out.mode && out.temp === undefined) return null;
        if (out.mode === "off" && out.temp !== undefined) return null;
        if (raw.scene_name !== undefined || raw.vacuum_action !== undefined) return null;
      } else if (category === "vacuum") {
        if (raw.vacuum_action !== undefined) {
          if (!AI_VACUUM_ACTIONS.has(raw.vacuum_action)) return null;
          out.vacuum_action = raw.vacuum_action;
        } else if (out.on === undefined) return null;
        if (raw.mode !== undefined || raw.temp !== undefined || raw.scene_name !== undefined) return null;
      } else if (category === "scene") {
        const name = String(raw.scene_name || "").trim();
        if (!name || name.length > 40) return null;
        out.scene_name = name;
        if (raw.mode !== undefined || raw.temp !== undefined || raw.vacuum_action !== undefined) return null;
      } else {
        // light/strip/curtain/dehumidifier/tv/range_hood：只要 on，不准帶其他控制欄位
        if (out.on === undefined) return null;
        if (raw.mode !== undefined || raw.temp !== undefined ||
            raw.scene_name !== undefined || raw.vacuum_action !== undefined) return null;
      }
      break;
    }
    case "query_status": {
      const q = raw.query || "home";
      if (!AI_QUERIES.has(q)) return null;
      out.query = q;
      if (raw.group_name !== undefined) {
        const name = String(raw.group_name || "").trim();
        if (name.length > 40) return null;
        if (name) out.group_name = name;
      }
      const zone = String(raw.zone || "").trim();
      if (zone.length > 20) return null;
      if (zone) out.zone = zone;
      break;
    }
  }
  return out;
}

// parseAiIntentText 從模型回覆抽 JSON（容忍 code fence 與前後贅字），解析失敗回 null。
export function parseAiIntentText(text) {
  if (text && typeof text === "object") return validateAiIntent(text);
  const s = String(text || "").replace(/```(?:json)?/gi, "").trim();
  const start = s.indexOf("{");
  const end = s.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    return validateAiIntent(JSON.parse(s.slice(start, end + 1)));
  } catch {
    return null;
  }
}

function aiSystemPrompt(today) {
  return [
    "你是家裡智能管家的意圖判讀器，只輸出一個 JSON 物件，不要任何其他文字。",
    `今天是 ${today}（台灣）。相對日期（明天、後天、這週末）自己換算成 YYYY-MM-DD。`,
    "家裡規則：放假只跳過主臥開窗簾、關空調、掃地，客廳06:30與女兒房窗簾照常開，晚上 18:00 關窗簾照常；LINE 不能解鎖或開門，遇到解鎖要求一律 clarify 並說明不能解鎖。",
    "回答自動化狀態時照新排版：標題「⚙️ 自動化（7 開）」或「⚙️ 自動化（5 開、2 關）」；有放假跳過放標題下（例：🏖 今天放假跳過，1/2 恢復，下一行縮排寫主臥窗簾／關空調／掃地今天不跑、客廳與女兒房照常開、晚上關窗簾照常）；開著的一條一行、依類別分組（🪟 窗簾／🌡 空調／🤖 掃地／⚙️ 其他）、組內依時間排序，時間放行首、（平日）放行尾、每天省略；關閉的另開一段「⛔ 關閉中（手動關閉不會自己恢復）」一條一行，沒有關閉就不寫；不要用逗號把名稱串成長串。狀態 off 是手動關閉，不會自己恢復，要講「打開自動化名稱」才會開。查完整狀態優先用 query_status automation（管家程式會自己排版）。",
    "使用者問某房間或某類自動化有開嗎／會跑嗎／會關嗎（例：今天女兒房窗簾自動化有開嗎、掃地今天會跑嗎）時，依自動化清單與放假區間用 answer 回答：哪幾條、開著或關著、幾點跑；今天放假跳過就明說今天不跑、哪天恢復，晚上關窗簾照常。不要把整句當自動化名稱，也不要回找不到整句；清單裡真的沒有那類才老實說沒有。",
    "你不能執行任何事，也不能宣稱已執行；你只判讀意圖，執行由管家程式做。",
    "自動化群組：上下文 groups 是群組清單（預設放假跳過組含主臥窗簾、關空調、掃地3條，客廳06:30與女兒房窗簾及晚上18:00關窗簾不在組內）。使用者說關掉放假組、放假那組先關掉、把放假組打開等群組統一開關時，用 group_automation（group_name 必須完全照 groups 清單名稱或放假組、on 布林）；查群組狀態用 query_status query=group 並帶 group_name。手動關群組不會自己恢復，跟放假日期跳過自動恢復不同，不要混淆。",
    "允許的 intent 只有：answer、set_holiday、cancel_holiday、batch_automation（categories 只能 curtain/ac/vacuum，on 布林）、single_automation（automation_name 完全照清單）、group_automation（group_name 完全照群組清單）、device_control（控制設備本身）、query_status、clarify。",
    "device_control 通用設備控制：category 只能 light（燈）/strip（燈帶/間接照明）/curtain（窗簾）/ac（冷氣暖氣空調同一台）/dehumidifier（除濕機）/vacuum（掃地機器人）/tv（電視，zone 客廳或餐桌）/scene（場景）/range_hood（抽油煙機/排油煙機）/washer（洗衣機）/dryer（乾衣機）；zone 只能照上下文 zones 清單的房間名，沒講房間就省略 zone（代表全部）；light/strip/curtain/dehumidifier/tv/range_hood 給 on 布林；ac 給 mode（cool 製冷/heat 製熱暖氣/dry 除濕/fan_only 送風/auto 自動/off 關閉）與可選 temp（16-30 數字），只說開冷氣 mode=cool、開暖氣 mode=heat、關冷氣或關暖氣 mode=off；vacuum 給 vacuum_action（start/pause/resume/stop/return/locate/status）；scene 給 scene_name，必須完全照上下文 scenes 清單名稱（客廳休閒模式就照清單寫客廳休閒）。自然說法都要判讀：太暗/太亮->燈、太熱->ac cool、太冷/好冷->ac heat、有點悶->ac 或 dehumidifier 依上下文、拉上窗簾->curtain on=false、煮飯油煙很重/廚房很悶有油煙->range_hood on=true、切到休閒/看電影氛圍->scene 對應場景。不要因為講法不固定就 clarify；只有真的不知道哪個設備、哪個房間且影響很大、或場景名對不上清單時才 clarify。",
    "query_status 查狀態：query 只能 home/automation/holiday/group/lights/strip/curtain/ac/dehumidifier/vacuum/tv/water/lock/scene/range_hood/climate/washer/dryer/laundry，可帶 zone（照 zones 清單，電視可帶客廳或餐桌）。問某設備狀態用對應 query，不要用 answer 自己編狀態。問溫度、室內溫度、幾度、濕度、溫濕度、室溫、哪間比較熱或比較潮濕，一律用 query_status query=climate（講了房間就帶 zone，沒講就省略代表客廳主臥女兒房），不要 clarify、不要用 answer 自己編數字。問洗衣機/衣服洗好了嗎用 query=washer、乾衣機/還要多久/衣服乾了嗎用 query=dryer，只查狀態；洗衣乾衣不能遙控開關，使用者要開關就 clarify 說明要在機器上按。否定句（不要開/別關某設備）一律 clarify 確認不要動，絕不能判成開或關。關場景只有客廳休閒/客廳間照可以（device_control scene 帶 on=false），其他場景不要判成執行。",
    "意思模糊、日期不明、名稱對不上清單、影響範圍不明時用 clarify，或 needs_confirmation=true，不要亂猜。",
    "JSON 只能有這些欄位：intent, answer, question, start_date, end_date, categories, on, automation_name, group_name, query, needs_confirmation, category, zone, mode, temp, scene_name, vacuum_action。",
  ].join("\n");
}

// POST /ai-intent：小幫手固定指令聽不懂時才呼叫。需 POLL_SECRET 授權，
// 上下文只含原話、自動化名稱與開關、放假區間、家裡狀態摘要，不含任何金鑰。
async function handleAiIntent(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  if (!env.AI || typeof env.AI.run !== "function") {
    return json({ ok: false, error: "ai_unavailable" }, 503);
  }
  const body = await request.json().catch(() => ({}));
  const text = String(body.text || "").trim().slice(0, 500);
  if (!text) return json({ error: "text required" }, 400);
  const today = /^\d{4}-\d{2}-\d{2}$/.test(String(body.today || ""))
    ? body.today
    : new Date().toISOString().slice(0, 10);
  const automations = (Array.isArray(body.automations) ? body.automations : [])
    .slice(0, 100)
    .map((a) => ({ name: String(a?.name || "").slice(0, 80), state: String(a?.state || "").slice(0, 20) }))
    .filter((a) => a.name);
  const groups = (Array.isArray(body.groups) ? body.groups : [])
    .slice(0, 20)
    .map((g) => ({
      name: String(g?.name || "").slice(0, 40),
      state: String(g?.state || "").slice(0, 80),
      members: (Array.isArray(g?.members) ? g.members : []).slice(0, 50).map((m) => String(m).slice(0, 80)),
    }))
    .filter((g) => g.name);
  const scenes = (Array.isArray(body.scenes) ? body.scenes : [])
    .slice(0, 50).map((n) => String(n || "").slice(0, 40)).filter(Boolean);
  const zones = (Array.isArray(body.zones) ? body.zones : [])
    .slice(0, 20).map((n) => String(n || "").slice(0, 20)).filter(Boolean);
  const context = {
    automations,
    groups,
    scenes,
    zones,
    holiday: String(body.holiday || "").slice(0, 200),
    home_summary: String(body.homeSummary || "").slice(0, 3000),
  };
  let result;
  try {
    result = await env.AI.run(AI_MODEL, {
      messages: [
        { role: "system", content: aiSystemPrompt(today) },
        { role: "user", content: `家裡現況：${JSON.stringify(context)}\n使用者說：${text}` },
      ],
      max_tokens: 300,
      temperature: 0.1,
    });
  } catch (err) {
    const msg = String((err && err.message) || err || "");
    const quota = /3036|quota|neuron|rate.?limit|too many|429/i.test(msg);
    return json({ ok: false, error: quota ? "ai_quota" : "ai_unavailable" }, quota ? 429 : 503);
  }
  const rawText =
    result?.response ??
    result?.result?.response ??
    result?.choices?.[0]?.message?.content ??
    "";
  const intent = parseAiIntentText(rawText);
  if (!intent) return json({ ok: true, intent: { intent: "clarify", question: "我沒聽懂，你是想控制哪個設備、查狀態，還是設定放假？" } });
  return json({ ok: true, intent });
}

async function handleBindCode(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  const body = await request.json().catch(() => ({}));
  const codeHash = String(body.codeHash || "");
  const ttlMinutes = Math.min(Math.max(Number(body.ttlMinutes) || 10, 1), 60);
  if (!/^[0-9a-f]{64}$/.test(codeHash)) return json({ error: "codeHash must be sha256 hex" }, 400);
  const now = Date.now();
  // 新綁定碼取代舊的，舊碼立刻失效
  await env.DB.prepare("DELETE FROM bind_codes").run();
  await env.DB.prepare(
    "INSERT INTO bind_codes (code_hash, expires_at, uses, created_at) VALUES (?, ?, 0, ?)",
  ).bind(codeHash, now + ttlMinutes * 60_000, now).run();
  const countRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM whitelist").first();
  return json({ ok: true, expiresAt: now + ttlMinutes * 60_000, whitelistCount: countRow.n });
}

async function handleStatus(request, env) {
  if (!checkPollAuth(request, env)) return json({ error: "unauthorized" }, 401);
  const countRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM whitelist").first();
  const pendingRow = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM commands WHERE status IN ('pending','claimed')",
  ).first();
  return json({ ok: true, whitelistCount: countRow.n, pendingCommands: pendingRow.n });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (request.method === "GET" && url.pathname === "/health") {
        return json({ ok: true, service: "line-butler", secretLen: (env.LINE_CHANNEL_SECRET||"").trim().length });
      }
      if (request.method === "POST" && url.pathname === "/webhook") return await handleWebhook(request, env);
      if (request.method === "POST" && url.pathname === "/poll") return await handlePoll(request, env);
      if (request.method === "POST" && url.pathname === "/result") return await handleResult(request, env);
      if (request.method === "POST" && url.pathname === "/notify") return await handleNotify(request, env);
      if (request.method === "POST" && url.pathname === "/rich-menu/setup") return await handleRichMenuSetup(request, env);
      if (request.method === "GET" && url.pathname === "/rich-menu/status") return await handleRichMenuStatus(request, env);
      if (request.method === "POST" && url.pathname === "/ai-intent") return await handleAiIntent(request, env);
      if (request.method === "POST" && url.pathname === "/bind-code") return await handleBindCode(request, env);
      if (request.method === "GET" && url.pathname === "/status") return await handleStatus(request, env);
      return json({ error: "not found" }, 404);
    } catch (err) {
      return json({ error: "internal", detail: String(err && err.message || err) }, 500);
    }
  },
};
