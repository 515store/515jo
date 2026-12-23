import { getStore } from "@netlify/blobs";
import { randomUUID, createHmac, timingSafeEqual, randomInt, randomBytes, scryptSync } from "node:crypto";

const COOKIE = "515_admin_session";
const STORE = "515-public-content";
const EMPTY = { news: [], summaries: [], tests: [], links: [] };

function json(statusCode, body, extra = {}) {
  return { statusCode, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra }, body: JSON.stringify(body) };
}
function cookieValue(header, name) {
  return (header || "").split(";").map(x => x.trim()).find(x => x.startsWith(name + "="))?.slice(name.length + 1) || "";
}
function sign(payload, secret) {
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = createHmac("sha256", secret).update(p).digest("base64url");
  return p + "." + sig;
}
function validSession(event) {
  const secret = process.env.ADMIN_SESSION_SECRET;
  if (!secret) return false;
  const token = cookieValue(event.headers.cookie || event.headers.Cookie, COOKIE);
  const [p, sig] = token.split(".");
  if (!p || !sig) return false;
  const expected = createHmac("sha256", secret).update(p).digest();
  let actual;
  try { actual = Buffer.from(sig, "base64url"); } catch { return false; }
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return false;
  try {
    const payload = JSON.parse(Buffer.from(p, "base64url").toString());
    return payload.exp > Date.now();
  } catch { return false; }
}
async function readData() {
  const store = getStore(STORE);
  return (await store.get("content.json", { type: "json" })) || EMPTY;
}
async function writeData(data) {
  const store = getStore(STORE);
  await store.setJSON("content.json", data);
}
const authStore = () => getStore("515-admin-auth");
function passwordHash(password, salt = randomBytes(16).toString("hex")) {
  return { salt, hash: scryptSync(password, salt, 64).toString("hex") };
}
function passwordMatches(password, saved) {
  if (!saved?.salt || !saved?.hash) return false;
  const candidate = scryptSync(password, saved.salt, 64);
  const expected = Buffer.from(saved.hash, "hex");
  return candidate.length === expected.length && timingSafeEqual(candidate, expected);
}
async function sendResetEmail(code) {
  const key = process.env.RESEND_API_KEY;
  const to = process.env.ADMIN_EMAIL;
  const from = process.env.EMAIL_FROM;
  if (!key || !to || !from) throw new Error("إعدادات البريد غير مكتملة في Netlify");
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from, to: [to], subject: "رمز استعادة كلمة مرور 515", html: `<div dir="rtl" style="font-family:Arial,sans-serif"><h2>استعادة كلمة مرور لوحة 515</h2><p>رمز التحقق الخاص بك:</p><p style="font-size:28px;font-weight:bold;letter-spacing:6px">${code}</p><p>ينتهي الرمز خلال 10 دقائق. إذا لم تطلب الاستعادة فتجاهل الرسالة.</p></div>` })
  });
  if (!response.ok) throw new Error("تعذر إرسال البريد. تحقق من إعدادات Resend والبريد المرسل.");
}
export default async (event) => {
  const method = event.httpMethod;
  if (method === "GET") {
    try { return json(200, { data: await readData() }); }
    catch { return json(200, { data: EMPTY }); }
  }
  if (method !== "POST") return json(405, { error: "Method not allowed" });
  let body;
  try { body = JSON.parse(event.body || "{}"); } catch { return json(400, { error: "Invalid request" }); }

  if (body.action === "login") {
    const secret = process.env.ADMIN_SESSION_SECRET;
    if (!secret || typeof body.code !== "string") return json(500, { error: "إعدادات الدخول غير مكتملة" });
    const saved = await authStore().get("password.json", { type: "json" });
    let valid = saved?.password ? passwordMatches(body.code, saved.password) : false;
    if (!saved?.password && process.env.ADMIN_CODE) {
      const a = Buffer.from(body.code), b = Buffer.from(process.env.ADMIN_CODE);
      valid = a.length === b.length && timingSafeEqual(a, b);
    }
    if (!valid) return json(401, { error: "كلمة المرور غير صحيحة" });
    const token = sign({ exp: Date.now() + 8 * 60 * 60 * 1000 }, secret);
    return json(200, { ok: true }, { "Set-Cookie": `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800` });
  }

  if (body.action === "request_reset") {
    const email = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();
    if (!email || !process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) return json(500, { error: "إعدادات استعادة البريد غير مكتملة في Netlify" });
    const store = authStore();
    const previous = await store.get("reset.json", { type: "json" });
    if (previous?.sentAt && Date.now() - previous.sentAt < 60_000) return json(429, { error: "انتظر دقيقة قبل طلب رمز جديد" });
    const code = String(randomInt(100000, 1000000));
    const secret = process.env.ADMIN_SESSION_SECRET;
    if (!secret) return json(500, { error: "إعدادات الجلسة غير مكتملة" });
    const codeHash = createHmac("sha256", secret).update(code).digest("hex");
    await store.setJSON("reset.json", { codeHash, expires: Date.now() + 10 * 60_000, sentAt: Date.now(), attempts: 0 });
    try { await sendResetEmail(code); }
    catch (e) { await store.delete("reset.json"); return json(502, { error: e.message || "فشل إرسال رمز التحقق" }); }
    return json(200, { ok: true, message: "تم إرسال رمز التحقق إلى بريد الإدارة" });
  }

  if (body.action === "reset_password") {
    const code = String(body.code || "").trim();
    const password = String(body.password || "");
    if (!/^\d{6}$/.test(code) || password.length < 10 || password.length > 128) return json(400, { error: "أدخل رمزًا من 6 أرقام وكلمة مرور من 10 أحرف على الأقل" });
    const store = authStore();
    const reset = await store.get("reset.json", { type: "json" });
    if (!reset || reset.expires < Date.now() || reset.attempts >= 5) return json(401, { error: "انتهت صلاحية الرمز أو تم تجاوز المحاولات. اطلب رمزًا جديدًا" });
    const expected = Buffer.from(reset.codeHash || "", "hex");
    const actual = createHmac("sha256", process.env.ADMIN_SESSION_SECRET || "").update(code).digest();
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
      reset.attempts += 1; await store.setJSON("reset.json", reset);
      return json(401, { error: "رمز التحقق غير صحيح" });
    }
    await store.setJSON("password.json", { password: passwordHash(password), updatedAt: Date.now() });
    await store.delete("reset.json");
    return json(200, { ok: true, message: "تم تغيير كلمة المرور بنجاح" });
  }

  if (body.action === "logout") {
    return json(200, { ok: true }, { "Set-Cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
  }

  if (!validSession(event)) return json(401, { error: "يلزم تسجيل دخول الأدمن" });
  const data = await readData();

  if (body.action === "save") {
    const { kind, title, desc = "", url = "", id } = body.item || {};
    if (!["news", "summaries", "tests", "links"].includes(kind) || typeof title !== "string" || !title.trim()) return json(400, { error: "بيانات المحتوى غير مكتملة" });
    if (url && (typeof url !== "string" || !/^https?:\/\//i.test(url))) return json(400, { error: "الرابط غير صالح" });
    const item = { id: id || randomUUID(), title: title.trim().slice(0, 180), desc: String(desc).slice(0, 1000), url: String(url).slice(0, 2000) };
    const idx = data[kind].findIndex(x => x.id === item.id);
    if (idx >= 0) data[kind][idx] = item; else data[kind].unshift(item);
    await writeData(data);
    return json(200, { ok: true });
  }
  if (body.action === "delete") {
    const { kind, id } = body;
    if (!["news", "summaries", "tests", "links"].includes(kind) || typeof id !== "string") return json(400, { error: "طلب غير صالح" });
    data[kind] = data[kind].filter(x => x.id !== id);
    await writeData(data);
    return json(200, { ok: true });
  }
  return json(400, { error: "Unknown action" });
};
