#!/usr/bin/env node
/**
 * Test obvestil Delovnega prostora (migracija 082, I76): zvoncek, prejemniki po vrsti dogodka, dostop ob branju in posiljanju, Web Push (vektor RFC 8291, VAPID, 404/410,
 * SSRF, menjava racuna na napravi), opomnik na rok, DELETE /me, izpad streznika za obvestila.
 * Zagon: DATABASE_URL="postgres://postgres:postgres@localhost:5432/outly" node _testi/test_workspace_obvestila.js
 * Lasten JWKS (port 6941), backend (6940) in lazni streznik za obvestila (6942), ki sporocilo res desifrira.
 */
const crypto = require("crypto");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { Pool } = require("pg");
const { ustvariWebPush, sifriraj, kljucIzSkrivnosti, veljavenEndpoint, veljavnaKljuca } = require("../push_web");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6940, JWKS_PORT = 6941, PUSH_PORT = 6942, BASE = `http://127.0.0.1:${PORT}`, IZVOR = `http://127.0.0.1:${PUSH_PORT}`;
const KOREN = path.join(__dirname, "..");
const SKRIVNOST = "testna-skrivnost-testna-skrivnost-1234";

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const KID = "test-kid-obvestila";
const jwksServer = http.createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  if (req.url.startsWith("/rest/v1/rpc/delete_my_account")) return res.end("{}");
  if (req.url.startsWith("/auth/v1/user")) { try { const t = JSON.parse(Buffer.from(String(req.headers.authorization).split(".")[1], "base64url")); return res.end(JSON.stringify({ id: t.sub, email: t.email, email_confirmed_at: "2026-01-01T00:00:00Z" })); } catch { return res.end("{}"); } }
  if (req.url.startsWith("/auth/v1/settings")) return res.end(JSON.stringify({ mailer_autoconfirm: false, external: { anonymous_users: false } }));
  res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: KID, alg: "ES256", use: "sig" }] }));
});
const b64u = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
function zeton(email, sub) {
  const now = Math.floor(Date.now() / 1000);
  const p = b64u({ alg: "ES256", typ: "JWT", kid: KID }) + "." + b64u({ iss: `http://127.0.0.1:${JWKS_PORT}/auth/v1`, aud: "authenticated", sub, email, exp: now + 3600, iat: now,
    user_metadata: { email_verified: true, username: email.split("@")[0] } });
  return p + "." + crypto.sign("sha256", Buffer.from(p), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
}
const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
let ok = 0, fail = 0;
function assert(cond, msg, extra) { if (cond) { ok++; console.log("  ✓", msg); } else { fail++; console.log("  ✗", msg, extra !== undefined ? JSON.stringify(extra) : ""); } }
async function api(method, p, token, body) {
  const r = await fetch(BASE + p, { method, headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  return { status: r.status, body: j };
}
const spi = (ms) => new Promise((r) => setTimeout(r, ms));
async function pocakaj(fn, ms = 5000) { const do_ = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > do_) return null; await spi(25); } }

// Naprava (brskalnik): svoj par kljucev; `odpri` desifrira telo po RFC 8291 z NEODVISNO kodo (ne z modulom, ki ga testiramo).
function naprava(ime) {
  const e = crypto.createECDH("prime256v1"); e.generateKeys();
  const auth = crypto.randomBytes(16);
  const h = (sol, ikm, info, n) => Buffer.from(crypto.hkdfSync("sha256", ikm, sol, info, n));
  return { ime, telo: { endpoint: `${IZVOR}/${ime}`, keys: { p256dh: e.getPublicKey().toString("base64url"), auth: auth.toString("base64url") } },
    odpri(b) {
      const sol = b.subarray(0, 16), n = b[20], as = b.subarray(21, 21 + n), t = b.subarray(21 + n);
      const ikm = h(auth, e.computeSecret(as), Buffer.concat([Buffer.from("WebPush: info\0"), e.getPublicKey(), as]), 32);
      const d = crypto.createDecipheriv("aes-128-gcm", h(sol, ikm, "Content-Encoding: aes128gcm\0", 16), h(sol, ikm, "Content-Encoding: nonce\0", 12));
      d.setAuthTag(t.subarray(-16));
      const v = Buffer.concat([d.update(t.subarray(0, -16)), d.final()]);
      return JSON.parse(v.subarray(0, v.lastIndexOf(2)).toString());
    } };
}
const prejeto = [], odgovor = {};   // odgovor[ime] = status
const pushServer = http.createServer((req, res) => {
  if (req.url === "/preklop") return void req.socket.end("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n");
  const k = []; req.on("data", (d) => k.push(d)); req.on("end", () => {
    const ime = req.url.slice(1);
    prejeto.push({ ime, telo: Buffer.concat(k), glave: req.headers, metoda: req.method });
    const st = odgovor[ime] || 201;
    if (st === "molci") return;
    if (st === "pozno410") return void setTimeout(() => { res.writeHead(410); res.end(); }, 4000);
    res.writeHead(st, st === 302 ? { location: IZVOR + "/preusmerjeno" } : {}); res.end("razlog");
  });
});

(async () => {
  console.log("\n# 1. Sifriranje in kljuci (brez streznika)");
  // RFC 8291, dodatek A: enak vhod mora dati natanko enako sporocilo.
  const v = sifriraj("When I grow up, I want to be a watermelon", "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "BTBZMqHH6r4Tts7J_aSIgg",
    { sol: Buffer.from("DGv6ra1nlYgDCS1FRnbzlw", "base64url"), zasebni: Buffer.from("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw", "base64url") });
  assert(v.toString("base64url") === "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN", "vektor RFC 8291 (dodatek A)");
  const k1 = kljucIzSkrivnosti(SKRIVNOST), k2 = kljucIzSkrivnosti(SKRIVNOST), k3 = kljucIzSkrivnosti(SKRIVNOST + "x");
  assert(k1.javni === k2.javni && k1.javni !== k3.javni && Buffer.from(k1.javni, "base64url").length === 65, "isti niz = isti kljuc, drug niz = drug kljuc");
  const tih = { log() {}, error() {} };
  assert(ustvariWebPush({ log: tih }).javniKljuc === null && ustvariWebPush({ skrivnost: "kratka", log: tih }).javniKljuc === null, "brez skrivnosti ali s prekratko: izklopljen");
  assert(await ustvariWebPush({ log: tih }).poslji({ endpoint: "https://fcm.googleapis.com/x" }, {}) === "napaka", "izklopljen: poslji ne vrze");
  for (const u of ["https://fcm.googleapis.com/fcm/send/a", "https://web.push.apple.com/Qabc", "https://updates.push.services.mozilla.com/wpush/v2/x", "https://wns2-par02p.notify.windows.com/w/?token=a"]) assert(veljavenEndpoint(u) === u, "dovoljen " + new URL(u).hostname);
  for (const u of ["http://fcm.googleapis.com/x", "https://fcm.googleapis.com:8443/x", "https://fcm.googleapis.com.zli.si/x", "https://zlipush.apple.com/x", "https://169.254.169.254/x", "https://localhost/x", "https://a:b@fcm.googleapis.com/x",
    "https://zli.si/.push.apple.com", "file:///etc/passwd", "https://web.push.apple.com/x#", "https://web.push.apple.com/x?", IZVOR + "/x", "https://fcm.googleapis.com/" + "a".repeat(1000), "", null, 5, {}]) assert(veljavenEndpoint(u) === null, "zavrnjen " + String(u).slice(0, 50));
  assert(veljavenEndpoint("http://10.0.0.1:80/x", "http://10.0.0.1:80") === "http://10.0.0.1/x" || ustvariWebPush({ skrivnost: SKRIVNOST, testniIzvor: "http://10.0.0.1:80", log: tih }).veljavenEndpoint("http://10.0.0.1:80/x") === null, "testni izvor je samo 127.0.0.1");
  assert(ustvariWebPush({ skrivnost: SKRIVNOST, testniIzvor: "https://zli.si", log: tih }).veljavenEndpoint("https://zli.si/x") === null, "testni izvor izven 127.0.0.1 se prezre");
  const dobra = naprava("x").telo.keys;
  assert(!!veljavnaKljuca(dobra.p256dh, dobra.auth), "veljavna kljuca naprave");
  const slabaTocka = Buffer.alloc(65, 1); slabaTocka[0] = 4;
  assert(veljavnaKljuca(slabaTocka.toString("base64url"), dobra.auth) === null && veljavnaKljuca(dobra.p256dh, "AAAA") === null && veljavnaKljuca(null, 1) === null, "tocka izven krivulje, kratek auth, napacni tipi: zavrnjeno");

  const pool = new Pool({ connectionString: DB });
  await pool.query("TRUNCATE omejitve, admin_dejanja, workspace_push_subscriptions, workspace_notifications, workspace_posts, workspace_tasks, workspace_access, workspace_sections, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
  await new Promise((r) => jwksServer.listen(JWKS_PORT, r)); await new Promise((r) => pushServer.listen(PUSH_PORT, "127.0.0.1", r));
  const srv = spawn("node", ["index.js"], { cwd: KOREN, env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test",
    WEB_PUSH_SKRIVNOST: SKRIVNOST, WEB_PUSH_TEST_IZVOR: IZVOR, WORKSPACE_ROKI_MS: "0" }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", (d) => log += d); srv.stderr.on("data", (d) => log += d);
  for (let i = 0; i < 80; i++) { try { await fetch(BASE + "/"); break; } catch { await spi(100); } }

  try {
    const T = {}, ID = {}, imena = ["admin", "luka", "ana", "bor", "tujec", "cene"];
    for (const [i, k] of imena.entries()) { T[k] = zeton(`${k}@outly.si`, uuid(i + 1)); ID[k] = (await api("GET", "/me", T[k])).body.id; }
    await pool.query("UPDATE users SET role='admin' WHERE id=$1", [ID.admin]);
    const S = (await pool.query("INSERT INTO workspace_sections (name) VALUES ('IT') RETURNING id")).rows[0].id;
    const S2 = (await pool.query("INSERT INTO workspace_sections (name) VALUES ('Brez vodje') RETURNING id")).rows[0].id;
    for (const [s, u, l] of [[S, "luka", "lead"], [S, "ana", "member"], [S, "bor", "member"], [S, "cene", "member"], [S2, "ana", "member"]]) await pool.query("INSERT INTO workspace_access (section_id, user_id, level) VALUES ($1,$2,$3)", [s, ID[u], l]);
    const zvonec = async (k) => (await api("GET", "/workspace/notifications", T[k])).body;
    const vrstic = async () => (await pool.query("SELECT COUNT(*)::int AS n FROM workspace_notifications")).rows[0].n;
    // Obvestilo z dolocenim naslovom (ne prvo, ki pride: prejsnje je lahko se na poti).
    const cakajPush = (nap, naslov) => pocakaj(() => prejeto.find((x) => x.ime === nap.ime && nap.odpri(x.telo).title === naslov));
    const novaNaloga = async (kdo, b, s = S) => (await api("POST", `/workspace/sections/${s}/tasks`, T[kdo], b)).body.task;

    console.log("\n# 2. Avtentikacija in validacija");
    for (const [m, p] of [["GET", "/workspace/notifications"], ["POST", "/workspace/notifications/read"], ["GET", "/workspace/push"], ["POST", "/workspace/push/subscriptions"], ["POST", "/workspace/push/unsubscribe"]]) assert((await api(m, p, null, m === "GET" ? undefined : {})).status === 401, `${m} ${p} brez zetona: 401`);
    let r = await api("GET", "/workspace/push", T.ana);
    assert(r.body.public_key === k1.javni && Object.keys(r.body).length === 1, "javni kljuc ustreza skrivnosti; nic drugega v odgovoru", r.body);
    for (const b of [{}, { up_to_id: "1" }, { up_to_id: 0 }, { task_id: null }, { up_to_id: 1.5 }]) assert((await api("POST", "/workspace/notifications/read", T.ana, b)).status === 400, "read: neveljaven vnos 400 " + JSON.stringify(b));
    const A = naprava("ana"), L = naprava("luka");
    for (const b of [{}, { endpoint: "https://zli.si/x", keys: A.telo.keys }, { endpoint: A.telo.endpoint }, { endpoint: A.telo.endpoint, keys: { p256dh: "x", auth: "y" } }]) assert((await api("POST", "/workspace/push/subscriptions", T.ana, b)).status === 400, "prijava naprave: neveljaven vnos 400");
    assert((await api("POST", "/workspace/push/subscriptions", T.tujec, naprava("tujec").telo)).status === 404, "uporabnik brez dostopa naprave ne more prijaviti: 404");

    console.log("\n# 3. Prijava naprave in potrditveno obvestilo");
    r = await api("POST", "/workspace/push/subscriptions", T.ana, A.telo);
    assert(r.status === 201 && r.body.ok === true, "naprava prijavljena", r);
    let p = await pocakaj(() => prejeto.find((x) => x.ime === "ana"));
    const m = p && A.odpri(p.telo);
    assert(m && m.title === "Obvestila so vklopljena", "potrditveno obvestilo pride in se desifrira", m);
    const [, jwt, k] = /^vapid t=([^,]+), k=(.+)$/.exec(p.glave.authorization) || [];
    const [h1, t1, s1] = jwt.split("."), telo = JSON.parse(Buffer.from(t1, "base64url")), tocka = Buffer.from(k, "base64url");
    const javni = crypto.createPublicKey({ format: "jwk", key: { kty: "EC", crv: "P-256", x: tocka.subarray(1, 33).toString("base64url"), y: tocka.subarray(33).toString("base64url") } });
    assert(k === k1.javni && crypto.verify("sha256", Buffer.from(h1 + "." + t1), { key: javni, dsaEncoding: "ieee-p1363" }, Buffer.from(s1, "base64url")), "VAPID podpis velja");
    assert(telo.aud === IZVOR && telo.exp > Date.now() / 1000 && telo.exp <= Date.now() / 1000 + 86400 && /^https:/.test(telo.sub), "VAPID aud/exp/sub", telo);
    assert(p.glave["content-encoding"] === "aes128gcm" && Number(p.glave.ttl) > 0, "glave aes128gcm in ttl");
    await api("POST", "/workspace/push/subscriptions", T.ana, A.telo); await spi(150);
    assert(prejeto.length === 1 && (await pool.query("SELECT COUNT(*)::int AS n FROM workspace_push_subscriptions")).rows[0].n === 1, "ponovna prijava iste naprave: ena vrstica, brez novega obvestila");
    await api("POST", "/workspace/push/subscriptions", T.luka, L.telo); await pocakaj(() => prejeto.find((x) => x.ime === "luka"));

    console.log("\n# 4. Kdo dobi kaj");
    prejeto.length = 0;
    const N = await novaNaloga("luka", { title: "Plakat za petek", assignee_user_id: ID.ana, due_date: "2030-01-10" });
    p = await cakajPush(A, "Nova naloga zate");
    let o = A.odpri(p.telo);
    assert(o.title === "Nova naloga zate" && o.body === "@luka: Plakat za petek" && o.task_id === N.id && o.unread === 1, "dodelitev ob ustvarjanju: push nosilcu", o);
    let z = await zvonec("ana");
    assert(z.unread === 1 && z.notifications[0].kind === "assigned" && z.notifications[0].task.id === N.id && z.notifications[0].actor.username === "luka" && z.notifications[0].section.name === "IT" && z.notifications[0].read === false, "zvoncek nosilca", z);
    assert(!JSON.stringify(z).includes("@outly.si"), "brez e-naslova v odgovoru");
    assert((await zvonec("luka")).unread === 0, "kdor dodeli, obvestila ne dobi");
    await novaNaloga("ana", { title: "Sama sebi", assignee_user_id: ID.ana }); await spi(150);
    assert((await zvonec("ana")).unread === 1, "dodelitev sebi: brez obvestila");

    prejeto.length = 0;
    await api("POST", `/workspace/tasks/${N.id}/posts`, T.luka, { kind: "note", body: "Logo naj bo\nvecji. " + "a".repeat(300) });
    p = await cakajPush(A, "Opomba vodje"); o = A.odpri(p.telo);
    assert(o.title === "Opomba vodje" && o.body.startsWith("@luka: Plakat za petek\nLogo naj bo vecji.") && o.body.endsWith("…") && o.body.length < 200, "opomba vodje: push z izsekom", o);
    await api("POST", `/workspace/tasks/${N.id}/posts`, T.bor, { kind: "comment", body: "Pomagam" });
    assert(await pocakaj(async () => (await zvonec("luka")).unread === 1 && (await zvonec("ana")).unread === 3), "komentar tretjega: avtor in nosilec");
    assert((await zvonec("bor")).unread === 0, "komentator sam nic");
    await api("POST", `/workspace/tasks/${N.id}/posts`, T.ana, { kind: "submission", links: ["https://example.com/a"] });
    assert(await pocakaj(async () => (await zvonec("luka")).notifications[0].kind === "submission"), "oddaja dela: avtorju naloge");

    prejeto.length = 0;
    await api("PATCH", `/workspace/tasks/${N.id}`, T.ana, { status: "review" });
    p = await cakajPush(L, "Naloga čaka na pregled");
    assert(!!p && (await zvonec("admin")).unread === 0, "v pregled: vodja razdelka, admin ne");
    let n0 = await vrstic();
    await api("PATCH", `/workspace/tasks/${N.id}`, T.ana, { status: "review", title: "Plakat za petek" });
    await api("PATCH", `/workspace/tasks/${N.id}`, T.luka, { status: "doing" }); await api("PATCH", `/workspace/tasks/${N.id}`, T.luka, { status: "review" }); await spi(200);
    assert(await vrstic() === n0, "ista vrednost, drug status in vodjeva lastna sprememba: brez obvestila");
    const B = await novaNaloga("ana", { title: "Brez vodje", status: "review" }, S2);
    assert(await pocakaj(async () => (await zvonec("admin")).unread === 1), "razdelek brez vodje: pregled dobi admin");
    await api("PATCH", `/workspace/tasks/${N.id}`, T.luka, { assignee_user_id: ID.bor });
    assert(await pocakaj(async () => (await zvonec("bor")).notifications[0]?.kind === "assigned"), "prerazporeditev: nov nosilec");
    n0 = await vrstic(); await api("PATCH", `/workspace/tasks/${N.id}`, T.luka, { assignee_user_id: null }); await spi(150);
    assert(await vrstic() === n0, "odvzem nosilca: brez obvestila");

    console.log("\n# 4b. Narejeno: vodja razdelka izve (Martin 24. 12. 2026)");
    prejeto.length = 0;
    const D1 = await novaNaloga("ana", { title: "Rezerviraj DJ-a" });
    const narejena = async (k, id) => (await zvonec(k)).notifications.filter((x) => x.kind === "done" && x.task.id === id);
    const adminPrej = (await zvonec("admin")).unread, borPrej = (await zvonec("bor")).unread;
    await api("PATCH", `/workspace/tasks/${D1.id}`, T.ana, { status: "done" });
    p = await cakajPush(L, "Naloga je narejena"); o = p && L.odpri(p.telo);
    assert(o && o.body === "@ana: Rezerviraj DJ-a" && o.task_id === D1.id, "narejeno: vodja dobi push", o);
    assert((await narejena("luka", D1.id)).length === 1 && (await narejena("ana", D1.id)).length === 0, "narejeno: v zvoncku vodje, kdor je oznacil, nic");
    assert((await zvonec("admin")).unread === adminPrej && (await zvonec("bor")).unread === borPrej, "narejeno: admin (razdelek ima vodjo) in drug clan nic");
    let lukaN = (await zvonec("luka")).unread;
    await api("PATCH", `/workspace/tasks/${D1.id}`, T.ana, { status: "todo" });
    assert((await narejena("luka", D1.id)).length === 0 && (await zvonec("luka")).unread === lukaN - 1, "razveljavljeno: obvestilo izgine iz zvoncka in stevca");
    // Drug clan nalogo konca pozneje, prejsnje obvestilo je se neprebrano: vodja MORA izvedeti, z novo osebo (pregled #470, S1).
    const staroId = (await pool.query("SELECT id FROM workspace_notifications WHERE kind = 'done' AND task_id = $1", [D1.id])).rows[0].id;
    prejeto.length = 0;
    await api("PATCH", `/workspace/tasks/${D1.id}`, T.bor, { status: "done" });
    p = await cakajPush(L, "Naloga je narejena"); o = p && L.odpri(p.telo);
    let dn = await narejena("luka", D1.id);
    assert(o && o.body === "@bor: Rezerviraj DJ-a", "znova narejeno, prejsnje neprebrano: nov push z novo osebo", o);
    assert(dn.length === 1 && dn[0].actor.username === "bor" && dn[0].id > staroId && !dn[0].read && (await zvonec("luka")).unread === lukaN, "v zvoncku eno obvestilo, z novo osebo in casom", dn);
    // Vodja sam odpre in sam konca: tuje staro obvestilo ne sme oziveti (S2).
    await api("PATCH", `/workspace/tasks/${D1.id}`, T.luka, { status: "todo" }); await api("PATCH", `/workspace/tasks/${D1.id}`, T.luka, { status: "done" });
    assert(await pocakaj(async () => (await pool.query("SELECT 1 FROM workspace_notifications WHERE kind = 'done' AND task_id = $1", [D1.id])).rowCount === 0), "vodja konca sam: staro obvestilo o isti nalogi se odstrani");
    assert((await narejena("luka", D1.id)).length === 0, "vodja konca sam: v zvoncku nic");
    // Zelo hitro narejeno -> vrnjeno -> narejeno: zadnji push mora priti (N1).
    for (let i = 0; i < 5; i++) {
      await api("PATCH", `/workspace/tasks/${D1.id}`, T.ana, { status: "todo" }); await api("PATCH", `/workspace/tasks/${D1.id}`, T.ana, { status: "done" });
    }
    p = await pocakaj(async () => { const v = (await narejena("luka", D1.id))[0]; return v && prejeto.find((x) => x.ime === "luka" && L.odpri(x.telo).id === v.id); });
    assert(p, "hitro preklapljanje: za obvestilo v zvoncku je prisel tudi push");
    await api("POST", "/workspace/notifications/read", T.luka, { task_id: D1.id });
    await api("PATCH", `/workspace/tasks/${D1.id}`, T.ana, { status: "doing" }); await api("PATCH", `/workspace/tasks/${D1.id}`, T.ana, { status: "done" });
    assert(await pocakaj(async () => { const v = await narejena("luka", D1.id); return v.length === 1 && !v[0].read; }), "ponovno narejeno po branju: eno, neprebrano");
    n0 = await vrstic(); await api("PATCH", `/workspace/tasks/${D1.id}`, T.ana, { status: "done" });
    const D2 = await novaNaloga("ana", { title: "Vodja sam" }); await api("PATCH", `/workspace/tasks/${D2.id}`, T.luka, { status: "done" }); await spi(200);
    assert(await vrstic() === n0, "ista vrednost in vodja, ki nalogo konca sam: brez obvestila");
    const D3 = await novaNaloga("ana", { title: "Podnaloga", parent_task_id: D2.id }); await api("PATCH", `/workspace/tasks/${D3.id}`, T.bor, { status: "done" });
    assert(await pocakaj(async () => (await narejena("luka", D3.id)).length === 1), "podnaloga: vodja izve");
    const D4 = await novaNaloga("ana", { title: "Ze narejeno", status: "done" });
    assert(await pocakaj(async () => (await narejena("luka", D4.id)).length === 1), "ustvarjena kot narejena: vodja izve");
    await api("PATCH", `/workspace/tasks/${B.id}`, T.ana, { status: "done" });
    assert(await pocakaj(async () => (await narejena("admin", B.id)).length === 1), "razdelek brez vodje: dobi admin (kot pregled)");
    await pool.query("DELETE FROM workspace_notifications WHERE kind = 'done'"); prejeto.length = 0;

    console.log("\n# 5. Branje: samo svoje, po nalogi in do id-ja");
    z = await zvonec("ana"); const naj = z.notifications[0].id;
    assert(z.notifications.every((x, i, a) => !i || a[i - 1].id > x.id), "najnovejse najprej");
    await api("POST", "/workspace/notifications/read", T.bor, { up_to_id: 999999 });
    assert((await zvonec("ana")).unread === z.unread, "tuje branje mojega ne spremeni");
    r = await api("POST", "/workspace/notifications/read", T.ana, { task_id: B.id }); assert(r.body.unread === z.unread, "druga naloga: nic");
    r = await api("POST", "/workspace/notifications/read", T.ana, { up_to_id: naj - 1 }); assert(r.status === 200 && r.body.unread === (z.notifications[0].read ? 0 : 1), "do id-ja: novejse ostane", r.body);
    r = await api("POST", "/workspace/notifications/read", T.ana, { task_id: N.id }); assert(r.body.unread === 0, "po nalogi: prebrano");

    console.log("\n# 6. Odvzet dostop, arhiviran razdelek, izbrisana objava in naloga");
    const D = await novaNaloga("luka", { title: "Za ceneta", assignee_user_id: ID.cene });
    await pocakaj(async () => (await zvonec("cene")).unread === 1);
    const C = naprava("cene"); await api("POST", "/workspace/push/subscriptions", T.cene, C.telo); await pocakaj(() => prejeto.find((x) => x.ime === "cene"));
    await pool.query("DELETE FROM workspace_access WHERE user_id=$1", [ID.cene]); prejeto.length = 0;
    z = await zvonec("cene"); assert(z.unread === 0 && z.notifications.length === 0, "brez dostopa: stara obvestila niso vec vidna", z);
    await api("POST", `/workspace/tasks/${D.id}/posts`, T.luka, { kind: "note", body: "skrivnost" }); await spi(250);
    assert(!prejeto.some((x) => x.ime === "cene") && (await pool.query("SELECT COUNT(*)::int AS n FROM workspace_notifications WHERE user_id=$1", [ID.cene])).rows[0].n === 1, "brez dostopa: nic novega v zvoncek in nic na napravo");
    const E = await novaNaloga("luka", { title: "Objava", assignee_user_id: ID.ana });
    const ob = (await api("POST", `/workspace/tasks/${E.id}/posts`, T.luka, { kind: "comment", body: "napaka" })).body.post;
    await pocakaj(async () => (await zvonec("ana")).unread === 2);
    await api("DELETE", `/workspace/posts/${ob.id}`, T.luka); assert((await zvonec("ana")).unread === 1, "izbrisana objava izgine iz zvoncka");
    await api("DELETE", `/workspace/tasks/${E.id}`, T.luka); assert((await zvonec("ana")).unread === 0, "izbrisana naloga izgine iz zvoncka");
    await pool.query("UPDATE workspace_sections SET archived_at=NOW() WHERE id=$1", [S]);
    assert((await zvonec("ana")).notifications.every((x) => x.section.id === S2), "arhiviran razdelek: obvestila skrita");
    await pool.query("UPDATE workspace_sections SET archived_at=NULL WHERE id=$1", [S]);

    console.log("\n# 7. Naprave: odjava, drug racun, 410, 500, preusmeritev, molk");
    const nap = async (e) => (await pool.query("SELECT user_id FROM workspace_push_subscriptions WHERE endpoint=$1", [IZVOR + "/" + e])).rows[0];
    await api("POST", "/workspace/push/unsubscribe", T.bor, { endpoint: A.telo.endpoint }); assert((await nap("ana"))?.user_id === ID.ana, "tuje naprave ni mogoce odjaviti");
    await api("POST", "/workspace/push/subscriptions", T.bor, A.telo); assert((await nap("ana")).user_id === ID.bor, "drug racun na isti napravi jo prevzame (prejsnji tam ne dobi nicesar vec)");
    await api("POST", "/workspace/push/subscriptions", T.ana, A.telo); await spi(150);
    const sprozi = async (st) => { odgovor.ana = st; prejeto.length = 0; const t0 = Date.now(); const x = await api("POST", `/workspace/tasks/${N.id}/posts`, T.luka, { kind: "comment", body: "x" }); return { x, ms: Date.now() - t0 }; };
    await pool.query("UPDATE workspace_tasks SET assignee_user_id=$1 WHERE id=$2", [ID.ana, N.id]); await pool.query("DELETE FROM workspace_task_assignees WHERE task_id=$1", [N.id]); await pool.query("INSERT INTO workspace_task_assignees (task_id, user_id) VALUES ($1,$2)", [N.id, ID.ana]);
    await sprozi(500); await pocakaj(() => prejeto.length); await spi(150); assert(!!(await nap("ana")), "500: naprava ostane");
    await sprozi(302); await pocakaj(() => prejeto.length); await spi(200); assert(!prejeto.some((x) => x.ime === "preusmerjeno") && !!(await nap("ana")), "preusmeritvi ne sledi");
    const mo = await sprozi("molci"); assert(mo.x.status === 201 && mo.ms < 1500, "streznik za obvestila molci: objava je takoj shranjena", mo.ms);
    await sprozi(410); assert(await pocakaj(async () => !(await nap("ana"))), "410: naprava se pobrise");
    r = await api("POST", "/workspace/push/unsubscribe", T.luka, { endpoint: L.telo.endpoint }); assert(r.status === 204 && !(await nap("luka")), "odjava svoje naprave");
    for (let i = 0; i < 12; i++) await api("POST", "/workspace/push/subscriptions", T.luka, naprava("l" + i).telo);
    assert((await pool.query("SELECT COUNT(*)::int AS n FROM workspace_push_subscriptions WHERE user_id=$1", [ID.luka])).rows[0].n === 10, "najvec 10 naprav na uporabnika");
    assert(!log.includes(IZVOR + "/") && !log.includes(A.telo.keys.auth) && !log.includes(SKRIVNOST), "dnevnik brez naslova naprave, kljucev in skrivnosti");

    // Kdor pozna naslov tuje naprave, nima pa njenih kljucev, je ne sme prevzeti (in nato odjaviti).
    const V = naprava("vztrajna"); await api("POST", "/workspace/push/subscriptions", T.ana, V.telo);
    r = await api("POST", "/workspace/push/subscriptions", T.bor, { endpoint: V.telo.endpoint, keys: naprava("x").telo.keys });
    await api("POST", "/workspace/push/unsubscribe", T.bor, { endpoint: V.telo.endpoint });
    assert(r.status === 409 && r.body.error === "device_taken" && (await nap("vztrajna"))?.user_id === ID.ana, "tuja naprava z drugimi kljuci: 409, lastnik ostane", r);
    const novaK = naprava("x").telo.keys; r = await api("POST", "/workspace/push/subscriptions", T.ana, { endpoint: V.telo.endpoint, keys: novaK });
    assert(r.status === 201 && (await pool.query("SELECT auth FROM workspace_push_subscriptions WHERE endpoint=$1", [V.telo.endpoint])).rows[0].auth === novaK.auth, "svoja naprava z novimi kljuci: posodobljena");

    // 31. 12. 2026: naslov naprave je pri Applu/Googlu mrtev, brskalnik pa ga ob odprtju strani spet prijavi. Prej 201 in »vklopljena«, obvestil pa ni bilo.
    const vrstD = async (e) => (await pool.query("SELECT COUNT(*)::int AS n FROM workspace_push_subscriptions WHERE endpoint=$1", [IZVOR + "/" + e])).rows[0].n;
    const M = naprava("mrtva"); odgovor.mrtva = 410;
    r = await api("POST", "/workspace/push/subscriptions", T.ana, M.telo);
    assert(r.status === 410 && r.body.error === "subscription_gone" && await vrstD("mrtva") === 0, "mrtev naslov: 410 subscription_gone, naprava se ne shrani", r);
    odgovor.mrtva = 404; r = await api("POST", "/workspace/push/subscriptions", T.ana, M.telo); assert(r.status === 410 && await vrstD("mrtva") === 0, "404 enako kot 410", r);
    odgovor.mrtva = 500; r = await api("POST", "/workspace/push/subscriptions", T.ana, M.telo); assert(r.status === 201 && await vrstD("mrtva") === 1, "zacasna napaka: naprava ostane", r);
    const Mo = naprava("molcecaprijava"); odgovor.molcecaprijava = "molci"; const tMo = Date.now();
    r = await api("POST", "/workspace/push/subscriptions", T.ana, Mo.telo); assert(r.status === 201 && Date.now() - tMo < 5000 && await vrstD("molcecaprijava") === 1, "streznik za obvestila molci: prijava ne caka vec kot nekaj sekund", Date.now() - tMo);
    const Po = naprava("pozna"); odgovor.pozna = "pozno410"; r = await api("POST", "/workspace/push/subscriptions", T.ana, Po.telo);
    assert(r.status === 201 && await pocakaj(async () => (await vrstD("pozna")) === 0), "mrtev naslov po roku: naprava se pobrise naknadno", r);

    // Dnevnik: samo stevila in stevilka naloge, da se neprejeto obvestilo da pojasniti brez branja baze.
    await pool.query("DELETE FROM workspace_push_subscriptions WHERE user_id = ANY($1::int[])", [[ID.ana, ID.bor]]);
    const Z1 = naprava("ziva"), Z2 = naprava("umrla"); for (const x of [Z1, Z2]) await api("POST", "/workspace/push/subscriptions", T.ana, x.telo);
    odgovor.umrla = 410;
    const Dn = await novaNaloga("luka", { title: "Skrivni naslov", assignee_user_ids: [ID.ana, ID.bor] });
    const vrsticaD = await pocakaj(() => log.split("\n").find((x) => x.includes(`naloga ${Dn.id}:`)));
    assert(vrsticaD && /obvestil 2, brez naprave 1, naprav: sprejelo 1, neveljavnih 1, napak 0, preskocenih 0$/.test(vrsticaD.trim()), "dnevnik: stevila po nalogi", vrsticaD);
    assert(!/Skrivni naslov|ziva|umrla|@/.test(vrsticaD || "@"), "dnevnik: brez naslova naloge, naprave in imen", vrsticaD);
    // Vec skupin po 10: naprave, odjavljene med posiljanjem, so »preskocene«; vrstica s stevili je tudi, ce posiljanje sredi dela pade.
    const vrste = [], belezi = { log: (x) => vrste.push(x), error: (...x) => vrste.push(x.join(" ")) };
    const zNapravami = async (poslji) => {
      await pool.query("DELETE FROM workspace_push_subscriptions WHERE user_id=$1", [ID.ana]); vrste.length = 0;
      for (let i = 0; i < 12; i++) await pool.query("INSERT INTO workspace_push_subscriptions (user_id, endpoint, p256dh, auth) VALUES ($1,$2,$3,$4)", [ID.ana, `${IZVOR}/s${i}`, Z1.telo.keys.p256dh, Z1.telo.keys.auth]);
      const o = require("../workspace_obvestila").ustvari({ pool, push: { javniKljuc: "x", poslji }, log: belezi });
      o.sprozi({ nalogaId: Dn.id, razdelekId: S, kdo: ID.luka, dogodki: [{ kind: "assigned", komu: [ID.ana] }] }); await o.pocakaj(); return vrste.join("\n");
    };
    let vr = await zNapravami(async () => { await pool.query("DELETE FROM workspace_push_subscriptions WHERE endpoint IN ($1,$2)", [IZVOR + "/s10", IZVOR + "/s11"]); return "ok"; });
    assert(/sprejelo 10, neveljavnih 0, napak 0, preskocenih 2$/.test(vr), "dnevnik: odjavljene med posiljanjem so preskocene", vr);
    let klicov = 0; vr = await zNapravami(async () => { if (++klicov > 10) throw new Error("padec"); return "ok"; });
    assert(/posiljanje prekinjeno: padec/.test(vr) && /sprejelo 10, .*preskocenih 2$/.test(vr), "dnevnik: padec sredi posiljanja, stevila so vseeno zapisana", vr);
    await pool.query("DELETE FROM workspace_push_subscriptions WHERE user_id=$1", [ID.ana]);
    await api("DELETE", `/workspace/tasks/${Dn.id}`, T.luka);

    // Vgrajeni fetch (undici) za vsak nov streznik trajno obdrzi ~20 kB; naslov poda uporabnik, zato posiljanje ne sme iti skozenj.
    const pravi = globalThis.fetch; let klicev = 0; globalThis.fetch = () => { klicev++; throw new Error("fetch"); };
    // 101: Node zapre zahtevek brez 'response' in 'error'; brez poslusalca 'close' bi delavec obvisel za vedno.
    const preklop = await Promise.race([ustvariWebPush({ skrivnost: SKRIVNOST, testniIzvor: IZVOR, log: tih, timeoutMs: 1000 }).poslji({ endpoint: IZVOR + "/preklop", ...dobra }, { title: "x" }), new Promise((r) => setTimeout(() => r("visi"), 3000))]);
    assert(preklop === "napaka", "odgovor 101: zahtevek se konca", preklop);
    const izid = await ustvariWebPush({ skrivnost: SKRIVNOST, testniIzvor: IZVOR, log: tih }).poslji({ endpoint: IZVOR + "/brezfetch", ...dobra }, { title: "x" });
    globalThis.fetch = pravi; assert(izid === "ok" && klicev === 0, "posiljanje brez trajnih povezav (brez fetch)", [izid, klicev]);

    console.log("\n# 8. Opomnik na rok (delavec)");
    const obv = require("../workspace_obvestila").ustvari({ pool, push: ustvariWebPush({ log: tih }) });
    await pool.query("DELETE FROM workspace_notifications");
    await pool.query("UPDATE workspace_tasks SET due_date=NULL");
    const rok = (id, d) => pool.query("UPDATE workspace_tasks SET due_date=$2 WHERE id=$1", [id, d]);
    await rok(N.id, "2027-03-29");
    assert(await obv.krog(new Date("2027-03-28T06:30:00Z")) === 0, "pred 9. uro (8:30 poletni cas): nic");
    assert(await obv.krog(new Date("2027-03-28T19:00:00Z")) === 0, "po 20. uri: nic");
    assert(await obv.krog(new Date("2027-03-27T10:00:00Z")) === 0 && await obv.krog(new Date("2027-03-29T10:00:00Z")) === 0, "dva dni prej in na dan roka: nic");
    const dva = await Promise.all([obv.krog(new Date("2027-03-28T07:30:00Z")), obv.krog(new Date("2027-03-28T07:30:00Z"))]);
    assert(dva[0] + dva[1] === 1 && await obv.krog(new Date("2027-03-28T15:00:00Z")) === 0, "dan prej: natanko en opomnik, tudi ob dveh hkratnih krogih", dva);
    z = await zvonec("ana"); assert(z.notifications[0].kind === "due" && z.notifications[0].actor === null, "opomnik v zvoncku nosilca", z.notifications[0]);
    await rok(N.id, "2027-04-10"); assert(await obv.krog(new Date("2027-04-09T10:00:00Z")) === 1, "prestavljen rok: nov opomnik");
    await rok(N.id, "2027-05-10"); await pool.query("UPDATE workspace_tasks SET status='done' WHERE id=$1", [N.id]); assert(await obv.krog(new Date("2027-05-09T10:00:00Z")) === 0, "narejena naloga: brez opomnika");
    await rok(D.id, "2027-05-10"); assert(await obv.krog(new Date("2027-05-09T10:00:00Z")) === 0, "nosilec brez dostopa: brez opomnika");
    const pred = await vrstic(); await pool.query("UPDATE workspace_notifications SET created_at='2027-01-01' WHERE id=(SELECT MIN(id) FROM workspace_notifications)"); await obv.krog(new Date("2027-05-09T02:00:00Z"));
    assert(await vrstic() === pred - 1, "starejse od 90 dni pobrise");

    // Rok: datum v odgovoru, TTL najvec do polnoci (po njej »Jutri« ne drzi).
    const poslano = []; const lazni = { javniKljuc: "x", poslji: async (n, v, m = {}) => { poslano.push({ e: n.endpoint, v, m }); if (lazni.ob) await lazni.ob(n); return "ok"; } };
    const obv2 = require("../workspace_obvestila").ustvari({ pool, push: lazni });
    await pool.query("DELETE FROM workspace_push_subscriptions"); await pool.query("UPDATE workspace_tasks SET status='todo', assignee_user_id=$2, due_date='2027-06-10' WHERE id=$1", [N.id, ID.ana]); await pool.query("DELETE FROM workspace_task_assignees WHERE task_id=$1", [N.id]); await pool.query("INSERT INTO workspace_task_assignees (task_id, user_id) VALUES ($1,$2)", [N.id, ID.ana]);
    const dodajNapravo = (u, e) => pool.query("INSERT INTO workspace_push_subscriptions (user_id, endpoint, p256dh, auth) VALUES ($1,$2,$3,$4)", [u, IZVOR + "/" + e, dobra.p256dh, dobra.auth]);
    for (let i = 0; i < 10; i++) await dodajNapravo(ID.ana, "s" + i);
    await obv2.krog(new Date("2027-06-09T10:00:00Z"));
    assert(poslano.length === 10 && poslano.every((x) => x.m.ttl >= 60 && x.m.ttl <= 86400), "opomnik: TTL omejen do polnoci", poslano[0]);
    assert((await zvonec("ana")).notifications.find((x) => x.kind === "due").due_date === "2027-06-10", "opomnik: due_date v odgovoru");

    // Dostop odvzet, medtem ko prva skupina 10 se visi: druga skupina ga preveri znova.
    await dodajNapravo(ID.bor, "zadnja"); poslano.length = 0; let odvzeto = false;
    lazni.ob = async () => { if (!odvzeto) { odvzeto = true; await pool.query("DELETE FROM workspace_access WHERE user_id=$1", [ID.bor]); } };
    obv2.sprozi({ nalogaId: N.id, razdelekId: S, kdo: ID.luka, dogodki: [{ kind: "comment", komu: [ID.ana] }, { kind: "comment", komu: [ID.bor] }] }); await obv2.pocakaj();
    assert(poslano.length === 10 && !poslano.some((x) => x.e.endsWith("/zadnja")), "dostop odvzet med posiljanjem: druga skupina ga ne dobi", poslano.length);
    await pool.query("INSERT INTO workspace_access (section_id, user_id, level) VALUES ($1,$2,'member')", [S, ID.bor]); lazni.ob = null;
    await pool.query("UPDATE workspace_sections SET archived_at=NOW() WHERE id=$1", [S]); poslano.length = 0;
    obv2.sprozi({ nalogaId: N.id, razdelekId: S, kdo: ID.luka, dogodki: [{ kind: "comment", komu: [ID.ana] }] }); await obv2.pocakaj();
    assert(poslano.length === 0, "arhiviran razdelek: nic na napravo"); await pool.query("UPDATE workspace_sections SET archived_at=NULL WHERE id=$1", [S]);

    // Zaklenjena tabela: zapis obvestila obupa po 1 s (55P03) in ne drzi povezave glavnega poola.
    const zak = await pool.connect(); await zak.query("BEGIN"); await zak.query("LOCK TABLE workspace_notifications IN ACCESS EXCLUSIVE MODE");
    await api("POST", `/workspace/tasks/${N.id}/posts`, T.luka, { kind: "comment", body: "zaklep" });
    const obupal = await pocakaj(() => /obvestilo ni zapisano: 55P03/.test(log), 6000); await zak.query("ROLLBACK"); zak.release();
    assert(!!obupal, "zaklep: zapis obvestila ima casovno mejo");

    // Vrstice racuna, ki ga ni vec (prijava naprave med izbrisom): delavec jih pobrise.
    await dodajNapravo(999999, "duh"); await pool.query("INSERT INTO workspace_notifications (user_id, kind, task_id, actor_user_id, created_at) VALUES (999999,'comment',$1,$2,'2027-06-08'), ($2,'comment',$1,999999,'2027-06-08')", [N.id, ID.ana]);
    await obv2.krog(new Date("2027-06-09T02:00:00Z"));
    r = (await pool.query("SELECT (SELECT COUNT(*) FROM workspace_push_subscriptions WHERE user_id=999999)::int AS a, (SELECT COUNT(*) FROM workspace_notifications WHERE user_id=999999 OR actor_user_id=999999)::int AS b, (SELECT COUNT(*) FROM workspace_notifications WHERE created_at='2027-06-08' AND actor_user_id IS NULL)::int AS zivo, (SELECT COUNT(*) FROM workspace_push_subscriptions)::int AS c")).rows[0];
    assert(r.a === 0 && r.b === 0 && r.zivo === 1 && r.c === 11, "ostanki izbrisanega racuna pobrisani, zive naprave ostanejo", r);
    await pool.query("DELETE FROM workspace_push_subscriptions");

    console.log("\n# 9. DELETE /me");
    await api("POST", "/workspace/push/subscriptions", T.bor, naprava("bor").telo);
    await api("POST", `/workspace/tasks/${N.id}/posts`, T.bor, { kind: "comment", body: "zadnji" });
    await pocakaj(async () => (await zvonec("ana")).notifications[0].kind === "comment");
    await pool.query("INSERT INTO workspace_notifications (user_id, kind, task_id) VALUES ($1,'assigned',$2)", [ID.bor, N.id]);
    r = await api("DELETE", "/me", T.bor, { password: "x" }); assert(r.status < 300, "izbris racuna uspe", r);
    r = (await pool.query("SELECT (SELECT COUNT(*) FROM workspace_push_subscriptions WHERE user_id=$1)::int AS a, (SELECT COUNT(*) FROM workspace_notifications WHERE user_id=$1 OR actor_user_id=$1)::int AS b", [ID.bor])).rows[0];
    assert(r.a === 0 && r.b === 0, "naprave, zvoncek in avtorstvo pocisceni", r);
    z = await zvonec("ana"); assert(z.notifications[0].actor.username === "" && z.notifications[0].actor.user_id === null, "v tujem zvoncku ostane brez imena", z.notifications[0]);

    console.log("\n# 10. Izpad zapisa obvestila ne podre dela z nalogami");
    await pool.query("ALTER TABLE workspace_notifications RENAME TO workspace_notifications_x");
    r = await api("PATCH", `/workspace/tasks/${N.id}`, T.ana, { status: "review" }); assert(r.status === 200 && r.body.task.status === "review", "brez tabele obvestil se status vseeno shrani", r.status);
    await pocakaj(() => /obvestilo ni zapisano: 42P01/.test(log)); assert(/obvestilo ni zapisano: 42P01/.test(log), "napaka je v dnevniku");
    await pool.query("ALTER TABLE workspace_notifications_x RENAME TO workspace_notifications");
    const izvor = fs.readFileSync(path.join(KOREN, "workspace_obvestila.js"), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, "");
    assert(!/skenPool/.test(izvor), "samo glavni pool");
    assert(!/unhandled|nepricakovana/i.test(log), "dnevnik brez nepricakovanih napak", log.split("\n").filter((x) => /unhandled|nepricakovana/i.test(x)).slice(0, 3));
  } catch (e) {
    fail++; console.log("  ✗ izjema v testu:", (e && e.stack) || e); console.log(log.slice(-1500));
  } finally {
    await pool.query("ALTER TABLE IF EXISTS workspace_notifications_x RENAME TO workspace_notifications").catch(() => {});
    srv.kill(); jwksServer.close(); pushServer.closeAllConnections(); pushServer.close(); await pool.end().catch(() => {});
  }
  console.log(`\n${ok} ok, ${fail} napak`);
  process.exit(fail ? 1 : 0);
})();
