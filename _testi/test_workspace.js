#!/usr/bin/env node
/**
 * Test Delovnega prostora ekipe v1 (migracija 080, I75, outly-backend#455): dostop (404 brez vrstice), vloge member/lead/admin, statusi in sistemske objave,
 * validacija (povezave, slike Cloudinary, besedila), arhiviranje, GET /me workspace_access, admin API + admin_dejanja, omejevalnik, CORS preflight, DELETE /me.
 * Zagon: DATABASE_URL="postgres://postgres@localhost:5446/postgres" node _testi/test_workspace.js
 * Lasten JWKS (port 6471) in backend (port 6470); TRUNCATE na zacetku.
 */
const crypto = require("crypto");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { Pool } = require("pg");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6470, JWKS_PORT = 6471, BASE = `http://127.0.0.1:${PORT}`;
const KOREN = path.join(__dirname, "..");
const OBLAK = "outlytest";
const LIMIT = 90;   // WORKSPACE_PISANJE_NA_URO procesa

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const KID = "test-kid-workspace";
const jwksServer = http.createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  if (req.url.startsWith("/rest/v1/rpc/delete_my_account")) return res.end("{}");
  if (req.url.startsWith("/auth/v1/user")) { try { const t = JSON.parse(Buffer.from(String(req.headers.authorization).split(".")[1], "base64url")); return res.end(JSON.stringify({ id: t.sub, email: t.email, email_confirmed_at: "2026-01-01T00:00:00Z" })); } catch (_) { res.statusCode = 401; return res.end("{}"); } }
  if (req.url.startsWith("/auth/v1/settings")) return res.end(JSON.stringify({ mailer_autoconfirm: false, external: { anonymous_users: false } }));
  res.end(JSON.stringify({ keys: [{ ...jwk, kid: KID, alg: "ES256", use: "sig" }] }));
});
const b64u = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
function zeton(email, sub) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64u({ alg: "ES256", typ: "JWT", kid: KID });
  const p = b64u({ iss: `http://127.0.0.1:${JWKS_PORT}/auth/v1`, aud: "authenticated", sub, email, exp: now + 3600, iat: now,
    user_metadata: { email_verified: true, username: email.split("@")[0].replace(/[^a-z0-9_]/gi, "") } });
  const sig = crypto.sign("sha256", Buffer.from(h + "." + p), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return h + "." + p + "." + sig.toString("base64url");
}
const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
let ok = 0, fail = 0;
function assert(cond, msg, extra) { if (cond) { ok++; console.log("  ✓", msg); } else { fail++; console.log("  ✗", msg, extra !== undefined ? JSON.stringify(extra) : ""); } }
async function api(method, p, token, body, glave) {
  const r = await fetch(BASE + p, { method, headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}), ...(glave || {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  return { status: r.status, body: j, glave: r.headers };
}
const znak = (koda) => String.fromCharCode(koda);   // brez literalnih izhodnih zaporedij v izvorni kodi

(async () => {
  const pool = new Pool({ connectionString: DB });
  await pool.query("TRUNCATE omejitve, admin_dejanja, workspace_posts, workspace_tasks, workspace_access, workspace_sections, club_invites, club_members, event_favorites, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
  await new Promise((r) => jwksServer.listen(JWKS_PORT, r));
  const srv = spawn("node", ["index.js"], { cwd: KOREN, env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test",
    CLOUDINARY_CLOUD_NAME: OBLAK, WORKSPACE_PISANJE_NA_URO: String(LIMIT) }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", (d) => log += d); srv.stderr.on("data", (d) => log += d);
  for (let i = 0; i < 80; i++) { try { await fetch(BASE + "/"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }

  try {
    const T = {};
    const imena = ["admin", "luka", "ana", "bor", "cene", "tujec", "omejen", "brisan", "poslovni", "vratar", "zalozba"];
    imena.forEach((k, i) => { T[k] = zeton(`${k}@outly.si`, uuid(i + 1)); });
    const ID = {};
    for (const k of imena) { const r = await api("GET", "/me", T[k]); assert(r.status === 200 && r.body.workspace_access === false, `GET /me ${k}: workspace_access false`, r.body); ID[k] = r.body.id; }
    await pool.query("UPDATE users SET role='admin' WHERE email='admin@outly.si'");
    await pool.query("UPDATE users SET role='business' WHERE email='poslovni@outly.si'");
    await pool.query("UPDATE users SET role='backup' WHERE email='zalozba@outly.si'");
    await pool.query("INSERT INTO clubs (owner_user_id, name, city) VALUES ($1, 'Test klub', 'Ljubljana')", [ID.poslovni]);
    await pool.query("INSERT INTO club_members (club_id, user_id, role) VALUES ((SELECT id FROM clubs WHERE owner_user_id=$1), $2, 'doorman')", [ID.poslovni, ID.vratar]);
    const Z = (k) => T[k];

    console.log("\n# 1. Brez zetona: 401 na vseh /workspace*");
    for (const [m, p] of [["GET", "/workspace"], ["GET", "/workspace/mine"], ["GET", "/workspace/sections/1"], ["POST", "/workspace/sections/1/tasks"], ["GET", "/workspace/tasks/1"],
      ["PATCH", "/workspace/tasks/1"], ["DELETE", "/workspace/tasks/1"], ["POST", "/workspace/tasks/1/posts"], ["DELETE", "/workspace/posts/1"], ["GET", "/workspace/neznano"]]) {
      const r = await api(m, p, null, m === "GET" || m === "DELETE" ? undefined : {});
      assert(r.status === 401, `${m} ${p} brez zetona: 401`, r.status);
    }

    console.log("\n# 2. Admin API: samo admin, validacija, razdelki, dostopi, admin_dejanja");
    const A = "/admin/api/workspace";
    assert((await api("GET", A + "/sections", Z("ana"))).status === 403, "admin API: navaden uporabnik 403");
    assert((await api("POST", A + "/sections", Z("luka"), { name: "X" })).status === 403, "admin API POST: navaden uporabnik 403");
    assert((await api("GET", A + "/sections")).status === 401, "admin API brez zetona 401");
    let r = await api("POST", A + "/sections", Z("admin"), { name: "   " });
    assert(r.status === 400 && r.body.error === "invalid_input" && r.body.field === "name", "razdelek brez imena: 400 invalid_input field name", r.body);
    r = await api("POST", A + "/sections", Z("admin"), { name: "a".repeat(81) });
    assert(r.status === 400 && r.body.field === "name", "ime 81 znakov: 400", r.body);
    r = await api("POST", A + "/sections", Z("admin"), { name: "IT", description: "x".repeat(2001) });
    assert(r.status === 400 && r.body.field === "description", "opis 2001 znakov: 400", r.body);
    r = await api("POST", A + "/sections", Z("admin"), { name: "IT", principles: "x".repeat(4001) });
    assert(r.status === 400 && r.body.field === "principles", "nacela 4001 znakov: 400", r.body);
    r = await api("POST", A + "/sections", Z("admin"), { name: "IT" + znak(0x202e), description: "d" });
    assert(r.status === 400 && r.body.field === "name", "ime z bidi znakom: 400", r.body);
    r = await api("POST", A + "/sections", Z("admin"), { name: "IT", description: "Aplikacija in splet", principles: "Najprej opis", sort_order: 1 });
    assert(r.status === 201 && r.body.section.name === "IT" && r.body.section.archived === false, "ustvari IT", r.body);
    const IT = r.body.section.id;
    r = await api("POST", A + "/sections", Z("admin"), { name: "Eventi", description: "Dogodki", sort_order: 2 });
    const EV = r.body.section.id;
    r = await api("POST", A + "/sections", Z("admin"), { name: "Staro", sort_order: 3 });
    const STARO = r.body.section.id;
    r = await api("PATCH", A + `/sections/${IT}`, Z("admin"), { description: "Aplikacija, splet, hrosci" });
    assert(r.status === 200 && r.body.section.description === "Aplikacija, splet, hrosci", "uredi opis", r.body);
    assert((await api("PATCH", A + "/sections/999999", Z("admin"), { name: "Z" })).status === 404, "PATCH neobstojecega razdelka: 404");
    assert((await api("PATCH", A + `/sections/${IT}`, Z("admin"), { archived: "ja" })).status === 400, "archived ni boolean: 400");

    const dostop = (id, tel) => api("PUT", A + `/sections/${id}/access`, Z("admin"), tel);
    r = await dostop(IT, { email: "Luka@Outly.si", level: "lead" });
    assert(r.status === 200 && r.body.access.user_id === ID.luka && r.body.access.level === "lead" && r.body.access.email === "luka@outly.si", "dostop po e-naslovu (ne glede na velikost)", r.body);
    r = await dostop(IT, { username: "ANA", level: "member" });
    assert(r.status === 200 && r.body.access.user_id === ID.ana, "dostop po uporabniskem imenu", r.body);
    r = await dostop(IT, { user_id: ID.bor, level: "member" });
    assert(r.status === 200 && r.body.access.user_id === ID.bor, "dostop po user_id", r.body);
    r = await dostop(EV, { user_id: ID.ana, level: "member" });
    assert(r.status === 200, "ana tudi v Eventih");
    await dostop(STARO, { user_id: ID.cene, level: "member" });
    r = await dostop(IT, { email: "nihce@outly.si", level: "member" });
    assert(r.status === 404 && r.body.error === "user_not_found", "neznan e-naslov: 404 user_not_found", r.body);
    r = await dostop(IT, { username: "nihce", level: "member" });
    assert(r.status === 404 && r.body.error === "user_not_found", "neznano ime: 404 user_not_found");
    r = await dostop(IT, { user_id: 99999, level: "member" });
    assert(r.status === 404 && r.body.error === "user_not_found", "neznan user_id: 404 user_not_found");
    // Martin 15. 12. 2026 (»na admin panelu ne mores dodajat dostopa«): ime z @ (kot ga ljudje pisejo), e-naslov z velikimi crkami v bazi
    // (vrstice izpred Supabase prijave) in jasno sporocilo, zakaj osebe ni (nima Outly racuna).
    r = await dostop(IT, { username: "@ana", level: "member" });
    assert(r.status === 200 && r.body.access.user_id === ID.ana, "ime z @ spredaj: najde uporabnika", r.body);
    await pool.query("UPDATE users SET email = 'Bor@Outly.si' WHERE id = $1", [ID.bor]);
    r = await dostop(IT, { email: "bor@outly.si", level: "member" });
    assert(r.status === 200 && r.body.access.user_id === ID.bor, "e-naslov z velikimi crkami v bazi: najde uporabnika", r.body);
    await pool.query("UPDATE users SET email = 'bor@outly.si' WHERE id = $1", [ID.bor]);
    r = await dostop(IT, { email: "nihce@outly.si", level: "member" });
    assert(r.status === 404 && /sign in/i.test(String(r.body.message)), "neznan e-naslov: sporocilo pove, da se mora oseba najprej prijaviti", r.body);
    assert((await dostop(IT, { user_id: ID.ana, level: "sef" })).status === 400, "neveljavna raven: 400");
    assert((await dostop(IT, { level: "member" })).status === 400, "brez user_id/email/username: 400");
    assert((await dostop(999999, { user_id: ID.ana, level: "member" })).status === 404, "dostop v neobstojec razdelek: 404");
    r = await dostop(IT, { user_id: ID.bor, level: "member" });
    assert(r.status === 200, "ponovitev iste ravni je v redu");
    r = await dostop(IT, { user_id: ID.bor, level: "lead" });
    assert(r.status === 200 && r.body.access.level === "lead", "sprememba ravni");
    r = await dostop(IT, { user_id: ID.bor, level: "member" });
    r = await api("GET", A + "/sections", Z("admin"));
    const itAdm = r.body.sections.find((s) => s.id === IT);
    assert(r.status === 200 && r.body.sections.length === 3 && itAdm.access.length === 3 && itAdm.members_count === 3 && itAdm.access.every((a) => a.email && a.username), "admin seznam: razdelki z dostopi in e-naslovi", r.body);
    assert(itAdm.counts && itAdm.counts.todo === 0, "admin seznam: stevci nalog");
    let dn = (await pool.query("SELECT dejanje, count(*)::int AS n FROM admin_dejanja WHERE dejanje LIKE 'workspace.%' GROUP BY dejanje")).rows;
    const dnM = Object.fromEntries(dn.map((x) => [x.dejanje, x.n]));
    assert(dnM["workspace.section.create"] === 3 && dnM["workspace.section.update"] === 1 && dnM["workspace.access.add"] === 5 && dnM["workspace.access.change"] === 2, "admin_dejanja: create 3, update 1, access.add 5, access.change 2 (brez vrstic za ponovitev)", dnM);
    assert(!JSON.stringify((await pool.query("SELECT prej, potem FROM admin_dejanja WHERE dejanje LIKE 'workspace.%'")).rows).includes("@"), "admin_dejanja brez e-naslovov");
    r = await api("DELETE", A + `/sections/${STARO}/access/${ID.cene}`, Z("admin"));
    assert(r.status === 204, "odstrani dostop: 204");
    assert((await api("DELETE", A + `/sections/${STARO}/access/${ID.cene}`, Z("admin"))).status === 404, "odstrani se enkrat: 404");
    assert((await api("DELETE", A + `/sections/${STARO}/access/${ID.cene}`, Z("ana"))).status === 403, "odstrani dostop kot navaden uporabnik: 403");
    r = await api("PATCH", A + `/sections/${STARO}`, Z("admin"), { archived: true });
    assert(r.status === 200 && r.body.section.archived === true, "arhiviraj Staro");
    dn = (await pool.query("SELECT dejanje FROM admin_dejanja WHERE dejanje IN ('workspace.access.remove','workspace.section.archive')")).rows.map((x) => x.dejanje).sort();
    assert(dn.join() === "workspace.access.remove,workspace.section.archive", "admin_dejanja: remove + archive", dn);
    await dostop(STARO, { user_id: ID.cene, level: "member" });

    console.log("\n# 3. GET /me workspace_access");
    const me = async (k) => (await api("GET", "/me", Z(k))).body;
    assert((await me("tujec")).workspace_access === false, "/me: brez dostopa false");
    assert((await me("ana")).workspace_access === true, "/me: clan true");
    assert((await me("admin")).workspace_access === true, "/me: admin true");
    assert((await me("cene")).workspace_access === false, "/me: samo arhiviran razdelek false");
    const meAna = await me("ana");
    assert(meAna.id === ID.ana && typeof meAna.username === "string" && "club_id" in meAna && "can_transfer_to_guest" in meAna, "/me: obstojeca polja nespremenjena");

    console.log("\n# 4. Uporabnik brez dostopa: prazen seznam, povsod 404");
    r = await api("GET", "/workspace", Z("tujec"));
    assert(r.status === 200 && Array.isArray(r.body.sections) && r.body.sections.length === 0, "GET /workspace brez dostopa: { sections: [] }", r.body);
    r = await api("GET", "/workspace/mine", Z("tujec"));
    assert(r.status === 200 && r.body.tasks.length === 0, "GET /workspace/mine brez dostopa: prazno");
    // naloga v IT (ustvari ana), da imamo obstojeco nalogo
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "Popravi prijavo", body: "Ne dela na Safariju" });
    assert(r.status === 201 && r.body.task.title === "Popravi prijavo" && r.body.task.status === "todo" && r.body.task.assignee === null && r.body.task.created_by.user_id === ID.ana && r.body.task.created_by.username === "ana", "ana ustvari nalogo (201, todo)", r.body);
    const N1 = r.body.task.id;
    const nic = [["GET", `/workspace/sections/${IT}`], ["GET", `/workspace/sections/999999`], ["GET", "/workspace/sections/abc"], ["POST", `/workspace/sections/${IT}/tasks`, { title: "x" }],
      ["GET", `/workspace/tasks/${N1}`], ["PATCH", `/workspace/tasks/${N1}`, { status: "done" }], ["DELETE", `/workspace/tasks/${N1}`], ["POST", `/workspace/tasks/${N1}/posts`, { kind: "comment", body: "x" }],
      ["GET", "/workspace/tasks/999999"]];
    for (const [m, p, b] of nic) { r = await api(m, p, Z("tujec"), b); assert(r.status === 404 && r.body.error === "not_found", `tujec ${m} ${p}: 404 not_found`, [r.status, r.body]); }
    r = await api("POST", `/workspace/tasks/${N1}/posts`, Z("ana"), { kind: "comment", body: "Prvi komentar" });
    const P1 = r.body.post.id;
    r = await api("DELETE", `/workspace/posts/${P1}`, Z("tujec"));
    assert(r.status === 404 && r.body.error === "not_found", "tujec DELETE /workspace/posts/:id: 404");
    r = await api("GET", `/workspace/tasks/${N1}`, Z("cene"));
    assert(r.status === 404, "dostop samo do drugega razdelka: naloga 404");
    r = await api("GET", `/workspace/sections/${STARO}`, Z("cene"));
    assert(r.status === 404, "arhiviran razdelek: ne-admin 404 (tudi z vrstico dostopa)");
    r = await api("GET", "/workspace", Z("cene"));
    assert(r.body.sections.length === 0, "arhiviran razdelek ni v GET /workspace");

    console.log("\n# 5. Clan: seznam, razdelek, naloge, dodelitev, status");
    r = await api("GET", "/workspace", Z("ana"));
    const it = r.body.sections.find((s) => s.id === IT);
    assert(r.status === 200 && r.body.sections.length === 2 && it.level === "member" && it.name === "IT" && it.counts.todo === 1 && it.my_open === 0 && "description" in it, "GET /workspace: 2 razdelka, stevci", r.body);
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    assert(r.status === 200 && r.body.section.principles === "Najprej opis" && r.body.section.level === "member" && r.body.members.length === 3 && r.body.tasks.length === 1, "GET razdelek: section, members, tasks", r.body);
    const t0 = r.body.tasks[0];
    assert(t0.id === N1 && t0.posts_count === 1 && t0.has_note === false && t0.due_date === null && t0.created_by.username === "ana" && !("body" in t0), "naloga na seznamu: posts_count 1, brez body", t0);
    assert(r.body.members.find((m) => m.user_id === ID.luka).level === "lead" && r.body.members.every((m) => m.user_id && m.username && !("email" in m)), "members: user_id, username, level (brez e-naslova)");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "x", assignee_user_id: ID.tujec });
    assert(r.status === 400 && r.body.error === "assignee_no_access", "dodelitev brez dostopa: 400 assignee_no_access", r.body);
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "x", assignee_user_id: ID.cene });
    assert(r.status === 400 && r.body.error === "assignee_no_access", "dodelitev uporabniku samo v drugem razdelku: 400");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "x", assignee_user_id: 99999 });
    assert(r.status === 400 && r.body.error === "assignee_no_access", "dodelitev neobstojecemu: 400");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "Naloga za Bora", assignee_user_id: ID.bor, due_date: "2026-12-31", status: "doing", body: "Vec\nvrstic" });
    assert(r.status === 201 && r.body.task.assignee.user_id === ID.bor && r.body.task.assignee.username === "bor" && r.body.task.due_date === "2026-12-31" && r.body.task.status === "doing", "naloga z dodelitvijo, rokom in statusom", r.body);
    const N2 = r.body.task.id;
    const odzivNeznan = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "x", assignee_user_id: 99999 });
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "x", assignee_user_id: ID.admin });
    assert(r.status === 400 && r.body.error === "assignee_no_access" && JSON.stringify(r.body) === JSON.stringify(odzivNeznan.body), "dodelitev adminu brez vrstice dostopa: enak 400 assignee_no_access kot za neobstojec ID (N1)", [r.body, odzivNeznan.body]);
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "Za Luko", assignee_user_id: ID.luka });
    assert(r.status === 201 && r.body.task.assignee.user_id === ID.luka, "dodelitev uporabniku z vrstico dostopa");
    const N3 = r.body.task.id;
    r = await api("GET", "/workspace/mine", Z("bor"));
    assert(r.status === 200 && r.body.tasks.length === 1 && r.body.tasks[0].id === N2 && r.body.tasks[0].section_name === "IT" && r.body.tasks[0].section_id === IT, "GET /workspace/mine (bor)", r.body);
    r = await api("GET", "/workspace/mine", Z("luka"));
    assert(r.body.tasks.length === 1 && r.body.tasks[0].id === N3, "GET /workspace/mine (luka)");
    // sistemske objave
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { status: "doing" });
    assert(r.status === 200 && r.body.task.status === "doing", "bor (clan) spremeni status tuje naloge", r.body);
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { assignee_user_id: ID.bor, status: "done" });
    assert(r.status === 200 && r.body.task.assignee.user_id === ID.bor && r.body.task.status === "done", "bor dodeli nalogo sebi in jo zakljuci");
    r = await api("GET", `/workspace/tasks/${N1}`, Z("luka"));
    const st = r.body.posts.filter((p) => p.kind === "status");
    assert(st.length === 3, "3 sistemske objave (doing, assignee, done)", st);
    assert(st[0].meta.from === "todo" && st[0].meta.to === "doing" && st[0].meta.field === "status" && st[0].body === "", "status objava: meta { from, to }", st[0]);
    assert(st[2].meta.field === "assignee" && st[2].meta.from === null && st[2].meta.to === "bor" && st[2].meta.to_user_id === ID.bor, "dodelitev objava: meta from/to (uporabnisko ime)", st[2]);
    assert(st[1].meta.from === "doing" && st[1].meta.to === "done" && st[1].author.user_id === ID.bor && st[1].author_level === "member", "status objava: avtor bor, author_level member", st[1]);
    assert((await pool.query("SELECT done_at FROM workspace_tasks WHERE id=$1", [N1])).rows[0].done_at !== null, "done_at nastavljen ob done");
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { status: "doing" });
    assert((await pool.query("SELECT done_at FROM workspace_tasks WHERE id=$1", [N1])).rows[0].done_at === null, "done_at pobrisan ob izhodu iz done");
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { status: "doing" });
    assert(r.status === 200 && (await pool.query("SELECT count(*)::int AS n FROM workspace_posts WHERE task_id=$1 AND kind='status'", [N1])).rows[0].n === 4, "isti status: brez nove sistemske objave");
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { status: "kaj" });
    assert(r.status === 400 && r.body.field === "status", "neveljaven status: 400", r.body);
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { assignee_user_id: ID.tujec });
    assert(r.status === 400 && r.body.error === "assignee_no_access", "PATCH dodelitev brez dostopa: 400");
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { assignee_user_id: ID.admin });
    assert(r.status === 400 && r.body.error === "assignee_no_access", "PATCH dodelitev adminu brez vrstice: 400 assignee_no_access (N1)", r.body);
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { assignee_user_id: 1 });
    assert(r.status === 400 && r.body.error === "assignee_no_access", "PATCH dodelitev ugibanemu ID-ju: enak 400 (N1)", r.body);
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { assignee_user_id: null });
    assert(r.status === 200 && r.body.task.assignee === null, "assignee null = nihce");
    // urejanje tuje naloge
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { title: "Hekerski naslov" });
    assert(r.status === 403 && r.body.error === "forbidden", "clan: title tuje naloge 403 forbidden", r.body);
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { body: "x" });
    assert(r.status === 403 && r.body.error === "forbidden", "clan: body tuje naloge 403");
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { due_date: "2027-01-01" });
    assert(r.status === 403 && r.body.error === "forbidden", "clan: due_date tuje naloge 403");
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("bor"), { title: "Popravi prijavo", body: "Ne dela na Safariju", due_date: null, status: "review" });
    assert(r.status === 200 && r.body.task.status === "review", "clan: celo nespremenjeno besedilo + status je v redu (odjemalec poslje vse)", r.body);
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { title: "Popravi prijavo (Safari)", due_date: "2026-12-20", body: "Opis 2" });
    assert(r.status === 200 && r.body.task.title === "Popravi prijavo (Safari)" && r.body.task.due_date === "2026-12-20", "avtor ureja svojo nalogo", r.body);
    assert((await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { due_date: "2026-02-30" })).status === 400, "due_date 2026-02-30: 400");
    r = await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { due_date: "12.12.2026" });
    assert(r.status === 400 && r.body.field === "due_date", "due_date v napacni obliki: 400");
    assert((await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { title: "" })).status === 400, "prazen naslov: 400");
    assert((await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { title: "n".repeat(201) })).status === 400, "naslov 201 znakov: 400");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "Dolgo besedilo", body: "b".repeat(5001) });
    assert(r.status === 400 && r.body.field === "body", "body 5001 znakov: 400");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "line\nbreak" });
    assert(r.status === 400 && r.body.field === "title", "naslov z novo vrstico: 400");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "Naslov" + znak(0x200b) });
    assert(r.status === 400 && r.body.field === "title", "naslov z nevidnim znakom: 400");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "Emoji družina", body: "A" + znak(0x200d) + "B" });
    assert(r.status === 201, "ZWJ v besedilu je dovoljen (sestavljeni emojiji)", r.body);
    await api("DELETE", `/workspace/tasks/${r.body.task.id}`, Z("ana"));

    console.log("\n# 6. Objave: kinds, opombe vodje, validacija povezav in slik");
    const objavi = (k, b) => api("POST", `/workspace/tasks/${N1}/posts`, Z(k), b);
    r = await objavi("bor", { kind: "status", body: "x", meta: { from: "a", to: "b" } });
    assert(r.status === 400 && r.body.error === "invalid_input" && r.body.field === "kind", "odjemalec ne sme poslati kind status: 400", r.body);
    r = await objavi("bor", { body: "x" });
    assert(r.status === 400 && r.body.field === "kind", "brez kind: 400");
    r = await objavi("bor", { kind: "nekaj", body: "x" });
    assert(r.status === 400 && r.body.field === "kind", "neznan kind: 400");
    r = await objavi("bor", { kind: "note", body: "Opomba clana" });
    assert(r.status === 403 && r.body.error === "lead_only", "clan: note 403 lead_only", r.body);
    r = await objavi("luka", { kind: "note", body: "Prosim se test na iOS" });
    assert(r.status === 201 && r.body.post.kind === "note" && r.body.post.author.username === "luka" && r.body.post.author_level === "lead", "vodja: note 201", r.body);
    const PN = r.body.post.id;
    r = await objavi("admin", { kind: "note", body: "Admin opomba" });
    assert(r.status === 201 && r.body.post.author_level === "lead", "admin brez vrstice: note 201");
    r = await objavi("bor", { kind: "submission", body: "Oddaja", links: ["https://github.com/Djurdje/outly-backend/pull/1", "http://example.com/x?y=1#z"], images: [`https://res.cloudinary.com/${OBLAK}/image/upload/v1/a.jpg`] });
    assert(r.status === 201 && r.body.post.links.length === 2 && r.body.post.images.length === 1 && r.body.post.kind === "submission", "submission z 2 povezavama in sliko: 201", r.body);
    const PB = r.body.post.id;
    for (const [ime, polje, vr] of [
      ["javascript:", "links", ["javascript:alert(1)"]], ["data:", "links", ["data:text/html,<b>x</b>"]], ["ftp:", "links", ["ftp://x.si/a"]], ["brez sheme", "links", ["example.com"]],
      ["uporabnik@gostitelj", "links", ["https://dobro.si@zlobno.si/"]], ["6 povezav", "links", ["https://a.si", "https://b.si", "https://c.si", "https://d.si", "https://e.si", "https://f.si"]],
      ["povezava 501 znakov", "links", ["https://a.si/" + "a".repeat(490)]], ["povezava ni niz", "links", [5]], ["links ni seznam", "links", "https://a.si"],
      ["vrata :8443", "images", [`https://res.cloudinary.com:8443/${OBLAK}/image/upload/a.jpg`]], ["..%2f v poti", "images", [`https://res.cloudinary.com/${OBLAK}/..%2fdrugi/a.jpg`]],
      ["..%2F v poti (velike crke)", "images", [`https://res.cloudinary.com/${OBLAK}/image/..%2Fa.jpg`]], ["%5C v poti", "images", [`https://res.cloudinary.com/${OBLAK}/image%5Cupload/a.jpg`]],
      ["%5c v poti", "images", [`https://res.cloudinary.com/${OBLAK}/image%5cupload/a.jpg`]], ["izmik iz mape oblaka (..)", "images", [`https://res.cloudinary.com/${OBLAK}/../drugi/a.jpg`]],
      ["obratna poševnica", "images", [`https://res.cloudinary.com/${OBLAK}/image\\upload/a.jpg`]],
      ["image/fetch tuje vsebine", "images", [`https://res.cloudinary.com/${OBLAK}/image/fetch/https://evil.example/x.png`]], ["video/upload", "images", [`https://res.cloudinary.com/${OBLAK}/video/upload/a.mp4`]],
      ["tuj oblak", "images", [`https://res.cloudinary.com/drugi/image/upload/a.jpg`]], ["tuja domena", "images", ["https://evil.si/res.cloudinary.com/outlytest/a.jpg"]],
      ["oblak kot poddomena", "images", [`https://res.cloudinary.com.evil.si/${OBLAK}/a.jpg`]], ["http slika", "images", [`http://res.cloudinary.com/${OBLAK}/a.jpg`]],
      ["5 slik", "images", [1, 2, 3, 4, 5].map((i) => `https://res.cloudinary.com/${OBLAK}/image/upload/${i}.jpg`)], ["slika javascript", "images", ["javascript:alert(1)"]],
    ]) {
      r = await objavi("bor", { kind: "comment", body: "x", [polje]: vr });
      assert(r.status === 400 && r.body.error === "invalid_input" && r.body.field === polje, `${ime}: 400 invalid_input field ${polje}`, [r.status, r.body]);
    }
    r = await objavi("bor", { kind: "comment", body: "norm", links: ["HTTPS://EXAMPLE.com:443/a/../b?x=1"], images: [`https://RES.cloudinary.com/${OBLAK}/image/upload/x/../n.jpg`] });
    assert(r.status === 201 && r.body.post.links[0] === "https://example.com/b?x=1" && r.body.post.images[0] === `https://res.cloudinary.com/${OBLAK}/image/upload/n.jpg`, "povezave in slike se shranijo normalizirano (new URL().href) (N2)", r.body);
    r = await objavi("bor", { kind: "comment", links: ["https://a.si", "https://b.si", "https://c.si", "https://d.si", "https://e.si"] });
    assert(r.status === 201 && r.body.post.links.length === 5 && r.body.post.body === "", "samo 5 povezav (brez besedila): 201");
    r = await objavi("bor", { kind: "comment", images: [1, 2, 3, 4].map((i) => `https://res.cloudinary.com/${OBLAK}/image/upload/${i}.jpg`) });
    assert(r.status === 201 && r.body.post.images.length === 4, "samo 4 slike: 201");
    r = await objavi("bor", { kind: "comment" });
    assert(r.status === 400 && r.body.field === "body", "objava brez vsebine: 400");
    r = await objavi("bor", { kind: "comment", body: "   " });
    assert(r.status === 400, "objava samo s presledki: 400");
    r = await objavi("bor", { kind: "comment", body: "x".repeat(5001) });
    assert(r.status === 400 && r.body.field === "body", "komentar 5001 znakov: 400");
    r = await objavi("bor", { kind: "comment", body: "Trojan " + znak(0x202e) + "source" });
    assert(r.status === 400 && r.body.field === "body", "komentar z bidi znakom: 400");
    r = await objavi("bor", { kind: "comment", body: "Nic" + znak(0) + "lo" });
    assert(r.status === 400 && r.body.field === "body", "komentar s kontrolnim znakom: 400");
    r = await objavi("bor", { kind: "comment", body: "<img src=x onerror=alert(1)> & \"navaden\" besedilo\ndruga vrstica" });
    assert(r.status === 201 && r.body.post.body.includes("<img"), "komentar s HTML: shranjen kot besedilo (odjemalec ga izrise kot besedilo)");
    // detail
    r = await api("GET", `/workspace/tasks/${N1}`, Z("bor"));
    assert(r.status === 200 && r.body.task.section_id === IT && r.body.task.section_name === "IT" && r.body.task.body === "Opis 2" && r.body.task.has_note === true && r.body.task.posts_count >= 4, "GET naloga: section_name, body, has_note", r.body.task);
    assert(r.body.can.edit === false && r.body.can.delete === false && r.body.can.note === false, "can za clana (ni avtor): vse false", r.body.can);
    const ids = r.body.posts.map((p) => p.id);
    assert(ids.every((v, i) => i === 0 || v > ids[i - 1]), "posts po vrsti od najstarejse");
    r = await api("GET", `/workspace/tasks/${N1}`, Z("luka"));
    assert(r.body.can.edit && r.body.can.delete && r.body.can.note, "can za vodjo: vse true");
    r = await api("GET", `/workspace/tasks/${N1}`, Z("ana"));
    assert(r.body.can.edit && r.body.can.delete && r.body.can.note === false, "can za avtorja (clan): edit, delete, ne note");
    // brisanje objav
    r = await api("DELETE", `/workspace/posts/${PN}`, Z("bor"));
    assert(r.status === 403 && r.body.error === "forbidden", "clan ne brise tuje (vodjeve) objave: 403");
    r = await api("DELETE", `/workspace/posts/${PB}`, Z("ana"));
    assert(r.status === 403, "clan ne brise objave drugega clana: 403");
    r = await api("DELETE", `/workspace/posts/${PB}`, Z("bor"));
    assert(r.status === 204, "avtor brise svojo objavo: 204");
    r = await api("GET", `/workspace/tasks/${N1}`, Z("bor"));
    assert(!r.body.posts.some((p) => p.id === PB), "izbrisana objava ni vec na seznamu");
    const stId = r.body.posts.find((p) => p.kind === "status").id;
    assert((await api("DELETE", `/workspace/posts/${stId}`, Z("bor"))).status === 403, "avtor ne brise svoje sistemske objave: 403");
    assert((await api("DELETE", `/workspace/posts/${stId}`, Z("luka"))).status === 204, "vodja brise sistemsko objavo: 204");
    assert((await api("DELETE", `/workspace/posts/${PN}`, Z("luka"))).status === 204, "vodja brise opombo: 204");
    assert((await api("DELETE", `/workspace/posts/${PN}`, Z("luka"))).status === 404, "ze izbrisana objava: 404");

    console.log("\n# 7. Brisanje naloge");
    r = await api("DELETE", `/workspace/tasks/${N2}`, Z("bor"));
    assert(r.status === 403 && r.body.error === "forbidden", "clan ne brise tuje naloge: 403");
    r = await api("DELETE", `/workspace/tasks/${N2}`, Z("ana"));
    assert(r.status === 204, "avtor brise svojo nalogo: 204");
    assert((await api("GET", `/workspace/tasks/${N2}`, Z("ana"))).status === 404, "izbrisana naloga: 404");
    assert((await pool.query("SELECT deleted_at FROM workspace_tasks WHERE id=$1", [N2])).rows[0].deleted_at !== null, "mehko brisanje: vrstica ostane z deleted_at");
    r = await api("GET", "/workspace/mine", Z("bor"));
    assert(r.body.tasks.length === 0, "izbrisana naloga ni v /mine");
    r = await api("DELETE", `/workspace/tasks/${N3}`, Z("luka"));
    assert(r.status === 204, "vodja brise tujo nalogo: 204");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("bor"), { title: "Borova" });
    const N4 = r.body.task.id;
    assert((await api("PATCH", `/workspace/tasks/${N4}`, Z("luka"), { title: "Borova (vodja uredil)" })).status === 200, "vodja ureja tuje besedilo: 200");
    assert((await api("PATCH", `/workspace/tasks/${N4}`, Z("admin"), { due_date: "2026-12-30" })).status === 200, "admin ureja tuje besedilo: 200");
    assert((await api("DELETE", `/workspace/tasks/${N4}`, Z("admin"))).status === 204, "admin brise tujo nalogo: 204");

    console.log("\n# 8. Admin brez vrstice dostopa vidi vse nearhivirane; arhiviranje");
    r = await api("GET", "/workspace", Z("admin"));
    assert(r.status === 200 && r.body.sections.length === 2 && r.body.sections.every((s) => s.level === "lead") && !r.body.sections.some((s) => s.id === STARO), "admin: GET /workspace = vsi nearhivirani, level lead", r.body.sections.map((s) => s.id));
    r = await api("GET", `/workspace/sections/${EV}`, Z("admin"));
    assert(r.status === 200 && r.body.section.level === "lead" && r.body.members.length === 1, "admin odpre razdelek brez vrstice dostopa");
    r = await api("POST", `/workspace/sections/${EV}/tasks`, Z("admin"), { title: "Admin naloga v Eventih" });
    assert(r.status === 201, "admin ustvari nalogo v razdelku brez vrstice");
    const NE = r.body.task.id;
    r = await api("PATCH", A + `/sections/${EV}`, Z("admin"), { archived: true });
    assert(r.status === 200 && r.body.section.archived === true, "arhiviraj Eventi");
    assert((await api("GET", `/workspace/sections/${EV}`, Z("ana"))).status === 404, "arhiviran razdelek: clan 404");
    assert((await api("GET", `/workspace/tasks/${NE}`, Z("ana"))).status === 404, "naloga v arhiviranem razdelku: clan 404");
    assert((await api("POST", `/workspace/sections/${EV}/tasks`, Z("ana"), { title: "x" })).status === 404, "pisanje v arhiviran razdelek: clan 404");
    r = await api("GET", "/workspace", Z("ana"));
    assert(r.body.sections.length === 1 && r.body.sections[0].id === IT, "arhiviran ni v GET /workspace");
    assert((await api("GET", `/workspace/sections/${EV}`, Z("admin"))).status === 200, "admin se vedno vidi arhiviran razdelek");
    r = await api("GET", "/workspace", Z("admin"));
    assert(r.body.sections.length === 1, "admin: arhiviran ni v seznamu");
    r = await api("PATCH", A + `/sections/${EV}`, Z("admin"), { archived: false });
    assert(r.status === 200 && r.body.section.archived === false, "vrni Eventi");
    assert((await api("GET", `/workspace/tasks/${NE}`, Z("ana"))).status === 200, "po vrnitvi je spet viden");

    console.log("\n# 9. Uporabniski odgovori brez e-naslova");
    let vsi = "";
    for (const [m, p] of [["GET", "/workspace"], ["GET", "/workspace/mine"], ["GET", `/workspace/sections/${IT}`], ["GET", `/workspace/tasks/${N1}`]]) {
      for (const k of ["luka", "ana", "admin"]) vsi += JSON.stringify((await api(m, p, Z(k))).body);
    }
    assert(!vsi.includes("@"), "uporabniski odgovori ne vsebujejo @ (e-naslovov)", vsi.match(/.{20}@.{20}/));

    console.log("\n# 10. CORS preflight iz drugega izvora (ekipa.outly.si)");
    for (const [metoda, p] of [["PATCH", `/workspace/tasks/${N1}`], ["POST", `/workspace/tasks/${N1}/posts`], ["DELETE", "/workspace/posts/1"], ["GET", "/workspace"]]) {
      const pr = await fetch(BASE + p, { method: "OPTIONS", headers: { origin: "https://ekipa.outly.si", "access-control-request-method": metoda, "access-control-request-headers": "authorization,content-type" } });
      const dovoli = (pr.headers.get("access-control-allow-methods") || "").split(",").map((s) => s.trim());
      assert(pr.status === 204 && pr.headers.get("access-control-allow-origin") === "*" && /authorization/i.test(pr.headers.get("access-control-allow-headers") || "") && dovoli.includes(metoda), `preflight ${metoda} ${p}: 204, Authorization dovoljen`, [pr.status, [...pr.headers.entries()]]);
    }
    r = await api("GET", "/workspace", Z("ana"), undefined, { origin: "https://ekipa.outly.si" });
    assert(r.glave.get("access-control-allow-origin") === "*", "odgovor GET ima Access-Control-Allow-Origin");

    console.log("\n# 11. Omejevalnik pisanja na uporabnika");
    let prvi429 = 0, dovoljenih = 0;
    for (let i = 1; i <= LIMIT + 5; i++) {
      const x = await api("POST", `/workspace/tasks/${N1}/posts`, Z("omejen"), { kind: "comment", body: "x" });
      if (x.status === 404) { dovoljenih = -1; break; }   // omejen nima dostopa: najprej mu ga dodamo (spodaj)
      if (x.status === 429) { prvi429 = i; break; } else dovoljenih++;
    }
    assert(dovoljenih === -1, "omejen brez dostopa dobi 404 (pred dodelitvijo dostopa)");
    await dostop(IT, { user_id: ID.omejen, level: "member" });
    prvi429 = 0; dovoljenih = 0;
    for (let i = 1; i <= LIMIT + 5; i++) {
      const x = await api("POST", `/workspace/tasks/${N1}/posts`, Z("omejen"), { kind: "comment", body: "x" });
      if (x.status === 429) { prvi429 = i; break; }
      if (x.status === 201) dovoljenih++;
    }
    assert(dovoljenih >= LIMIT - 1 && dovoljenih <= LIMIT && prvi429 > LIMIT - 3, `omejevalnik: ${dovoljenih} pisanj, nato 429 (meja ${LIMIT}/h)`, [dovoljenih, prvi429]);
    r = await api("GET", "/workspace", Z("omejen"));
    assert(r.status === 200, "branje ni omejeno");
    r = await api("POST", `/workspace/tasks/${N1}/posts`, Z("ana"), { kind: "comment", body: "ana se piše" });
    assert(r.status === 201, "omejitev je na uporabnika, ne na IP");

    console.log("\n# 12. DELETE /me: dostop pobrisan, avtorstvo anonimizirano, racun se izbrise");
    await dostop(IT, { user_id: ID.brisan, level: "member" });
    r = await api("POST", `/workspace/sections/${IT}/tasks`, Z("brisan"), { title: "Naloga izbrisanega", assignee_user_id: ID.brisan });
    const NB = r.body.task.id;
    r = await api("POST", `/workspace/tasks/${N1}/posts`, Z("brisan"), { kind: "comment", body: "Komentar izbrisanega" });
    assert(r.status === 201, "brisan objavi komentar");
    await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { assignee_user_id: ID.brisan });   // to = brisan
    await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { assignee_user_id: ID.ana });       // from = brisan
    await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { assignee_user_id: ID.brisan });   // to = brisan (od ane)
    r = await api("GET", `/workspace/tasks/${N1}`, Z("ana"));
    const pred = r.body.posts.filter((p) => p.meta && p.meta.field === "assignee" && (p.meta.to === "brisan" || p.meta.from === "brisan"));
    assert(pred.length === 3 && pred.every((p) => typeof p.meta.from_user_id !== "undefined"), "pred izbrisom: 3 objave dodelitve z imenom brisan (ime se izracuna ob branju)", pred.map((p) => p.meta));
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_posts WHERE meta::text LIKE '%\"brisan\"%' OR meta ? 'from' AND meta->>'field' = 'assignee'")).rows[0].n === 0, "v bazi (meta) ni imena, samo ID-ji");
    await pool.query("UPDATE workspace_access SET added_by = $1 WHERE user_id = $2 AND section_id = $3", [ID.brisan, ID.bor, IT]);
    r = await api("DELETE", "/me", Z("brisan"), { password: "x" });
    assert(r.status === 200 || r.status === 204, "DELETE /me uspe", r.body);
    assert((await pool.query("SELECT count(*)::int AS n FROM users WHERE id=$1", [ID.brisan])).rows[0].n === 0, "uporabnik izbrisan");
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_access WHERE user_id=$1", [ID.brisan])).rows[0].n === 0, "workspace_access pobrisan");
    const nt = (await pool.query("SELECT assignee_user_id, created_by FROM workspace_tasks WHERE id=$1", [NB])).rows[0];
    assert(nt.assignee_user_id === null && nt.created_by === null, "naloga: assignee in created_by NULL", nt);
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_posts WHERE user_id=$1", [ID.brisan])).rows[0].n === 0, "objave: user_id ni vec povezan");
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE assignee_user_id=$1 OR created_by=$1", [ID.brisan])).rows[0].n === 0, "nobena naloga ne kaze na izbrisanega");
    {
      // S1: v nobeni workspace tabeli ni uporabniskega imena ali ID-ja izbrisanega (vkljucno z meta in added_by)
      let vse = "";
      for (const t of ["workspace_sections", "workspace_access", "workspace_tasks", "workspace_posts"]) vse += JSON.stringify((await pool.query(`SELECT * FROM ${t}`)).rows);
      assert(!vse.includes('"brisan"') && !vse.includes("brisan@"), "workspace tabele: uporabniskega imena izbrisanega ni nikjer");
      const idZ = ID.brisan;
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_access WHERE added_by = $1 OR user_id = $1", [idZ])).rows[0].n === 0, "workspace_access: added_by in user_id izbrisanega ni vec");
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_posts WHERE user_id = $1 OR meta->>'from_user_id' = $1::text OR meta->>'to_user_id' = $1::text", [idZ])).rows[0].n === 0, "workspace_posts: ID izbrisanega ni ne v user_id ne v meta");
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_posts WHERE kind = 'status' AND meta->>'field' = 'assignee' AND (meta ? 'from' OR meta ? 'to')")).rows[0].n === 0, "workspace_posts: meta dodelitve nima imen (samo ID-ja)");
    }
    r = await api("GET", `/workspace/tasks/${N1}`, Z("ana"));
    const po = r.body.posts.filter((p) => p.meta && p.meta.field === "assignee");
    const zadnja = po[po.length - 1], srednja = po[po.length - 2];
    assert(zadnja.meta.to === null && zadnja.meta.to_user_id === null && zadnja.meta.from === "ana" && srednja.meta.from === null && srednja.meta.from_user_id === null && srednja.meta.to === "ana", "GET naloge po izbrisu: to/from izbrisanega = null (oblika { field, from, to, from_user_id, to_user_id } ostane)", po.map((p) => p.meta));
    const tuj = r.body.posts.find((p) => p.body === "Komentar izbrisanega");
    assert(r.status === 200 && tuj && tuj.author.user_id === null && tuj.author.username === "" && r.body.task.assignee === null, "GET naloga po izbrisu: avtor user_id null, assignee null", tuj);
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    assert(r.status === 200 && r.body.tasks.find((t) => t.id === NB).created_by.user_id === null, "seznam: created_by brez uporabnika");

    console.log("\n# 12b. Druge vloge in zetoni: brez dostopa (N3)");
    for (const k of ["poslovni", "vratar"]) {
      r = await api("GET", "/workspace", Z(k));
      assert(r.status === 200 && r.body.sections.length === 0, `${k}: GET /workspace prazen seznam`, r.body);
      assert((await api("GET", `/workspace/sections/${IT}`, Z(k))).status === 404, `${k}: razdelek 404`);
      assert((await api("GET", `/workspace/tasks/${N1}`, Z(k))).status === 404, `${k}: naloga 404`);
      assert((await api("POST", `/workspace/sections/${IT}/tasks`, Z(k), { title: "x" })).status === 404, `${k}: ustvarjanje naloge 404`);
      assert((await api("GET", "/admin/api/workspace/sections", Z(k))).status === 403, `${k}: admin API 403`);
      assert((await api("PUT", `/admin/api/workspace/sections/${IT}/access`, Z(k), { user_id: ID[k], level: "lead" })).status === 403, `${k}: PUT access 403`);
      assert((await me(k)).workspace_access === false, `${k}: /me workspace_access false`);
    }
    assert((await pool.query("SELECT role FROM users WHERE email='vratar@outly.si'")).rows[0].role === "user" && (await pool.query("SELECT count(*)::int AS n FROM club_members WHERE user_id=$1 AND role='doorman'", [ID.vratar])).rows[0].n === 1, "vratar je res doorman kluba (users.role user)");
    for (const [m, p] of [["GET", "/workspace"], ["GET", `/workspace/sections/${IT}`], ["GET", `/workspace/tasks/${N1}`], ["POST", `/workspace/sections/${IT}/tasks`], ["GET", "/admin/api/workspace/sections"], ["PUT", `/admin/api/workspace/sections/${IT}/access`]]) {
      r = await api(m, p, Z("zalozba"), m === "GET" ? undefined : { title: "x" });
      assert(r.status === 403, `backup: ${m} ${p} 403`, r.status);
      r = await api(m, p, "outly_agent_" + "a".repeat(40), m === "GET" ? undefined : { title: "x" });
      assert(r.status === 403, `zeton agenta: ${m} ${p} 403`, r.status);
    }

    console.log("\n# 13. Zanesljivost: brez skenPool, indeksi");
    const izvor = fs.readFileSync(path.join(KOREN, "workspace.js"), "utf8");
    assert(!/skenPool|requireAuthSken/.test(izvor.split("\n").filter((v) => !/^\s*(\/\/|\*|\/\*)/.test(v)).join("\n")), "workspace.js (brez komentarjev) ne uporablja skenPool");
    const ix = (await pool.query("SELECT indexname FROM pg_indexes WHERE tablename LIKE 'workspace_%'")).rows.map((x) => x.indexname);
    for (const n of ["workspace_access_user_idx", "workspace_tasks_section_status_idx", "workspace_tasks_assignee_idx", "workspace_posts_task_idx", "workspace_access_pkey"]) assert(ix.includes(n), `indeks ${n}`);
    assert(!/(Server error|stack|at .*\.js:\d+)/.test(JSON.stringify((await api("PATCH", `/workspace/tasks/${N1}`, Z("ana"), { due_date: 5 })).body)), "napake ne razkrijejo sledi sklada");
    assert(!/\[napaka\] nepricakovana/.test(log), "dnevnik procesa brez nepricakovanih napak", log.split("\n").filter((x) => /nepricakovana/.test(x)).slice(0, 3));
  } catch (e) {
    fail++; console.log("  ✗ izjema v testu:", e && e.stack || e);
  } finally {
    srv.kill(); jwksServer.close(); await pool.end().catch(() => {});
  }
  console.log(`\n${ok} ok, ${fail} napak`);
  process.exit(fail ? 1 : 0);
})();
