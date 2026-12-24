#!/usr/bin/env node
/**
 * Test Delovnega prostora: vec nosilcev na nalogi (migracija 083, I75/I76, outly-backend#466).
 * Pokriva: validacija assignee_user_ids (0-10 razlicnih, brez dostopa = enak odgovor), prednost pred assignee_user_id, oblika odgovora (assignees + assignee = prvi),
 * PATCH zamenja cel seznam (stari assignee_user_id: null / X prvi / X drugace), sistemske objave na osebo, obvestila (assigned samo novim; comment vsem nosilcem + avtorju;
 * due vsakemu), my_open in /mine, DELETE /me (nosilec izbrisan, assignee_user_id = naslednji), prenos podatkov migracije 083, vrstni red zaklepov (dostop pred nalogo).
 * Zagon: DATABASE_URL="postgres://postgres:postgres@localhost:5432/outly" node _testi/test_workspace_nosilci.js
 * Lasten JWKS (port 6951) in backend (port 6950); TRUNCATE na zacetku.
 */
const crypto = require("crypto");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { Pool, Client } = require("pg");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6950, JWKS_PORT = 6951, BASE = `http://127.0.0.1:${PORT}`;
const KOREN = path.join(__dirname, "..");

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const KID = "test-kid-workspace-nosilci";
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
const spi = (ms) => new Promise((r) => setTimeout(r, ms));
// Stranska povezava, ki drzi zaklep: vsili DETERMINISTICNO prepletanje (sociasni zahtevki se ustavijo na zaklepu, nato jih sprostimo).
async function stranskaTransakcija(sql, vrednosti) {
  const c = new Client({ connectionString: DB });
  await c.connect();
  await c.query("BEGIN");
  await c.query(sql, vrednosti);
  return { c, konec: async (potrdi) => { try { await c.query(potrdi ? "COMMIT" : "ROLLBACK"); } finally { await c.end(); } } };
}
async function cakajoci(pool) { return (await pool.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()")).rows[0].n; }
async function pocakajCakajoce(pool, n, ms = 15000) { const t = Date.now(); while (Date.now() - t < ms) { if ((await cakajoci(pool)) >= n) return true; await spi(20); } return false; }
async function api(method, p, token, body) {
  const r = await fetch(BASE + p, { method, headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  return { status: r.status, body: j };
}

(async () => {
  const pool = new Pool({ connectionString: DB });
  await pool.query("TRUNCATE omejitve, admin_dejanja, workspace_notifications, workspace_push_subscriptions, workspace_posts, workspace_tasks, workspace_access, workspace_sections, club_invites, club_members, event_favorites, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
  await new Promise((r) => jwksServer.listen(JWKS_PORT, r));
  const srv = spawn("node", ["index.js"], { cwd: KOREN, env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test",
    WORKSPACE_PISANJE_NA_URO: "5000", WORKSPACE_ZAKLEP_MS: "30000", BRISANJE_ZAKLEP_MS: "30000", WORKSPACE_ROKI_MS: "0" }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", (d) => log += d); srv.stderr.on("data", (d) => log += d);
  for (let i = 0; i < 80; i++) { try { await fetch(BASE + "/"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }

  try {
    const T = {}, ID = {};
    const imena = ["admin", "luka", "ana", "bor", "cene", "dva", "tujec", "brisan", "brisan2"];
    imena.forEach((k, i) => { T[k] = zeton(`${k}@outly.si`, uuid(i + 1)); });
    for (const k of imena) { const r = await api("GET", "/me", T[k]); ID[k] = r.body.id; }
    await pool.query("UPDATE users SET role='admin' WHERE email='admin@outly.si'");
    const Z = (k) => T[k];
    const A = "/admin/api/workspace";
    const razdelek = async (ime, sort) => (await api("POST", A + "/sections", Z("admin"), { name: ime, sort_order: sort })).body.section.id;
    const IT = await razdelek("IT", 1), EV = await razdelek("Eventi", 2);
    const dostop = (sec, k, level) => api("PUT", A + `/sections/${sec}/access`, Z("admin"), { user_id: ID[k], level });
    await dostop(IT, "luka", "lead");
    for (const k of ["ana", "bor", "cene", "dva", "brisan", "brisan2"]) await dostop(IT, k, "member");
    await dostop(EV, "luka", "lead"); await dostop(EV, "cene", "member");
    const nova = (sec, k, b) => api("POST", `/workspace/sections/${sec}/tasks`, Z(k), b);
    const patch = (id, k, b) => api("PATCH", `/workspace/tasks/${id}`, Z(k), b);
    const nosilci = async (id) => (await pool.query("SELECT user_id FROM workspace_task_assignees WHERE task_id=$1 ORDER BY created_at, user_id", [id])).rows.map((x) => x.user_id);
    const prvi = async (id) => (await pool.query("SELECT assignee_user_id FROM workspace_tasks WHERE id=$1", [id])).rows[0].assignee_user_id;
    const ids = (t) => t.assignees.map((x) => x.user_id);
    const zvonec = async (k) => (await api("GET", "/workspace/notifications", T[k])).body;
    const pocakaj = async (fn, ms = 5000) => { const do_ = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > do_) return null; await spi(25); } };
    let naloga6 = null;
    const vrstic = async (kind, user) => (await pool.query("SELECT count(*)::int AS n FROM workspace_notifications WHERE kind=$1 AND user_id=$2 AND ($3::int IS NULL OR task_id=$3)", [kind, user, naloga6])).rows[0].n;
    const objav = async (id) => (await pool.query("SELECT meta FROM workspace_posts WHERE task_id=$1 AND kind='status' AND meta->>'field'='assignee' ORDER BY id", [id])).rows.map((x) => x.meta);

    console.log("\n# 1. POST z assignee_user_ids: vrstni red dodajanja, assignee = prvi");
    let r = await nova(IT, "luka", { title: "Skupna", assignee_user_ids: [ID.bor, ID.ana, ID.cene] });
    assert(r.status === 201 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.bor, ID.ana, ID.cene]), "assignees v vrstnem redu dodajanja", r.body);
    assert(r.body.task.assignees.every((x) => typeof x.username === "string" && x.username), "vsak nosilec ima user_id in username", r.body.task.assignees);
    assert(r.body.task.assignee && r.body.task.assignee.user_id === ID.bor, "assignee = prvi nosilec", r.body.task.assignee);
    const N1 = r.body.task.id;
    assert((await prvi(N1)) === ID.bor && JSON.stringify(await nosilci(N1)) === JSON.stringify([ID.bor, ID.ana, ID.cene]), "v bazi: stolpec = prvi, tabela po vrstnem redu");
    r = await nova(IT, "luka", { title: "Brez" });
    assert(r.status === 201 && Array.isArray(r.body.task.assignees) && r.body.task.assignees.length === 0 && r.body.task.assignee === null, "brez nosilcev: assignees [] in assignee null", r.body);
    r = await nova(IT, "luka", { title: "Prazen seznam", assignee_user_ids: [] });
    assert(r.status === 201 && r.body.task.assignees.length === 0, "assignee_user_ids [] = brez nosilcev");
    r = await nova(IT, "luka", { title: "Star odjemalec", assignee_user_id: ID.ana });
    assert(r.status === 201 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.ana]) && r.body.task.assignee.user_id === ID.ana, "star assignee_user_id: en nosilec", r.body);
    r = await nova(IT, "luka", { title: "Prednost", assignee_user_ids: [ID.cene], assignee_user_id: ID.ana });
    assert(r.status === 201 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.cene]), "oba podana: velja assignee_user_ids", r.body);

    console.log("\n# 2. Validacija in dostop (enak odgovor, brez razkritja)");
    const stNalog = async () => (await pool.query("SELECT count(*)::int AS n FROM workspace_tasks")).rows[0].n;
    const pred = await stNalog();
    for (const [ime, v] of [["niz", "1"], ["stevilo", ID.ana], ["null", null], ["objekt", {}], ["niz v seznamu", ["1"]], ["nic", [0]], ["negativno", [-1]], ["necelo", [1.5]], ["prevelik", [2147483648]],
      ["podvojeno", [ID.ana, ID.ana]], ["enajst", Array.from({ length: 11 }, (_, i) => i + 1)], ["null v seznamu", [null]]]) {
      r = await nova(IT, "luka", { title: "x", assignee_user_ids: v });
      assert(r.status === 400 && r.body.error === "invalid_input" && r.body.field === "assignee_user_ids", `POST ${ime}: 400 invalid_input field assignee_user_ids`, [r.status, r.body]);
    }
    assert((await stNalog()) === pred, "zavrnjeni POST-i niso ustvarili nalog");
    for (const [ime, v] of [["clan brez dostopa", [ID.ana, ID.tujec]], ["admin brez vrstice", [ID.admin]], ["neobstojec", [ID.ana, 99999]], ["veljaven + tujec", [ID.ana, ID.cene, ID.tujec]]]) {
      r = await nova(IT, "luka", { title: "x", assignee_user_ids: v });
      const enak = r.status === 400 && r.body.error === "assignee_no_access" && r.body.field === "assignee_user_ids";
      assert(enak, `POST ${ime}: 400 assignee_no_access field assignee_user_ids`, [r.status, r.body]);
    }
    const tuji = await nova(IT, "luka", { title: "x", assignee_user_ids: [ID.tujec] }), neob = await nova(IT, "luka", { title: "x", assignee_user_ids: [99999] });
    assert(JSON.stringify(tuji.body) === JSON.stringify(neob.body), "tujec in neobstojec uporabnik: identicen odgovor", [tuji.body, neob.body]);
    assert((await stNalog()) === pred, "nobena naloga ni nastala (vsi ali nihce)");
    r = await nova(IT, "luka", { title: "Deset", assignee_user_ids: [ID.luka, ID.ana, ID.bor, ID.cene, ID.dva, ID.brisan, ID.brisan2] });
    assert(r.status === 201 && r.body.task.assignees.length === 7, "vec nosilcev prek vodje in clanov: 201", r.body);
    {
      // 10 nosilcev: dodamo se 3 clane (vsi z dostopom) -> meja 10 je dovoljena, 11 ni
      const ekstra = [];
      for (const k of ["e1", "e2", "e3"]) { const t = zeton(`${k}@outly.si`, uuid(100 + ekstra.length)); const m = await api("GET", "/me", t); ekstra.push(m.body.id); await api("PUT", A + `/sections/${IT}/access`, Z("admin"), { user_id: m.body.id, level: "member" }); }
      r = await nova(IT, "luka", { title: "Natanko 10", assignee_user_ids: [ID.luka, ID.ana, ID.bor, ID.cene, ID.dva, ID.brisan, ID.brisan2, ...ekstra] });
      assert(r.status === 201 && r.body.task.assignees.length === 10, "natanko 10 nosilcev je dovoljeno", r.body);
      await api("DELETE", `/workspace/tasks/${r.body.task.id}`, Z("luka"));
    }
    r = await nova(IT, "luka", { title: "Star: brez dostopa", assignee_user_id: ID.tujec });
    assert(r.status === 400 && r.body.error === "assignee_no_access" && r.body.field === "assignee_user_id", "star assignee_user_id brez dostopa: field assignee_user_id (kot prej)", r.body);

    console.log("\n# 3. Oblika odgovora povsod: GET naloge, razdelek, podnaloge, /mine");
    r = await nova(IT, "luka", { title: "Podnaloga", parent_task_id: N1, assignee_user_ids: [ID.dva, ID.bor] });
    const P1 = r.body.task.id;
    assert(r.status === 201 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.dva, ID.bor]) && r.body.task.parent_task_id === N1, "podnaloga z dvema nosilcema", r.body);
    r = await api("GET", `/workspace/tasks/${N1}`, Z("ana"));
    assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.bor, ID.ana, ID.cene]) && r.body.subtasks.length === 1 && JSON.stringify(ids(r.body.subtasks[0])) === JSON.stringify([ID.dva, ID.bor]), "GET naloge: assignees in subtasks[].assignees", r.body);
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    const vSez = r.body.tasks.find((x) => x.id === N1);
    assert(r.status === 200 && vSez && JSON.stringify(ids(vSez)) === JSON.stringify([ID.bor, ID.ana, ID.cene]) && r.body.tasks.every((x) => Array.isArray(x.assignees) && (x.assignee === null) === (x.assignees.length === 0)), "GET razdelka: vsaka naloga ima assignees, assignee = prvi ali null", r.body.tasks.map((x) => [x.id, x.assignee, x.assignees]));
    r = await api("GET", "/workspace/mine", Z("ana"));
    assert(r.status === 200 && r.body.tasks.some((x) => x.id === N1 && x.assignees.length === 3), "/mine: ana je druga nosilka -> naloga je na seznamu", r.body.tasks.map((x) => x.id));
    r = await api("GET", "/workspace/mine", Z("bor"));
    assert(r.body.tasks.some((x) => x.id === N1) && r.body.tasks.some((x) => x.id === P1 && x.parent && x.parent.id === N1), "/mine: bor: glavna in podnaloga", r.body.tasks.map((x) => x.id));
    r = await api("GET", "/workspace", Z("ana"));
    const myIT = r.body.sections.find((s) => s.id === IT).my_open;
    const mojih = (await pool.query("SELECT count(*)::int AS n FROM workspace_task_assignees a JOIN workspace_tasks t ON t.id=a.task_id WHERE a.user_id=$1 AND t.status<>'done' AND t.deleted_at IS NULL AND t.section_id=$2", [ID.ana, IT])).rows[0].n;
    assert(myIT === mojih && myIT >= 2, "GET /workspace my_open steje naloge, kjer sem med nosilci", [myIT, mojih]);
    r = await api("GET", "/workspace", Z("dva"));
    assert(r.body.sections.find((s) => s.id === IT).my_open >= 1, "my_open za nosilca podnaloge");

    console.log("\n# 4. PATCH assignee_user_ids: zamenja cel seznam, sistemske objave na osebo");
    r = await nova(IT, "luka", { title: "Spremembe", assignee_user_ids: [ID.ana, ID.bor] });
    const N2 = r.body.task.id;
    r = await patch(N2, "bor", { assignee_user_ids: [ID.bor, ID.cene] });   // vsak z dostopom do razdelka sme
    assert(r.status === 200 && JSON.stringify(ids(r.body.task).sort()) === JSON.stringify([ID.bor, ID.cene].sort()), "PATCH zamenja seznam (ana odstranjena, cene dodan)", r.body);
    assert((await nosilci(N2)).includes(ID.bor) && !(await nosilci(N2)).includes(ID.ana) && (await prvi(N2)) === ID.bor, "bor je ostal prvi (obdrzi mesto), stolpec = bor");
    let o = await objav(N2);
    assert(o.length === 2 && o.some((m) => m.from_user_id === null && m.to_user_id === ID.cene) && o.some((m) => m.from_user_id === ID.ana && m.to_user_id === null), "dve sistemski objavi, ena na osebo (dodan cene, odstranjena ana)", o);
    r = await api("GET", `/workspace/tasks/${N2}`, Z("bor"));
    const m1 = r.body.posts.filter((p) => p.kind === "status" && p.meta.field === "assignee");
    assert(m1.length === 2 && m1.some((p) => p.meta.from === null && p.meta.to === "cene") && m1.some((p) => p.meta.from === "ana" && p.meta.to === null), "GET: from/to imena ob branju", m1.map((p) => p.meta));
    r = await patch(N2, "bor", { assignee_user_ids: [ID.cene, ID.bor] });
    assert(r.status === 200 && (await objav(N2)).length === 2, "isti nosilci v drugem vrstnem redu: brez nove objave in brez spremembe");
    r = await patch(N2, "bor", { assignee_user_ids: [] });
    assert(r.status === 200 && r.body.task.assignees.length === 0 && r.body.task.assignee === null && (await prvi(N2)) === null && (await nosilci(N2)).length === 0, "[] odstrani vse; assignee null", r.body);
    assert((await objav(N2)).length === 4, "dve novi objavi odstranitve");
    for (const [ime, v] of [["niz", "1"], ["null", null], ["podvojeno", [ID.ana, ID.ana]], ["enajst", Array.from({ length: 11 }, (_, i) => i + 1)], ["neceli", [1.5]]]) {
      r = await patch(N2, "bor", { assignee_user_ids: v });
      assert(r.status === 400 && r.body.error === "invalid_input" && r.body.field === "assignee_user_ids", `PATCH ${ime}: 400 invalid_input`, [r.status, r.body]);
    }
    await patch(N2, "luka", { assignee_user_ids: [ID.ana, ID.bor] });
    r = await patch(N2, "luka", { assignee_user_ids: [ID.ana, ID.bor, ID.tujec] });
    assert(r.status === 400 && r.body.error === "assignee_no_access" && r.body.field === "assignee_user_ids", "PATCH: nov nosilec brez dostopa 400", r.body);
    assert(JSON.stringify((await nosilci(N2)).sort()) === JSON.stringify([ID.ana, ID.bor].sort()), "po zavrnitvi seznam nespremenjen");
    r = await patch(N2, "tujec", { assignee_user_ids: [ID.ana] });
    assert(r.status === 404, "klicatelj brez dostopa do razdelka: 404", r.status);
    r = await patch(N2, "luka", { title: "Nov naslov" });
    assert(r.status === 200 && r.body.task.assignees.length === 2, "PATCH brez assignee polj ne spremeni nosilcev");

    console.log("\n# 5. Stari odjemalec: assignee_user_id null / X prvi / X drugace");
    r = await nova(IT, "luka", { title: "Stari", assignee_user_ids: [ID.ana, ID.bor, ID.cene] });
    const N3 = r.body.task.id; const pr0 = (await objav(N3)).length;
    r = await patch(N3, "luka", { assignee_user_id: ID.ana });
    assert(r.status === 200 && r.body.task.assignees.length === 3 && (await objav(N3)).length === pr0, "X je ze prvi: brez spremembe", r.body);
    r = await patch(N3, "luka", { assignee_user_id: ID.bor });
    assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.bor]) && (await prvi(N3)) === ID.bor, "X ni prvi: seznam = [X]", r.body);
    o = await objav(N3);
    assert(o.length === pr0 + 2 && o.slice(pr0).some((m) => m.from_user_id === ID.ana && m.to_user_id === null) && o.slice(pr0).some((m) => m.from_user_id === ID.cene && m.to_user_id === null), "odstranjena ana in cene (po osebi)", o);
    r = await patch(N3, "luka", { assignee_user_id: ID.dva });
    assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.dva]), "zamenjava na drugega: [dva]");
    r = await patch(N3, "luka", { assignee_user_id: null });
    assert(r.status === 200 && r.body.task.assignees.length === 0 && r.body.task.assignee === null, "null: brez nosilcev", r.body);
    r = await patch(N3, "luka", { assignee_user_id: ID.tujec });
    assert(r.status === 400 && r.body.error === "assignee_no_access" && r.body.field === "assignee_user_id", "star polje brez dostopa: field assignee_user_id", r.body);
    r = await patch(N3, "luka", { assignee_user_ids: [ID.ana, ID.cene], assignee_user_id: ID.bor });
    assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.ana, ID.cene]), "oba podana: velja assignee_user_ids", r.body);

    console.log("\n# 6. Obvestila: assigned novim, comment vsem + avtorju, due vsakemu");
    await spi(300); await pool.query("DELETE FROM workspace_notifications");
    r = await nova(IT, "luka", { title: "Obvestila", assignee_user_ids: [ID.ana, ID.bor] });
    const N4 = r.body.task.id; naloga6 = N4;
    assert(await pocakaj(async () => (await vrstic("assigned", ID.ana)) === 1 && (await vrstic("assigned", ID.bor)) === 1), "POST: assigned obema nosilcema");
    r = await patch(N4, "luka", { assignee_user_ids: [ID.ana, ID.bor, ID.cene] }); await spi(250);
    assert(await pocakaj(async () => (await vrstic("assigned", ID.cene)) === 1), "PATCH: assigned novemu (cene)");
    assert((await vrstic("assigned", ID.ana)) === 1 && (await vrstic("assigned", ID.bor)) === 1, "obstojeca nosilca nista dobila nov assigned");
    await patch(N4, "luka", { assignee_user_ids: [ID.ana, ID.bor] }); await spi(250);
    assert((await vrstic("assigned", ID.cene)) === 1 && (await vrstic("assigned", ID.ana)) === 1, "odstranitev nosilca ne ustvari assigned");
    await pool.query("DELETE FROM workspace_notifications");
    r = await api("POST", `/workspace/tasks/${N4}/posts`, Z("dva"), { kind: "comment", body: "komentar" });
    assert(r.status === 201 && await pocakaj(async () => (await vrstic("comment", ID.ana)) === 1 && (await vrstic("comment", ID.bor)) === 1 && (await vrstic("comment", ID.luka)) === 1), "komentar tretjega: oba nosilca in avtor naloge");
    assert((await vrstic("comment", ID.cene)) === 0 && (await vrstic("comment", ID.dva)) === 0, "odstranjeni nosilec in pisec ne dobita");
    await pool.query("DELETE FROM workspace_notifications");
    await api("POST", `/workspace/tasks/${N4}/posts`, Z("ana"), { kind: "submission", body: "oddano" });
    assert(await pocakaj(async () => (await vrstic("submission", ID.bor)) === 1 && (await vrstic("submission", ID.luka)) === 1), "oddaja dela: drugemu nosilcu in avtorju");
    assert((await vrstic("submission", ID.ana)) === 0, "pisec (nosilec) ne dobi");
    await pool.query("DELETE FROM workspace_notifications");
    await api("POST", `/workspace/tasks/${N4}/posts`, Z("luka"), { kind: "note", body: "opomba" });
    assert(await pocakaj(async () => (await vrstic("note", ID.ana)) === 1 && (await vrstic("note", ID.bor)) === 1), "opomba vodje: oba nosilca");
    const obv = require("../workspace_obvestila").ustvari({ pool, push: { javniKljuc: null } });
    await pool.query("DELETE FROM workspace_notifications");
    await pool.query("UPDATE workspace_tasks SET due_date='2027-03-29' WHERE id=$1", [N4]);
    const novih = await obv.krog(new Date("2027-03-28T10:00:00Z"));
    assert(novih >= 2 && (await vrstic("due", ID.ana)) === 1 && (await vrstic("due", ID.bor)) === 1 && (await vrstic("due", ID.cene)) === 0, "due: en zapis na nosilca", novih);
    assert((await obv.krog(new Date("2027-03-28T11:00:00Z"))) === 0, "ponoven krog: brez podvojitve");
    await pool.query("UPDATE workspace_tasks SET due_date=NULL WHERE id=$1", [N4]);

    console.log("\n# 7. Prenos podatkov migracije 083 (naloge z assignee_user_id pred 083)");
    {
      const ins = await pool.query("INSERT INTO workspace_tasks (section_id, title, status, assignee_user_id, created_by) VALUES ($1, 'Stara', 'todo', $2, $3), ($1, 'Stara brez', 'todo', NULL, $3) RETURNING id", [IT, ID.ana, ID.luka]);
      assert((await nosilci(ins.rows[0].id)).length === 0, "pred migracijo naloga nima vrstice nosilca (simulacija stare baze)");
      const sql = fs.readFileSync(path.join(KOREN, "db", "migracije", "083_workspace_nosilci.sql"), "utf8");
      await pool.query(sql); await pool.query(sql);   // dvakrat: idempotentno
      assert(JSON.stringify(await nosilci(ins.rows[0].id)) === JSON.stringify([ID.ana]) && (await nosilci(ins.rows[1].id)).length === 0, "prenos: nosilec iz stolpca, brez nosilca ostane brez; dvojni zagon brez podvojitev");
      assert((await pool.query("SELECT count(*)::int AS n FROM (SELECT task_id, user_id FROM workspace_task_assignees GROUP BY 1,2 HAVING count(*) > 1) x")).rows[0].n === 0, "primarni kljuc (task_id, user_id)");
      const ix = (await pool.query("SELECT indexdef FROM pg_indexes WHERE tablename='workspace_task_assignees'")).rows.map((x) => x.indexdef).join("\n");
      assert(/\(user_id\)/.test(ix) && /task_id, user_id/.test(ix), "indeks (user_id) in PK (task_id, user_id)", ix);
      let koda = null; try { await pool.query("INSERT INTO workspace_task_assignees (task_id, user_id) VALUES (99999999, 1)"); } catch (e) { koda = e.code; }
      assert(koda === "23503", "tuji kljuc task_id -> workspace_tasks (23503)", koda);
      const fk = (await pool.query("SELECT count(*)::int AS n FROM pg_constraint WHERE conrelid='workspace_task_assignees'::regclass AND contype='f'")).rows[0].n;
      assert(fk === 1, "samo en tuji kljuc (brez FK na users)", fk);
    }

    console.log("\n# 8. DELETE /me: nosilec izbrisan, assignee_user_id = naslednji ali NULL");
    r = await nova(IT, "luka", { title: "Brisan prvi", assignee_user_ids: [ID.brisan, ID.ana, ID.bor] }); const B1 = r.body.task.id;
    r = await nova(IT, "luka", { title: "Brisan drugi", assignee_user_ids: [ID.ana, ID.brisan] }); const B2 = r.body.task.id;
    r = await nova(IT, "luka", { title: "Brisan edini", assignee_user_ids: [ID.brisan] }); const B3 = r.body.task.id;
    await patch(B2, "luka", { assignee_user_ids: [ID.ana, ID.brisan, ID.bor] });
    r = await api("DELETE", "/me", Z("brisan"), { password: "x" });
    assert(r.status === 200 || r.status === 204, "DELETE /me uspe", r.body);
    assert(JSON.stringify(await nosilci(B1)) === JSON.stringify([ID.ana, ID.bor]) && (await prvi(B1)) === ID.ana, "prvi izbrisan: assignee_user_id = naslednji (ana)", [await nosilci(B1), await prvi(B1)]);
    assert(JSON.stringify(await nosilci(B2)) === JSON.stringify([ID.ana, ID.bor]) && (await prvi(B2)) === ID.ana, "drugi izbrisan: prvi ostane");
    assert((await nosilci(B3)).length === 0 && (await prvi(B3)) === null, "edini izbrisan: NULL");
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_task_assignees WHERE user_id=$1 OR added_by=$1", [ID.brisan])).rows[0].n === 0, "nobena vrstica nosilcev ne kaze na izbrisanega (user_id, added_by)");
    r = await api("GET", `/workspace/tasks/${B1}`, Z("ana"));
    assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.ana, ID.bor]) && r.body.task.assignee.user_id === ID.ana, "GET po izbrisu: brez izbrisanega", r.body.task.assignees);

    console.log("\n# 9. Zaklepi: dostop PRED nalogo (PATCH, hkratni izbris racuna)");
    {
      r = await nova(IT, "luka", { title: "Zaklep", assignee_user_ids: [ID.ana] }); const L = r.body.task.id;
      // izbris racuna brisan2 drzi FOR UPDATE na vrstici dostopa; PATCH, ki dodaja brisan2, mora cakati na zaklepu dostopa, naloga pa med cakanjem NI zaklenjena
      const stran = await stranskaTransakcija("SELECT 1 FROM workspace_access WHERE section_id=$1 AND user_id=$2 FOR UPDATE", [IT, ID.brisan2]);
      const zahtevek = patch(L, "luka", { assignee_user_ids: [ID.ana, ID.brisan2] });
      const caka = await pocakajCakajoce(pool, 1);
      const kontrola = await stranskaTransakcija("SELECT id FROM workspace_tasks WHERE id=$1 FOR UPDATE NOWAIT", [L]).then((k) => ({ ok: true, k }), (e) => ({ ok: false, e }));
      if (kontrola.ok) await kontrola.k.konec(false);
      assert(caka && kontrola.ok, "PATCH caka na vrstici dostopa, vrstica naloge med tem NI zaklenjena (vrstni red dostop -> naloga)", [caka, kontrola.ok]);
      await pool.query("SELECT 1");
      await stran.c.query("DELETE FROM workspace_access WHERE section_id=$1 AND user_id=$2", [IT, ID.brisan2]);
      await stran.konec(true);
      r = await zahtevek;
      assert(r.status === 400 && r.body.error === "assignee_no_access" && r.body.field === "assignee_user_ids" && (await nosilci(L)).length === 1, "po izbrisu dostopa: dodelitev zavrnjena, nosilcev ni vec", [r.status, r.body]);
      // istocasen izbris racuna dveh nosilcev in PATCH nalog: brez zastoja
      r = await nova(IT, "luka", { title: "Hkrati", assignee_user_ids: [ID.ana, ID.bor, ID.cene] }); const H = r.body.task.id;
      const sk = [];
      for (let i = 0; i < 4; i++) sk.push(patch(H, "luka", { assignee_user_ids: i % 2 ? [ID.ana, ID.bor] : [ID.cene, ID.dva, ID.ana] }));
      const rez = await Promise.all(sk);
      assert(rez.every((x) => x.status === 200), "sociasni PATCH-i: vsi 200, brez zastoja", rez.map((x) => x.status));
      const fin = await nosilci(H);
      assert(fin.length === new Set(fin).size && (await prvi(H)) === (fin.length ? fin[0] : null), "po sociasnih PATCH-ih: brez podvojitev, stolpec = prvi", [fin, await prvi(H)]);
    }

    console.log("\n# 11. Stara instanca (med deployem / po vrnitvi): zapise samo stolpec assignee_user_id, tabela je prazna");
    {
      const samoStolpec = async (id, u) => { await pool.query("DELETE FROM workspace_task_assignees WHERE task_id=$1", [id]); await pool.query("UPDATE workspace_tasks SET assignee_user_id=$2 WHERE id=$1", [id, u]); };
      r = await nova(IT, "luka", { title: "Stolpec", assignee_user_ids: [ID.ana] }); const F = r.body.task.id;
      await samoStolpec(F, ID.bor);
      r = await api("GET", `/workspace/tasks/${F}`, Z("ana"));
      assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.bor]) && r.body.task.assignee.user_id === ID.bor, "GET: prazna tabela + stolpec = edini nosilec", r.body.task);
      r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
      assert(JSON.stringify(ids(r.body.tasks.find((x) => x.id === F))) === JSON.stringify([ID.bor]), "GET razdelka: nosilec iz stolpca");
      r = await api("GET", "/workspace/mine", Z("bor"));
      assert(r.body.tasks.some((x) => x.id === F && x.assignees.length === 1), "/mine: naloga je na seznamu nosilca iz stolpca");
      r = await api("GET", "/workspace/mine", Z("ana"));
      assert(!r.body.tasks.some((x) => x.id === F), "/mine: prejsnji nosilec (samo v tabeli, ki je prazna) je ni vec");
      const pricakovano = async (u) => (await pool.query(
        `SELECT count(*)::int AS n FROM workspace_tasks t WHERE t.section_id=$2 AND t.deleted_at IS NULL AND t.status<>'done'
           AND (EXISTS (SELECT 1 FROM workspace_task_assignees a WHERE a.task_id=t.id AND a.user_id=$1) OR (t.assignee_user_id=$1 AND NOT EXISTS (SELECT 1 FROM workspace_task_assignees a WHERE a.task_id=t.id)))`, [u, IT])).rows[0].n;
      r = await api("GET", "/workspace", Z("bor"));
      assert(r.body.sections.find((x) => x.id === IT).my_open === await pricakovano(ID.bor) && (await pricakovano(ID.bor)) >= 1, "my_open steje tudi nalogo iz stolpca", [r.body.sections.find((x) => x.id === IT).my_open, await pricakovano(ID.bor)]);
      naloga6 = F; await pool.query("DELETE FROM workspace_notifications");
      await api("POST", `/workspace/tasks/${F}/posts`, Z("dva"), { kind: "comment", body: "k" });
      assert(await pocakaj(async () => (await vrstic("comment", ID.bor)) === 1 && (await vrstic("comment", ID.luka)) === 1), "komentar: nosilec iz stolpca dobi obvestilo");
      const obv2 = require("../workspace_obvestila").ustvari({ pool, push: { javniKljuc: null } });
      await pool.query("DELETE FROM workspace_notifications"); await pool.query("UPDATE workspace_tasks SET due_date='2027-04-10' WHERE id=$1", [F]);
      await obv2.krog(new Date("2027-04-09T10:00:00Z"));
      assert((await vrstic("due", ID.bor)) === 1, "due: nosilec iz stolpca dobi opomnik");
      await pool.query("UPDATE workspace_tasks SET due_date=NULL WHERE id=$1", [F]);
      // PATCH: obstojeci seznam = stolpec; samo cene je NOV, bor se zapise kot prvi
      await pool.query("DELETE FROM workspace_notifications");
      const pr = (await objav(F)).length;
      r = await patch(F, "luka", { assignee_user_ids: [ID.bor, ID.cene] });
      assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.bor, ID.cene]), "PATCH [bor, cene]: bor ostane prvi", r.body);
      o = (await objav(F)).slice(pr);
      assert(o.length === 1 && o[0].from_user_id === null && o[0].to_user_id === ID.cene, "samo ena objava: dodan cene (bor ni »nov«)", o);
      assert(JSON.stringify(await nosilci(F)) === JSON.stringify([ID.bor, ID.cene]) && (await prvi(F)) === ID.bor, "tabela zdaj vsebuje oba, stolpec = bor");
      await spi(300);
      assert((await vrstic("assigned", ID.cene)) === 1 && (await vrstic("assigned", ID.bor)) === 0, "assigned samo cene");
      // star odjemalec: X je ze (edini) nosilec iz stolpca -> brez spremembe; null -> odstrani
      r = await nova(IT, "luka", { title: "Stolpec 2", assignee_user_ids: [ID.ana] }); const F2 = r.body.task.id;
      await samoStolpec(F2, ID.bor);
      const pr2 = (await objav(F2)).length;
      r = await patch(F2, "luka", { assignee_user_id: ID.bor });
      assert(r.status === 200 && JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.bor]) && (await objav(F2)).length === pr2, "star X = stolpec: nosilec ostane, brez nove objave", r.body);
      r = await patch(F2, "luka", { assignee_user_id: null });
      o = (await objav(F2)).slice(pr2);
      assert(r.status === 200 && r.body.task.assignees.length === 0 && (await prvi(F2)) === null && o.length === 1 && o[0].from_user_id === ID.bor && o[0].to_user_id === null, "star null: odstranjen nosilec iz stolpca (ena objava)", [r.body, o]);
      // neskladje: tabela [ana], stolpec bor (zamenjava A->B prek stare kode) -> velja tabela
      r = await nova(IT, "luka", { title: "Neskladje", assignee_user_ids: [ID.ana] }); const F3 = r.body.task.id;
      await pool.query("UPDATE workspace_tasks SET assignee_user_id=$2 WHERE id=$1", [F3, ID.bor]);
      r = await api("GET", `/workspace/tasks/${F3}`, Z("ana"));
      assert(JSON.stringify(ids(r.body.task)) === JSON.stringify([ID.ana]), "neskladje: velja tabela", r.body.task.assignees);
    }

    console.log("\n# 12. Izbris racuna nosilca hkrati s PATCH/POST z vec nosilci (brez zastoja 40P01)");
    {
      const idsIzbrisani = [];
      for (let krog = 0; krog < 2; krog++) {   // DELETE /me ima omejevalnik 5/h (brisan v razdelku 8 + 2 na krog)
        const U = [];
        for (let i = 0; i < 4; i++) {
          const t = zeton(`r${krog}u${i}@outly.si`, uuid(200 + krog * 10 + i)); const m = await api("GET", "/me", t); U.push({ t, id: m.body.id });
          await api("PUT", A + `/sections/${IT}/access`, Z("admin"), { user_id: m.body.id, level: "member" });
        }
        const ra = (await nova(IT, "luka", { title: "Tekma 1", assignee_user_ids: [U[0].id, U[1].id, U[2].id] })).body.task.id;
        const rb = (await nova(IT, "luka", { title: "Tekma 2", assignee_user_ids: [U[0].id, U[3].id] })).body.task.id;
        const zahtevki = [
          api("DELETE", "/me", U[0].t, { password: "x" }), api("DELETE", "/me", U[1].t, { password: "x" }),
          patch(ra, "luka", { assignee_user_ids: [U[0].id, U[1].id, U[3].id] }), patch(rb, "ana", { assignee_user_ids: [U[3].id, U[0].id, U[2].id] }),
          nova(IT, "bor", { title: "Tekma 3", assignee_user_ids: [U[0].id, U[2].id, U[3].id] }), nova(IT, "bor", { title: "Tekma 4", assignee_user_ids: [U[1].id, U[3].id] }),
          patch(ra, "luka", { assignee_user_ids: [U[2].id, U[1].id] }),
        ];
        const rez = await Promise.all(zahtevki);
        assert(rez.slice(0, 2).every((x) => x.status === 200 || x.status === 204), `krog ${krog}: oba izbrisa racuna uspesna`, rez.slice(0, 2).map((x) => x.status));
        assert(rez.slice(2).every((x) => [200, 201, 400].includes(x.status) && (x.status !== 400 || x.body.error === "assignee_no_access")), `krog ${krog}: PATCH/POST 200/201 ali 400 assignee_no_access (nikoli 500)`, rez.slice(2).map((x) => [x.status, x.body.error]));
        idsIzbrisani.push(U[0].id, U[1].id);
      }
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_task_assignees WHERE user_id = ANY($1::int[])", [idsIzbrisani])).rows[0].n === 0, "po koncu ni vrstice izbrisanih uporabnikov v tabeli nosilcev");
      assert((await pool.query(`SELECT count(*)::int AS n FROM workspace_tasks t WHERE t.assignee_user_id IS DISTINCT FROM
        (SELECT a.user_id FROM workspace_task_assignees a WHERE a.task_id = t.id ORDER BY a.created_at, a.user_id LIMIT 1)
        AND EXISTS (SELECT 1 FROM workspace_task_assignees a WHERE a.task_id = t.id) AND t.title <> 'Neskladje'`)).rows[0].n === 0, "stolpec assignee_user_id = prvi nosilec za vse naloge z nosilci");
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE assignee_user_id = ANY($1::int[])", [idsIzbrisani])).rows[0].n === 0, "noben stolpec ne kaze na izbrisanega");
      assert(!/40P01|deadlock|zastoj/i.test(log), "dnevnik procesa brez zastoja", log.split("\n").filter((x) => /40P01|deadlock/i.test(x)).slice(0, 3));
      // added_by izbrisanega, ki ga je tekma pustila: delavec ga pocisti (kot actor_user_id obvestil)
      const T0 = (await nova(IT, "luka", { title: "added_by", assignee_user_ids: [ID.ana] })).body.task.id;
      await pool.query("UPDATE workspace_task_assignees SET added_by = 99999999 WHERE task_id=$1", [T0]);
      const obv3 = require("../workspace_obvestila").ustvari({ pool, push: { javniKljuc: null } });
      await obv3.krog(new Date("2027-04-09T02:00:00Z"));
      assert((await pool.query("SELECT added_by FROM workspace_task_assignees WHERE task_id=$1", [T0])).rows[0].added_by === null, "delavec: added_by neobstojecega uporabnika -> NULL");
      assert((await pool.query("SELECT added_by FROM workspace_task_assignees WHERE task_id=$1", [T0])).rowCount === 1, "vrstica nosilca ostane");
      // #468 N5: vrstica, ki jo prav zdaj drzi druga transakcija (PATCH), delavca ne ustavi (brez cakanja, brez moznosti 40P01); pocisti jo naslednji krog
      const T1 = (await nova(IT, "luka", { title: "added_by zaklenjena", assignee_user_ids: [ID.ana, ID.bor] })).body.task.id;
      await pool.query("UPDATE workspace_task_assignees SET added_by = 99999999 WHERE task_id=$1", [T1]);
      const added = async () => (await pool.query("SELECT added_by FROM workspace_task_assignees WHERE task_id=$1 ORDER BY user_id = $2", [T1, ID.ana])).rows.map((x) => x.added_by);
      const drzi = await pool.connect();
      try {
        await drzi.query("BEGIN");
        await drzi.query("SELECT 1 FROM workspace_task_assignees WHERE task_id=$1 AND user_id=$2 FOR UPDATE", [T1, ID.ana]);
        const napaka = await obv3.krog(new Date("2027-04-09T02:00:00Z")).then(() => null, (e) => e.code || e.message);
        assert(napaka === null, "delavec: zaklenjena vrstica nosilca ga ne ustavi", napaka);
        assert(JSON.stringify(await added()) === JSON.stringify([null, 99999999]), "delavec: prosta vrstica pociscena, zaklenjena preskocena", await added());
      } finally { await drzi.query("ROLLBACK").catch(() => {}); drzi.release(); }
      await obv3.krog(new Date("2027-04-09T02:00:00Z"));
      assert(JSON.stringify(await added()) === JSON.stringify([null, null]), "delavec: naslednji krog pocisti se preskoceno vrstico", await added());
    }

    console.log("\n# 13. Obstojeci nosilec brez dostopa ostane, ko PATCH seznam ohrani");
    {
      r = await nova(IT, "luka", { title: "Brez dostopa", assignee_user_ids: [ID.ana, ID.dva] }); const K = r.body.task.id;
      await pool.query("DELETE FROM workspace_access WHERE section_id=$1 AND user_id=$2", [IT, ID.dva]);
      const prK = (await objav(K)).length;
      r = await patch(K, "luka", { assignee_user_ids: [ID.dva, ID.ana, ID.bor] });
      assert(r.status === 200 && JSON.stringify((await nosilci(K)).sort()) === JSON.stringify([ID.ana, ID.dva, ID.bor].sort()), "dva (brez dostopa) ostane, bor je dodan", r.body);
      o = (await objav(K)).slice(prK);
      assert(o.length === 1 && o[0].to_user_id === ID.bor, "objava samo za novega (bor)", o);
      r = await patch(K, "luka", { assignee_user_ids: [ID.ana, ID.bor, ID.tujec] });
      assert(r.status === 400 && r.body.error === "assignee_no_access", "nov brez dostopa ostane zavrnjen", r.body);
      r = await patch(K, "luka", { assignee_user_ids: [ID.ana] });
      assert(r.status === 200 && JSON.stringify(await nosilci(K)) === JSON.stringify([ID.ana]), "nosilca brez dostopa je mogoce odstraniti", r.body);
      await dostop(IT, "dva", "member");
    }

    console.log("\n# 10. Varnost in higiena");
    const izvor = fs.readFileSync(path.join(KOREN, "workspace.js"), "utf8");
    assert(!/skenPool|requireAuthSken/.test(izvor.split("\n").filter((v) => !/^\s*(\/\/|\*|\/\*)/.test(v)).join("\n")), "workspace.js (brez komentarjev) ne uporablja skenPool");
    assert(!/(Server error|stack|at .*\.js:\d+)/.test(JSON.stringify((await nova(IT, "luka", { title: "x", assignee_user_ids: "a'; DROP TABLE x;--" })).body)), "napake ne razkrijejo sledi sklada");
    r = await api("GET", "/workspace/mine", null);
    assert(r.status === 401, "brez zetona 401");
    assert(!/\[napaka\] nepricakovana/.test(log), "dnevnik procesa brez nepricakovanih napak", log.split("\n").filter((x) => /nepricakovana/.test(x)).slice(0, 3));
  } catch (e) {
    fail++; console.log("  ✗ izjema v testu:", e && e.stack || e);
  } finally {
    srv.kill(); jwksServer.close(); await pool.end().catch(() => {});
  }
  console.log(`\n${ok} ok, ${fail} napak`);
  process.exit(fail ? 1 : 0);
})();
