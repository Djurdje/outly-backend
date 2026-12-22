#!/usr/bin/env node
/**
 * Test Delovnega prostora v2: podnaloge in prioriteta (migracija 081, I75, outly-backend#461).
 * Pokriva: privzeta prioriteta in star odjemalec brez novih polj, validacija prioritete, PATCH prioritete (avtor/vodja, sistemska objava), podnaloga v drugem razdelku /
 * pod podnalogo / pod izbrisano nadrejeno / neobstojeca nadrejena (enak odgovor, brez razkritja), meja 100 (tudi sociasni zahtevki), razvrscanje glavnih nalog,
 * stevca podnalog, GET naloge (subtasks / parent), GET /mine, GET /workspace (counts, my_open), kaskadni mehki izbris, DELETE /me, indeksi, brez skenPool.
 * Zagon: DATABASE_URL="postgres://postgres:postgres@localhost:5432/outly_test" node _testi/test_workspace_podnaloge.js
 * Lasten JWKS (port 6481) in backend (port 6480); TRUNCATE na zacetku.
 */
const crypto = require("crypto");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { Pool, Client } = require("pg");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6480, JWKS_PORT = 6481, BASE = `http://127.0.0.1:${PORT}`;
const KOREN = path.join(__dirname, "..");

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const KID = "test-kid-workspace-podnaloge";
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
  await pool.query("TRUNCATE omejitve, admin_dejanja, workspace_posts, workspace_tasks, workspace_access, workspace_sections, club_invites, club_members, event_favorites, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
  await new Promise((r) => jwksServer.listen(JWKS_PORT, r));
  const srv = spawn("node", ["index.js"], { cwd: KOREN, env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test",
    WORKSPACE_PISANJE_NA_URO: "5000", WORKSPACE_ZAKLEP_MS: "30000", BRISANJE_ZAKLEP_MS: "30000" }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", (d) => log += d); srv.stderr.on("data", (d) => log += d);
  for (let i = 0; i < 80; i++) { try { await fetch(BASE + "/"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }

  try {
    const T = {}, ID = {};
    const imena = ["admin", "luka", "ana", "bor", "cene", "tujec", "brisan"];
    imena.forEach((k, i) => { T[k] = zeton(`${k}@outly.si`, uuid(i + 1)); });
    for (const k of imena) { const r = await api("GET", "/me", T[k]); ID[k] = r.body.id; }
    await pool.query("UPDATE users SET role='admin' WHERE email='admin@outly.si'");
    const Z = (k) => T[k];
    const A = "/admin/api/workspace";
    const razdelek = async (ime, sort) => (await api("POST", A + "/sections", Z("admin"), { name: ime, sort_order: sort })).body.section.id;
    const IT = await razdelek("IT", 1), EV = await razdelek("Eventi", 2);
    const dostop = (sec, k, level) => api("PUT", A + `/sections/${sec}/access`, Z("admin"), { user_id: ID[k], level });
    await dostop(IT, "luka", "lead"); await dostop(IT, "ana", "member"); await dostop(IT, "bor", "member"); await dostop(IT, "brisan", "member");
    await dostop(EV, "luka", "lead"); await dostop(EV, "cene", "member"); await dostop(EV, "ana", "member");
    const nova = (sec, k, b) => api("POST", `/workspace/sections/${sec}/tasks`, Z(k), b);

    console.log("\n# 1. Star odjemalec (brez novih polj) deluje kot prej, nova polja so privzeta");
    let r = await nova(IT, "ana", { title: "Glavna A", body: "Opis" });
    assert(r.status === 201 && r.body.task.priority === "normal" && r.body.task.parent_task_id === null && r.body.task.subtasks_total === 0 && r.body.task.subtasks_done === 0, "POST brez priority/parent_task_id: normal, null, 0/0", r.body);
    assert(["id", "title", "status", "assignee", "due_date", "created_by", "created_at", "updated_at", "posts_count", "has_note", "section_id", "section_name", "body"].every((k) => k in r.body.task), "v1 polja ostanejo v odgovoru", Object.keys(r.body.task));
    const M = r.body.task.id;
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("bor"), { status: "doing" });
    assert(r.status === 200 && r.body.task.status === "doing" && r.body.task.priority === "normal", "PATCH samo status (star odjemalec): 200", r.body);
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("bor"), { title: "Glavna A", body: "Opis", due_date: null, status: "doing", assignee_user_id: null });
    assert(r.status === 200, "PATCH s celo v1 nalogo brez priority: 200 (ni 403)", r.body);
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    assert(r.status === 200 && r.body.tasks.length === 1 && r.body.tasks[0].id === M && r.body.tasks[0].priority === "normal", "GET razdelka: v1 oblika", r.body);

    console.log("\n# 2. Prioriteta: validacija, privzeta, nastavitev ob ustvarjanju");
    for (const [ime, v] of [["neznan niz", "zelo"], ["stevilo", 2], ["prazen niz", ""], ["velike crke", "URGENT"], ["null", null], ["seznam", ["low"]], ["objekt", {}]]) {
      r = await nova(IT, "ana", { title: "x", priority: v });
      assert(r.status === 400 && r.body.error === "invalid_input" && r.body.field === "priority", `priority ${ime}: 400 invalid_input field priority`, [r.status, r.body]);
    }
    for (const p of ["low", "normal", "high", "urgent"]) {
      r = await nova(IT, "ana", { title: "P " + p, priority: p });
      assert(r.status === 201 && r.body.task.priority === p, `priority ${p} ob ustvarjanju`, r.body);
      await api("DELETE", `/workspace/tasks/${r.body.task.id}`, Z("ana"));
    }
    assert((await pool.query("SELECT priority FROM workspace_tasks WHERE id=$1", [M])).rows[0].priority === 1, "v bazi je normal = 1 (SMALLINT)");

    console.log("\n# 3. PATCH prioritete: avtor ali vodja, sistemska objava");
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("bor"), { priority: "high" });
    assert(r.status === 403 && r.body.error === "forbidden", "clan, ki ni avtor: priority 403 forbidden", r.body);
    assert((await pool.query("SELECT priority FROM workspace_tasks WHERE id=$1", [M])).rows[0].priority === 1, "po zavrnitvi prioriteta ostane");
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("bor"), { priority: "normal", status: "review" });
    assert(r.status === 200 && r.body.task.status === "review", "clan poslje enako prioriteto + status: 200 (enaka vrednost se ne steje kot urejanje)", r.body);
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("ana"), { priority: "high" });
    assert(r.status === 200 && r.body.task.priority === "high", "avtor spremeni prioriteto", r.body);
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("luka"), { priority: "urgent" });
    assert(r.status === 200 && r.body.task.priority === "urgent", "vodja spremeni prioriteto", r.body);
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("admin"), { priority: "low" });
    assert(r.status === 200 && r.body.task.priority === "low", "admin (vodja povsod) spremeni prioriteto");
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("ana"), { priority: "low" });
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("ana"), { priority: "nujno" });
    assert(r.status === 400 && r.body.field === "priority", "PATCH neveljavna prioriteta: 400", r.body);
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("tujec"), { priority: "high" });
    assert(r.status === 404 && r.body.error === "not_found", "tujec: PATCH priority 404", r.body);
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("ana"), { priority: "normal" });
    r = await api("GET", `/workspace/tasks/${M}`, Z("ana"));
    const pr = r.body.posts.filter((p) => p.kind === "status" && p.meta.field === "priority");
    assert(pr.length === 4 && JSON.stringify(pr.map((p) => [p.meta.from, p.meta.to])) === JSON.stringify([["normal", "high"], ["high", "urgent"], ["urgent", "low"], ["low", "normal"]]), "sistemske objave meta { field: priority, from, to } po vrsti (isti vrednosti ne ustvarita objave)", pr.map((p) => p.meta));
    assert(pr.every((p) => p.body === "" && Object.keys(p.meta).sort().join() === "field,from,to"), "objava prioritete: prazen body, meta samo field/from/to");
    assert(r.body.task.priority === "normal", "GET naloge: priority normal");

    console.log("\n# 4. Podnaloge: ustvarjanje in odgovor");
    r = await nova(IT, "bor", { title: "Podnaloga 1", parent_task_id: M, priority: "high", assignee_user_id: ID.bor, due_date: "2026-12-30" });
    assert(r.status === 201 && r.body.task.parent_task_id === M && r.body.task.priority === "high" && r.body.task.parent && r.body.task.parent.id === M && r.body.task.parent.title === "Glavna A" && r.body.task.section_id === IT, "podnaloga: parent_task_id, priority, parent { id, title }, isti razdelek", r.body);
    const S1 = r.body.task.id;
    r = await nova(IT, "ana", { title: "Podnaloga 2", parent_task_id: M });
    assert(r.status === 201 && r.body.task.priority === "normal" && r.body.task.parent_task_id === M, "podnaloga brez priority: normal", r.body);
    const S2 = r.body.task.id;
    r = await nova(IT, "ana", { title: "Podnaloga 3", parent_task_id: M, priority: "urgent", status: "done" });
    const S3 = r.body.task.id;
    assert(r.status === 201 && (await pool.query("SELECT done_at FROM workspace_tasks WHERE id=$1", [S3])).rows[0].done_at !== null, "podnaloga s statusom done");
    r = await nova(IT, "ana", { title: "Z null", parent_task_id: null });
    assert(r.status === 201 && r.body.task.parent_task_id === null, "parent_task_id: null = glavna naloga");
    await api("DELETE", `/workspace/tasks/${r.body.task.id}`, Z("ana"));

    console.log("\n# 5. Podnaloga: zavrnitve (400 field parent_task_id)");
    const napaka = (rr, kaj) => assert(rr.status === 400 && rr.body.error === "invalid_input" && rr.body.field === "parent_task_id", kaj, [rr.status, rr.body]);
    napaka(await nova(EV, "luka", { title: "Tuj razdelek", parent_task_id: M }), "podnaloga v drugem razdelku kot nadrejena: 400");
    const neobstojec = await nova(IT, "ana", { title: "x", parent_task_id: 999999 });
    napaka(neobstojec, "neobstojeca nadrejena: 400");
    const drugRazdelek = await nova(EV, "luka", { title: "x", parent_task_id: M });
    assert(JSON.stringify(drugRazdelek.body) === JSON.stringify(neobstojec.body), "nadrejena v drugem razdelku in neobstojeca: enak odgovor (obstoj naloge se ne razkrije)", [drugRazdelek.body, neobstojec.body]);
    napaka(await nova(IT, "ana", { title: "Pod podnalogo", parent_task_id: S1 }), "podnaloga pod podnalogo: 400");
    for (const v of ["abc", 0, -1, 1.5, "1", true, [], {}]) napaka(await nova(IT, "ana", { title: "x", parent_task_id: v }), `parent_task_id ${JSON.stringify(v)}: 400`);
    r = await nova(IT, "ana", { title: "Za izbris" });
    const MD = r.body.task.id;
    assert((await api("DELETE", `/workspace/tasks/${MD}`, Z("ana"))).status === 204, "izbris glavne");
    napaka(await nova(IT, "ana", { title: "Pod izbrisano", parent_task_id: MD }), "nadrejena izbrisana: 400");
    r = await nova(IT, "tujec", { title: "x", parent_task_id: M });
    assert(r.status === 404 && r.body.error === "not_found", "tujec brez dostopa: 404 (ne 400)", r.body);
    r = await api("PATCH", `/workspace/tasks/${S2}`, Z("ana"), { parent_task_id: null, title: "Podnaloga 2" });
    assert(r.status === 200 && r.body.task.parent_task_id === M, "PATCH ne spreminja parent_task_id (prezre)", r.body);
    r = await api("PATCH", `/workspace/tasks/${S2}`, Z("ana"), { parent_task_id: S1 });
    assert(r.status === 200 && (await pool.query("SELECT parent_task_id FROM workspace_tasks WHERE id=$1", [S2])).rows[0].parent_task_id === M, "PATCH s parent_task_id druge naloge: v bazi ostane");
    r = await api("PATCH", `/workspace/tasks/${M}`, Z("ana"), { parent_task_id: S1 });
    assert(r.status === 200 && r.body.task.parent_task_id === null, "PATCH glavne s parent_task_id: glavna ostane glavna (ni cikla)", r.body);

    console.log("\n# 6. Meja 100 podnalog (tudi sociasno), izbrisane se ne stejejo");
    r = await nova(IT, "ana", { title: "Glavna z mejo" });
    const MM = r.body.task.id;
    await pool.query("INSERT INTO workspace_tasks (section_id, title, parent_task_id, created_by) SELECT $1, 'p' || g, $2, $3 FROM generate_series(1, 99) g", [IT, MM, ID.ana]);
    // Deterministicno prepletanje: stranska transakcija drzi FOR UPDATE na glavni; vsi 4 zahtevki se ustavijo (brez zaklepa nadrejene: po preverjeni meji 99 pri vstavljanju,
    // z zaklepom: ze pri zaklepu nadrejene). Ko jih sprostimo, brez FOR NO KEY UPDATE vsi 4 vstavijo (103 podnalog), z njim se vrstijo in uspe natanko 1.
    const stran = await stranskaTransakcija("SELECT id FROM workspace_tasks WHERE id = $1 FOR UPDATE", [MM]);
    const zahtevki = [1, 2, 3, 4].map((i) => nova(IT, ["ana", "bor", "luka", "ana"][i - 1], { title: "Sociasna " + i, parent_task_id: MM }));
    assert(await pocakajCakajoce(pool, 4), "vsi 4 sociasni zahtevki cakajo na zaklepu (prepletanje vsiljeno)", await cakajoci(pool));
    await stran.konec(true);
    const sociasno = await Promise.all(zahtevki);
    assert(sociasno.filter((x) => x.status === 201).length === 1 && sociasno.filter((x) => x.status === 400 && x.body.field === "parent_task_id").length === 3, "99 + 4 sociasni (vsiljeno prepletanje): natanko 1 uspe, 3 dobijo 400 parent_task_id", sociasno.map((x) => x.status));
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE parent_task_id=$1 AND deleted_at IS NULL", [MM])).rows[0].n === 100, "v bazi tocno 100 podnalog");
    r = await nova(IT, "ana", { title: "101.", parent_task_id: MM });
    napaka(r, "101. podnaloga: 400");
    assert(/100/.test(String(r.body.message)), "sporocilo omenja mejo 100", r.body);
    const prva = sociasno.find((x) => x.status === 201).body.task.id;
    assert((await api("DELETE", `/workspace/tasks/${prva}`, Z("ana"))).status === 204 || (await api("DELETE", `/workspace/tasks/${prva}`, Z("luka"))).status === 204, "izbris ene podnaloge");
    r = await nova(IT, "ana", { title: "Spet ena", parent_task_id: MM });
    assert(r.status === 201, "po izbrisu podnaloge je spet prostor (izbrisane se ne stejejo)", r.body);
    r = await api("GET", `/workspace/tasks/${MM}`, Z("ana"));
    assert(r.status === 200 && r.body.subtasks.length === 100 && r.body.task.subtasks_total === 100, "GET glavne: 100 podnalog (meja izpisa = meja podnalog)", [r.status, r.body.subtasks && r.body.subtasks.length]);
    await api("DELETE", `/workspace/tasks/${MM}`, Z("ana"));

    console.log("\n# 7. GET /workspace/sections/:id: samo glavne, stevca, razvrscanje");
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    const glavneIT = r.body.tasks;
    assert(r.status === 200 && glavneIT.every((t) => t.parent_task_id === null) && !glavneIT.some((t) => [S1, S2, S3].includes(t.id)), "razdelek vrne samo glavne naloge", glavneIT.map((t) => [t.id, t.parent_task_id]));
    const mm = glavneIT.find((t) => t.id === M);
    assert(mm && mm.subtasks_total === 3 && mm.subtasks_done === 1, "glavna: subtasks_total 3, subtasks_done 1", mm);
    await api("DELETE", `/workspace/tasks/${S2}`, Z("ana"));
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    const mm2 = r.body.tasks.find((t) => t.id === M);
    assert(mm2.subtasks_total === 2 && mm2.subtasks_done === 1, "izbrisana podnaloga se ne steje: 2 / 1", mm2);
    await api("PATCH", `/workspace/tasks/${S1}`, Z("bor"), { status: "done" });
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    assert(r.body.tasks.find((t) => t.id === M).subtasks_done === 2, "podnaloga na done: subtasks_done 2");

    // razvrscanje v Eventih
    const e = {};
    const dodaj = async (k, b) => { const x = await nova(EV, "luka", b); e[k] = x.body.task.id; return x; };
    await dodaj("A", { title: "A normalna brez roka" });
    await dodaj("B", { title: "B nujna brez roka", priority: "urgent" });
    await dodaj("C", { title: "C normalna 12-20", due_date: "2026-12-20" });
    await dodaj("D", { title: "D visoka 12-25", priority: "high", due_date: "2026-12-25" });
    await dodaj("E", { title: "E normalna 12-10", due_date: "2026-12-10" });
    await dodaj("F", { title: "F nujna 12-30", priority: "urgent", due_date: "2026-12-30" });
    await dodaj("G", { title: "G normalna brez roka (po A)" });
    await dodaj("H", { title: "H nizka 12-01", priority: "low", due_date: "2026-12-01" });
    await dodaj("I", { title: "I nujna 12-05", priority: "urgent", due_date: "2026-12-05" });
    r = await api("GET", `/workspace/sections/${EV}`, Z("luka"));
    const vrstni = r.body.tasks.map((t) => Object.keys(e).find((k) => e[k] === t.id)).join("");
    assert(vrstni === "IFBDECAGH", "vrstni red: nujno (rok narascajoce, brez roka zadaj), visoka, normalna (rok, brez roka po id), nizka", vrstni);
    await api("PATCH", `/workspace/tasks/${e.G}`, Z("luka"), { status: "done" });
    r = await api("GET", `/workspace/sections/${EV}`, Z("luka"));
    assert(r.body.tasks.length === 9 && r.body.tasks.some((t) => t.id === e.G && t.status === "done"), "done naloge so se vedno na seznamu (meje kot v v1)");
    const primerjaj = (a, b) => (b.priority_n - a.priority_n) || ((a.due_date === null) - (b.due_date === null)) || (a.due_date === b.due_date ? 0 : a.due_date < b.due_date ? -1 : 1) || a.id - b.id;
    const stN = { low: 0, normal: 1, high: 2, urgent: 3 };
    const sez = r.body.tasks.map((t) => ({ ...t, priority_n: stN[t.priority] }));
    assert(sez.every((t, i) => i === 0 || primerjaj(sez[i - 1], t) <= 0), "celoten seznam (tudi done) po pogodbi: prioriteta, rok, id", sez.map((t) => t.id));
    // meja done: 100 zadnjih + odprte
    await pool.query("INSERT INTO workspace_tasks (section_id, title, status, done_at, created_by) SELECT $1, 'd' || g, 'done', NOW() - (g || ' minutes')::interval, $2 FROM generate_series(1, 130) g", [EV, ID.luka]);
    r = await api("GET", `/workspace/sections/${EV}`, Z("luka"));
    assert(r.body.tasks.filter((t) => t.status === "done").length === 100 && r.body.tasks.filter((t) => t.status !== "done").length === 8, "meja zakljucenih 100 kot v v1 (odprte vse)", r.body.tasks.length);
    await pool.query("DELETE FROM workspace_tasks WHERE title LIKE 'd%' AND section_id = $1", [EV]);

    console.log("\n# 8. GET /workspace/tasks/:id: subtasks in parent");
    r = await api("GET", `/workspace/tasks/${M}`, Z("bor"));
    assert(r.status === 200 && Array.isArray(r.body.subtasks) && r.body.subtasks.length === 2 && !("parent" in r.body.task) && r.body.task.subtasks_total === 2 && r.body.task.subtasks_done === 2, "glavna: subtasks (2), brez parent", r.body);
    const st = r.body.subtasks;
    assert(st[0].id === S3 && st[1].id === S1, "podnaloge razvrscene (nujna S3 pred visoko S1)", st.map((x) => [x.id, x.priority]));
    assert(st.every((x) => x.parent_task_id === M && "priority" in x && "status" in x && "assignee" in x && "due_date" in x && "posts_count" in x && x.parent.id === M), "podnaloga: ista oblika kot naloga", st[0]);
    r = await api("GET", `/workspace/tasks/${S1}`, Z("bor"));
    assert(r.status === 200 && r.body.task.parent_task_id === M && r.body.task.parent.id === M && r.body.task.parent.title === "Glavna A" && !("subtasks" in r.body), "podnaloga: parent { id, title }, brez subtasks", r.body.task);
    assert(r.body.can && r.body.can.edit === true, "podnaloga: can po istih pravilih (bor je avtor)");
    r = await api("GET", `/workspace/tasks/${S1}`, Z("tujec"));
    assert(r.status === 404, "tujec: podnaloga 404");
    r = await api("GET", `/workspace/tasks/${S1}`, Z("cene"));
    assert(r.status === 404, "dostop samo do drugega razdelka: podnaloga 404");
    r = await api("POST", `/workspace/tasks/${S1}/posts`, Z("ana"), { kind: "comment", body: "Komentar na podnalogi" });
    assert(r.status === 201, "objava na podnalogi");
    r = await api("PATCH", `/workspace/tasks/${S1}`, Z("bor"), { status: "doing" });
    r = await api("GET", `/workspace/tasks/${S1}`, Z("bor"));
    assert(r.body.posts.some((p) => p.kind === "comment") && r.body.posts.some((p) => p.kind === "status" && p.meta.field === "status"), "objave in sistemske objave delujejo na podnalogi");
    r = await api("PATCH", `/workspace/tasks/${S1}`, Z("ana"), { priority: "low" });
    assert(r.status === 403, "clan, ki ni avtor podnaloge: priority 403");
    r = await api("PATCH", `/workspace/tasks/${S1}`, Z("luka"), { priority: "low" });
    assert(r.status === 200 && r.body.task.priority === "low", "vodja spremeni prioriteto podnaloge");
    await api("PATCH", `/workspace/tasks/${S1}`, Z("bor"), { priority: "high", status: "done" });

    console.log("\n# 9. GET /workspace/mine in GET /workspace (counts, my_open)");
    r = await nova(IT, "ana", { title: "Podnaloga za Bora", parent_task_id: M, assignee_user_id: ID.bor });
    const S4 = r.body.task.id;
    r = await nova(IT, "ana", { title: "Glavna za Bora", assignee_user_id: ID.bor });
    const M2 = r.body.task.id;
    r = await nova(IT, "ana", { title: "Podnaloga done za Bora", parent_task_id: M, assignee_user_id: ID.bor, status: "done" });
    r = await api("GET", "/workspace/mine", Z("bor"));
    const mine = r.body.tasks;
    assert(r.status === 200 && mine.length === 2 && mine.some((t) => t.id === M2 && !t.parent_task_id) && mine.some((t) => t.id === S4), "/mine: glavna in podnaloga, done ne", mine.map((t) => [t.id, t.status]));
    const ms = mine.find((t) => t.id === S4);
    assert(ms.parent && ms.parent.id === M && ms.parent.title === "Glavna A" && ms.parent_task_id === M && ms.priority === "normal" && ms.section_name === "IT", "/mine: podnaloga ima parent { id, title }", ms);
    r = await api("GET", "/workspace", Z("bor"));
    const itB = r.body.sections.find((s) => s.id === IT);
    // glavne v IT (neizbrisane): M (review), M2 (todo)
    assert(itB.my_open === 2, "my_open: glavna + podnaloga, dodeljeni meni, ki nista done", itB);
    assert(itB.counts.todo + itB.counts.doing + itB.counts.review + itB.counts.done === 2 && itB.counts.todo === 1 && itB.counts.review === 1 && itB.counts.done === 0, "counts: samo glavne naloge (podnaloge se ne stejejo)", itB.counts);
    r = await api("GET", "/workspace", Z("admin"));
    assert(r.body.sections.find((s) => s.id === IT).my_open === 0, "admin: my_open 0 brez dodelitev");

    {
      const adm = (await api("GET", A + "/sections", Z("admin"))).body.sections.find((x) => x.id === IT);
      const uporab = (await api("GET", "/workspace", Z("admin"))).body.sections.find((x) => x.id === IT);
      const vBazi = (await pool.query("SELECT status, count(*)::int AS n FROM workspace_tasks WHERE section_id=$1 AND deleted_at IS NULL AND parent_task_id IS NULL GROUP BY status", [IT])).rows;
      const pricakovano = { todo: 0, doing: 0, review: 0, done: 0 }; for (const x of vBazi) pricakovano[x.status] = x.n;
      assert(JSON.stringify(adm.counts) === JSON.stringify(uporab.counts) && JSON.stringify(adm.counts) === JSON.stringify(pricakovano), "admin counts steje samo glavne, enako kot GET /workspace", [adm.counts, uporab.counts, pricakovano]);
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE section_id=$1 AND deleted_at IS NULL AND parent_task_id IS NOT NULL", [IT])).rows[0].n > 0, "(predpogoj: v razdelku so podnaloge, ki jih admin NE sme steti)");
    }

    console.log("\n# 10. Kaskadni mehki izbris");
    r = await api("DELETE", `/workspace/tasks/${M}`, Z("bor"));
    assert(r.status === 403 && r.body.error === "forbidden", "clan, ki ni avtor: izbris glavne 403", r.body);
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE parent_task_id=$1 AND deleted_at IS NULL", [M])).rows[0].n === 4, "po zavrnjenem izbrisu podnaloge ostanejo");
    r = await api("DELETE", `/workspace/tasks/${S4}`, Z("ana"));
    assert(r.status === 204, "izbris podnaloge (avtor)");
    assert((await pool.query("SELECT deleted_at FROM workspace_tasks WHERE id=$1", [M])).rows[0].deleted_at === null, "izbris podnaloge ne izbrise glavne");
    const pred = (await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE parent_task_id=$1 AND deleted_at IS NULL", [M])).rows[0].n;
    r = await api("DELETE", `/workspace/tasks/${M}`, Z("ana"));
    assert(r.status === 204 && pred === 3, "izbris glavne (avtor): 204", [r.status, pred]);
    const po = (await pool.query("SELECT count(*)::int AS n, count(*) FILTER (WHERE deleted_at IS NOT NULL)::int AS izbrisanih FROM workspace_tasks WHERE parent_task_id=$1", [M])).rows[0];
    assert(po.n >= 3 && po.n === po.izbrisanih, "vse podnaloge mehko izbrisane (vrstice ostanejo z deleted_at)", po);
    for (const id of [M, S1, S3]) assert((await api("GET", `/workspace/tasks/${id}`, Z("luka"))).status === 404, `izbrisana naloga ${id}: 404`);
    r = await api("GET", "/workspace/mine", Z("bor"));
    assert(r.body.tasks.length === 1 && r.body.tasks[0].id === M2, "/mine brez izbrisanih podnalog");
    r = await api("GET", `/workspace/sections/${IT}`, Z("ana"));
    assert(!r.body.tasks.some((t) => t.id === M), "izbrisana glavna ni na seznamu razdelka");
    r = await api("GET", "/workspace", Z("bor"));
    assert(r.body.sections.find((s) => s.id === IT).my_open === 1, "my_open po izbrisu: 1");
    r = await api("DELETE", `/workspace/tasks/${M}`, Z("ana"));
    assert(r.status === 404, "ponovni izbris: 404");

    console.log("\n# 11. Vodja izbrise glavno s podnalogami drugih avtorjev");
    r = await nova(EV, "cene", { title: "Glavna cene" });
    const MC = r.body.task.id;
    await nova(EV, "ana", { title: "Podnaloga ane", parent_task_id: MC });
    r = await api("DELETE", `/workspace/tasks/${MC}`, Z("luka"));
    assert(r.status === 204 && (await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE parent_task_id=$1 AND deleted_at IS NULL", [MC])).rows[0].n === 0, "vodja izbrise glavno: podnaloge ane tudi izbrisane");

    console.log("\n# 12. DELETE /me: podnaloge nimajo novih uporabniskih polj");
    r = await nova(IT, "brisan", { title: "Glavna izbrisanega", assignee_user_id: ID.brisan });
    const MB = r.body.task.id;
    r = await nova(IT, "brisan", { title: "Podnaloga izbrisanega", parent_task_id: MB, assignee_user_id: ID.brisan, priority: "urgent" });
    const SB = r.body.task.id;
    r = await nova(IT, "ana", { title: "Podnaloga ane pod glavno izbrisanega", parent_task_id: MB });
    r = await api("DELETE", "/me", Z("brisan"), { password: "x" });
    assert(r.status === 200 || r.status === 204, "DELETE /me uspe", r.body);
    const nb = (await pool.query("SELECT assignee_user_id, created_by, parent_task_id, priority FROM workspace_tasks WHERE id=$1", [SB])).rows[0];
    assert(nb.assignee_user_id === null && nb.created_by === null && nb.parent_task_id === MB && nb.priority === 3, "podnaloga: assignee/created_by NULL, parent in priority ostaneta", nb);
    r = await api("GET", `/workspace/tasks/${MB}`, Z("ana"));
    assert(r.status === 200 && r.body.subtasks.length === 2 && r.body.subtasks[0].created_by.user_id === null && r.body.subtasks[0].assignee === null && r.body.task.created_by.user_id === null, "GET glavne po izbrisu uporabnika: podnaloge brez uporabnika", r.body.subtasks && r.body.subtasks[0]);

    console.log("\n# 12b. Zastoj (40P01): DELETE glavne in DELETE /me hkrati (vrstni red zaklepov nalog po id)");
    {
      const imeX = "zastoj";
      const tokX = zeton(`${imeX}@outly.si`, uuid(50));
      const idX = (await api("GET", "/me", tokX)).body.id;
      await dostop(IT, "luka", "lead"); await api("PUT", A + `/sections/${IT}/access`, Z("admin"), { user_id: idX, level: "member" });
      const ZZ = (await nova(IT, "luka", { title: "Z (zaklep blokira DELETE /me)" })).body.task.id;
      await pool.query("UPDATE workspace_tasks SET created_by = $1 WHERE id = $2", [idX, ZZ]);
      const MX = (await api("POST", `/workspace/sections/${IT}/tasks`, tokX, { title: "Glavna avtorja X" })).body.task.id;
      const SX = (await nova(IT, "ana", { title: "Podnaloga, dodeljena X", parent_task_id: MX, assignee_user_id: idX })).body.task.id;
      // Z drzi stranska transakcija: DELETE /me obstane na vrstici Z. Stara koda ga je tam ustavila ze z zaklepom podnaloge S (UPDATE assignee), novi vrstni red (po id) ne drzi nicesar.
      const stran = await stranskaTransakcija("SELECT id FROM workspace_tasks WHERE id = $1 FOR UPDATE", [ZZ]);
      const izbris = api("DELETE", "/me", tokX, { password: "x" });
      assert(await pocakajCakajoce(pool, 1), "DELETE /me ceka na zaklepu vrstice Z", await cakajoci(pool));
      const kontrola = await stranskaTransakcija("SELECT id FROM workspace_tasks WHERE id = $1 FOR UPDATE SKIP LOCKED", [MX]);
      const MProsta = (await kontrola.c.query("SELECT id FROM workspace_tasks WHERE id = $1 FOR UPDATE SKIP LOCKED", [MX])).rows.length === 1;
      await kontrola.konec(false);
      assert(MProsta, "predpogoj prepletanja: DELETE /me ob cakanju ne drzi glavne M (sicer test ne bi bil deterministicen)");
      let izbrisM = api("DELETE", `/workspace/tasks/${MX}`, Z("luka"));
      let koncan = false; izbrisM.then(() => { koncan = true; });
      for (let i = 0; i < 750 && !koncan && (await cakajoci(pool)) < 2; i++) await spi(20);   // stara koda: DELETE M ceka na S (2 cakajoca); nova: koncan
      await stran.konec(false);
      const [rizbris, rM] = await Promise.all([izbris, izbrisM]);
      assert(rM.status === 204, "DELETE glavne ob hkratnem DELETE /me: 204 (ne 500 / 40P01)", rM.status);
      assert(rizbris.status === 200 || rizbris.status === 204, "DELETE /me ob hkratnem DELETE glavne: uspe (ne 500 / 40P01)", [rizbris.status, rizbris.body]);
      assert(!/40P01|deadlock/i.test(log), "dnevnik procesa brez zastoja (40P01)", log.split("\n").filter((x) => /40P01|deadlock/i.test(x)).slice(0, 2));
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE id IN ($1, $2) AND deleted_at IS NOT NULL", [MX, SX])).rows[0].n === 2, "glavna in podnaloga mehko izbrisani");
      assert((await pool.query("SELECT count(*)::int AS n FROM workspace_tasks WHERE assignee_user_id = $1 OR created_by = $1", [idX])).rows[0].n === 0, "po izbrisu racuna nobena naloga ne kaze na X");
    }

    console.log("\n# 12c. Zastoj: urejen zaklep podnalog v DELETE glavne (fizicni vrstni red podnalog je drugacen od vrstnega reda id)");
    {
      const tokY = zeton("zastoj2@outly.si", uuid(51));
      const idY = (await api("GET", "/me", tokY)).body.id;
      await api("PUT", A + `/sections/${IT}/access`, Z("admin"), { user_id: idY, level: "member" });
      // Predpogoj spodaj rabi, da gredo nove vrstice na konec tabele. Mesta mrtvih razlicic sprosti ze branje strani (tudi obvestila po commitu, 082), zato tabelo prej strnemo.
      await pool.query("VACUUM FULL workspace_tasks");
      const MY = (await nova(IT, "luka", { title: "Glavna 12c" })).body.task.id;
      const S1 = (await nova(IT, "ana", { title: "S1 12c", parent_task_id: MY, assignee_user_id: idY })).body.task.id;
      const S2 = (await nova(IT, "ana", { title: "S2 12c", parent_task_id: MY, assignee_user_id: idY })).body.task.id;
      const S3 = (await nova(IT, "ana", { title: "S3 12c", parent_task_id: MY })).body.task.id;
      assert((await api("PATCH", `/workspace/tasks/${S1}`, Z("ana"), { priority: "high" })).status === 200, "S1 posodobljena (prioriteta je indeksiran stolpec: nova razlicica vrstice je NEHOT, fizicno zadnja, tudi v indeksu workspace_tasks_parent_idx)");
      const ct = (await pool.query("SELECT id, ctid::text AS ct FROM workspace_tasks WHERE id = ANY($1::int[])", [[S1, S2, S3]])).rows
        .map((x) => { const m = /\((\d+),(\d+)\)/.exec(x.ct); return { id: x.id, k: Number(m[1]) * 100000 + Number(m[2]) }; }).sort((a, b) => a.k - b.k).map((x) => x.id);
      assert(ct.join() === [S2, S3, S1].join() && S1 < S2 && S2 < S3, "predpogoj: fizicni vrstni red S2, S3, S1; id S1 < S2 < S3", ct);
      // DELETE glavne zaklene (brez urejenega SELECT) S2, nato obstane na S3 (drzi stranska transakcija); DELETE /me za Y (dodeljen S1 in S2) zaklene S1 in caka na S2; ko S3 sprostimo, DELETE glavne zeli S1 -> zastoj.
      const stran = await stranskaTransakcija("SELECT id FROM workspace_tasks WHERE id = $1 FOR UPDATE", [S3]);
      const izbrisM = api("DELETE", `/workspace/tasks/${MY}`, Z("luka"));
      assert(await pocakajCakajoce(pool, 1), "DELETE glavne ceka na S3", await cakajoci(pool));
      const izbrisY = api("DELETE", "/me", tokY, { password: "x" });
      assert(await pocakajCakajoce(pool, 2), "DELETE /me caka (na S1 ali S2)", await cakajoci(pool));
      await stran.konec(false);
      const [rM, rY] = await Promise.all([izbrisM, izbrisY]);
      assert(rM.status === 204, "DELETE glavne: 204 (ne 500 / 40P01)", rM.status);
      assert(rY.status === 200 || rY.status === 204, "DELETE /me: uspe (ne 500 / 40P01)", [rY.status, rY.body]);
      assert(!/40P01|deadlock/i.test(log), "dnevnik procesa brez zastoja (40P01)", log.split("\n").filter((x) => /40P01|deadlock/i.test(x)).slice(0, 2));
    }

    console.log("\n# 13. Zanesljivost: indeksi, samo glavni pool, brez razkritja");
    const ix = (await pool.query("SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'workspace_tasks'")).rows;
    assert(ix.some((x) => /\(parent_task_id\)/.test(x.indexdef) && /WHERE/.test(x.indexdef)), "indeks na parent_task_id (delni)", ix.map((x) => x.indexdef));
    assert(ix.some((x) => /\(section_id, priority/.test(x.indexdef)), "indeks za razvrscanje glavnih nalog razdelka (section_id, priority ...)", ix.map((x) => x.indexdef));
    const col = (await pool.query("SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_name='workspace_tasks' AND column_name IN ('parent_task_id','priority')")).rows;
    const cp = col.find((x) => x.column_name === "priority");
    assert(cp && cp.data_type === "smallint" && cp.is_nullable === "NO" && /1/.test(cp.column_default), "priority SMALLINT NOT NULL DEFAULT 1", cp);
    let napakaCheck = null;
    try { await pool.query("UPDATE workspace_tasks SET priority = 4 WHERE id = $1", [M2]); } catch (e) { napakaCheck = e.code; }
    assert(napakaCheck === "23514", "CHECK priority 0..3 v bazi (4 -> 23514)", napakaCheck);
    napakaCheck = null;
    try { await pool.query("UPDATE workspace_tasks SET parent_task_id = 99999999 WHERE id = $1", [M2]); } catch (e) { napakaCheck = e.code; }
    assert(napakaCheck === "23503", "tuji kljuc parent_task_id na workspace_tasks (23503)", napakaCheck);
    const izvor = fs.readFileSync(path.join(KOREN, "workspace.js"), "utf8");
    assert(!/skenPool|requireAuthSken/.test(izvor.split("\n").filter((v) => !/^\s*(\/\/|\*|\/\*)/.test(v)).join("\n")), "workspace.js (brez komentarjev) ne uporablja skenPool");
    assert(!/(Server error|stack|at .*\.js:\d+)/.test(JSON.stringify((await api("POST", `/workspace/sections/${IT}/tasks`, Z("ana"), { title: "x", parent_task_id: "a'; DROP TABLE x;--" })).body)), "napake ne razkrijejo sledi sklada");
    assert(!/\[napaka\] nepricakovana/.test(log), "dnevnik procesa brez nepricakovanih napak", log.split("\n").filter((x) => /nepricakovana/.test(x)).slice(0, 3));
  } catch (e) {
    fail++; console.log("  ✗ izjema v testu:", e && e.stack || e);
  } finally {
    srv.kill(); jwksServer.close(); await pool.end().catch(() => {});
  }
  console.log(`\n${ok} ok, ${fail} napak`);
  process.exit(fail ? 1 : 0);
})();
