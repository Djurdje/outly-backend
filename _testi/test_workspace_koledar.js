#!/usr/bin/env node
/**
 * Test skupnega koledarja Delovnega prostora (migracija 085, I77): dostop (brez dostopa 404, tudi arhiviran razdelek), kdo ureja in brise, validacija, vecdnevni vnosi na robu obdobja,
 * roki nalog samo iz razdelkov z dostopom, brez e-naslovov, DELETE /me (vnos ostane, avtorja ni), omejitve baze.
 * Lasten JWKS (port 6961) in backend (6960); TRUNCATE na zacetku.
 * Zagon: DATABASE_URL="postgres://postgres:postgres@localhost:5432/outly" node _testi/test_workspace_koledar.js
 */
const crypto = require("crypto");
const http = require("http");
const path = require("path");
const { spawn } = require("child_process");
const { Pool } = require("pg");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6960, JWKS_PORT = 6961, BASE = `http://127.0.0.1:${PORT}`;
const KOREN = path.join(__dirname, "..");

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const KID = "test-kid-koledar";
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


(async () => {
  const pool = new Pool({ connectionString: DB });
  await pool.query("TRUNCATE omejitve, admin_dejanja, workspace_events, workspace_agent_queue, workspace_agent_calls, workspace_notifications, workspace_push_subscriptions, workspace_posts, workspace_tasks, workspace_access, workspace_sections, club_invites, club_members, event_favorites, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
  await new Promise((r) => jwksServer.listen(JWKS_PORT, r));
  const srv = spawn("node", ["index.js"], { cwd: KOREN, env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test",
    WORKSPACE_PISANJE_NA_URO: "5000", WORKSPACE_ROKI_MS: "0", WORKSPACE_ZAKLEP_MS: "30000", BRISANJE_ZAKLEP_MS: "30000", WORKSPACE_AGENT_ZETON: "" }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", (d) => log += d); srv.stderr.on("data", (d) => log += d);
  for (let i = 0; i < 80; i++) { try { await fetch(BASE + "/"); break; } catch { await spi(100); } }
  try {
    const T = {}, ID = {};
    for (const [i, k] of ["admin", "luka", "ana", "bor", "cene", "tujec", "brisan"].entries()) { T[k] = zeton(`${k}@outly.si`, uuid(i + 1)); ID[k] = (await api("GET", "/me", T[k])).body.id; }
    await pool.query("UPDATE users SET role='admin' WHERE email='admin@outly.si'");
    const A = "/admin/api/workspace", K = "/workspace/calendar";
    const razdelek = async (name) => (await api("POST", A + "/sections", T.admin, { name })).body.section.id;
    const IT = await razdelek("IT"), EV = await razdelek("Eventi"), AR = await razdelek("Arhiv");
    const dostop = (sec, k, level) => api("PUT", A + `/sections/${sec}/access`, T.admin, { user_id: ID[k], level });
    await dostop(IT, "ana", "member"); await dostop(IT, "brisan", "member"); await dostop(EV, "luka", "lead"); await dostop(EV, "bor", "member"); await dostop(AR, "cene", "lead");
    await api("PATCH", A + `/sections/${AR}`, T.admin, { archived: true });
    const obd = (k, od, doo) => api("GET", `${K}?from=${od}&to=${doo}`, T[k]);
    const dodaj = (k, b) => api("POST", K, T[k], b);
    const idji = (r) => r.body.events.map((e) => e.id);

    console.log("\n# 1. Dostop");
    let r;
    for (const k of ["tujec", "cene"]) {
      const kdo = k === "cene" ? "samo arhiviran razdelek" : "brez dostopa";
      r = await obd(k, "2027-01-01", "2027-01-31"); assert(r.status === 404 && r.body.error === "not_found", `GET ${kdo}: 404`, r);
      r = await dodaj(k, { title: "" }); assert(r.status === 404, `POST ${kdo}: 404 (tudi z neveljavnim telesom)`, r);
      r = await api("PATCH", K + "/1", T[k], { title: "x" }); assert(r.status === 404, `PATCH ${kdo}: 404`, r);
      r = await api("DELETE", K + "/1", T[k]); assert(r.status === 404, `DELETE ${kdo}: 404`, r);
    }
    r = await api("GET", `${K}?from=2027-01-01&to=2027-01-31`); assert(r.status === 401, "brez zetona: 401", r);

    console.log("\n# 2. Dodajanje: vsak clan, tudi iz drugega razdelka; vidijo vsi");
    r = await dodaj("ana", { title: "  Sestanek ekipe ", starts_on: "2027-01-12", start_time: "18:30", body: "Discord\nob uri" });
    assert(r.status === 201 && r.body.event.title === "Sestanek ekipe" && r.body.event.starts_on === "2027-01-12" && r.body.event.ends_on === null && r.body.event.start_time === "18:30" && r.body.event.body === "Discord\nob uri", "clan doda vnos z uro", r);
    assert(r.body.event.created_by.username === "ana" && r.body.event.created_by.user_id === ID.ana && r.body.event.can_edit === true, "avtor in can_edit", r.body);
    const E1 = r.body.event.id;
    r = await dodaj("bor", { title: "Izlet", starts_on: "2027-01-30", ends_on: "2027-02-02" });
    assert(r.status === 201 && r.body.event.ends_on === "2027-02-02" && r.body.event.start_time === null, "vecdnevni vnos cel dan", r);
    const E2 = r.body.event.id;
    r = await dodaj("admin", { title: "Isti dan", starts_on: "2027-01-12", ends_on: "2027-01-12" });
    assert(r.status === 201 && r.body.event.ends_on === null, "ends_on = starts_on postane en dan; admin brez vrstice sme dodati", r);
    const E3 = r.body.event.id;
    r = await obd("bor", "2027-01-01", "2027-01-31");
    assert(JSON.stringify(idji(r)) === JSON.stringify([E3, E1, E2]), "vidijo vsi; vrstni red: dan, cel dan pred uro", r.body);
    assert(r.body.events.map((e) => e.can_edit).join() === "false,false,true", "clan sme urejati samo svojega", r.body);
    r = await obd("luka", "2027-01-01", "2027-01-31"); assert(r.body.events.every((e) => e.can_edit), "vodja kateregakoli razdelka sme vse");
    assert(!JSON.stringify(r.body).includes("@"), "brez e-naslovov v odgovoru");

    console.log("\n# 3. Rob obdobja");
    r = await obd("ana", "2027-02-01", "2027-02-28"); assert(JSON.stringify(idji(r)) === JSON.stringify([E2]), "vnos, ki se je zacel prej, je viden", r.body);
    r = await obd("ana", "2027-02-02", "2027-02-02"); assert(JSON.stringify(idji(r)) === JSON.stringify([E2]), "zadnji dan je vkljucen", r.body);
    r = await obd("ana", "2027-02-03", "2027-02-28"); assert(idji(r).length === 0, "dan po koncu: ni ga", r.body);
    r = await obd("ana", "2027-01-13", "2027-01-29"); assert(idji(r).length === 0, "vmes: nic", r.body);
    r = await dodaj("ana", { title: "90 dni", starts_on: "2027-03-01", ends_on: "2027-05-29" }); assert(r.status === 201, "natanko 90 dni je dovoljeno", r);
    const E90 = r.body.event.id;
    r = await obd("ana", "2027-05-29", "2027-05-30"); assert(idji(r).includes(E90), "90-dnevni vnos je viden zadnji dan (indeksni pogoj ga ne odreze)", r.body);
    await api("DELETE", `${K}/${E90}`, T.ana);

    console.log("\n# 4. Validacija");
    const slabo = [["brez naslova", { starts_on: "2027-01-01" }, "title"], ["prazen naslov", { title: "  ", starts_on: "2027-01-01" }, "title"], ["201 znakov", { title: "x".repeat(201), starts_on: "2027-01-01" }, "title"],
      ["naslov z novo vrstico", { title: "a\nb", starts_on: "2027-01-01" }, "title"], ["opis 5001", { title: "x", body: "x".repeat(5001), starts_on: "2027-01-01" }, "body"], ["brez datuma", { title: "x" }, "starts_on"], ["null datum", { title: "x", starts_on: null }, "starts_on"],
      ["neobstojec dan", { title: "x", starts_on: "2027-02-30" }, "starts_on"], ["cas v datumu", { title: "x", starts_on: "2027-01-01T10:00" }, "starts_on"], ["konec pred zacetkom", { title: "x", starts_on: "2027-01-02", ends_on: "2027-01-01" }, "ends_on"],
      ["91 dni", { title: "x", starts_on: "2027-03-01", ends_on: "2027-05-30" }, "ends_on"], ["ura 24:00", { title: "x", starts_on: "2027-01-01", start_time: "24:00" }, "start_time"], ["ura 9:00", { title: "x", starts_on: "2027-01-01", start_time: "9:00" }, "start_time"],
      ["ura prazna", { title: "x", starts_on: "2027-01-01", start_time: "" }, "start_time"], ["ura stevilo", { title: "x", starts_on: "2027-01-01", start_time: 9 }, "start_time"]];
    const st = async () => (await pool.query("SELECT count(*)::int AS n FROM workspace_events")).rows[0].n;
    const pred = await st();
    for (const [ime, b, polje] of slabo) { r = await dodaj("ana", b); assert(r.status === 400 && r.body.error === "invalid_input" && r.body.field === polje, `POST ${ime}: 400 ${polje}`, r); }
    assert((await st()) === pred, "zavrnjeni vnosi niso nastali");
    for (const [ime, q, polje] of [["brez from", "to=2027-01-01", "from"], ["brez to", "from=2027-01-01", "to"], ["obrnjeno", "from=2027-01-02&to=2027-01-01", "to"], ["101 dan", "from=2027-01-01&to=2027-04-11", "to"], ["dvojni from", "from=2027-01-01&from=2027-01-02&to=2027-01-03", "from"], ["SQL", "from=2027-01-01'--&to=2027-01-03", "from"]]) {
      r = await api("GET", `${K}?${q}`, T.ana); assert(r.status === 400 && r.body.field === polje, `GET ${ime}: 400 ${polje}`, r);
    }
    r = await obd("ana", "2027-01-01", "2027-04-10"); assert(r.status === 200, "natanko 100 dni je dovoljeno", r);

    console.log("\n# 5. Urejanje in brisanje");
    r = await api("PATCH", `${K}/${E1}`, T.bor, { title: "Tuje" }); assert(r.status === 403 && r.body.error === "forbidden", "clan tujega vnosa ne ureja", r);
    r = await api("DELETE", `${K}/${E1}`, T.bor); assert(r.status === 403, "clan tujega vnosa ne brise", r);
    r = await api("PATCH", `${K}/${E1}`, T.ana, { start_time: null, ends_on: "2027-01-13" }); assert(r.status === 200 && r.body.event.start_time === null && r.body.event.ends_on === "2027-01-13" && r.body.event.title === "Sestanek ekipe", "avtor: samo podana polja", r);
    r = await api("PATCH", `${K}/${E1}`, T.ana, { starts_on: "2027-01-14" }); assert(r.status === 400 && r.body.field === "ends_on", "premik prvega dne za zadnjega: 400", r);
    r = await api("PATCH", `${K}/${E1}`, T.ana, { starts_on: "2027-01-13" }); assert(r.status === 200 && r.body.event.ends_on === null, "premik na zadnji dan = en dan", r);
    r = await api("PATCH", `${K}/${E1}`, T.ana, { title: null }); assert(r.status === 400 && r.body.field === "title", "naslov null: 400", r);
    r = await api("PATCH", `${K}/${E1}`, T.ana, {}); assert(r.status === 200, "prazen PATCH: 200", r);
    r = await api("PATCH", `${K}/${E1}`, T.luka, { title: "Vodja popravi", body: "" }); assert(r.status === 200 && r.body.event.title === "Vodja popravi" && r.body.event.created_by.username === "ana", "vodja ureja vse; avtor ostane", r);
    for (const id of ["0", "abc", "99999", "2147483648", "1.5"]) { r = await api("PATCH", `${K}/${id}`, T.ana, { title: "x" }); assert(r.status === 404, `PATCH id ${id}: 404`, r); }
    r = await api("DELETE", `${K}/${E3}`, T.luka); assert(r.status === 204, "vodja brise", r);
    r = await api("DELETE", `${K}/${E3}`, T.luka); assert(r.status === 404, "dvakrat: 404", r);
    r = await api("PATCH", `${K}/${E3}`, T.luka, { title: "x" }); assert(r.status === 404, "izbrisanega ni mogoce urediti", r);
    r = await obd("ana", "2027-01-01", "2027-01-31"); assert(!idji(r).includes(E3), "izbrisan ni viden", r.body);

    console.log("\n# 6. Roki nalog: samo z dostopom do razdelka");
    const naloga = async (k, sec, b) => (await api("POST", `/workspace/sections/${sec}/tasks`, T[k], b)).body.task.id;
    const N1 = await naloga("ana", IT, { title: "IT rok", due_date: "2027-01-20" }), N2 = await naloga("bor", EV, { title: "Skrivni event", due_date: "2027-01-21" });
    await naloga("ana", IT, { title: "Brez roka" }); const N3 = await naloga("ana", IT, { title: "Narejena", due_date: "2027-01-20", status: "done" });
    const N4 = await naloga("ana", IT, { title: "Izbrisana", due_date: "2027-01-20" }); await api("DELETE", `/workspace/tasks/${N4}`, T.ana);
    const N5 = await naloga("ana", IT, { title: "Podnaloga", due_date: "2027-01-22", parent_task_id: N1 });
    r = await obd("ana", "2027-01-01", "2027-01-31");
    assert(JSON.stringify(r.body.tasks.map((t) => t.id)) === JSON.stringify([N1, N5]), "clan IT vidi samo odprte roke IT (tudi podnalogo)", r.body.tasks);
    assert(!JSON.stringify(r.body).includes("Skrivni event"), "naslov naloge iz drugega razdelka se ne razkrije");
    assert(JSON.stringify(Object.keys(r.body.tasks[0]).sort()) === JSON.stringify(["due_date", "id", "section_id", "section_name", "status", "title"]) && r.body.tasks[0].due_date === "2027-01-20", "oblika roka", r.body.tasks[0]);
    r = await obd("bor", "2027-01-01", "2027-01-31"); assert(JSON.stringify(r.body.tasks.map((t) => t.id)) === JSON.stringify([N2]), "clan Eventov vidi samo svoje", r.body.tasks);
    r = await obd("admin", "2027-01-01", "2027-01-31"); assert(r.body.tasks.length === 3 && !r.body.tasks.some((t) => t.id === N3), "admin vse odprte", r.body.tasks);
    r = await obd("ana", "2027-01-21", "2027-01-31"); assert(JSON.stringify(r.body.tasks.map((t) => t.id)) === JSON.stringify([N5]), "obdobje velja tudi za roke", r.body.tasks);

    console.log("\n# 7. Odvzet dostop in izbris racuna");
    r = await dodaj("brisan", { title: "Ostane", starts_on: "2027-01-25" }); const E7 = r.body.event.id;
    r = await api("DELETE", "/me", T.brisan, { password: "geslo" }); assert(r.status === 200 || r.status === 204, "DELETE /me uspe", r);
    assert((await pool.query("SELECT created_by FROM workspace_events WHERE id=$1", [E7])).rows[0].created_by === null, "created_by je NULL");
    r = await obd("ana", "2027-01-25", "2027-01-25"); assert(r.body.events.length === 1 && r.body.events[0].created_by.user_id === null && r.body.events[0].created_by.username === "" && r.body.events[0].can_edit === false, "vnos ostane, brez avtorja, clan ga ne ureja", r.body);
    {   // Hkratni vnos in izbris racuna (zaklep dostopa): vnos drzi zaklep vrstice dostopa, DELETE /me pocaka in nato pocisti avtorja.
      await dostop(IT, "tujec", "member");
      const st = await pool.connect(); await st.query("BEGIN; LOCK TABLE workspace_events IN SHARE MODE");   // INSERT vnosa se ustavi PO zaklepu dostopa
      const caka = (n) => pocakaj(async () => (await st.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")).rows[0].n >= n, 15000);
      const vnos = dodaj("tujec", { title: "Hkrati", starts_on: "2027-01-26" }); const a1 = await caka(1);
      const izbris = api("DELETE", "/me", T.tujec, { password: "geslo" }); const a2 = await caka(2);
      await st.query("COMMIT"); st.release();
      const [v, i] = [await vnos, await izbris];
      assert(a1 && a2 && v.status === 201 && (i.status === 200 || i.status === 204), "hkraten vnos in izbris racuna: oba uspeta", [v.status, i]);
      assert((await pool.query("SELECT created_by FROM workspace_events WHERE id=$1", [v.body.event.id])).rows[0].created_by === null, "tudi takrat avtor ne ostane");
    }
    await pool.query("INSERT INTO workspace_events (title, starts_on, created_by) VALUES ('Viseci', '2027-01-27', 99999)");
    await require("../workspace_obvestila").ustvari({ pool, push: { javniKljuc: null } }).krog();
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_events WHERE created_by = 99999")).rows[0].n === 0, "delavec pobrise ID izbrisanega avtorja");
    assert((await pool.query("SELECT count(*)::int AS n FROM workspace_events WHERE created_by = $1", [ID.bor])).rows[0].n > 0, "obstojeci avtorji ostanejo");
    await api("DELETE", A + `/sections/${IT}/access/${ID.ana}`, T.admin);
    r = await obd("ana", "2027-01-01", "2027-01-31"); assert(r.status === 404, "po odvzemu dostopa: 404", r);
    r = await api("PATCH", `${K}/${E1}`, T.ana, { title: "x" }); assert(r.status === 404, "tudi avtor brez dostopa: 404", r);

    assert(!/\[alarm\] POZOR|Unhandled|TypeError/.test(log), "dnevnik brez alarmov in napak", log.slice(-600));
  } catch (e) { fail++; console.error("NAPAKA", e, log.slice(-1500)); }
  srv.kill(); jwksServer.close(); await pool.end();
  console.log(`\n${ok} OK, ${fail} napak`);
  process.exit(fail ? 1 : 0);
})();
