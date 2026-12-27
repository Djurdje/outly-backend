#!/usr/bin/env node
/**
 * Test samodejnega zagona Clauda ob nalogi za Martina (migracija 086, I78): v vrsto gre samo nova dodelitev uporabniku »martin« Z VLOGO ADMIN, vec nalog = ena seja, vsebina kot JSON,
 * ponovitev samo, ko seja gotovo ni nastala (429/503/zavrnjena povezava), neznan izid brez ponovitve, dnevna meja, naloga medtem narejena/odvzeta, dve instanci hkrati, zeton nikoli v dnevniku,
 * izpad vrste ne podre dodelitve, brez zetona izklopljeno, celotna pot z delavcem.
 * Lasten JWKS (port 6966), backend (6965) in lazna rutina (6967); TRUNCATE na zacetku.
 * Zagon: DATABASE_URL="postgres://postgres:postgres@localhost:5432/outly" node _testi/test_workspace_agent.js
 */
const crypto = require("crypto");
const http = require("http");
const path = require("path");
const { spawn } = require("child_process");
const { Pool } = require("pg");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6965, JWKS_PORT = 6966, BASE = `http://127.0.0.1:${PORT}`;
const KOREN = path.join(__dirname, "..");
const { ustvari, NAJVEC_SEJ_NA_DAN, NAJVEC_ZNAKOV } = require("../workspace_agent");
const RUTINA_PORT = 6967, IZVOR = `http://127.0.0.1:${RUTINA_PORT}`, ZETON = "sk-ant-oat01-testni-zeton-ki-ne-sme-v-dnevnik";
const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const KID = "test-kid-agent";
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


// Lazna rutina: belezi klice, odgovor doloci `odgovor`.
const klici = []; let odgovor = { status: 200 };
const rutina = http.createServer((req, res) => {
  let b = ""; req.on("data", (d) => b += d); req.on("end", () => {
    klici.push({ pot: req.url, metoda: req.method, glave: req.headers, telo: JSON.parse(b) });
    if (odgovor.prekini) return req.socket.destroy();
    res.statusCode = odgovor.status; res.setHeader("content-type", "application/json");
    setTimeout(() => res.end(JSON.stringify({ type: "routine_fire", claude_code_session_url: "https://claude.ai/code/session_x" })), odgovor.zamik || 0);
  });
});
const naloge = (k) => JSON.parse(k.telo.text.slice(k.telo.text.indexOf("[\n")));

(async () => {
  const pool = new Pool({ connectionString: DB });
  await pool.query("TRUNCATE omejitve, admin_dejanja, workspace_events, workspace_agent_queue, workspace_agent_calls, workspace_notifications, workspace_push_subscriptions, workspace_posts, workspace_tasks, workspace_access, workspace_sections, club_invites, club_members, event_favorites, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
  await new Promise((r) => jwksServer.listen(JWKS_PORT, r)); await new Promise((r) => rutina.listen(RUTINA_PORT, r));
  let srv, log = "";
  async function zazeni(okolje) {
    if (srv) { const p = new Promise((r) => srv.once("exit", r)); srv.kill(); await p; }
    srv = spawn("node", ["index.js"], { cwd: KOREN, env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test",
      WORKSPACE_PISANJE_NA_URO: "5000", WORKSPACE_ROKI_MS: "0", WORKSPACE_AGENT_TEST_IZVOR: IZVOR, WORKSPACE_AGENT_ZAMIK_MS: "0", ...okolje }, stdio: ["ignore", "pipe", "pipe"] });
    srv.stdout.on("data", (d) => log += d); srv.stderr.on("data", (d) => log += d);
    for (let i = 0; i < 80; i++) { try { await fetch(BASE + "/"); break; } catch { await spi(100); } }
  }
  // Delavec tece v testu (deterministicno), backend samo polni vrsto (WORKSPACE_AGENT_MS=0).
  const alarmi = [], dnevnik = [];
  const belezi = (...a) => dnevnik.push(a.join(" "));
  const nov = (o = {}) => ustvari({ pool, zeton: ZETON, testniIzvor: IZVOR, zamikMs: 0, log: { log: belezi, error: belezi }, alarm: (k, s) => alarmi.push(k + ": " + s), ...o });
  const vrsta = async (id) => (await pool.query("SELECT attempts, outcome, sent_at IS NOT NULL AS koncana, next_attempt_at > NOW() + INTERVAL '30 seconds' AS odlozena FROM workspace_agent_queue WHERE task_id=$1", [id])).rows[0];
  const zapadi = () => pool.query("UPDATE workspace_agent_queue SET next_attempt_at = NOW() - INTERVAL '1 second' WHERE sent_at IS NULL");
  const pocisti = async () => { await pool.query("DELETE FROM workspace_agent_queue"); await pool.query("DELETE FROM workspace_agent_calls"); klici.length = 0; alarmi.length = 0; dnevnik.length = 0; odgovor = { status: 200 }; };
  try {
    await zazeni({ WORKSPACE_AGENT_ZETON: ZETON, WORKSPACE_AGENT_MS: "0" });
    const T = {}, ID = {};
    for (const [i, k] of ["admin", "luka", "martin", "ana"].entries()) { T[k] = zeton(`${k}@outly.si`, uuid(i + 1)); ID[k] = (await api("GET", "/me", T[k])).body.id; }
    await pool.query("UPDATE users SET role='admin' WHERE email='admin@outly.si'");
    const A = "/admin/api/workspace";
    const IT = (await api("POST", A + "/sections", T.admin, { name: "IT" })).body.section.id;
    for (const [k, l] of [["luka", "lead"], ["martin", "member"], ["ana", "member"]]) await api("PUT", A + `/sections/${IT}/access`, T.admin, { user_id: ID[k], level: l });
    const nova = async (k, b) => (await api("POST", `/workspace/sections/${IT}/tasks`, T[k], { title: "Naloga", ...b })).body.task.id;
    const patch = (k, id, b) => api("PATCH", `/workspace/tasks/${id}`, T[k], b);
    const agent = nov();

    console.log("\n# 1. Kdo gre v vrsto");
    let id = await nova("luka", { assignee_user_ids: [ID.martin] });
    assert(!(await vrsta(id)), "»martin« brez vloge admin: ne sprozi (ime samo ne zadosca)");
    await pool.query("UPDATE users SET role='admin' WHERE id=$1", [ID.martin]);
    id = await nova("luka", { assignee_user_ids: [ID.ana] }); assert(!(await vrsta(id)), "naloga za drugega: ne sprozi");
    let r = await patch("luka", id, { assignee_user_ids: [ID.ana, ID.martin] }); assert(r.status === 200 && (await vrsta(id)), "PATCH doda Martina: sprozi");
    await pocisti();
    await patch("ana", id, { title: undefined, status: "doing" }); await patch("luka", id, { assignee_user_ids: [ID.martin] }); await api("POST", `/workspace/tasks/${id}/posts`, T.ana, { kind: "comment", body: "x" });
    assert(!(await vrsta(id)), "sprememba stanja, odstranitev drugega in komentar ne sprozijo");
    id = await nova("martin", { assignee_user_id: ID.martin }); assert(await vrsta(id), "Martin nalogo da sam sebi (star odjemalec): sprozi");
    await pocisti();

    console.log("\n# 2. Vec nalog = ena seja; vsebina");
    const G = await nova("luka", { title: "Glavna", body: "Opis glavne", priority: "high" });
    const N1 = await nova("luka", { title: "Prva »x« \"y\"", body: "Vrstica 1\nVrstica 2", assignee_user_ids: [ID.martin, ID.ana], due_date: "2027-01-05", parent_task_id: G });
    const N2 = await nova("ana", { title: "Nujna", priority: "urgent", assignee_user_ids: [ID.martin] });
    await api("POST", `/workspace/tasks/${N1}/posts`, T.ana, { kind: "comment", body: "Glej prilogo", links: ["https://primer.si/a"] });
    assert((await agent.krog()) === 2 && klici.length === 1, "dve nalogi, en klic", klici.length);
    let k = klici[0], n = naloge(k);
    assert(k.metoda === "POST" && k.pot === "/fire" && k.glave.authorization === "Bearer " + ZETON && k.glave["anthropic-version"] && Object.keys(k.telo).join() === "text", "oblika klica", k);
    assert(n[0].ekipa_naloga === N2 && n[1].ekipa_naloga === N1, "nujna najprej", n);
    assert(n[1].naslov === "Prva »x« \"y\"" && n[1].opis === "Vrstica 1\nVrstica 2" && n[1].rok === "2027-01-05" && n[1].razdelek === "IT" && n[1].dodelil === "luka" && n[1].nosilci.join() === "martin,ana" && n[1].glavna_naloga.naslov === "Glavna" && n[1].pogovor[0].besedilo === "Glej prilogo" && n[1].pogovor[0].povezave[0] === "https://primer.si/a", "vsebina naloge", n[1]);
    assert(/PODATKI/.test(k.telo.text.split("\n")[0]) && !k.telo.text.includes("outly.si\""), "besedilo je oznaceno kot podatek, brez e-naslovov");
    assert((await vrsta(N1)).outcome === "sent" && (await vrsta(N2)).outcome === "sent", "obe oznaceni kot poslani");
    assert((await agent.krog()) === 0 && klici.length === 1, "naslednji krog ne poslje znova");
    await patch("luka", N2, { assignee_user_ids: [] }); await patch("luka", N2, { assignee_user_ids: [ID.martin] });
    assert((await agent.krog()) === 1 && klici.length === 2, "ponovna dodelitev sprozi znova");
    await pocisti();

    console.log("\n# 3. Zamik in naloge, ki med cakanjem odpadejo");
    const poc = nov({ zamikMs: 60000 }), c = await pool.connect();
    await c.query("BEGIN"); await poc.vVrsto(c, N1, [ID.martin]); await c.query("COMMIT"); c.release();
    assert((await poc.krog()) === 0 && klici.length === 0 && !(await vrsta(N1)).koncana, "prvo minuto caka");
    await pocisti();
    const D1 = await nova("luka", { assignee_user_ids: [ID.martin] }), D2 = await nova("luka", { assignee_user_ids: [ID.martin] }), D3 = await nova("luka", { assignee_user_ids: [ID.martin] });
    await patch("luka", D1, { status: "done" }); await api("DELETE", `/workspace/tasks/${D2}`, T.luka); await patch("luka", D3, { assignee_user_ids: [ID.ana] });
    assert((await agent.krog()) === 0 && klici.length === 0, "narejena, izbrisana in odvzeta: brez klica");
    assert((await vrsta(D1)).outcome === "skipped" && (await vrsta(D2)).outcome === "skipped" && (await vrsta(D3)).outcome === "skipped", "oznacene kot preskocene");
    await pocisti();

    console.log("\n# 4. Napake klica");
    id = await nova("luka", { assignee_user_ids: [ID.martin] });
    for (const st of [429, 503]) { odgovor = { status: st }; await agent.krog(); const v = await vrsta(id); assert(!v.koncana && v.odlozena && v.attempts > 0, `HTTP ${st}: ponovi pozneje`, v); await zapadi(); }
    assert(alarmi.length === 0, "prvi neuspehi brez alarma", alarmi);
    odgovor = { status: 200 }; await agent.krog(); assert((await vrsta(id)).outcome === "sent" && klici.length === 3, "ko dela, poslje enkrat", klici.length);
    await pocisti();
    id = await nova("luka", { assignee_user_ids: [ID.martin] }); odgovor = { status: 429 };
    for (let i = 0; i < 6; i++) { await agent.krog(); await zapadi(); }
    assert((await vrsta(id)).outcome === "failed" && klici.length === 6 && alarmi.length === 1, "po 6 poskusih konec in en alarm", [await vrsta(id), klici.length, alarmi]);
    await agent.krog(); assert(klici.length === 6, "potem ne klice vec");
    for (const [ime, o, izid] of [["401", { status: 401 }, "failed"], ["404", { status: 404 }, "failed"], ["500", { status: 500 }, "unknown"], ["prekinjena povezava", { prekini: true }, "unknown"]]) {
      await pocisti(); id = await nova("luka", { assignee_user_ids: [ID.martin] }); odgovor = o;
      await agent.krog(); await zapadi(); await agent.krog();
      assert((await vrsta(id)).outcome === izid && klici.length === 1 && alarmi.length === 1, `${ime}: ${izid}, brez ponovitve, z alarmom`, [await vrsta(id), klici.length, alarmi]);
    }
    await pocisti(); id = await nova("luka", { assignee_user_ids: [ID.martin] });
    await nov({ testniIzvor: "http://127.0.0.1:6968" }).krog(); assert(!(await vrsta(id)).koncana && (await vrsta(id)).odlozena, "povezava zavrnjena: ponovi pozneje", await vrsta(id));
    await pocisti(); id = await nova("luka", { assignee_user_ids: [ID.martin] });
    await pool.query("UPDATE workspace_agent_queue SET attempts = -1, next_attempt_at = NOW() - INTERVAL '1 minute'");
    await agent.krog(); assert((await vrsta(id)).outcome === "unknown" && klici.length === 0 && alarmi.length === 1, "proces je med klicem ugasnil: izid neznan, brez ponovitve", [await vrsta(id), klici.length]);
    await pocisti();

    console.log("\n# 5. Dve instanci, ponovna dodelitev med klicem, dnevna meja");
    // Advisory zaklep drzi stranska povezava, dokler vse tri instance ne cakajo: prekrivanje je vsiljeno, ne nakljucno.
    let dvojnih = 0, slabih = 0;
    for (let i = 0; i < 5; i++) {
      await pocisti(); odgovor = { status: 200, zamik: 50 };
      for (let j = 0; j < 3; j++) await nova("luka", { assignee_user_ids: [ID.martin] });
      const instance = [1, 2, 3].map(() => nov({ zaklepMs: 30000 }));
      const st = await pool.connect(); await st.query("BEGIN; LOCK TABLE workspace_agent_queue IN SHARE MODE");
      const teko = instance.map((x) => x.krog());
      await pocakaj(async () => (await st.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")).rows[0].n >= 3, 15000);
      await st.query("COMMIT"); st.release();
      const s = await Promise.all(teko); if (klici.length !== 1) dvojnih++; if (s.reduce((a, b) => a + b, 0) !== 3) slabih++;
    }
    assert(dvojnih === 0 && slabih === 0, "tri instance hkrati (5 krogov, vsiljeno prekrivanje): vsaka naloga enkrat, en klic", [dvojnih, slabih]);
    await pocisti(); id = await nova("luka", { assignee_user_ids: [ID.martin] }); odgovor = { status: 200, zamik: 400 };
    const tece = agent.krog(); await pocakaj(() => klici.length === 1);
    await patch("luka", id, { assignee_user_ids: [] }); await patch("luka", id, { assignee_user_ids: [ID.martin] }); await tece;
    assert(!(await vrsta(id)).koncana && (await vrsta(id)).attempts === 0, "ponovna dodelitev med klicem ostane v vrsti", await vrsta(id));
    await pocisti();
    id = await nova("luka", { assignee_user_ids: [ID.martin] }); await agent.krog();
    for (let i = 0; i < NAJVEC_SEJ_NA_DAN + 5; i++) { await patch("ana", id, { assignee_user_ids: [] }); await patch("ana", id, { assignee_user_ids: [ID.martin] }); await agent.krog(); }
    assert(klici.length === NAJVEC_SEJ_NA_DAN && !(await vrsta(id)).koncana, "ista naloga znova in znova: meja drzi", klici.length);
    assert(alarmi.filter((x) => x.startsWith("meja:")).length === 1, "dosezena meja: natanko en alarm", alarmi);
    await pool.query("UPDATE workspace_agent_calls SET called_at = called_at - INTERVAL '25 hours'"); await agent.krog();
    assert(klici.length === NAJVEC_SEJ_NA_DAN + 1 && (await vrsta(id)).outcome === "sent", "naslednji dan gre naprej", klici.length);
    for (const [ime, o, steje] of [["neznan izid (500)", { status: 500 }, true], ["zavrnjen (401)", { status: 401 }, false], ["429", { status: 429 }, false]]) {
      await pocisti(); await pool.query("INSERT INTO workspace_agent_calls (outcome) SELECT 'sent' FROM generate_series(1, $1::int)", [NAJVEC_SEJ_NA_DAN - 1]);
      await nova("luka", { assignee_user_ids: [ID.martin] }); odgovor = o; await agent.krog(); odgovor = { status: 200 };
      id = await nova("luka", { assignee_user_ids: [ID.martin] }); await agent.krog();
      assert((klici.length === 1) === steje, `${ime}: ${steje ? "steje" : "ne steje"} v dnevno mejo`, klici.length);
    }
    await pocisti(); await pool.query("INSERT INTO workspace_agent_calls (outcome) SELECT 'sent' FROM generate_series(1, $1::int)", [NAJVEC_SEJ_NA_DAN - 1]);
    await nova("luka", { assignee_user_ids: [ID.martin] }); odgovor = { status: 200, zamik: 400 }; const deseti = agent.krog(); await pocakaj(() => klici.length === 1);
    await nova("luka", { assignee_user_ids: [ID.martin] }); await nov().krog(); await deseti; assert(klici.length === 1, "klic v teku steje: druga instanca ne preseze meje", klici.length);
    await pocisti();

    console.log("\n# 5b. Dnevnik, osiroteli klic, manjkajoc uporabnik");
    const redko = require("../delavci").ustvari({ log: { error: belezi } });
    const pravi = nov({ alarm: (k, s) => redko.pozorRedko("workspace_agent:" + k, s) }), vsi = [];
    for (const st of [401, 401, 500, 500]) { id = await nova("luka", { assignee_user_ids: [ID.martin] }); vsi.push(id); odgovor = { status: st }; await pravi.krog(); }
    const vrstice = dnevnik.filter((x) => x.startsWith("[workspace-agent]"));
    assert(vsi.every((i) => vrstice.some((x) => x.includes(`naloge ${i}`))), "vsak neuspeh je v dnevniku z ID naloge", dnevnik);
    assert(dnevnik.filter((x) => x.includes("POZOR")).length === 2, "alarm enkrat na vrsto tezave (zavrnjen, neznano)", dnevnik);
    await pocisti(); id = await nova("luka", { assignee_user_ids: [ID.martin] });
    await pool.query("UPDATE workspace_agent_queue SET attempts = -1, next_attempt_at = NOW() + INTERVAL '9 minutes'"); await agent.krog();
    assert(!(await vrsta(id)).koncana && klici.length === 0, "klic v teku se 10 min ne steje za osirotelega", await vrsta(id));
    await pocisti(); await pool.query("UPDATE users SET role='user' WHERE id=$1", [ID.martin]); const brez = nov(); await brez.krog(); await brez.krog();
    assert(alarmi.length === 1 && alarmi[0].startsWith("oseba:"), "ni Martina z vlogo admin: en alarm", alarmi);
    alarmi.length = 0; let odpove = 1; const kasneje = nov({ pool: { connect: () => (odpove-- > 0 ? Promise.reject(new Error("baza ne odgovarja")) : pool.connect()) } });
    await kasneje.krog().catch(() => {}); await kasneje.krog(); assert(alarmi.length === 1 && alarmi[0].startsWith("oseba:"), "prvi krog brez baze: preverba osebe pride v naslednjem", alarmi); await pool.query("UPDATE users SET role='admin' WHERE id=$1", [ID.martin]);
    await pocisti();

    console.log("\n# 6. Velikost sporocila");
    const dolga = { id: 1, title: "x".repeat(200), body: "ž".repeat(5000), status: "todo", priority: 1, due_date: null, section: "IT", assignees: ["martin"], parent_task_id: 2, parent_title: "g", parent_body: "\"\n".repeat(2500), podnaloge: Array.from({ length: 100 }, (_, i) => ({ id: i, title: "p".repeat(200), status: "todo" })),
      objave: Array.from({ length: 20 }, () => ({ kind: "comment", body: "\n".repeat(5000), username: "luka", links: Array(5).fill("https://a.si/" + "b".repeat(480)), images: [] })) };
    for (const m of [1, 10]) { const t = agent.sporocilo(Array(m).fill(dolga)); let v = true; try { JSON.parse(t.slice(t.indexOf("[", t.indexOf("\n\n")))); } catch { v = false; } assert(t.length <= NAJVEC_ZNAKOV && v, `${m} najvecjih nalog: pod mejo in veljaven JSON`, t.length); }

    console.log("\n# 7. Izpad vrste ne podre dodelitve; brez zetona izklopljeno");
    await pool.query("ALTER TABLE workspace_agent_queue RENAME TO workspace_agent_queue_x");
    r = await api("POST", `/workspace/sections/${IT}/tasks`, T.luka, { title: "Vseeno nastane", assignee_user_ids: [ID.martin] });
    await pool.query("ALTER TABLE workspace_agent_queue_x RENAME TO workspace_agent_queue");
    assert(r.status === 201 && r.body.task.assignees[0].user_id === ID.martin && (await pool.query("SELECT 1 FROM workspace_task_assignees WHERE task_id=$1", [r.body.task.id])).rows.length === 1, "naloga in nosilec sta shranjena", r);
    assert(/\[alarm\] POZOR: samodejni zagon Clauda/.test(log), "alarm v dnevniku");
    for (const zz of ["", "kratek", "z presledkom v sredini zetona"]) { const a = nov({ zeton: zz }); assert(a.vklopljen === false && (await a.krog()) === 0, `zeton »${zz}«: izklopljeno`); }
    await zazeni({ WORKSPACE_AGENT_ZETON: "" }); await pocisti();
    id = await nova("luka", { assignee_user_ids: [ID.martin] }); assert(!(await vrsta(id)), "backend brez zetona v vrsto ne pise");

    console.log("\n# 8. Celotna pot z delavcem v backendu");
    await zazeni({ WORKSPACE_AGENT_ZETON: ZETON, WORKSPACE_AGENT_MS: "100" }); await pocisti();
    id = await nova("luka", { title: "Prek delavca", assignee_user_ids: [ID.martin] });
    assert(await pocakaj(async () => { const v = await vrsta(id); return v && v.outcome === "sent"; }) && klici.length === 1 && naloge(klici[0])[0].naslov === "Prek delavca", "delavec poslje sam", klici.length);
    assert((await fetch(BASE + "/healthz/opozorila")).status !== 404, "healthz odgovarja");
    assert(!log.includes(ZETON) && !dnevnik.join().includes(ZETON) && !alarmi.join().includes(ZETON) && !log.includes("Prek delavca"), "zetona in vsebine naloge ni v dnevniku");
  } catch (e) { fail++; console.error("NAPAKA", e, log.slice(-1500)); }
  if (srv) srv.kill(); jwksServer.close(); rutina.close(); await pool.end();
  console.log(`\n${ok} OK, ${fail} napak`);
  process.exit(fail ? 1 : 0);
})();
