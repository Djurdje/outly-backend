#!/usr/bin/env node
/**
 * Test: TABLE SERVICE ODSTRANJEN + VRATAR VIDI REZERVACIJE MIZ SAMO ZA BRANJE (Martin 4. 12. 2026, DECISIONS 2026-12-04, issue #451).
 * Prej: VLOGA BARTENDER + STREZBA VIP MIZ (migracija 038, I27, issue #176). Ta skripta je bila test strezbe; ostala je pod istim imenom (npm test).
 * Zagon (lokalno, PG16, prazna baza z vsemi migracijami):
 *   DATABASE_URL="postgres://postgres:postgres@localhost:5432/outly" node _testi/test_strezba.js
 * Vzorec kot test_vabila.js: lokalni JWKS (3956), backend kot otrok proces na portu 3202, TRUNCATE na zacetku.
 * Pokriva: (1) novo vabilo z vlogo bartender (vse poti: POST /business/team lastnik in manager, sprejem starega cakajocega vabila) -> 400, obstojeci clan
 * bartender ostane clan (brez migracije) in ne dobi nobenega novega dostopa, manager ga se vedno sme odstraniti; (2) sken (/scan, /scan-batch) ne vstavi
 * vrstice v table_service in ne sprozi pusha, table_service_created je vedno false; (3) GET /business/events/:id/table-service in GET /me/table-service
 * 200 { items: [] }, PUT /business/table-service/:id 404, GET /me pending_table_service 0; (4) vratar: GET /business/events in GET /business/events/:id/vip 200
 * (booking + hold, brez e-naslovov), POST/DELETE .../hold in PUT /vip 403, owner/manager hold se vedno delata.
 */
const crypto = require("crypto");
const http = require("http");
const { spawn } = require("child_process");
const { Pool } = require("pg");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 3202, JWKS_PORT = 3956;
const BASE = `http://127.0.0.1:${PORT}`;

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const KID = "test-kid-strezba";
const jwksServer = http.createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  if (req.url.startsWith("/auth/v1/user")) { try { const t = JSON.parse(Buffer.from(String(req.headers.authorization).split(".")[1], "base64url")); return res.end(JSON.stringify({ id: t.sub, email: t.email, email_confirmed_at: "2026-01-01T00:00:00Z" })); } catch (_) { res.statusCode = 401; return res.end("{}"); } }   // potrditev e-naslova pri viru (#222): stub potrdi vsak naslov iz zetona
  if (req.url.startsWith("/auth/v1/settings")) return res.end(JSON.stringify({ mailer_autoconfirm: false, external: { anonymous_users: false } }));   // nastavitve Supabase (#222): »Confirm email« vklopljen, brez anonimnih
  res.end(JSON.stringify({ keys: [{ ...jwk, kid: KID, alg: "ES256", use: "sig" }] }));
});
function b64u(o) { return Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url"); }
function zeton(email, sub) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64u({ alg: "ES256", typ: "JWT", kid: KID });
  const p = b64u({ iss: `http://127.0.0.1:${JWKS_PORT}/auth/v1`, aud: "authenticated", sub, email, exp: now + 3600, iat: now,
    user_metadata: { email_verified: true, username: email.split("@")[0].replace(/[^a-z0-9_]/gi, "") } });
  const sig = crypto.sign("sha256", Buffer.from(h + "." + p), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return h + "." + p + "." + sig.toString("base64url");
}
function uuid(n) { return `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`; }
let ok = 0, fail = 0;
function assert(cond, msg, extra) { if (cond) { ok++; console.log("  ✓", msg); } else { fail++; console.log("  ✗", msg, extra !== undefined ? JSON.stringify(extra) : ""); } }
let ipStevec = 0;
const novIp = () => `10.40.${(++ipStevec >> 8) & 255}.${(ipStevec & 255) + 1}`;
async function api(method, p, token, body, glave) {
  const r = await fetch(BASE + p, { method, headers: { "content-type": "application/json", "x-forwarded-for": novIp(), ...(token ? { authorization: "Bearer " + token } : {}), ...(glave || {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  return { status: r.status, body: j, besedilo: t };
}

(async () => {
  const pool = new Pool({ connectionString: DB });
  await pool.query("TRUNCATE omejitve, table_service, ticket_transfers, club_invites, club_members, event_favorites, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
  await new Promise(r => jwksServer.listen(JWKS_PORT, r));
  const srv = spawn("node", ["index.js"], { env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test" }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", d => log += d); srv.stderr.on("data", d => log += d);
  for (let i = 0; i < 100; i++) { try { await fetch(BASE + "/"); break; } catch { await new Promise(r => setTimeout(r, 100)); } }

  try {
    const T = {
      lastnik: zeton("lastnik@outly.si", uuid(1)),
      manager: zeton("manager@outly.si", uuid(2)),
      doorman: zeton("doorman@outly.si", uuid(3)),
      natakar: zeton("natakar@outly.si", uuid(4)),
      natakar2: zeton("natakar2@outly.si", uuid(5)),
      kupecana: zeton("kupecana@outly.si", uuid(6)),
      novi: zeton("novi@outly.si", uuid(7)),
    };
    for (const k of Object.keys(T)) { const r = await api("GET", "/me", T[k]); assert(r.status === 200, `GET /me ${k}`, r.body); }
    await pool.query("UPDATE users SET role='business' WHERE email = 'lastnik@outly.si'");
    await pool.query("UPDATE users SET date_of_birth = (CURRENT_DATE - INTERVAL '30 years')::date WHERE email LIKE 'kupec%@outly.si'");
    await pool.query("INSERT INTO clubs (owner_user_id, name, city) VALUES ((SELECT id FROM users WHERE email='lastnik@outly.si'), 'Pure Club', 'Ljubljana')");
    const uid = async (email) => (await pool.query("SELECT id FROM users WHERE email=$1", [email])).rows[0].id;
    await pool.query("INSERT INTO club_members (club_id, user_id, role) VALUES (1, $1, 'manager'), (1, $2, 'doorman'), (1, $3, 'bartender')", [await uid("manager@outly.si"), await uid("doorman@outly.si"), await uid("natakar@outly.si")]);
    let r;

    console.log("\n# 1. Vabilo z vlogo bartender -> 400; obstojeci bartender ostane clan");
    r = await api("POST", "/business/team", T.lastnik, { email: "novi@outly.si", role: "bartender" });
    assert(r.status === 400 && r.body.error === "role_removed" && /no longer exists/.test(r.body.message), "lastnik vabi bartenderja -> 400 z jasnim sporocilom", [r.status, r.body]);
    r = await api("POST", "/business/team", T.manager, { email: "novi@outly.si", role: "bartender" });
    assert(r.status === 400 && r.body.error === "role_removed", "manager vabi bartenderja -> 400", [r.status, r.body]);
    r = await api("POST", "/business/team", T.lastnik, { email: "novi@outly.si", role: "BARTENDER " });
    assert(r.status === 400, "vloga z velikimi crkami/presledkom (normalizirana) -> 400", [r.status, r.body]);
    assert((await pool.query("SELECT COUNT(*)::int AS n FROM club_invites")).rows[0].n === 0, "po zavrnjenih vabilih v bazi ni nobene vrstice club_invites");
    r = await api("POST", "/business/team", T.lastnik, { email: "novi@outly.si", role: "kuhar" });
    assert(r.status === 400 && typeof r.body === "string", "neznana vloga -> 400 z berljivim sporocilom", [r.status, r.body]);
    r = await api("POST", "/business/team", T.manager, { email: "novi@outly.si", role: "manager" });
    assert(r.status === 403, "manager se vedno ne sme povabiti managerja -> 403", r.status);
    r = await api("POST", "/business/team", T.manager, { email: "novi@outly.si", role: "doorman" });
    assert(r.status === 201 && r.body.invites.length === 1 && r.body.invites[0].role === "doorman", "pozitivna kontrola: manager vabi vratarja -> 201", r.body);
    r = await api("DELETE", `/business/team/invites/${r.body.invites[0].id}`, T.manager);
    assert(r.status === 200 && r.body.invites.length === 0, "manager prekliče vabilo vratarja -> 200", r.body);
    // Staro cakajoce vabilo z vlogo bartender (nastalo pred ukinitvijo): sprejem ne ustvari clana; manager ga sme preklicati.
    const stVabilo = (await pool.query("INSERT INTO club_invites (club_id, user_id, role, invited_by_user_id) VALUES (1, $1, 'bartender', $2) RETURNING id", [await uid("natakar2@outly.si"), await uid("lastnik@outly.si")])).rows[0].id;
    r = await api("POST", `/me/invites/${stVabilo}/accept`, T.natakar2);
    assert(r.status === 400 && r.body.error === "role_removed", "sprejem starega vabila z vlogo bartender -> 400", [r.status, r.body]);
    assert((await pool.query("SELECT COUNT(*)::int AS n FROM club_members WHERE user_id=$1", [await uid("natakar2@outly.si")])).rows[0].n === 0, "sprejem ni ustvaril clana");
    assert((await pool.query("SELECT status FROM club_invites WHERE id=$1", [stVabilo])).rows[0].status === "pending", "vabilo ostane cakajoce (uporabnik ga lahko zavrne, vloga ni spremenjena)");
    r = await api("DELETE", `/business/team/invites/${stVabilo}`, T.manager);
    assert(r.status === 200, "manager sme preklicati staro vabilo bartenderja (VLOGE_OSEBJE)", r.status);
    // Obstojeci clan bartender: ostane clan, vloga nespremenjena (brez migracije); nobenega novega dostopa
    r = await api("GET", "/me", T.natakar);
    assert(r.body.club_role === "bartender" && r.body.clubs[0].role === "bartender" && r.body.pending_table_service === 0, "obstojeci natakar: se vedno clan z vlogo bartender, pending_table_service 0", r.body.clubs);
    r = await api("GET", "/business/team", T.lastnik);
    assert(r.status === 200 && r.body.members.some(m => m.role === "bartender" && m.username === "natakar"), "GET /business/team: natakar je se vedno v seznamu (vrstice v bazi ostanejo)");

    console.log("\n# Priprava: tloris, dogodek, VIP nakup, rezervacija po telefonu");
    const PLAN = { width: 24, height: 16, elements: [{ type: "stage", x: 8, y: 0, w: 8, h: 3, label: "" }] };
    r = await api("PUT", "/business/vip", T.lastnik, { plan: PLAN, tables: [
      { label: "T1", x: 2, y: 5, w: 2, h: 2, shape: "round", seats: 6, price_cents: 30000 },
      { label: "T2", x: 6, y: 5, w: 3, h: 2, shape: "rect", seats: 4, price_cents: 20000 },
      { label: "T3", x: 12, y: 5, w: 2, h: 2, shape: "round", seats: 8, price_cents: 45000 },
    ], packages: [{ name: "Jameson 0,7 l", description: "4x Red Bull" }] });
    assert(r.status === 200 && r.body.tables.length === 3, "tloris (3 mize, 1 paket)", r.body);
    const [M1, M2, M3] = r.body.tables.map(t => t.id);
    const P1 = r.body.packages[0].id;
    const E1 = (await pool.query(
      `INSERT INTO events (club_id, title, poster_url, start_at, status, ticket_price_cents, capacity, vip_enabled)
       VALUES (1,'Rezervacije noc','https://example.com/p.jpg', NOW() + INTERVAL '2 hours', 'published', 1500, 100, FALSE) RETURNING id`)).rows[0].id;
    r = await api("PUT", `/business/events/${E1}/vip`, T.lastnik, { enabled: true });
    assert(r.status === 200, "VIP vklopljen", r.body);
    r = await api("POST", `/events/${E1}/tables/${M1}/orders`, T.kupecana, { package_id: P1 });
    assert(r.status === 201 && r.body.tickets.length === 6, "kupecana kupi T1 + paket (6 VIP vstopnic)", r.body);
    const O_VIP = r.body.order.id;
    r = await api("POST", `/events/${E1}/orders`, T.kupecana, { quantity: 1 });
    assert(r.status === 201, "kupecana kupi navadno vstopnico", r.body);
    const ana = (await api("GET", "/me/tickets", T.kupecana)).body.filter(t => t.event_id === E1);
    const vip = ana.filter(t => t.is_vip), nav = ana.filter(t => !t.is_vip);
    assert(vip.length === 6 && nav.length === 1 && ana.every(t => t.qr), "QR kode: 6 VIP + 1 navadna");
    r = await api("POST", `/business/events/${E1}/tables/${M2}/hold`, T.lastnik, { guest_name: "Janez Telefonski", note: "pri oknu" });
    assert(r.status === 201, "lastnik: rezervacija T2 po telefonu -> 201", r.body);

    console.log("\n# 2. Sken ne ustvari strezbe (/scan, /scan-batch), table_service_created vedno false");
    r = await api("POST", "/business/tickets/scan", T.doorman, { qr: vip[0].qr });
    assert(r.status === 200 && r.body.result === "ok" && r.body.ticket.is_vip === true && r.body.table_service_created === false, "sken prve VIP vstopnice -> ok, table_service_created = false", r.body);
    assert(!("table_service_id" in r.body), "odgovor skena nima table_service_id");
    r = await api("POST", "/business/tickets/scan", T.manager, { qr: vip[1].qr });
    assert(r.status === 200 && r.body.table_service_created === false, "sken druge vstopnice istega narocila (manager) -> false", r.body);
    r = await api("POST", "/business/tickets/scan", T.doorman, { qr: nav[0].qr });
    assert(r.status === 200 && r.body.table_service_created === false, "sken navadne vstopnice -> false", r.body);
    r = await api("POST", "/business/tickets/scan", T.doorman, { qr: vip[1].qr });
    assert(r.status === 409 && r.body.result === "already_used", "ponovni sken -> 409 already_used (sken dela kot prej)", r.body);
    r = await api("POST", "/business/tickets/scan-batch", T.doorman, { scans: vip.slice(2, 5).map((t, i) => ({ client_scan_id: `cs-s-${i}`, qr: t.qr, scanned_at: new Date(Date.now() - 60000).toISOString(), device_id: "telefon-1" })) });
    assert(r.status === 200 && r.body.results.length === 3 && r.body.results.every(x => x.result === "ok" && x.table_service_created === false), "scan-batch: 3 VIP skeni -> ok, table_service_created = false", r.body);
    assert(!JSON.stringify(r.body).includes("table_service_id"), "odgovor scan-batch nima table_service_id");
    assert((await pool.query("SELECT COUNT(*)::int AS n FROM table_service")).rows[0].n === 0, "v table_service ni nobene vrstice");
    assert((await pool.query("SELECT COUNT(*)::int AS n FROM tickets WHERE order_id=$1 AND status='used'", [O_VIP])).rows[0].n === 5, "sken je unovcil 5 VIP vstopnic (sken dela)");
    assert(!/\[push\] table_service/.test(log), "dnevnik nima »[push] table_service«");

    console.log("\n# 3. Poti ostanejo za star iOS, a prazne");
    for (const k of ["lastnik", "manager", "natakar"]) {
      r = await api("GET", `/business/events/${E1}/table-service`, T[k]);
      assert(r.status === 200 && Array.isArray(r.body.items) && r.body.items.length === 0 && Object.keys(r.body).join() === "items", `GET /business/events/:id/table-service (${k}) -> 200 { items: [] }`, r.body);
    }
    for (const k of ["lastnik", "manager", "natakar", "doorman", "kupecana"]) {
      r = await api("GET", "/me/table-service", T[k]);
      assert(r.status === 200 && Array.isArray(r.body.items) && r.body.items.length === 0, `GET /me/table-service (${k}) -> 200 { items: [] }`, r.body);
      r = await api("GET", "/me", T[k]);
      assert(r.status === 200 && r.body.pending_table_service === 0, `GET /me (${k}): pending_table_service = 0`, r.body.pending_table_service);
    }
    r = await api("PUT", "/business/table-service/1", T.lastnik, { delivered: true });
    assert(r.status === 404, "PUT /business/table-service/:id -> 404", r.status);
    r = await api("PUT", "/business/table-service/1", T.natakar, { delivered: true });
    assert(r.status === 404, "PUT /business/table-service/:id (natakar) -> 404", r.status);
    r = await api("GET", `/business/events/${E1}/table-service`, T.doorman);
    assert(r.status === 403, "vratar se vedno nima poti table-service -> 403 (kot prej)", r.status);
    r = await api("GET", `/business/events/${E1}/table-service`);
    assert(r.status === 401, "brez zetona -> 401", r.status);

    console.log("\n# 3b. Obstojeci natakar ne dobi nobenega novega dostopa (kot prej: 403 povsod, kjer so podatki kupcev)");
    const zavrnjeno = [
      ["POST", "/business/tickets/scan", { qr: vip[5].qr }], ["POST", "/business/tickets/scan-batch", { scans: [] }], ["GET", `/business/events/${E1}/vip`],
      ["GET", "/business/team"], ["POST", "/business/team", { email: "novi@outly.si", role: "doorman" }], ["PUT", `/business/events/${E1}/vip`, { enabled: true }],
      ["POST", `/business/events/${E1}/tables/${M3}/hold`, { guest_name: "X" }], ["DELETE", `/business/events/${E1}/tables/${M2}/hold`],
      ["GET", `/business/events/${E1}/tickets`], ["GET", `/business/events/${E1}/scan-list`], ["GET", "/business/scan-key"],
      ["GET", "/business/sales"], ["GET", "/business/activity"], ["GET", "/business/vip"],
    ];
    for (const [m, pot, telo] of zavrnjeno) {
      r = await api(m, pot, T.natakar, telo);
      assert(r.status === 403, `natakar: ${m} ${pot.replace(/\d+/g, ":n")} -> 403`, [r.status, r.body]);
    }
    assert((await pool.query("SELECT status FROM tickets WHERE id=$1", [vip[5].id])).rows[0].status === "valid", "natakar ni mogel skenirati (vstopnica ostane valid)");
    r = await api("GET", "/business/events", T.natakar);
    assert(r.status === 200 && Array.isArray(r.body) && r.body.some(e => e.id === E1), "natakar: GET /business/events -> 200 (kot prej)", r.status);
    assert(!/@|kupecana/i.test(JSON.stringify(r.body)), "GET /business/events za natakarja brez podatkov kupcev");
    r = await api("GET", "/business/clubs/me", T.natakar);
    assert(r.status === 200 && r.body.my_role === "bartender", "natakar: GET /business/clubs/me 200, my_role bartender (kot prej)", r.body.my_role);

    console.log("\n# 4. Vratar: rezervacije miz samo za branje");
    r = await api("GET", "/business/events", T.doorman);
    const ev = Array.isArray(r.body) ? r.body.find(e => e.id === E1) : null;
    assert(r.status === 200 && ev && ev.vip_reservations === 2, "vratar: GET /business/events -> 200, vip_reservations 2 (nakup + telefon)", [r.status, ev && ev.vip_reservations]);
    r = await api("GET", `/business/events/${E1}/vip`, T.doorman);
    assert(r.status === 200, "vratar: GET /business/events/:id/vip -> 200", [r.status, r.body]);
    const ta = r.body.tables || [];
    const mT1 = ta.find(t => t.id === M1), mT2 = ta.find(t => t.id === M2);
    assert(mT1 && mT1.booking && mT1.booking.buyer_username === "kupecana" && mT1.hold === null, "vratar vidi booking mize T1 (uporabnisko ime kupca)", mT1);
    assert(mT2 && mT2.hold && mT2.hold.guest_name === "Janez Telefonski" && mT2.hold.note === "pri oknu" && mT2.booking === null, "vratar vidi hold mize T2 (ime gosta, opomba)", mT2);
    const besedilo = r.besedilo;
    assert(!/@/.test(besedilo) && !/buyer_email|holder_email|"email"/.test(besedilo), "odgovor /vip za vratarja nima nobenega e-naslova (politika zasebnosti)");
    r = await api("POST", `/business/events/${E1}/tables/${M3}/hold`, T.doorman, { guest_name: "Vratarjev gost" });
    assert(r.status === 403, "vratar: POST .../hold -> 403 (ne more dodati rezervacije)", [r.status, r.body]);
    assert((await pool.query("SELECT COUNT(*)::int AS n FROM table_holds WHERE event_id=$1", [E1])).rows[0].n === 1, "POST .../hold vratarja ni vstavil vrstice");
    r = await api("DELETE", `/business/events/${E1}/tables/${M2}/hold`, T.doorman);
    assert(r.status === 403, "vratar: DELETE .../hold -> 403 (ne more sprostiti rezervacije)", [r.status, r.body]);
    assert((await pool.query("SELECT COUNT(*)::int AS n FROM table_holds WHERE event_id=$1", [E1])).rows[0].n === 1, "DELETE .../hold vratarja ni pobrisal vrstice (rezervacija je se tu)");
    r = await api("PUT", `/business/events/${E1}/vip`, T.doorman, { enabled: false });
    assert(r.status === 403, "vratar: PUT /vip -> 403", r.status);
    // pozitivna kontrola: manager in lastnik ju se vedno ureja
    r = await api("POST", `/business/events/${E1}/tables/${M3}/hold`, T.manager, { guest_name: "Managerjev gost" });
    assert(r.status === 201, "manager: POST .../hold -> 201 (se vedno sme)", [r.status, r.body]);
    r = await api("DELETE", `/business/events/${E1}/tables/${M3}/hold`, T.manager);
    assert(r.status === 200 || r.status === 204, "manager: DELETE .../hold -> 200/204 (se vedno sme)", [r.status, r.body]);
    r = await api("GET", `/business/events/${E1}/vip`, T.manager);
    assert(r.status === 200, "manager: GET /vip -> 200", r.status);

    console.log("\n# Manager sme odstraniti obstojecega natakarja (brez migracije podatkov)");
    r = await api("DELETE", `/business/team/${await uid("natakar@outly.si")}`, T.manager);
    assert(r.status === 200, "manager odstrani clana bartender -> 200", [r.status, r.body]);
  } catch (e) {
    fail++; console.log("  ✗ IZJEMA:", e && e.stack || e);
  }

  srv.kill(); jwksServer.close(); await pool.end().catch(() => {});
  console.log(`\n${ok} OK, ${fail} napak`);
  if (fail) { console.log("--- dnevnik streznika (zadnjih 3000 znakov) ---\n" + log.slice(-3000)); process.exit(1); }
  process.exit(0);
})();
