#!/usr/bin/env node
/**
 * Test GET /business/events/:id/analytics (issue #444, D1-D2). Zagon (lokalno, PG16, prazna baza z vsemi migracijami):
 *   DATABASE_URL="postgres://postgres@localhost:5446/postgres" node _testi/test_analitika_dogodka.js
 *
 * Skripta sama dvigne lokalni JWKS streznik (port 6461), podpise ES256 zetone in zazene backend na portu 6460.
 * Predpomnilnik je preverjen BREZ cakanja: HTTP (podatki se med dvema klicema spremenijo, odgovor ostane isti) in modul
 * z vbrizgano uro (analitika_dogodka.js `ura`) + stevcem povezav.
 */
const crypto = require("crypto");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { Pool } = require("pg");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6460, JWKS_PORT = 6461;
const BASE = `http://127.0.0.1:${PORT}`;

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const KID = "test-kid-analitika";
const jwksServer = http.createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  if (req.url.startsWith("/auth/v1/user")) { try { const t = JSON.parse(Buffer.from(String(req.headers.authorization).split(".")[1], "base64url")); return res.end(JSON.stringify({ id: t.sub, email: t.email, email_confirmed_at: "2026-01-01T00:00:00Z" })); } catch (_) { res.statusCode = 401; return res.end("{}"); } }
  if (req.url.startsWith("/auth/v1/settings")) return res.end(JSON.stringify({ mailer_autoconfirm: false, external: { anonymous_users: false } }));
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
async function api(method, p, token) {
  const r = await fetch(BASE + p, { method, headers: { ...(token ? { authorization: "Bearer " + token } : {}) } });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  return { status: r.status, body: j, raw: t };
}
const enako = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Isti izraz kot SQL_TESTNO_NAROCILO v index.js (modul ga dobi kot parameter).
const SQL_PRAVO = `NOT (COALESCE(o.stripe_payment_intent_id LIKE 'test\\_%', FALSE) OR COALESCE(o.stripe_checkout_session_id LIKE 'cs\\_test\\_%', FALSE))`;
const LJ = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Ljubljana", year: "numeric", month: "2-digit", day: "2-digit" });
const dan = (ms) => LJ.format(new Date(ms));

(async () => {
  const pool = new Pool({ connectionString: DB });
  await pool.query("TRUNCATE omejitve, guest_list_members, guest_lists, ticket_transfers, club_invites, club_members, event_favorites, event_interest, table_holds, tickets, orders, club_tables, events, clubs, users RESTART IDENTITY CASCADE");
  // Osnovni cas: ENKRAT iz baze; z njim so vstavljeni podatki in pricakovanja (ne NOW() v vsaki poizvedbi).
  const BAZA = (await pool.query("SELECT NOW() AS n")).rows[0].n.getTime();
  const ZACETEK = Math.floor(BAZA / 3600000) * 3600000 - 3 * 3600000;
  await new Promise(r => jwksServer.listen(JWKS_PORT, r));
  const srv = spawn("node", ["index.js"], { env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test" }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", d => log += d); srv.stderr.on("data", d => log += d);
  for (let i = 0; i < 80; i++) { try { await fetch(BASE + "/"); break; } catch { await new Promise(r => setTimeout(r, 100)); } }

  const imena = ["lastnik", "manager", "doorman", "natakar", "ex", "tajni.kupeca", "tajni.kupecb", "tajni.kupecc", "tajni.interes", "drugi"];
  const T = {}; const U = {};
  imena.forEach((n, i) => { T[n] = zeton(n + "@outly.si", uuid(i + 1)); });
  for (const k of imena) { const r = await api("GET", "/me", T[k]); assert(r.status === 200, `GET /me ${k}`, r.body); }
  const uid = async (n) => (await pool.query("SELECT id FROM users WHERE email=$1", [n + "@outly.si"])).rows[0].id;
  for (const n of imena) U[n] = await uid(n);

  await pool.query("UPDATE users SET role='business' WHERE email IN ('lastnik@outly.si','drugi@outly.si')");
  await pool.query("INSERT INTO clubs (owner_user_id, name, city) VALUES ($1, 'Pure Club', 'Ljubljana'), ($2, 'Drugi Klub', 'Maribor')", [U.lastnik, U.drugi]);
  for (const [n, vloga] of [["manager", "manager"], ["doorman", "doorman"], ["natakar", "bartender"]]) {
    await pool.query("INSERT INTO club_members (club_id, user_id, role) VALUES (1, $1, $2)", [U[n], vloga]);
  }
  // ex: bivsi clan ekipe (ne obstaja v club_members) - njegovi vstopi so v stevilu vstopov, ne pa pri »po clanu«.

  const E1 = (await pool.query(
    `INSERT INTO events (club_id, title, poster_url, start_at, end_at, status, ticket_price_cents, capacity, vip_enabled, min_age)
     VALUES (1, 'Analiza', 'https://example.com/p.jpg', $1, $2, 'published', 1500, 200, TRUE, 0) RETURNING id`, [new Date(BAZA - 5 * 3600000), new Date(BAZA + 864e5)])).rows[0].id;
  const E3 = (await pool.query(
    `INSERT INTO events (club_id, title, poster_url, start_at, status, ticket_price_cents, min_age)
     VALUES (1, 'Prazen', 'https://example.com/p.jpg', $1, 'published', 1500, 0) RETURNING id`, [new Date(BAZA + 10 * 864e5)])).rows[0].id;
  const E2 = (await pool.query(
    `INSERT INTO events (club_id, title, poster_url, start_at, status, ticket_price_cents, min_age)
     VALUES (2, 'Tuji', 'https://example.com/p.jpg', $1, 'published', 1500, 0) RETURNING id`, [new Date(BAZA + 10 * 864e5)])).rows[0].id;

  const promo = (await pool.query("INSERT INTO promo_codes (code, label, club_id) VALUES ('PROMO1', 'Promo ena', 1) RETURNING id")).rows[0].id;
  const T1 = (await pool.query("INSERT INTO club_tables (club_id, label, x, y, w, h, seats, price_cents) VALUES (1, 'T1', 1, 1, 2, 2, 6, 30000) RETURNING id")).rows[0].id;
  const T2 = (await pool.query("INSERT INTO club_tables (club_id, label, x, y, w, h, seats, price_cents) VALUES (1, 'T2', 5, 1, 2, 2, 4, 20000) RETURNING id")).rows[0].id;
  const T3 = (await pool.query("INSERT INTO club_tables (club_id, label, x, y, w, h, seats, price_cents) VALUES (1, 'T3', 9, 1, 2, 2, 4, 20000) RETURNING id")).rows[0].id;
  const T4 = (await pool.query("INSERT INTO club_tables (club_id, label, x, y, w, h, seats, price_cents) VALUES (1, 'T4', 13, 1, 2, 2, 4, 20000) RETURNING id")).rows[0].id;
  const E4 = (await pool.query(
    `INSERT INTO events (club_id, title, poster_url, start_at, end_at, status, ticket_price_cents, capacity, min_age)
     VALUES (1, 'Vracila', 'https://example.com/p.jpg', $1, $2, 'published', 1500, 100, 0) RETURNING id`, [new Date(BAZA - 5 * 3600000), new Date(BAZA + 864e5)])).rows[0].id;
  await pool.query("INSERT INTO table_holds (event_id, table_id, guest_name, note) VALUES ($1, $2, 'Janez Novak TAJNO', 'opomba TAJNA')", [E1, T2]);

  let ref = 1;
  async function narocilo(o) {
    o = { ev: E1, klub: 1, user: null, qty: 1, cena: 1500, status: "paid", pred: 0, refunded: 0, pi: null, seja: null, gostEmail: null, email: "x@x.si", miza: null, lista: null, promo: null, ...o };
    const g = o.gostEmail ? ["v1", new Date().toISOString()] : [null, null];
    return (await pool.query(
      `INSERT INTO orders (public_ref, user_id, event_id, club_id, quantity, unit_price_cents, total_cents, application_fee_cents, status, buyer_email, created_at, paid_at,
                           refunded_cents, stripe_payment_intent_id, stripe_checkout_session_id, guest_email, guest_terms_version, guest_terms_accepted_at, table_id, table_label, table_seats, guest_list_id, promo_code_id)
       VALUES ($1, $2, $3, $4, $5::int, $6::int, $5::int * $6::int, ($5::int * $6::int) / 10, $7, $8, $9::timestamptz, $9::timestamptz, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) RETURNING id`,
      ["OUT-AN-" + (ref++), o.user, o.ev, o.klub, o.qty, o.cena, o.status, o.email, new Date(BAZA - o.pred), o.refunded, o.pi, o.seja, o.gostEmail, g[0], g[1],
        o.miza, o.miza ? "T1" : null, o.miza ? 6 : null, o.lista, o.promo])).rows[0].id;
  }
  const vstopnica = (order, ev, status, usedOd, usedBy) => usedOd === null
    ? pool.query("INSERT INTO tickets (order_id, event_id, status, used_by_user_id) VALUES ($1, $2, $3, $4)", [order, ev, status, usedBy || null])
    : pool.query("INSERT INTO tickets (order_id, event_id, status, used_at, used_by_user_id) VALUES ($1, $2, $3, $4::timestamptz, $5)", [order, ev, status, new Date(ZACETEK + usedOd * 60000), usedBy || null]);

  // Pravo: O1 (A, 3 dni nazaj, 2 vstopnici, 1 noter), O2 (B, 1 dan nazaj, delno vrnjeno 1500, promo, 3 vstopnice), O3 (gost, danes), O6 (miza, danes)
  const O1 = await narocilo({ user: U["tajni.kupeca"], qty: 2, pred: 3 * 864e5, pi: "pi_real1", email: "tajni.kupeca@outly.si" });
  const O2 = await narocilo({ user: U["tajni.kupecb"], qty: 3, pred: 864e5, status: "partially_refunded", refunded: 1500, pi: "pi_real2", promo, email: "tajni.kupecb@outly.si" });
  const O3 = await narocilo({ qty: 1, pi: "pi_real3", gostEmail: "tajni.gost@primer.si", email: "tajni.gost@primer.si" });
  const O6 = await narocilo({ user: U["tajni.kupecc"], qty: 1, cena: 30000, pi: "pi_real6", miza: T1, email: "tajni.kupecc@outly.si" });
  // Ni v prometu: testno naroclilo (test_ PI), guest lista, nepoplacano, tuj dogodek
  const O4 = await narocilo({ user: U["tajni.kupeca"], qty: 2, pi: "test_abc", email: "testni.kupec@tajno.si" });
  const lista = (await pool.query("INSERT INTO guest_lists (event_id, host_user_id, spots) VALUES ($1, $2, 1) RETURNING id", [E1, U["tajni.kupeca"]])).rows[0].id;
  const O5 = await narocilo({ user: U["tajni.kupeca"], qty: 1, cena: 0, lista, email: "tajni.kupeca@outly.si" });
  await narocilo({ user: U["tajni.kupeca"], qty: 4, status: "pending", pi: "pi_pend" });
  await narocilo({ user: U["tajni.kupeca"], ev: E2, klub: 2, qty: 7, pi: "pi_tuji" });
  // VIP (S4): miza v placevanju (pending) in miza iz Stripe sandboxa (cs_test_) NISTA »booked_in_app«
  await narocilo({ user: U["tajni.kupecc"], qty: 1, cena: 20000, status: "pending", pi: "pi_miza_pend", miza: T3 });
  await narocilo({ user: U["tajni.kupecc"], qty: 1, cena: 20000, pi: "pi_miza_test", seja: "cs_test_miza", miza: T4 });

  // Vstopnice. »used_at« = polna ura - 3 h + odmik (celoten 15-minutni razred je zato predvidljiv).
  await vstopnica(O1, E1, "used", 5, U.doorman);
  await vstopnica(O1, E1, "valid", null);
  await vstopnica(O2, E1, "used", 20, U.manager);
  await vstopnica(O2, E1, "valid", null);
  await vstopnica(O2, E1, "valid", null);                // delno vracilo: naroclilo partially_refunded, vstopnice nespremenjene
  await vstopnica(O3, E1, "used", 21, U.doorman);
  await vstopnica(O6, E1, "used", 50, U.ex);          // miza: vstop steje v vstopih, ne v »sold«; ex ni clan ekipe
  await vstopnica(O6, E1, "valid", null);
  await vstopnica(O5, E1, "used", 50, U.lastnik);     // guest lista: vstop, ni prodaja
  await vstopnica(O4, E1, "used", 6, U.doorman);      // testno naroclilo: NI nikjer
  // Scenarij iz pregleda (E4): 2 x 15 EUR v celoti vrnjeno (ena vstopnica used pred vracilom, druga refunded) + 1 x 15 EUR placano
  const R1 = await narocilo({ ev: E4, qty: 2, status: "refunded", refunded: 3000, pi: "pi_ref1", user: U["tajni.kupeca"] });
  const R2 = await narocilo({ ev: E4, qty: 1, pi: "pi_ref2", user: U["tajni.kupecb"] });
  await vstopnica(R1, E4, "used", 10, U.doorman);
  await vstopnica(R1, E4, "refunded", null);
  await vstopnica(R2, E4, "valid", null);
  await pool.query("INSERT INTO event_interest (user_id, event_id) VALUES ($1,$3), ($2,$3)", [U["tajni.kupeca"], U["tajni.interes"], E1]);

  console.log("\n# Vloge in dostop");
  const pot = (id) => `/business/events/${id}/analytics`;
  let r = await api("GET", pot(E1));
  assert(r.status === 401, "brez zetona -> 401", r.status);
  for (const n of ["doorman", "natakar", "tajni.interes"]) {
    r = await api("GET", pot(E1), T[n]);
    assert(r.status === 403, `${n} (vratar/natakar/uporabnik brez kluba) -> 403`, r.status);
  }
  r = await api("GET", pot(E2), T.lastnik);
  assert(r.status === 404, "dogodek drugega kluba -> 404", r.status);
  r = await api("GET", pot(999999), T.lastnik);
  assert(r.status === 404, "neobstojec dogodek -> 404", r.status);
  for (const slab of ["abc", "-1", "0", "1.5", "99999999999"]) {
    r = await api("GET", pot(slab), T.lastnik);
    assert(r.status === 400, `neveljaven :id "${slab}" -> 400`, r.status);
  }

  console.log("\n# Lastnik in manager: oblika in stevila");
  const lastnik = await api("GET", pot(E1), T.lastnik);
  const manager = await api("GET", pot(E1), T.manager);
  assert(lastnik.status === 200 && manager.status === 200, "owner in manager -> 200", [lastnik.status, manager.status]);
  const a = lastnik.body;
  assert(a.event_id === E1 && typeof a.generated_at === "string" && !isNaN(Date.parse(a.generated_at)), "event_id in generated_at", [a.event_id, a.generated_at]);
  assert(enako(a.tickets, { sold: 6, checked_in: 3, not_arrived: 3, capacity: 200 }), "tickets: kot tickets_sold v /business/sales (navadne vstopnice pravih naročil, brez miz, guest liste, testnih); brez polja refunded", a.tickets);
  assert(enako(a.refunds, { orders: 1, tickets: 0, cents: 1500 }), "refunds: delno vracilo (naročilo partially_refunded, vstopnice nespremenjene)", a.refunds);
  const salesE1 = ((await api("GET", "/business/sales", T.lastnik)).body.events || []).find(x => x.id === E1);
  assert(salesE1 && salesE1.tickets_sold === a.tickets.sold, "tickets.sold == /business/sales events[].tickets_sold", [salesE1 && salesE1.tickets_sold, a.tickets.sold]);
  assert(enako(a.revenue, { gross_cents: 39000, tickets_gross_cents: 9000, tables_gross_cents: 30000, refunded_cents: 1500, fee_cents: 3900, net_cents: 33600 }), "revenue: samo pravi promet, v centih (testno, guest lista, pending, tuj dogodek ven)", a.revenue);
  assert(enako(a.orders, { count: 4, buyers: 4, avg_tickets_per_order: 2, guest_checkout_orders: 1 }), "orders: count, buyers, povprecje vstopnic (brez miz), gost brez racuna", a.orders);
  assert(Object.values(a.revenue).every(Number.isInteger), "zneski so celi centi (I9)");

  const d0 = BAZA;
  const pricakovanDnevi = [
    { day: dan(d0 - 3 * 864e5), tickets: 2, gross_cents: 3000 },
    { day: dan(d0 - 2 * 864e5), tickets: 0, gross_cents: 0 },
    { day: dan(d0 - 1 * 864e5), tickets: 3, gross_cents: 4500 },
    { day: dan(d0), tickets: 1, gross_cents: 31500 },
  ];
  assert(enako(a.sales_by_day, pricakovanDnevi), "sales_by_day: od prve prodaje do danes (dogodek traja), dan brez prodaje = 0, miza v bruto ne v vstopnicah", a.sales_by_day);

  // Sloti od polne ure - 3 h: 0:5min, 20 + 21 min (slot 15), 50 min (slot 45, 2 vstopa: miza ex + guest lista)
  const zacetek = new Date(ZACETEK);
  const iso = (min) => new Date(zacetek.getTime() + min * 60000).toISOString();
  assert(enako(a.entries_by_slot, { slot_minutes: 15, slots: [{ from: iso(0), count: 1 }, { from: iso(15), count: 2 }, { from: iso(30), count: 0 }, { from: iso(45), count: 2 }] }),
    "entries_by_slot: 15 min, brez lukenj, vsi vstopi dogodka (mize, guest lista), testni ne", a.entries_by_slot);
  assert(enako(a.peak_entry, { from: iso(15), count: 2 }), "peak_entry: najvec vstopov, pri izenacenju najzgodnejsi", a.peak_entry);
  assert(enako(a.entries_by_staff, [{ username: "doorman", count: 2 }, { username: "lastnik", count: 1 }, { username: "manager", count: 1 }]),
    "entries_by_staff: samo trenutni clani ekipe, samo uporabnisko ime (ex in testni vstop ne)", a.entries_by_staff);
  assert(enako(a.vip, { tables_total: 4, booked_in_app: 1, reserved: 1, gross_cents: 30000 }), "vip: booked_in_app samo prava placana naročila miz (pending in cs_test_ ne), rezervirane, bruto miz", a.vip);
  assert(enako(a.guest_list, { tickets: 1, checked_in: 1 }), "guest_list: vstopnice in vstopi (ni v prodaji)", a.guest_list);
  assert(enako(a.interest, { interested: 2, interested_bought: 1 }), "interest: »I'm in« in koliko jih je kupilo", a.interest);
  assert(enako(a.promo, { orders: 1 }), "promo: samo stevilo naroceil (discount_cents ni, koda ne spremeni zneska)", a.promo);
  assert(!("discount_cents" in a.promo), "promo brez discount_cents");

  console.log("\n# Vracila v celoti (scenarij iz pregleda)");
  r = await api("GET", pot(E4), T.lastnik);
  assert(r.status === 200 && r.body.tickets.sold === 1 && r.body.tickets.checked_in === 0 && r.body.tickets.not_arrived === 1 && !("refunded" in r.body.tickets),
    "2 x 15 EUR v celoti vrnjeno + 1 x 15 EUR placano: sold 1, checked_in 0, not_arrived 1", r.body.tickets);
  assert(enako(r.body.refunds, { orders: 1, tickets: 1, cents: 3000 }), "refunds { orders 1, tickets 1, cents 3000 }", r.body.refunds);
  assert(r.body.revenue.gross_cents === 1500 && r.body.revenue.refunded_cents === 0 && r.body.orders.count === 1, "gross 1500 (v celoti vrnjeno ni v prometu, kot v /business/sales)", r.body.revenue);
  const salesE4 = ((await api("GET", "/business/sales", T.lastnik)).body.events || []).find(x => x.id === E4);
  assert(salesE4 && salesE4.tickets_sold === 1 && salesE4.gross_cents === 1500, "enako kot /business/sales za isti dogodek", salesE4);

  console.log("\n# entries_total: vsi vstopi (ne samo navadne vstopnice)");
  const E6 = (await pool.query("INSERT INTO events (club_id, title, poster_url, start_at, end_at, status, ticket_price_cents, capacity, min_age) VALUES (1, 'Vstopi', 'https://example.com/p.jpg', $1, $2, 'published', 1500, 100, 0) RETURNING id", [new Date(BAZA - 5 * 3600000), new Date(BAZA + 864e5)])).rows[0].id;
  const T5 = (await pool.query("INSERT INTO club_tables (club_id, label, x, y, w, h, seats, price_cents) VALUES (1, 'T5', 17, 1, 2, 2, 4, 20000) RETURNING id")).rows[0].id;
  const V1 = await narocilo({ ev: E6, qty: 2, status: "refunded", refunded: 3000, pi: "pi_v1", user: U["tajni.kupeca"] });   // 2 vrnjena po vstopu
  const V2 = await narocilo({ ev: E6, qty: 1, cena: 20000, pi: "pi_v2", miza: T5, user: U["tajni.kupecc"] });                // 2 gosta mize
  const gl6 = (await pool.query("INSERT INTO guest_lists (event_id, host_user_id, spots) VALUES ($1, $2, 1) RETURNING id", [E6, U["tajni.kupeca"]])).rows[0].id;
  const V3 = await narocilo({ ev: E6, qty: 1, cena: 0, lista: gl6, user: U["tajni.kupeca"] });                                // 1 guest lista
  await vstopnica(V1, E6, "used", 5, U.doorman); await vstopnica(V1, E6, "used", 6, U.doorman);
  await vstopnica(V2, E6, "used", 7, U.doorman); await vstopnica(V2, E6, "used", 8, U.doorman);
  await vstopnica(V3, E6, "used", 9, U.doorman);
  r = await api("GET", pot(E6), T.lastnik);
  const vsotaSlotov = r.body.entries_by_slot.slots.reduce((a, x) => a + x.count, 0);
  assert(r.status === 200 && r.body.entries_total === 5 && r.body.tickets.checked_in === 0 && vsotaSlotov === 5, "5 ljudi noter (2 gosta mize, 2 vrnjena po vstopu, 1 guest lista): entries_total 5 = vsota slotov, tickets.checked_in 0", [r.body.entries_total, r.body.tickets, vsotaSlotov]);
  assert(enako(r.body.refunds, { orders: 1, tickets: 0, cents: 3000 }), "vracilo po vstopu ne poveca refunds.tickets (uporabljene vstopnice ostanejo used)", r.body.refunds);
  assert(a.entries_total === 5 && a.entries_total === a.entries_by_slot.slots.reduce((x, y) => x + y.count, 0), "E1: entries_total 5 = vsota slotov (testni vstop ni vstet)", a.entries_total);

  console.log("\n# Zasebnost: brez imen in e-naslovov");
  for (const skrivnost of ["buyer_email", "guest_email", "holder_email", "tajni.gost", "tajni.kupec", "tajnikupec", "testni.kupec", "tajno.si", "primer.si", "TAJNO", "TAJNA", "Janez", "@"]) {
    assert(!lastnik.raw.includes(skrivnost), `odgovor ne vsebuje »${skrivnost}«`);
  }
  assert(enako(manager.body, lastnik.body), "manager dobi isti odgovor kot lastnik");

  console.log("\n# Prazen dogodek");
  r = await api("GET", pot(E3), T.lastnik);
  assert(r.status === 200 && r.body.tickets.sold === 0 && r.body.tickets.capacity === undefined && enako(r.body.sales_by_day, [])
    && enako(r.body.entries_by_slot, { slot_minutes: 15, slots: [] }) && r.body.peak_entry === null && enako(r.body.entries_by_staff, [])
    && r.body.guest_list === undefined && r.body.vip === undefined && r.body.revenue.net_cents === 0 && r.body.interest.interested === 0,
    "dogodek brez prometa: ničle, prazni seznami, peak_entry null; brez zmogljivosti, guest liste in VIP polj ni", r.body);

  console.log("\n# Predpomnilnik (HTTP, brez cakanja)");
  await narocilo({ user: U["tajni.kupeca"], qty: 5, pi: "pi_novo" });   // nov promet MED klici
  r = await api("GET", pot(E1), T.lastnik);
  assert(r.status === 200 && r.raw === lastnik.raw, "drugi klic (nov promet v bazi): isti odgovor iz predpomnilnika, tudi generated_at");
  r = await api("GET", pot(E1), T.manager);
  assert(r.raw === lastnik.raw, "isti klub = isti vnos (manager)");
  r = await api("GET", pot(E3), T.lastnik);
  assert(r.status === 200 && r.body.event_id === E3, "drug dogodek ima svoj vnos");
  r = await api("GET", pot(999999), T.lastnik);
  assert(r.status === 404, "neobstojec dogodek se ne predpomni (se vedno 404)");

  console.log("\n# HTTP: poizvedba preseze statement_timeout -> 503 analytics_timeout (druga seja drzi ACCESS EXCLUSIVE na orders)");
  const E5 = (await pool.query("INSERT INTO events (club_id, title, poster_url, start_at, status, min_age) VALUES (1, 'Zaklep', 'https://example.com/p.jpg', $1, 'published', 0) RETURNING id", [new Date(BAZA + 5 * 864e5)])).rows[0].id;
  const zaklep = new Pool({ connectionString: DB, max: 1 });
  const zc = await zaklep.connect();
  let t503;
  try {
    await zc.query("BEGIN; LOCK TABLE orders IN ACCESS EXCLUSIVE MODE");
    const t0 = Date.now();
    r = await fetch(BASE + pot(E5), { headers: { authorization: "Bearer " + T.lastnik } });
    t503 = { status: r.status, retry: r.headers.get("retry-after"), body: await r.json().catch(() => null), ms: Date.now() - t0 };
  } finally { await zc.query("ROLLBACK").catch(() => {}); zc.release(); await zaklep.end(); }
  assert(t503.status === 503 && t503.body && t503.body.error === "analytics_timeout" && t503.retry === "30", "503 analytics_timeout z Retry-After: 30", t503);
  assert(t503.ms >= 3000 && t503.ms < 9000, "ob izteku statement_timeout (4 s), ne prej in ne za vedno", t503.ms);
  const mirujoce = (await pool.query("SELECT COUNT(*)::int AS n FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND application_name = 'analitika' AND state LIKE 'idle in transaction%'")).rows[0].n;
  assert(mirujoce === 0, "v pg_stat_activity ni »idle in transaction« (application_name analitika, transakcija po 57014 pocistena)", mirujoce);
  const t1 = Date.now();
  r = await api("GET", pot(E5), T.lastnik);
  assert(r.status === 503 && r.body.error === "analytics_timeout" && Date.now() - t1 < 1500, "isti kljuc po 57014: takoj 503 brez nove poizvedbe (zapomnjen ~30 s), tudi ko zaklepa ni vec", [r.status, Date.now() - t1]);
  r = await api("GET", pot(E1), T.lastnik);
  assert(r.status === 200, "drug dogodek ni prizadet", r.status);

  console.log("\n# Modul: ura, stevec povezav, meje poizvedb (brez cakanja)");
  const { ustvari } = require("../analitika_dogodka");
  let povezav = 0; const zapis = [];
  const stevni = {
    connect: async () => {
      povezav++;
      const c = await pool.connect();
      const q = c.query.bind(c);
      c.query = (...a) => { if (typeof a[0] === "string") zapis.push(a[0]); return q(...a); };
      return c;
    },
  };
  let ura = 1_700_000_000_000;
  const mod = ustvari({ pool: stevni, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, ura: () => ura });
  const p1 = await mod.preberi(1, E1);
  const p2 = await mod.preberi(1, E1);
  assert(povezav === 1 && p1 === p2, "dva zaporedna klica = ena analiza (ena povezava)", povezav);
  ura += 59_999;
  await mod.preberi(1, E1);
  assert(povezav === 1, "tik pred iztekom (59,999 s) se vedno iz predpomnilnika", povezav);
  ura += 2;
  const p3 = await mod.preberi(1, E1);
  assert(povezav === 2 && p3 !== p1 && p3.generated_at === new Date(ura).toISOString(), "po izteku (vbrizgana ura) nova analiza z novim generated_at", [povezav, p3.generated_at]);
  await mod.preberi(2, E1);
  assert(povezav === 3, "kljuc vkljucuje klub: drug klub ne dobi vnosa prvega", povezav);
  assert(await mod.preberi(2, E1) === null && await mod.preberi(2, E1) === null, "dogodek tujega kluba = null");
  assert(povezav === 5, "null (404) se ne predpomni", povezav);
  povezav = 0;
  for (let i = 0; i < 6; i++) await mod.preberi(1, E2 + 100);
  assert(povezav === 6, "ne obstojec dogodek: vsak zaporedni klic znova v bazo (404 ni v predpomnilniku)", povezav);
  ura += 120_000; povezav = 0;
  const vzp = await Promise.all([1, 2, 3, 4, 5, 6, 7, 8].map(() => mod.preberi(1, E1)));
  assert(povezav === 1 && vzp.every(x => x === vzp[0]), "8 hkratnih klicev za isti kljuc = ena analiza (single-flight)", povezav);
  assert(zapis.some(t => /^BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout = \d+; SET LOCAL idle_in_transaction_session_timeout = \d+; SET LOCAL application_name = 'analitika'$/.test(t)) && zapis.some(t => t === "COMMIT"),
    "analiza tece v READ ONLY transakciji z SET LOCAL statement_timeout");
  const mod0 = ustvari({ pool: stevni, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 0, ura: () => ura });
  povezav = 0; await mod0.preberi(1, E1); await mod0.preberi(1, E1);
  assert(povezav === 2, "ttl 0 = predpomnilnik izklopljen", povezav);
  const mod2 = ustvari({ pool: stevni, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, ura: () => ura, najvecKljucev: 2 });
  povezav = 0;
  await pool.query("INSERT INTO events (club_id, title, poster_url, start_at, status, min_age) SELECT 1, 'a' || g, 'https://example.com/p.jpg', NOW(), 'published', 0 FROM generate_series(1, 3) g");
  const nove = (await pool.query("SELECT id FROM events WHERE title LIKE 'a%' ORDER BY id")).rows.map(x => x.id);
  for (const id of nove) await mod2.preberi(1, id);
  povezav = 0; await mod2.preberi(1, E1);
  assert(povezav === 1, "najvec N vnosov: najstarejsi izpodrinjen (pomnilnik ni neomejen)", povezav);
  // Napaka poizvedbe: povezava se vrne v pool, ni vnosa
  const pokvarjen = { connect: async () => { const c = await pool.connect(); const orig = c.query, rel = c.release.bind(c); c.release = (x) => { c.query = orig; c.release = rel; return rel(x); }; const q = orig.bind(c); c.query = (...a) => (typeof a[0] === "string" && /FROM tickets t JOIN orders/.test(a[0]) ? Promise.reject(Object.assign(new Error("meja"), { code: "57014" })) : q(...a)); return c; } };
  const mod3 = ustvari({ pool: pokvarjen, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, ura: () => ura });
  let napaka = null; try { await mod3.preberi(1, E1); } catch (e) { napaka = e; }
  assert(napaka && napaka.code === "57014", "57014 (statement_timeout) se prepusti klicalcu (pot vrne 503)", napaka && napaka.code);
  assert(pool.idleCount === pool.totalCount, "povezava je po napaki vrnjena v pool", [pool.idleCount, pool.totalCount]);
  povezav = 0;
  const pokvarjenStevni = { connect: async () => { povezav++; return pokvarjen.connect(); } };
  const modN = ustvari({ pool: pokvarjenStevni, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, ura: () => ura });
  for (let i = 0; i < 2; i++) await modN.preberi(1, E1).catch(() => {});
  assert(povezav === 1, "po 57014 si kljuc zapomni napako: drugi klic brez nove poizvedbe", povezav);
  await modN.preberi(1, E3).catch(() => {});
  assert(povezav === 2, "drug kljuc ni prizadet", povezav);
  ura += 30_001;
  await modN.preberi(1, E1).catch(() => {});
  assert(povezav === 3, "po izteku 30 s (vbrizgana ura) nova poizvedba", povezav);

  console.log("\n# S1: poizvedba, ki nikoli ne odgovori (lazen odjemalec)");
  const { EventEmitter } = require("events");
  let fPovezav = 0; const fQ = [], fRel = [];
  const visec = () => { const c = new EventEmitter(); c.query = (t) => { fQ.push(String(t)); return new Promise(() => {}); }; c.release = (x) => fRel.push(x); return c; };
  const fPool = { connect: async () => { fPovezav++; return visec(); } };
  const modV = ustvari({ pool: fPool, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, odjemalecMs: 150, cakanjeMs: 1000 });
  const zRokom = (p, ime) => { let t; return Promise.race([p, new Promise((_, rej) => { t = setTimeout(() => rej(Object.assign(new Error(ime + ": test obvisel (3 s), regresija: klic ne vrne"), { code: "TEST_OBVISEL" })), 3000); })]).finally(() => clearTimeout(t)); };
  let t0 = Date.now(), nap = null;
  try { await zRokom(modV.preberi(1, E1), "S1 prvi klic"); } catch (e) { nap = e; }
  assert(nap && nap.code === "ANALITIKA_ROK" && Date.now() - t0 < 1500, "visec BEGIN: ANALITIKA_ROK v odjemalskem roku", [nap && nap.code, Date.now() - t0]);
  assert(fRel.length === 1 && fRel[0] === true, "povezava zavrzena: release(true)", fRel);
  assert(fQ.every(t => !/ROLLBACK/.test(t)), "brez ROLLBACK na mrtvi povezavi", fQ);
  assert(/^BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout = \d+; SET LOCAL idle_in_transaction_session_timeout = \d+; SET LOCAL application_name = 'analitika'$/.test(fQ[0]), "BEGIN REPEATABLE READ READ ONLY + oba SET LOCAL v istem krogu", fQ[0]);
  nap = null; try { await zRokom(modV.preberi(1, E1), "S1 drugi klic"); } catch (e) { nap = e; }
  assert(fPovezav === 2 && nap && nap.code === "ANALITIKA_ROK", "naslednji klic istega kljuca zacne nov izracun (ROK se ne zapomni)", fPovezav);
  const modC = ustvari({ pool: fPool, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, odjemalecMs: 600, cakanjeMs: 60 });
  fPovezav = 0; t0 = Date.now();
  const rez = await Promise.allSettled([modC.preberi(1, E3), modC.preberi(1, E3), modC.preberi(1, E3)]);
  assert(fPovezav === 1 && rez.slice(1).every(x => x.status === "rejected" && x.reason.code === "ANALITIKA_ZASEDENO"),
    "cakajoci na isti izracun cakajo omejeno (cakanjeMs), nato ANALITIKA_ZASEDENO (503 analytics_busy)", [fPovezav, rez.map(x => x.status)]);

  console.log("\n# S2: meja hkratnih analiz (semafor)");
  let odpri; const vrata = new Promise(r => { odpri = r; });
  let aktivne = 0, najvec = 0; const fRel2 = [];
  const pocasen = () => { const c = new EventEmitter(); c.query = async () => { await vrata; return { rows: [] }; }; c.release = (x) => { fRel2.push(x); aktivne--; }; return c; };
  const sPool = { connect: async () => { aktivne++; najvec = Math.max(najvec, aktivne); return pocasen(); } };
  const modS = ustvari({ pool: sPool, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, hkrati: 2, semaforMs: 80 });
  const sk = [modS.preberi(1, 11), modS.preberi(1, 12), modS.preberi(1, 13)].map(p => p.then(() => "ok", e => e.code));
  const tretja = await zRokom(sk[2], "S2 tretja analiza").catch(e => e.code);
  assert(najvec === 2 && tretja === "ANALITIKA_ZASEDENO", "tretja hkratna analiza po cakanju semaforja: ANALITIKA_ZASEDENO (503 analytics_busy), povezav najvec 2", [najvec]);
  odpri();
  const sk2 = await Promise.all(sk);
  assert(sk2[0] === "ok" && sk2[1] === "ok" && aktivne === 0, "prvi dve se dokoncata in vrneta povezavi", [sk2, aktivne]);
  const modS2 = ustvari({ pool: sPool, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, hkrati: 2, semaforMs: 80 });
  najvec = 0;
  assert((await Promise.all([21, 22, 23, 24].map(i => modS2.preberi(1, i).then(() => "ok", e => e.code)))).join() === "ok,ok,ok,ok", "ko so vrata odprta, cakajoci dobijo mesto (semafor se sprosti)");
  const idPool = { aktivne: 0, najvec: 0 };
  const stevniReal = { connect: async () => { const c = await pool.connect(); idPool.aktivne++; idPool.najvec = Math.max(idPool.najvec, idPool.aktivne); const rel = c.release.bind(c); c.release = (x) => { idPool.aktivne--; c.release = rel; return rel(x); }; return c; } };
  const modR = ustvari({ pool: stevniReal, sqlPravo: SQL_PRAVO, vipOdgovor: async () => null, ttlMs: 60000, hkrati: 2 });
  await pool.query("INSERT INTO events (club_id, title, poster_url, start_at, status, min_age) SELECT 1, 'h' || g, 'https://example.com/p.jpg', NOW(), 'published', 0 FROM generate_series(1, 8) g");
  const hIds = (await pool.query("SELECT id FROM events WHERE title LIKE 'h%' ORDER BY id")).rows.map(x => x.id);
  const rr = await Promise.all(hIds.map(i => modR.preberi(1, i).then(x => !!x, (e) => { console.log("   napaka", e.code, e.message); return false; })));
  assert(rr.every(Boolean) && idPool.najvec === 2, "8 hkratnih analiz razlicnih dogodkov (pravi pool): vse uspejo, najvec 2 povezavi hkrati", [rr, idPool.najvec]);
  await pool.query("DELETE FROM events WHERE title LIKE 'h%'");

  console.log("\n# Izvorna koda: glavni pool, ne skenPool");
  const koda = fs.readFileSync(path.join(__dirname, "..", "analitika_dogodka.js"), "utf8");
  assert(!/skenPool/.test(koda.replace(/\/\*[\s\S]*?\*\//g, "")), "analitika_dogodka.js ne uporablja skenPool");
  const idx = fs.readFileSync(path.join(__dirname, "..", "index.js"), "utf8");
  const od = idx.indexOf('require("./analitika_dogodka")');
  const odsek = idx.slice(od, idx.indexOf("// PUT /business/events/:id/vip", od));
  // pool, ki ga dobi ustvari({ ... }): prvo polje v argumentu mora biti `pool` (glavni pool), brez skenPool/requireClubSken kjerkoli v odseku
  const poolOk = (src) => /ustvari\(\{\s*pool\s*,/.test(src) && !/skenPool|requireClubSken/.test(src);
  assert(od > 0 && poolOk(odsek) && /requireClub\("owner", "manager"\)/.test(odsek), "index.js: ustvari({ pool, ... }) in pot z requireClub(owner, manager), brez skenPool/requireClubSken");
  assert(!poolOk(odsek.replace(/ustvari\(\{\s*pool\s*,/, "ustvari({ pool: skenPool,")), "mutacija: ustvari({ pool: skenPool, ... }) test PADE");
  assert(!poolOk(odsek.replace('requireClub("owner", "manager")', "requireClubSken(\"owner\", \"manager\")")), "mutacija: requireClubSken na poti test PADE");
  assert(!/SELECT \*|select \*/.test(koda), "brez SELECT *");

  await pool.query("DELETE FROM events WHERE title LIKE 'a%'");
  console.log(`\nSkupaj: ${ok} OK, ${fail} napak`);
  if (/Error|error/.test(log.replace(/\[napaka\]/g, "")) && fail) console.log("\n--- log streznika ---\n" + log.slice(-3000));
  srv.kill(); jwksServer.close(); await pool.end();
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
