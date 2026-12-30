#!/usr/bin/env node
/**
 * Migracija 078: vpis OBSTOJECIH racunov v uradni profil Outly (DECISIONS 2026-11-22; 2. korak za 077).
 * Zagon: DATABASE_URL="postgres://postgres:postgres@localhost:5432/outly" node _testi/test_vpis_uradni_078.js
 * Brez strezniskega procesa (samo SQL): vrstice za vse pare (racun, uradni klub), viden in ne demo, s samodejno = TRUE; obstojeca izbrana vrstica (FALSE)
 * ostane; brez obvestil; ponovni zagon ne naredi nic; brez uradnega kluba nic; migracija ne vsebuje ALTER/UPDATE/DELETE.
 * Meja: samo racuni, ustvarjeni pred 30. 11. 2026 07:08 UTC (od #439 nov racun sledi ob nastanku, zato pri novejsih manjkajoca vrstica pomeni odsleditev).
 * Sled odsleditve: obvestilo o dogodku uradnega kluba brez vrstice sledenja = ne prijavi. Socasen izbris racuna ne podre migracije.
 * Zapisani DELETE iz glave (umik samo 078) izbrise natanko vrstice migracije.
 * Obnasanje push/zvonec samodejnih sledilcev testira test_samodejno_sledenje.js (077 + koda).
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");
const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
let ok = 0, fail = 0;
const PRED = "2026-11-20 12:00:00+00";   // racun izpred uvedbe (078 ga vpise)
const PO = "2026-12-01 12:00:00+00";     // racun po uvedbi (078 ga pusti)
function assert(cond, msg, extra) { if (cond) { ok++; console.log("  ✓", msg); } else { fail++; console.log("  ✗", msg, extra !== undefined ? JSON.stringify(extra) : ""); } }

(async () => {
  const pool = new Pool({ connectionString: DB });
  const n = async (sql, p) => (await pool.query(sql, p)).rows[0].n;
  try {
    await pool.query("TRUNCATE omejitve, club_event_notifications, club_follows, club_invites, club_members, event_favorites, friendships, friend_requests, ticket_transfers, tickets, orders, events, clubs, users RESTART IDENTITY CASCADE");
    const sql = fs.readFileSync(path.join(__dirname, "..", "db", "migracije", "078_samodejno_vpis_uradni.sql"), "utf8");
    assert(!/\b(ALTER|UPDATE|DELETE)\b/i.test(sql.replace(/^--.*$/gm, "")), "078 ne vsebuje ALTER/UPDATE/DELETE (samo INSERT ... ON CONFLICT DO NOTHING)");

    console.log("\n# Brez uradnega kluba migracija ne naredi nic");
    await pool.query("INSERT INTO users (email, username, email_verified, created_at) VALUES ('a@outly.si','a',true,$1), ('b@outly.si','b',true,$1)", [PRED]);
    await pool.query(sql);
    assert((await n("SELECT COUNT(*)::int AS n FROM club_follows")) === 0, "brez uradnega kluba 0 vrstic");

    console.log("\n# Uradni klub: vsi racuni, samodejno = TRUE; skriti in demo ne; izbrana vrstica ostane");
    await pool.query(`INSERT INTO clubs (owner_user_id, name, city, is_official, hidden, is_demo) VALUES
      (1, 'Outly', 'Ljubljana', TRUE, FALSE, FALSE), (1, 'Navaden', 'Ljubljana', FALSE, FALSE, FALSE),
      (1, 'Skriti uradni', 'Maribor', TRUE, TRUE, FALSE), (1, 'Demo uradni', 'Maribor', TRUE, FALSE, TRUE)`);
    await pool.query("INSERT INTO users (email, username, email_verified, created_at) VALUES ('c@outly.si','c',true,$1), ('d@outly.si','d',true,$1)", [PRED]);
    await pool.query("INSERT INTO club_follows (club_id, user_id) VALUES (1, 3), (2, 3)");   // c je Outly izbral sam (samodejno privzeto FALSE)
    const nU = await n("SELECT COUNT(*)::int AS n FROM users"), nObv = await n("SELECT COUNT(*)::int AS n FROM club_event_notifications");
    await pool.query(sql);
    assert((await n("SELECT COUNT(*)::int AS n FROM club_follows WHERE club_id = 1")) === nU, `vsi racuni (${nU}) sledijo uradnemu klubu`);
    assert((await n("SELECT COUNT(*)::int AS n FROM club_follows WHERE club_id = 1 AND samodejno")) === nU - 1, "dodane vrstice imajo samodejno = TRUE");
    assert((await n("SELECT COUNT(*)::int AS n FROM club_follows WHERE club_id = 1 AND user_id = 3 AND NOT samodejno")) === 1, "obstojeca izbrana vrstica (c) ostane samodejno = FALSE");
    assert((await n("SELECT COUNT(*)::int AS n FROM club_follows WHERE club_id = 2")) === 1, "navadni klub: samo izbrano sledenje c (ne dodaja)");
    assert((await n("SELECT COUNT(*)::int AS n FROM club_follows WHERE club_id IN (3, 4)")) === 0, "skriti in demo uradni klub: nobenih vrstic");
    assert((await n("SELECT COUNT(*)::int AS n FROM club_event_notifications")) === nObv, "migracija ne ustvari obvestil");

    console.log("\n# Meja casa: po 30. 11. 2026 07:08 UTC manjkajoca vrstica pomeni odsleditev");
    await pool.query("DELETE FROM club_follows");
    await pool.query(`INSERT INTO users (email, username, email_verified, created_at) VALUES
      ('e@outly.si','e',true,$2), ('f@outly.si','f',true,$2), ('g@outly.si','g',true,$1),
      ('h@outly.si','h',true,'2026-11-30 07:07:59+00'), ('i@outly.si','i',true,'2026-11-30 07:08:00+00')`, [PRED, PO]);
    await pool.query("INSERT INTO club_follows (club_id, user_id, samodejno) SELECT 1, id, TRUE FROM users WHERE username = 'f'");
    await pool.query(sql);
    const sledi = async (u) => (await pool.query("SELECT f.samodejno FROM club_follows f JOIN users u ON u.id = f.user_id WHERE f.club_id = 1 AND u.username = $1", [u])).rows.map((r) => r.samodejno);
    const se = await sledi("e"), sf = await sledi("f"), sg = await sledi("g"), sh = await sledi("h"), si = await sledi("i");
    assert(se.length === 0, "(a) racun po meji brez vrstice (odsledil): 078 ga NE prijavi", se);
    assert(JSON.stringify(sf) === "[true]", "(b) racun po meji z vrstico samodejno = TRUE: nespremenjen", sf);
    assert(JSON.stringify(sg) === "[true]", "(c) racun pred mejo brez vrstice: prijavljen s samodejno = TRUE", sg);
    assert(JSON.stringify(sh) === "[true]" && si.length === 0, "meja: 07:07:59 prijavljen, 07:08:00 ne", { h: sh, i: si });

    const vrstice = async () => (await pool.query("SELECT u.username AS u, f.club_id AS k, f.samodejno AS s FROM club_follows f JOIN users u ON u.id = f.user_id ORDER BY 1, 2")).rows;
    const par = async (u, k) => (await vrstice()).filter((r) => r.u === u && Number(r.k) === k).map((r) => r.s);
    const nov = async (u, cas) => (await pool.query("INSERT INTO users (email, username, email_verified, created_at) VALUES ($1 || '@outly.si', $1, true, $2) RETURNING id", [u, cas])).rows[0].id;
    const dogodek = async (klub) => (await pool.query("INSERT INTO events (title, start_at, club_id, status) VALUES ('D', NOW(), $1, 'published') RETURNING id", [klub])).rows[0].id;
    const obvesti = (uid, ev) => pool.query("INSERT INTO club_event_notifications (user_id, event_id) VALUES ($1, $2)", [uid, ev]);

    console.log("\n# Sled odsleditve v zvoncu");
    const uradni = await dogodek(1), drug = await dogodek(2);
    await obvesti(await nov("ja", PRED), uradni);
    await obvesti(await nov("jb", PRED), drug);
    const jc1 = await nov("jc1", PRED), jc2 = await nov("jc2", PRED);
    await obvesti(jc1, uradni); await obvesti(jc2, uradni);
    await pool.query("INSERT INTO club_follows (club_id, user_id, samodejno) VALUES (1, $1, TRUE), (1, $2, FALSE)", [jc1, jc2]);
    await pool.query("UPDATE clubs SET is_official = TRUE WHERE id = 2");
    const jd = await nov("jd", PRED);
    await obvesti(jd, uradni);
    await pool.query(sql);
    assert((await par("ja", 1)).length === 0, "(a) obvestilo uradnega kluba brez vrstice (odsledil): ne prijavi", await par("ja", 1));
    assert(JSON.stringify(await par("jb", 1)) === "[true]", "(b) obvestilo drugega kluba: sledi", await par("jb", 1));
    assert(JSON.stringify([await par("jc1", 1), await par("jc2", 1)]) === "[[true],[false]]", "(c) obvestilo in vrstica: nespremenjena");
    assert((await par("jd", 1)).length === 0 && JSON.stringify(await par("jd", 2)) === "[true]", "(d) dva uradna kluba: vpis samo v tistega brez obvestila", [await par("jd", 1), await par("jd", 2)]);
    await pool.query("UPDATE clubs SET is_official = FALSE WHERE id = 2");

    console.log("\n# Umik samo 078: zapisani DELETE iz glave");
    await pool.query("DELETE FROM club_follows");
    await nov("k1", PRED);
    const odtis = crypto.createHash("sha256").update(sql).digest("hex").slice(0, 16);
    const telo = sql.replace(/^\s*(BEGIN|COMMIT)\s*;\s*$/gm, "");
    await pool.query(`BEGIN; ${telo}
      INSERT INTO schema_migrations (datoteka, odtis) VALUES ('078_samodejno_vpis_uradni.sql', '${odtis}') ON CONFLICT (datoteka) DO UPDATE SET uporabljen = NOW(); COMMIT;`);
    const k2 = await nov("k2", PO);
    await pool.query("INSERT INTO club_follows (club_id, user_id, samodejno) VALUES (1, $1, TRUE)", [k2]);
    const izbris = (sql.match(/^--\s+(DELETE FROM club_follows f USING schema_migrations m .*;)$/m) || [])[1];
    assert(!!izbris, "glava 078 vsebuje DELETE za umik samo 078");
    if (izbris) {
      await pool.query(izbris);
      assert((await par("k1", 1)).length === 0 && JSON.stringify(await par("k2", 1)) === "[true]", "izgine samo vrstica migracije, samodejna vrstica novega racuna ostane", await vrstice());
    }

    console.log("\n# Socasen izbris racuna ne podre migracije");
    await pool.query("DELETE FROM club_follows");
    const x = await nov("x", PRED);
    const a = await pool.connect(), b = await pool.connect();
    try {
      const pid = (await b.query("SELECT pg_backend_pid() AS p")).rows[0].p;
      await a.query("BEGIN");
      await a.query("DELETE FROM users WHERE id = $1", [x]);
      let konec = false, napaka = null;
      const teci = b.query(sql).catch((e) => { napaka = e.code; }).finally(() => { konec = true; });
      let caka = false;
      while (!caka && !konec) caka = (await n("SELECT COUNT(*)::int AS n FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock'", [pid])) === 1;
      await a.query("COMMIT");
      await teci;
      await b.query("ROLLBACK");
      assert(caka, "migracija je cakala na zaklep izbrisanega racuna");
      assert(napaka === null, "migracija uspe (brez 23503)", napaka);
      assert((await n("SELECT COUNT(*)::int AS n FROM club_follows WHERE user_id = $1", [x])) === 0 && (await n("SELECT COUNT(*)::int AS n FROM club_follows")) > 0, "vrstice za izbrisani racun ni, ostali vpisani");
    } finally {
      a.release(); b.release();
    }

    console.log("\n# Ponovni zagon ne naredi nic");
    const pred = (await pool.query("SELECT club_id, user_id, samodejno FROM club_follows ORDER BY 1, 2")).rows;
    await pool.query(sql);
    assert(JSON.stringify((await pool.query("SELECT club_id, user_id, samodejno FROM club_follows ORDER BY 1, 2")).rows) === JSON.stringify(pred), "ponovni zagon 078 ne spremeni nobene vrstice");
  } finally {
    await pool.end();
  }
  console.log(`\n${ok} ok, ${fail} napak`);
  if (fail) process.exit(1);
})().catch((e) => { console.error(e); process.exit(1); });
