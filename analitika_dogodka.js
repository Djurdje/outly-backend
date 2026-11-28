"use strict";
/**
 * Analiza enega dogodka za lastnika in managerja: GET /business/events/:id/analytics (issue #444, D1-D2).
 *
 * Samo agregati (HQ pravilo 8): v odgovoru ni e-naslovov ali imen kupcev/imetnikov; edina imena so uporabniska imena
 * TRENUTNIH clanov ekipe pri vstopih po clanu (isto kot GET /business/team/:userId/scans).
 *
 * Zanesljivost (Martin 1. 10.): vrata ne smejo cutiti analize.
 *  - GLAVNI pool, nikoli skenPool. Vse poizvedbe tecejo ZAPOREDNO na ENI povezavi v READ ONLY transakciji z
 *    `SET LOCAL statement_timeout` (glavni pool ga nima): ena analiza zaseda najvec eno povezavo, najvec nekaj sekund.
 *  - Predpomnilnik v procesu (privzeto 60 s) po kljucu klub:dogodek. Kljuc vkljucuje klub, zato tuj klub nikoli ne dobi
 *    odgovora drugega kluba (in dogodek drugega kluba je 404 se pred predpomnilnikom). Samo uspesni odgovori; 404 in napake
 *    se ne hranijo. Single-flight: hkratni zahtevki za isti kljuc sprozijo eno izracunavanje. Najvec NAJVEC_KLJUCEV vnosov.
 *  - Ura je vbrizgljiva (`ura`), da test predpomnilnika ni odvisen od casa.
 */
const SLOT_SEKUND = 900;            // 15 min
const NAJVEC_SLOTOV = 400;          // zascita pred izrojenimi casi vstopa (npr. ura vstopa pred tednom): ~4 dni
const NAJVEC_DNI = 60;
const NAJVEC_KLJUCEV = 200;
const MEJA_MS = 4000;
const PAS = "Europe/Ljubljana";

const DAN_FORMAT = new Intl.DateTimeFormat("en-CA", { timeZone: PAS, year: "numeric", month: "2-digit", day: "2-digit" });
function danLj(ms) { return DAN_FORMAT.format(new Date(ms)); }   // YYYY-MM-DD po ljubljanskem casu
function danPlus(dan, n) { const d = new Date(dan + "T00:00:00Z"); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); }
function stDni(od, do_) { return Math.round((Date.parse(do_ + "T00:00:00Z") - Date.parse(od + "T00:00:00Z")) / 86400000); }

function ustvari({ pool, sqlPravo, vipOdgovor, ttlMs = 60000, ura = Date.now, najvecKljucev = NAJVEC_KLJUCEV }) {
  const vnosi = new Map();   // kljuc -> { doKdaj, odgovor }; vrstni red vstavljanja = najdlje neuporabljen prvi
  const vLetu = new Map();   // kljuc -> obljuba (single-flight)
  let rod = 0;
  const stat = { zadetki: 0, izracuni: 0 };

  const PRAVO = `o.status IN ('paid','partially_refunded') AND o.guest_list_id IS NULL AND ${sqlPravo}`;

  async function izracunaj(klub, id) {
    const c = await pool.connect();
    let uspeh = false;
    try {
      await c.query("BEGIN READ ONLY");
      await c.query(`SET LOCAL statement_timeout = ${MEJA_MS}`);
      const ev = await c.query("SELECT id, start_at, end_at, capacity, vip_enabled FROM events WHERE id = $1 AND club_id = $2", [id, klub]);
      if (ev.rows.length === 0) { await c.query("COMMIT"); uspeh = true; return null; }
      const e = ev.rows[0];

      // Narocila: samo pravi promet (testna in guest lista ven, I39/I24). Isti stanji in definicije kot GET /business/sales.
      const nar = (await c.query(
        `SELECT COALESCE(SUM(o.total_cents),0)::int AS gross_cents,
                COALESCE(SUM(o.total_cents) FILTER (WHERE o.table_id IS NULL),0)::int AS tickets_gross_cents,
                COALESCE(SUM(o.total_cents) FILTER (WHERE o.table_id IS NOT NULL),0)::int AS tables_gross_cents,
                COALESCE(SUM(o.refunded_cents),0)::int AS refunded_cents,
                COALESCE(SUM(o.application_fee_cents),0)::int AS fee_cents,
                COALESCE(SUM(o.total_cents - o.application_fee_cents - o.refunded_cents),0)::int AS net_cents,
                COUNT(*)::int AS orders,
                COUNT(DISTINCT COALESCE(o.user_id::text, lower(o.guest_email)))::int AS buyers,
                COALESCE(SUM(o.quantity) FILTER (WHERE o.table_id IS NULL),0)::int AS regular_quantity,
                COUNT(*) FILTER (WHERE o.table_id IS NULL)::int AS regular_orders,
                COUNT(*) FILTER (WHERE o.guest_email IS NOT NULL)::int AS guest_checkout_orders,
                COUNT(*) FILTER (WHERE o.promo_code_id IS NOT NULL)::int AS promo_orders
           FROM orders o WHERE o.event_id = $1 AND ${PRAVO}`, [id])).rows[0];

      // Vstopnice po stanju. Navadne (brez mize in guest liste) so »sold«; guest lista posebej; vstopi (used) steje ves dogodek spodaj.
      const vst = (await c.query(
        `SELECT COUNT(*) FILTER (WHERE o.guest_list_id IS NULL AND o.table_id IS NULL AND t.status IN ('valid','used'))::int AS sold,
                COUNT(*) FILTER (WHERE o.guest_list_id IS NULL AND o.table_id IS NULL AND t.status = 'used')::int AS checked_in,
                COUNT(*) FILTER (WHERE o.guest_list_id IS NULL AND o.table_id IS NULL AND t.status = 'refunded')::int AS refunded,
                COUNT(*) FILTER (WHERE o.guest_list_id IS NOT NULL AND t.status IN ('valid','used'))::int AS gl_tickets,
                COUNT(*) FILTER (WHERE o.guest_list_id IS NOT NULL AND t.status = 'used')::int AS gl_checked_in
           FROM tickets t JOIN orders o ON o.id = t.order_id
          WHERE t.event_id = $1 AND ${sqlPravo}`, [id])).rows[0];

      // Prodaja po dnevih (ljubljanski dan, created_at kot v /business/sales). Dnevi brez prodaje se dopolnijo spodaj.
      const dnevi = (await c.query(
        `SELECT to_char(o.created_at AT TIME ZONE '${PAS}', 'YYYY-MM-DD') AS day,
                COALESCE(SUM(o.quantity) FILTER (WHERE o.table_id IS NULL),0)::int AS tickets,
                COALESCE(SUM(o.total_cents),0)::int AS gross_cents
           FROM orders o WHERE o.event_id = $1 AND ${PRAVO} GROUP BY 1 ORDER BY 1`, [id])).rows;

      // Vstopi po 15 min (used_at): vse vstopnice pravega prometa tega dogodka (tudi mize in guest lista: to so ljudje na vratih).
      const slotiR = (await c.query(
        `SELECT (floor(extract(epoch FROM t.used_at) / ${SLOT_SEKUND}) * ${SLOT_SEKUND})::bigint AS s, COUNT(*)::int AS n
           FROM tickets t JOIN orders o ON o.id = t.order_id
          WHERE t.event_id = $1 AND t.status = 'used' AND t.used_at IS NOT NULL AND ${sqlPravo}
          GROUP BY 1 ORDER BY 1`, [id])).rows;

      // Vstopi po clanu ekipe: samo TRENUTNI clani (lastnik ali club_members), samo uporabnisko ime.
      const osebje = (await c.query(
        `SELECT u.username, COUNT(*)::int AS n
           FROM tickets t JOIN orders o ON o.id = t.order_id JOIN users u ON u.id = t.used_by_user_id
          WHERE t.event_id = $1 AND t.status = 'used' AND ${sqlPravo}
            AND (EXISTS (SELECT 1 FROM clubs cl WHERE cl.id = $2 AND cl.owner_user_id = t.used_by_user_id)
              OR EXISTS (SELECT 1 FROM club_members cm WHERE cm.club_id = $2 AND cm.user_id = t.used_by_user_id))
          GROUP BY u.id, u.username ORDER BY n DESC, u.username LIMIT 50`, [id, klub])).rows;

      const zanimanje = (await c.query(
        `SELECT COUNT(*)::int AS interested,
                COUNT(*) FILTER (WHERE EXISTS (SELECT 1 FROM orders o WHERE o.event_id = $1 AND o.user_id = ei.user_id AND ${PRAVO}))::int AS bought
           FROM event_interest ei WHERE ei.event_id = $1`, [id])).rows[0];

      const vip = await vipOdgovor(c, klub, id);
      await c.query("COMMIT");
      uspeh = true;

      const zdaj = ura();
      const odgovor = { event_id: id, generated_at: new Date(zdaj).toISOString() };

      const tickets = { sold: vst.sold, checked_in: vst.checked_in, not_arrived: Math.max(0, vst.sold - vst.checked_in), refunded: vst.refunded };
      if (e.capacity !== null && e.capacity !== undefined) tickets.capacity = e.capacity;   // brez omejitve zmogljivosti polja ni
      odgovor.tickets = tickets;
      odgovor.revenue = { gross_cents: nar.gross_cents, tickets_gross_cents: nar.tickets_gross_cents, tables_gross_cents: nar.tables_gross_cents,
        refunded_cents: nar.refunded_cents, fee_cents: nar.fee_cents, net_cents: nar.net_cents };
      odgovor.orders = { count: nar.orders, buyers: nar.buyers,
        avg_tickets_per_order: nar.regular_orders ? Math.round(nar.regular_quantity / nar.regular_orders * 100) / 100 : 0,
        guest_checkout_orders: nar.guest_checkout_orders };

      // sales_by_day: od prve prodaje do konca dogodka (ali danes, ce se dogodek ni mimo), tudi dnevi z 0; zadnjih 60.
      let poDnevih = [];
      if (dnevi.length) {
        const mapa = new Map(dnevi.map(d => [d.day, d]));
        const prvi = dnevi[0].day, zadnjiProdaje = dnevi[dnevi.length - 1].day;
        const konec = danLj(new Date(e.end_at || e.start_at).getTime());
        let zadnji = konec < danLj(zdaj) ? konec : danLj(zdaj);
        if (zadnji < zadnjiProdaje) zadnji = zadnjiProdaje;
        let od = prvi;
        if (stDni(od, zadnji) + 1 > NAJVEC_DNI) od = danPlus(zadnji, -(NAJVEC_DNI - 1));
        for (let d = od; d <= zadnji; d = danPlus(d, 1)) {
          const v = mapa.get(d);
          poDnevih.push({ day: d, tickets: v ? v.tickets : 0, gross_cents: v ? v.gross_cents : 0 });
        }
      }
      odgovor.sales_by_day = poDnevih;

      // entries_by_slot: neprekinjeni 15-minutni koraki od prvega do zadnjega vstopa; brez vstopov prazno, peak_entry null.
      let sloti = [], vrh = null;
      if (slotiR.length) {
        const mapa = new Map(slotiR.map(s => [Number(s.s), s.n]));
        const prvi = Number(slotiR[0].s), zadnji = Number(slotiR[slotiR.length - 1].s);
        let od = prvi;
        if ((zadnji - od) / SLOT_SEKUND + 1 > NAJVEC_SLOTOV) od = zadnji - (NAJVEC_SLOTOV - 1) * SLOT_SEKUND;
        for (let s = od; s <= zadnji; s += SLOT_SEKUND) {
          const n = mapa.get(s) || 0;
          const vnos = { from: new Date(s * 1000).toISOString(), count: n };
          sloti.push(vnos);
          if (!vrh || n > vrh.count) vrh = vnos;
        }
      }
      odgovor.entries_by_slot = { slot_minutes: SLOT_SEKUND / 60, slots: sloti };
      odgovor.peak_entry = vrh ? { from: vrh.from, count: vrh.count } : null;
      odgovor.entries_by_staff = osebje.map(o => ({ username: o.username, count: o.n }));

      // VIP: samo ce je vklopljen ali ima kaj rezervacij; »reserved« = rezervacije (hold), »booked_in_app« = placano naroceno v aplikaciji.
      if (vip) {
        const mize = vip.tables.filter(t => (!t.archived && !t.disabled) || t.booking || t.hold);
        const imaKaj = vip.enabled || mize.some(t => t.booking || t.hold);
        if (imaKaj) odgovor.vip = { tables_total: mize.length, booked_in_app: mize.filter(t => t.booking).length,
          reserved: mize.filter(t => t.hold).length, gross_cents: nar.tables_gross_cents };
      }
      if (vst.gl_tickets > 0) odgovor.guest_list = { tickets: vst.gl_tickets, checked_in: vst.gl_checked_in };
      odgovor.interest = { interested: zanimanje.interested, interested_bought: zanimanje.bought };
      // Promo: samo stevilo naroceil s kodo. discount_cents NI v odgovoru: koda ne spremeni zneska (I61), popusta ni kaj racunati.
      odgovor.promo = { orders: nar.promo_orders };
      return odgovor;
    } catch (err) {
      if (!uspeh) await c.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      c.release();
    }
  }

  /** Vrne odgovor ali null (dogodek ne obstaja ali ni tega kluba). Napake (tudi 57014) prepusti klicalcu. */
  async function preberi(klub, id) {
    if (ttlMs <= 0) { stat.izracuni++; return izracunaj(klub, id); }
    const kljuc = `${klub}:${id}`;
    const zdaj = ura();
    const v = vnosi.get(kljuc);
    if (v && v.doKdaj > zdaj) { stat.zadetki++; return v.odgovor; }
    if (v) vnosi.delete(kljuc);
    const tece = vLetu.get(kljuc);
    if (tece) return tece;
    const mojRod = rod;
    stat.izracuni++;
    const p = izracunaj(klub, id).then(odg => {
      if (odg && mojRod === rod) {
        vnosi.delete(kljuc);
        vnosi.set(kljuc, { doKdaj: ura() + ttlMs, odgovor: odg });
        while (vnosi.size > najvecKljucev) vnosi.delete(vnosi.keys().next().value);
      }
      return odg;
    }).finally(() => { if (vLetu.get(kljuc) === p) vLetu.delete(kljuc); });
    vLetu.set(kljuc, p);
    return p;
  }

  function pocisti() { rod++; vnosi.clear(); }
  return { preberi, pocisti, stat };
}

module.exports = { ustvari, danLj, danPlus };
