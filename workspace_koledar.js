"use strict";
/**
 * Skupni koledar delovnega prostora ekipe (migracija 085; ARCHITECTURE »Delovni prostor: koledar«, I77).
 *
 * Poti (na routerju workspace.js, vse za requireAuth):
 *   GET    /workspace/calendar?from=YYYY-MM-DD&to=YYYY-MM-DD   { events: [...], tasks: [...] } (najvec 100 dni; tasks = roki nalog iz razdelkov, do katerih ima klicatelj dostop)
 *   POST   /workspace/calendar        { title, body?, starts_on, ends_on?, start_time? } -> 201 { event }
 *   PATCH  /workspace/calendar/:id    ista polja (samo podana) -> { event }
 *   DELETE /workspace/calendar/:id    -> 204 (mehko brisanje)
 *
 * Dostop: vsak z vrstico dostopa do vsaj enega nearhiviranega razdelka ali vloga admin; sicer 404 (kot I75). Dodaja vsak; ureja in brise avtor, vodja kateregakoli razdelka ali admin.
 * Rok naloge se vidi SAMO z dostopom do njenega razdelka. Datum in ura sta lokalna (Europe/Ljubljana), brez pretvorbe. Samo glavni pool, nikoli skenPool.
 */
const NAJVEC_RAZPON_DNI = 100;       // en klic (mesecni pogled ima 42 dni)
const NAJVEC_TRAJANJE_DNI = 90;      // vnos; omejuje tudi, koliko dni pred `from` gleda indeks
const NAJVEC_VRSTIC = 1000;
const DAN_MS = 864e5;

const STOLPCI = `e.id, e.title, e.body, to_char(e.starts_on, 'YYYY-MM-DD') AS starts_on, to_char(e.ends_on, 'YYYY-MM-DD') AS ends_on,
  to_char(e.start_time, 'HH24:MI') AS start_time, e.created_by, u.username, e.created_at, e.updated_at`;

const dni = (od, doo) => Math.round((Date.parse(doo + "T00:00:00Z") - Date.parse(od + "T00:00:00Z")) / DAN_MS);

function poti(router, { pot, vTransakciji, celoId, neveljavno, nenajdeno, prepovedano, besedilo, izbirnoBesedilo, datumDne, meje, omejiPisanje }) {
  // { vodja } ali 404. `zakleni`: ENA vrstica dostopa ostane zaklenjena do konca transakcije (hkratni DELETE /me pocaka in nato pocisti created_by); vec vrstic bi z DELETE /me lahko dalo 40P01.
  async function dostop(c, req, zakleni) {
    if (req.user.role === "admin") return { vodja: true };
    const IZ = "FROM workspace_access a JOIN workspace_sections s ON s.id = a.section_id WHERE a.user_id = $1 AND s.archived_at IS NULL";
    if (zakleni) await c.query(`SELECT 1 ${IZ} ORDER BY a.section_id LIMIT 1 FOR KEY SHARE OF a`, [req.user.userId]);
    const r = await c.query(`SELECT a.level ${IZ}`, [req.user.userId]);
    if (!r.rows.length) throw nenajdeno();
    return { vodja: r.rows.some((x) => x.level === "lead") };
  }
  const eventJson = (e, req, d) => ({
    id: e.id, title: e.title, body: e.body, starts_on: e.starts_on, ends_on: e.ends_on, start_time: e.start_time,
    created_by: { user_id: e.username ? e.created_by : null, username: e.username || "" }, created_at: e.created_at, updated_at: e.updated_at,
    can_edit: d.vodja || e.created_by === req.user.userId,
  });
  const preberi = async (c, id) => (await c.query(`SELECT ${STOLPCI} FROM workspace_events e LEFT JOIN users u ON u.id = e.created_by WHERE e.id = $1`, [id])).rows[0];
  const telo = (req) => (req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {});

  function ura(v) {   // null = cel dan
    if (v === null) return null;
    if (typeof v !== "string" || !/^([01]\d|2[0-3]):[0-5]\d$/.test(v)) throw neveljavno("start_time", "start_time must be HH:MM.");
    return v;
  }
  const obvezenDan = (v, polje) => { const d = v === undefined ? null : datumDne(v, polje); if (d === null) throw neveljavno(polje, `${polje} must be YYYY-MM-DD.`); return d; };
  // Zadnji dan: enak prvemu = en dan (NULL).
  function konec(prvi, zadnji) {
    if (zadnji === null || zadnji === prvi) return null;
    const n = dni(prvi, zadnji);
    if (n < 0) throw neveljavno("ends_on", "ends_on must not be before starts_on.");
    if (n >= NAJVEC_TRAJANJE_DNI) throw neveljavno("ends_on", `An event can last at most ${NAJVEC_TRAJANJE_DNI} days.`);
    return zadnji;
  }

  router.get("/calendar", pot("GET /workspace/calendar", async (req, res) => {
    const od = obvezenDan(req.query.from, "from"), doo = obvezenDan(req.query.to, "to");
    const n = dni(od, doo);
    if (n < 0 || n >= NAJVEC_RAZPON_DNI) throw neveljavno("to", `The range must be 1 to ${NAJVEC_RAZPON_DNI} days.`);
    const uid = req.user.userId;
    const out = await vTransakciji(false, async (c) => {
      const d = await dostop(c, req, false);
      const ev = await c.query(
        `SELECT ${STOLPCI} FROM workspace_events e LEFT JOIN users u ON u.id = e.created_by
          WHERE e.deleted_at IS NULL AND e.starts_on <= $2::date AND e.starts_on > $1::date - ${NAJVEC_TRAJANJE_DNI} AND COALESCE(e.ends_on, e.starts_on) >= $1::date
          ORDER BY e.starts_on, e.start_time NULLS FIRST, e.id LIMIT ${NAJVEC_VRSTIC}`, [od, doo]);
      const na = await c.query(
        `SELECT t.id, t.title, t.status, to_char(t.due_date, 'YYYY-MM-DD') AS due_date, s.id AS section_id, s.name AS section_name
           FROM workspace_tasks t JOIN workspace_sections s ON s.id = t.section_id
          WHERE t.due_date BETWEEN $1::date AND $2::date AND t.deleted_at IS NULL AND t.status <> 'done' AND s.archived_at IS NULL
            AND ($4::boolean OR EXISTS (SELECT 1 FROM workspace_access a WHERE a.section_id = t.section_id AND a.user_id = $3))
          ORDER BY t.due_date, t.priority DESC, t.id LIMIT ${NAJVEC_VRSTIC}`, [od, doo, uid, req.user.role === "admin"]);
      return { events: ev.rows.map((e) => eventJson(e, req, d)), tasks: na.rows };
    });
    return res.json(out);
  }));

  router.post("/calendar", omejiPisanje, pot("POST /workspace/calendar", async (req, res) => {
    const b = telo(req);
    const event = await vTransakciji(true, async (c) => {
      const d = await dostop(c, req, true);   // pred validacijo: brez dostopa vedno 404
      const naslov = besedilo(b.title, "title", { min: 1, max: meje.naslov });
      const opis = izbirnoBesedilo(b.body, "body", { max: meje.besedilo, vecVrstic: true });
      const prvi = obvezenDan(b.starts_on, "starts_on");
      const zadnji = konec(prvi, b.ends_on === undefined ? null : datumDne(b.ends_on, "ends_on"));
      const cas = b.start_time === undefined ? null : ura(b.start_time);
      const r = await c.query("INSERT INTO workspace_events (title, body, starts_on, ends_on, start_time, created_by) VALUES ($1, $2, $3::date, $4::date, $5::time, $6) RETURNING id",
        [naslov, opis, prvi, zadnji, cas, req.user.userId]);
      return eventJson(await preberi(c, r.rows[0].id), req, d);
    });
    return res.status(201).json({ event });
  }));

  // Vrstica vnosa, zaklenjena za pisanje; neobstojec ali izbrisan = 404, brez pravice = 403.
  async function zaPisanje(c, req, id) {
    const d = await dostop(c, req, true);
    const e = (await c.query(`SELECT e.id, e.created_by, to_char(e.starts_on, 'YYYY-MM-DD') AS starts_on, to_char(e.ends_on, 'YYYY-MM-DD') AS ends_on
      FROM workspace_events e WHERE e.id = $1 AND e.deleted_at IS NULL FOR UPDATE OF e`, [id])).rows[0];
    if (!e) throw nenajdeno();
    if (!(d.vodja || e.created_by === req.user.userId)) throw prepovedano("Only the author or a lead can change this event.");
    return { d, e };
  }

  router.patch("/calendar/:id", omejiPisanje, pot("PATCH /workspace/calendar/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const b = telo(req);
    const event = await vTransakciji(true, async (c) => {
      const { d, e } = await zaPisanje(c, req, id);
      const nove = {};
      if (b.title !== undefined) nove.title = besedilo(b.title, "title", { min: 1, max: meje.naslov });
      if (b.body !== undefined) nove.body = izbirnoBesedilo(b.body, "body", { max: meje.besedilo, vecVrstic: true });
      if (b.start_time !== undefined) nove.start_time = ura(b.start_time);
      if (b.starts_on !== undefined || b.ends_on !== undefined) {
        nove.starts_on = b.starts_on === undefined ? e.starts_on : obvezenDan(b.starts_on, "starts_on");
        nove.ends_on = konec(nove.starts_on, b.ends_on === undefined ? e.ends_on : datumDne(b.ends_on, "ends_on"));
      }
      const TIPI = { starts_on: "::date", ends_on: "::date", start_time: "::time" };
      const kljuci = Object.keys(nove);
      if (kljuci.length) await c.query(`UPDATE workspace_events SET ${kljuci.map((k, i) => `${k} = $${i + 2}${TIPI[k] || ""}`).join(", ")}, updated_at = NOW() WHERE id = $1`, [id, ...kljuci.map((k) => nove[k])]);
      return eventJson(await preberi(c, id), req, d);
    });
    return res.json({ event });
  }));

  router.delete("/calendar/:id", omejiPisanje, pot("DELETE /workspace/calendar/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    await vTransakciji(true, async (c) => {
      await zaPisanje(c, req, id);
      await c.query("UPDATE workspace_events SET deleted_at = NOW(), updated_at = NOW() WHERE id = $1", [id]);
    });
    return res.status(204).end();
  }));
}

module.exports = { poti };
