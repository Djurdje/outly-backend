"use strict";
/**
 * Obvestila delovnega prostora ekipe (migracija 082; ARCHITECTURE »Delovni prostor: obvestila«, I76): zvoncek + Web Push (push_web.js).
 *
 * Poti (na routerju workspace.js, vse za requireAuth):
 *   GET  /workspace/notifications            { notifications: [...zadnjih 50], unread }
 *   POST /workspace/notifications/read       { up_to_id } ali { task_id } -> { unread }
 *   GET  /workspace/push                     { public_key } (null = push na strezniku ni nastavljen)
 *   POST /workspace/push/subscriptions       { endpoint, keys: { p256dh, auth } } -> 201 { ok: true }; ob PRVI prijavi naprave pride potrditveno obvestilo
 *   POST /workspace/push/unsubscribe         { endpoint } -> 204
 *
 * Kdaj in komu: assigned = novi nosilec; comment/submission/note = nosilec in avtor naloge; review = vodje razdelka (ce jih ni, admini); due = nosilec, dan pred rokom.
 * Nikoli tistemu, ki je dejanje naredil. Prejemnik mora imeti dostop do razdelka OB POSILJANJU in ob branju (vrstica v workspace_access ali vloga admin).
 *
 * Zanesljivost: `sprozi` se klice PO commitu dejanja, brez await, in nikoli ne vrze: izpad obvestil ne podre in ne upocasni dela z nalogami.
 * Samo glavni pool, nikoli skenPool. V dnevnik ne gre naslov naprave, ne kljuc, ne besedilo.
 */
const PASMO = "Europe/Ljubljana";
const NAJVEC_PRIKAZ = 50, NAJVEC_NAPRAV = 10, NAJVEC_PREJEMNIKOV = 50, NAJVEC_ROKOV = 500, HRANI_DNI = 90;
const URA_OD = 9, URA_DO = 20;       // opomnik na rok samo podnevi (lokalni cas)
const IZSEK = 140;                   // znakov besedila objave v obvestilu
const NASLOVI = { assigned: "Nova naloga zate", comment: "Nov komentar", submission: "Oddano delo", note: "Opomba vodje", review: "Naloga čaka na pregled", due: "Jutri poteče rok" };

const skrajsaj = (s, n) => { const z = [...String(s || "").replace(/\s+/g, " ").trim()]; return z.length > n ? z.slice(0, n - 1).join("") + "…" : z.join(""); };

function ustvari({ pool, push, log = console }) {
  // Prejemnik `u` ima dostop do razdelka `razdelek` (SQL izraz): admin ali vrstica v nearhiviranem razdelku.
  const DOSTOP = (uid, vloga, razdelek) => `(${vloga} = 'admin' OR EXISTS (SELECT 1 FROM workspace_access a JOIN workspace_sections sa ON sa.id = a.section_id
    WHERE a.section_id = ${razdelek} AND a.user_id = ${uid} AND sa.archived_at IS NULL))`;
  const VIDNA = `FROM workspace_notifications n
    JOIN workspace_tasks t ON t.id = n.task_id AND t.deleted_at IS NULL
    JOIN workspace_sections s ON s.id = t.section_id
    JOIN users u ON u.id = n.user_id
    LEFT JOIN users ua ON ua.id = n.actor_user_id
    LEFT JOIN workspace_posts p ON p.id = n.post_id
    WHERE (n.post_id IS NULL OR p.deleted_at IS NULL) AND ${DOSTOP("n.user_id", "u.role", "t.section_id")}`;

  async function neprebranih(c, uid) {
    return (await c.query(`SELECT COUNT(*)::int AS n ${VIDNA} AND n.user_id = $1 AND n.read_at IS NULL`, [uid])).rows[0].n;
  }

  // Poslje push za ze zapisane vrstice zvoncka. Ena poizvedba za vsebino, ena za naprave; 404/410 -> naprava se pobrise.
  async function posljiPush(ids) {
    if (!push.javniKljuc || !ids.length) return;
    const vrstice = (await pool.query(
      `SELECT n.id, n.user_id, n.kind, n.task_id, t.title, s.name AS razdelek, ua.username AS kdo, p.body AS besedilo ${VIDNA} AND n.id = ANY($1::int[]) ORDER BY n.id`, [ids])).rows;
    if (!vrstice.length) return;
    const uporabniki = [...new Set(vrstice.map((v) => v.user_id))];
    const naprave = (await pool.query("SELECT id, user_id, endpoint, p256dh, auth FROM workspace_push_subscriptions WHERE user_id = ANY($1::int[]) ORDER BY id", [uporabniki])).rows;
    if (!naprave.length) return;
    const zacetek = new Date();
    const stevila = new Map();
    for (const uid of new Set(naprave.map((n) => n.user_id))) stevila.set(uid, await neprebranih(pool, uid));
    const posiljke = [];
    for (const v of vrstice) for (const n of naprave) if (n.user_id === v.user_id) posiljke.push([v, n]);
    const mrtve = new Set();
    for (let i = 0; i < posiljke.length; i += 10) {
      await Promise.all(posiljke.slice(i, i + 10).map(async ([v, n]) => {
        const kdo = v.kdo ? "@" + v.kdo : "", izsek = skrajsaj(v.besedilo, IZSEK);
        const body = v.kind === "due" ? `${v.title} · ${v.razdelek}` : [kdo, v.title].filter(Boolean).join(": ") + (izsek ? `\n${izsek}` : "");
        const r = await push.poslji(n, { title: NASLOVI[v.kind], body, task_id: v.task_id, id: v.id, unread: stevila.get(v.user_id) });
        if (r === "neveljavna") mrtve.add(n.id);
      }));
    }
    if (mrtve.size) await pool.query("DELETE FROM workspace_push_subscriptions WHERE id = ANY($1::int[]) AND last_seen_at <= $2", [[...mrtve], zacetek]);
  }

  // dogodki: [{ kind, komu: [userId, ...] | "vodje", postId? }]; kdo = kdor je dejanje naredil (obvestila ne dobi).
  async function zapisiInPoslji({ nalogaId, razdelekId, kdo, dogodki }) {
    const ids = [];
    for (const d of dogodki) {
      const komu = d.komu === "vodje" ? null : [...new Set(d.komu.filter((x) => Number.isInteger(x) && x !== kdo))];
      if (komu && !komu.length) continue;
      const izbor = komu
        ? `u.id = ANY($5::int[]) AND ${DOSTOP("u.id", "u.role", "$6::int")}`
        : `CASE WHEN EXISTS (SELECT 1 FROM workspace_access x WHERE x.section_id = $6::int AND x.level = 'lead')
                THEN EXISTS (SELECT 1 FROM workspace_access x WHERE x.section_id = $6::int AND x.level = 'lead' AND x.user_id = u.id) ELSE u.role = 'admin' END AND $5::int[] IS NULL`;
      const r = await pool.query(
        `INSERT INTO workspace_notifications (user_id, kind, task_id, post_id, actor_user_id)
         SELECT u.id, $1, $2::int, $3::int, $4::int FROM users u WHERE ${izbor} AND u.id <> $4::int ORDER BY u.id LIMIT ${NAJVEC_PREJEMNIKOV} RETURNING id`,
        [d.kind, nalogaId, d.postId || null, kdo, komu, razdelekId]);
      ids.push(...r.rows.map((x) => x.id));
    }
    await posljiPush(ids);
  }
  const vTeku = new Set();   // samo za teste/ustavitev: `pocakaj()`
  function sprozi(o) {
    if (!o || !o.dogodki.length) return;
    const p = zapisiInPoslji(o).catch((e) => { log.error("[workspace-obvestila] obvestilo ni zapisano:", (e && (e.code || e.message)) || "napaka"); });
    vTeku.add(p); p.finally(() => vTeku.delete(p));
  }

  // Delavec: opomniki na rok (jutri, lokalni datum) in ciscenje starih obvestil. Dve instanci hkrati: workspace_notifications_due_uq.
  async function krog(zdaj = new Date()) {
    const ura = Number(new Intl.DateTimeFormat("en-GB", { timeZone: PASMO, hour: "2-digit", hourCycle: "h23" }).format(zdaj));
    let novih = 0;
    if (ura >= URA_OD && ura < URA_DO) {
      const r = await pool.query(
        `INSERT INTO workspace_notifications (user_id, kind, task_id, due_date, created_at)
         SELECT t.assignee_user_id, 'due', t.id, t.due_date, $1::timestamptz FROM workspace_tasks t JOIN users u ON u.id = t.assignee_user_id JOIN workspace_sections s ON s.id = t.section_id
          WHERE t.due_date = (($1::timestamptz AT TIME ZONE '${PASMO}')::date + 1) AND t.due_date IS NOT NULL AND t.status <> 'done' AND t.deleted_at IS NULL AND s.archived_at IS NULL
            AND ${DOSTOP("u.id", "u.role", "t.section_id")}
            AND NOT EXISTS (SELECT 1 FROM workspace_notifications n WHERE n.task_id = t.id AND n.user_id = t.assignee_user_id AND n.kind = 'due' AND n.due_date = t.due_date)
          ORDER BY t.id LIMIT ${NAJVEC_ROKOV} ON CONFLICT DO NOTHING RETURNING id`, [zdaj]);
      novih = r.rows.length;
      await posljiPush(r.rows.map((x) => x.id));
    }
    await pool.query(`DELETE FROM workspace_notifications WHERE id IN (SELECT id FROM workspace_notifications WHERE created_at < $1::timestamptz - INTERVAL '${HRANI_DNI} days' ORDER BY id LIMIT 1000)`, [zdaj]);
    return novih;
  }

  function poti(router, { pot, vTransakciji, celoId, neveljavno, nenajdeno, omejiObvestila }) {
    router.get("/notifications", pot("GET /workspace/notifications", async (req, res) => {
      const uid = req.user.userId;
      const out = await vTransakciji(false, async (c) => {
        const r = await c.query(
          `SELECT n.id, n.kind, n.task_id, n.actor_user_id, n.created_at, n.read_at, t.title, s.id AS section_id, s.name AS section_name, ua.username, p.body
             ${VIDNA} AND n.user_id = $1 ORDER BY n.id DESC LIMIT ${NAJVEC_PRIKAZ}`, [uid]);
        return { notifications: r.rows.map((n) => ({
          id: n.id, kind: n.kind, task: { id: n.task_id, title: n.title }, section: { id: n.section_id, name: n.section_name },
          actor: n.kind === "due" ? null : { user_id: n.username ? n.actor_user_id : null, username: n.username || "" },
          excerpt: skrajsaj(n.body, IZSEK), created_at: n.created_at, read: n.read_at !== null,
        })), unread: await neprebranih(c, uid) };
      });
      return res.json(out);
    }));

    router.post("/notifications/read", omejiObvestila, pot("POST /workspace/notifications/read", async (req, res) => {
      const b = req.body && typeof req.body === "object" ? req.body : {};
      const polje = b.task_id !== undefined ? "task_id" : "up_to_id";
      const id = typeof b[polje] === "number" ? celoId(b[polje]) : null;
      if (id === null) throw neveljavno(polje);
      const unread = await vTransakciji(true, async (c) => {
        await c.query(`UPDATE workspace_notifications SET read_at = NOW() WHERE user_id = $1 AND read_at IS NULL AND ${polje === "task_id" ? "task_id = $2" : "id <= $2"}`, [req.user.userId, id]);
        return neprebranih(c, req.user.userId);
      });
      return res.json({ unread });
    }));

    router.get("/push", (req, res) => res.json({ public_key: push.javniKljuc }));

    router.post("/push/subscriptions", omejiObvestila, pot("POST /workspace/push/subscriptions", async (req, res) => {
      const b = req.body && typeof req.body === "object" ? req.body : {};
      const endpoint = push.veljavenEndpoint(b.endpoint);
      if (!endpoint) throw neveljavno("endpoint");
      const k = b.keys && typeof b.keys === "object" ? push.veljavnaKljuca(b.keys.p256dh, b.keys.auth) : null;
      if (!k) throw neveljavno("keys");
      const uid = req.user.userId;
      const nova = await vTransakciji(true, async (c) => {
        // Samo ekipa (admin ali dostop do vsaj enega razdelka); FOR KEY SHARE: hkratni DELETE /me pocaka in napravo potem pocisti.
        const d = req.user.role === "admin" ? { rows: [1] } : await c.query(
          `SELECT 1 FROM workspace_access a JOIN workspace_sections s ON s.id = a.section_id WHERE a.user_id = $1 AND s.archived_at IS NULL LIMIT 1 FOR KEY SHARE OF a`, [uid]);
        if (!d.rows.length) throw nenajdeno();
        // En naslov = ena naprava = en uporabnik: prijava z drugim racunom na isti napravi jo prepise (kot device_tokens).
        const prej = await c.query("SELECT user_id FROM workspace_push_subscriptions WHERE endpoint = $1 FOR UPDATE", [endpoint]);
        await c.query(
          `INSERT INTO workspace_push_subscriptions (user_id, endpoint, p256dh, auth) VALUES ($1, $2, $3, $4)
           ON CONFLICT (endpoint) DO UPDATE SET user_id = EXCLUDED.user_id, p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth, last_seen_at = NOW()`, [uid, endpoint, k.p256dh, k.auth]);
        await c.query(
          `DELETE FROM workspace_push_subscriptions WHERE user_id = $1 AND id NOT IN
             (SELECT id FROM workspace_push_subscriptions WHERE user_id = $1 ORDER BY last_seen_at DESC, id DESC LIMIT ${NAJVEC_NAPRAV})`, [uid]);
        return !prej.rows[0] || prej.rows[0].user_id !== uid;
      });
      if (nova) void push.poslji({ endpoint, ...k }, { title: "Obvestila so vklopljena", body: "Na to napravo bodo prihajala obvestila delovnega prostora Outly." }, { ttl: 600 });
      return res.status(201).json({ ok: true });
    }));

    router.post("/push/unsubscribe", omejiObvestila, pot("POST /workspace/push/unsubscribe", async (req, res) => {
      const endpoint = push.veljavenEndpoint(req.body && req.body.endpoint);
      if (!endpoint) throw neveljavno("endpoint");
      await pool.query("DELETE FROM workspace_push_subscriptions WHERE endpoint = $1 AND user_id = $2", [endpoint, req.user.userId]);
      return res.status(204).end();
    }));
  }

  return { sprozi, krog, poti, pocakaj: () => Promise.all([...vTeku]) };
}

module.exports = { ustvari };
