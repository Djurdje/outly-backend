"use strict";
/**
 * Obvestila delovnega prostora ekipe (migracija 082; ARCHITECTURE »Delovni prostor: obvestila«, I76): zvoncek + Web Push (push_web.js).
 *
 * Poti (na routerju workspace.js, vse za requireAuth):
 *   GET  /workspace/notifications            { notifications: [...zadnjih 50], unread }
 *   POST /workspace/notifications/read       { up_to_id } ali { task_id } -> { unread }
 *   GET  /workspace/push                     { public_key } (null = push na strezniku ni nastavljen)
 *   POST /workspace/push/subscriptions       { endpoint, keys: { p256dh, auth } } -> 201 { ok: true }; ob PRVI prijavi naprave pride potrditveno obvestilo; tuja naprava z drugimi kljuci 409 device_taken;
 *                                            naslov, ki pri Applu/Googlu ne velja vec: 410 subscription_gone (naprava se ne shrani, odjemalec naredi nov naslov)
 *   POST /workspace/push/unsubscribe         { endpoint } -> 204
 *
 * Kdaj in komu: assigned = novo dodani nosilci; comment/submission/note = vsi nosilci in avtor naloge; review in done (narejeno) = vodje razdelka (ce jih ni, admini); due = vsak nosilec posebej, dan pred rokom.
 * done: ce je naloga spet odprta, ga v zvoncku ni in se ne poslje (ze dostavljen push ostane na napravi). Novo done zamenja vsa prejsnja o isti nalogi (eno v zvoncku, prava oseba in cas) in VEDNO poslje push.
 * Nikoli tistemu, ki je dejanje naredil. Prejemnik mora imeti dostop do razdelka OB POSILJANJU in ob branju (vrstica v workspace_access ali vloga admin).
 *
 * Zanesljivost: `sprozi` se klice PO commitu dejanja, brez await, in nikoli ne vrze: izpad obvestil ne podre in ne upocasni dela z nalogami.
 * Samo glavni pool, nikoli skenPool. V dnevnik ne gre naslov naprave, ne kljuc, ne besedilo; po vsakem posiljanju ena vrstica s stevili (`posljiPush`; ni je, ce ni prejemnika ali je push izklopljen).
 */
const PASMO = "Europe/Ljubljana";
const NAJVEC_PRIKAZ = 50, NAJVEC_NAPRAV = 10, NAJVEC_PREJEMNIKOV = 50, NAJVEC_ROKOV = 500, HRANI_DNI = 90;
const URA_OD = 9, URA_DO = 20;       // opomnik na rok samo podnevi (lokalni cas)
const SKUPINA = 10;                  // toliko pošiljk hkrati
const MEJA_POIZVEDBE_MS = 5000, MEJA_ZAKLEPA_MS = 1000;
const CAKAJ_POTRDITEV_MS = 3000;     // toliko prijava naprave caka na izid potrditvenega obvestila (normalno < 1 s)
const IZSEK = 140;                   // znakov besedila objave v obvestilu
const NASLOVI = { assigned: "Nova naloga zate", comment: "Nov komentar", submission: "Oddano delo", note: "Opomba vodje", review: "Naloga čaka na pregled", done: "Naloga je narejena", due: "Jutri poteče rok" };

const skrajsaj = (s, n) => { const z = [...String(s || "").replace(/\s+/g, " ").trim()]; return z.length > n ? z.slice(0, n - 1).join("") + "…" : z.join(""); };

function ustvari({ pool, push, log = console }) {
  // Prejemnik `u` ima dostop do razdelka `razdelek` (SQL izraz): admin ali vrstica v nearhiviranem razdelku.
  const DOSTOP = (uid, vloga, razdelek) => `(${vloga} = 'admin' OR EXISTS (SELECT 1 FROM workspace_access a JOIN workspace_sections sa ON sa.id = a.section_id
    WHERE a.section_id = ${razdelek} AND a.user_id = ${uid} AND sa.archived_at IS NULL))`;
  const VIDNA_OD = `FROM workspace_notifications n
    JOIN workspace_tasks t ON t.id = n.task_id AND t.deleted_at IS NULL
    JOIN workspace_sections s ON s.id = t.section_id
    JOIN users u ON u.id = n.user_id
    LEFT JOIN users ua ON ua.id = n.actor_user_id
    LEFT JOIN workspace_posts p ON p.id = n.post_id`;
  const VIDNA_KJER = `WHERE (n.post_id IS NULL OR p.deleted_at IS NULL) AND (n.kind <> 'done' OR t.status = 'done') AND ${DOSTOP("n.user_id", "u.role", "t.section_id")}`;
  const VIDNA = `${VIDNA_OD} ${VIDNA_KJER}`;

  // Delo v ozadju: vsak korak je kratka transakcija z mejama, da cakanje na zaklep ne zasede glavnega poola (v njem tecejo tudi nakupi).
  async function kratko(fn) {
    const c = await pool.connect();
    let pokvarjena = false;
    try {
      await c.query(`BEGIN; SET LOCAL statement_timeout = ${MEJA_POIZVEDBE_MS}; SET LOCAL lock_timeout = ${MEJA_ZAKLEPA_MS}`);
      const r = await fn(c);
      await c.query("COMMIT");
      return r;
    } catch (e) {
      try { await c.query("ROLLBACK"); } catch (_) { pokvarjena = true; }
      throw e;
    } finally { c.release(pokvarjena ? true : undefined); }
  }

  async function neprebranih(c, uid) {
    return (await c.query(`SELECT COUNT(*)::int AS n ${VIDNA} AND n.user_id = $1 AND n.read_at IS NULL`, [uid])).rows[0].n;
  }

  // Sekund do lokalne polnoci: »Jutri potece rok« po polnoci ne drzi vec, zato ga streznik za obvestila takrat zavrze.
  const doPolnoci = (zdaj) => {
    const [h, m] = new Intl.DateTimeFormat("en-GB", { timeZone: PASMO, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(zdaj).split(":").map(Number);
    return Math.max(60, 86400 - h * 3600 - m * 60);
  };

  // Poslje push za ze zapisane vrstice zvoncka; 404/410 -> naprava se pobrise. Dostop, lastnik naprave in kljuca se preberejo TIK PRED vsako skupino
  // (prejsnja lahko na pocasnem strezniku visi do 10 s, vmes je dostop lahko odvzet ali naprava prevzeta).
  // `kaj` = oznaka za dnevnik (»naloga 47«). Vrstica s stevili pove, ali je obvestilo ostalo brez naprave ali ga je zavrnil Apple/Google (31. 12. 2026: prej se to ni videlo nikjer);
  // zapise se tudi, ce posiljanje sredi dela pade. Preskocena = naprava je bila vmes odjavljena ali prevzeta, dostop odvzet ali naloga spet odprta. Nikoli ne vrze.
  async function posljiPush(ids, kaj) {
    if (!push.javniKljuc || !ids.length) return;
    const izidi = { ok: 0, neveljavna: 0, napaka: 0 };
    let pari = [];
    try {
      pari = (await kratko((c) => c.query(
        `SELECT n.id AS n, d.id AS d FROM workspace_notifications n JOIN workspace_push_subscriptions d ON d.user_id = n.user_id WHERE n.id = ANY($1::int[]) ORDER BY n.id, d.id`, [ids]))).rows;
      for (let i = 0; i < pari.length; i += SKUPINA) {
        const del = pari.slice(i, i + SKUPINA), zacetek = new Date();
        const posiljke = await kratko(async (c) => {
          const r = (await c.query(
            `SELECT n.id, n.user_id, n.kind, n.task_id, t.title, s.name AS razdelek, ua.username AS kdo, p.body AS besedilo, d.id AS naprava, d.endpoint, d.p256dh, d.auth
               ${VIDNA_OD} JOIN workspace_push_subscriptions d ON d.user_id = n.user_id ${VIDNA_KJER}
               AND (n.id, d.id) IN (SELECT * FROM unnest($1::int[], $2::int[])) ORDER BY n.id, d.id`, [del.map((x) => x.n), del.map((x) => x.d)])).rows;
          const stevila = new Map();
          for (const v of r) { if (!stevila.has(v.user_id)) stevila.set(v.user_id, await neprebranih(c, v.user_id)); v.unread = stevila.get(v.user_id); }
          return r;
        });
        const mrtve = new Set();
        await Promise.all(posiljke.map(async (v) => {
          const kdo = v.kdo ? "@" + v.kdo : "", izsek = skrajsaj(v.besedilo, IZSEK);
          const body = v.kind === "due" ? `${v.title} · ${v.razdelek}` : [kdo, v.title].filter(Boolean).join(": ") + (izsek ? `\n${izsek}` : "");
          const r = await push.poslji(v, { title: NASLOVI[v.kind], body, task_id: v.task_id, id: v.id, unread: v.unread }, v.kind === "due" ? { ttl: doPolnoci(new Date()) } : {});
          izidi[r]++;
          if (r === "neveljavna") mrtve.add(v.naprava);
        }));
        if (mrtve.size) await kratko((c) => c.query("DELETE FROM workspace_push_subscriptions WHERE id = ANY($1::int[]) AND last_seen_at <= $2", [[...mrtve], zacetek]));
      }
    } catch (e) { log.error(`[workspace-obvestila] ${kaj}: posiljanje prekinjeno:`, (e && (e.code || e.message)) || "napaka"); }
    const preskocenih = pari.length - izidi.ok - izidi.neveljavna - izidi.napaka;
    log.log(`[workspace-obvestila] ${kaj}: obvestil ${ids.length}, brez naprave ${ids.length - new Set(pari.map((x) => x.n)).size}, naprav: sprejelo ${izidi.ok}, neveljavnih ${izidi.neveljavna}, napak ${izidi.napaka}, preskocenih ${preskocenih}`);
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
      const r = await kratko(async (c) => {
        // Vsem prejemnikom, tudi tistemu, ki je nalogo zdaj koncal sam: sicer bi mu staro tuje obvestilo ozivelo (VIDNA_KJER).
        if (d.kind === "done") await c.query("DELETE FROM workspace_notifications WHERE task_id = $1 AND kind = 'done'", [nalogaId]);
        return c.query(
          `INSERT INTO workspace_notifications (user_id, kind, task_id, post_id, actor_user_id)
           SELECT u.id, $1, $2::int, $3::int, $4::int FROM users u WHERE ${izbor} AND u.id <> $4::int ORDER BY u.id LIMIT ${NAJVEC_PREJEMNIKOV} RETURNING id`,
          [d.kind, nalogaId, d.postId || null, kdo, komu, razdelekId]);
      });
      ids.push(...r.rows.map((x) => x.id));
    }
    await posljiPush(ids, `naloga ${nalogaId}`);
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
      const r = await kratko((c) => c.query(
        `INSERT INTO workspace_notifications (user_id, kind, task_id, due_date, created_at)
         SELECT a.user_id, 'due', t.id, t.due_date, $1::timestamptz FROM workspace_tasks t
           JOIN LATERAL (SELECT x.user_id FROM workspace_task_assignees x WHERE x.task_id = t.id
                         UNION ALL SELECT t.assignee_user_id WHERE t.assignee_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM workspace_task_assignees y WHERE y.task_id = t.id)) a ON TRUE   -- stolpec = nosilec stare kode (prazna tabela)
           JOIN users u ON u.id = a.user_id JOIN workspace_sections s ON s.id = t.section_id
          WHERE t.due_date = (($1::timestamptz AT TIME ZONE '${PASMO}')::date + 1) AND t.due_date IS NOT NULL AND t.status <> 'done' AND t.deleted_at IS NULL AND s.archived_at IS NULL
            AND ${DOSTOP("u.id", "u.role", "t.section_id")}
            AND NOT EXISTS (SELECT 1 FROM workspace_notifications n WHERE n.task_id = t.id AND n.user_id = a.user_id AND n.kind = 'due' AND n.due_date = t.due_date)
          ORDER BY t.id, a.user_id LIMIT ${NAJVEC_ROKOV} ON CONFLICT DO NOTHING RETURNING id`, [zdaj]));
      novih = r.rows.length;
      await posljiPush(r.rows.map((x) => x.id), "opomnik na rok");
    }
    await kratko((c) => c.query(`DELETE FROM workspace_notifications WHERE id IN (SELECT id FROM workspace_notifications WHERE created_at < $1::timestamptz - INTERVAL '${HRANI_DNI} days' ORDER BY id LIMIT 1000)`, [zdaj]));
    // Izbris racuna, med katerim je isti uporabnik v drugem zavihku prijavil napravo (ali je nastalo obvestilo): DELETE /me vrstice se ni videl. Tu se pobrise.
    await kratko((c) => c.query("DELETE FROM workspace_push_subscriptions d WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = d.user_id)"));
    await kratko((c) => c.query("DELETE FROM workspace_notifications n WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = n.user_id)"));
    // added_by nosilca: PATCH hkrati z izbrisom racuna avtorja dodelitve lahko pusti ID izbrisanega (DELETE /me ga ne vidi); delni indeks workspace_task_assignees_added_by_idx.
    // SKIP LOCKED (#468): vrstico, ki jo prav zdaj drzi PATCH, preskoci (naslednji krog); delavec na zaklep ne caka, zato s PATCH-em ne more v 40P01.
    await kratko((c) => c.query(
      `WITH osirotele AS MATERIALIZED (
         SELECT a.task_id, a.user_id FROM workspace_task_assignees a WHERE a.added_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = a.added_by)
          ORDER BY a.task_id, a.user_id FOR UPDATE OF a SKIP LOCKED)
       UPDATE workspace_task_assignees a SET added_by = NULL FROM osirotele o WHERE a.task_id = o.task_id AND a.user_id = o.user_id`));
    // Koledar (085, I77): admin nima vrstice dostopa, ki bi jo zaklenil, zato lahko vnos hkrati z izbrisom njegovega racuna obdrzi ID.
    await kratko((c) => c.query("UPDATE workspace_events e SET created_by = NULL WHERE e.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = e.created_by)"));
    await kratko((c) => c.query("UPDATE workspace_notifications n SET actor_user_id = NULL WHERE n.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = n.actor_user_id)"));
    return novih;
  }

  function poti(router, { pot, vTransakciji, celoId, neveljavno, nenajdeno, omejiObvestila }) {
    router.get("/notifications", pot("GET /workspace/notifications", async (req, res) => {
      const uid = req.user.userId;
      const out = await vTransakciji(false, async (c) => {
        const r = await c.query(
          `SELECT n.id, n.kind, n.task_id, n.actor_user_id, n.created_at, n.read_at, to_char(n.due_date, 'YYYY-MM-DD') AS due_date, t.title, s.id AS section_id, s.name AS section_name, ua.username, p.body
             ${VIDNA} AND n.user_id = $1 ORDER BY n.id DESC LIMIT ${NAJVEC_PRIKAZ}`, [uid]);
        return { notifications: r.rows.map((n) => ({
          id: n.id, kind: n.kind, task: { id: n.task_id, title: n.title }, section: { id: n.section_id, name: n.section_name },
          actor: n.kind === "due" ? null : { user_id: n.username ? n.actor_user_id : null, username: n.username || "" },
          excerpt: skrajsaj(n.body, IZSEK), created_at: n.created_at, read: n.read_at !== null, due_date: n.due_date,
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
        // Brskalnik ob menjavi racuna poslje ISTA kljuca. Kdor pozna samo naslov, tuje naprave ne prevzame.
        const zapis = await c.query(
          `INSERT INTO workspace_push_subscriptions AS s (user_id, endpoint, p256dh, auth) VALUES ($1, $2, $3, $4)
           ON CONFLICT (endpoint) DO UPDATE SET user_id = EXCLUDED.user_id, p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth, last_seen_at = NOW()
             WHERE s.user_id = EXCLUDED.user_id OR (s.p256dh = EXCLUDED.p256dh AND s.auth = EXCLUDED.auth)`, [uid, endpoint, k.p256dh, k.auth]);
        if (!zapis.rowCount) return null;
        await c.query(
          `DELETE FROM workspace_push_subscriptions WHERE user_id = $1 AND id NOT IN
             (SELECT id FROM workspace_push_subscriptions WHERE user_id = $1 ORDER BY last_seen_at DESC, id DESC LIMIT ${NAJVEC_NAPRAV})`, [uid]);
        return !prej.rows[0] || prej.rows[0].user_id !== uid;
      });
      if (nova === null) return res.status(409).json({ error: "device_taken" });
      if (nova) {
        // Brskalnik lahko ob odprtju strani prijavi naslov, ki pri Applu/Googlu ne velja vec (vrstico je pobrisal prejsnji 410). Brez te preverbe bi stran kazala
        // »vklopljena«, obvestil pa ne bi bilo. Brez odgovora v roku: 201, mrtev naslov se pobrise naknadno (naslednje odprtje strani ga spet preveri).
        const preverba = push.poslji({ endpoint, ...k }, { title: "Obvestila so vklopljena", body: "Na to napravo bodo prihajala obvestila delovnega prostora Outly." }, { ttl: 600 }).then(async (izid) => {
          if (izid !== "neveljavna") return true;
          await kratko((c) => c.query("DELETE FROM workspace_push_subscriptions WHERE endpoint = $1 AND user_id = $2 AND p256dh = $3 AND auth = $4", [endpoint, uid, k.p256dh, k.auth]));
          log.log("[workspace-obvestila] prijava naprave: naslov ne velja vec, naprava ni shranjena");
          return false;
        }).catch((e) => { log.error("[workspace-obvestila] mrtva naprava ni pobrisana:", (e && (e.code || e.message)) || "napaka"); return false; });
        let casovnik;
        const velja = await Promise.race([preverba, new Promise((ok) => { casovnik = setTimeout(ok, CAKAJ_POTRDITEV_MS, true); })]);
        clearTimeout(casovnik);
        if (!velja) return res.status(410).json({ error: "subscription_gone" });
      }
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
