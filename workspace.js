"use strict";
/**
 * Delovni prostor ekipe (Workspace) v1: razdelki, naloge, objave (outly-backend#455; migracija 080; ARCHITECTURE »Delovni prostor«, I75).
 * v2 (outly-backend#461; migracija 081): glavna naloga + podnaloge (ena raven, isti razdelek) in prioriteta low|normal|high|urgent.
 *
 * Uporabniske poti (router `router`, priklop `app.use("/workspace", ...)`; vse za requireAuth):
 *   GET /workspace, GET /workspace/mine, GET /workspace/sections/:id,
 *   obvestila (082, I76): GET /workspace/notifications, POST /workspace/notifications/read, /workspace/push* -> workspace_obvestila.js
 *   koledar ekipe (085, I77): GET|POST /workspace/calendar, PATCH|DELETE /workspace/calendar/:id -> workspace_koledar.js
 *   samodejni zagon Clauda ob nalogi za Martina (086, I78): `agent.vVrsto` v transakciji dodelitve -> workspace_agent.js
 *   POST /workspace/sections/:id/tasks, GET|PATCH|DELETE /workspace/tasks/:id, POST /workspace/tasks/:id/posts, DELETE /workspace/posts/:id
 * Admin poti (router `adminRouter`, priklop `admin.use("/workspace", ...)` na routerju admin = requireAuth + requireRole("admin")):
 *   GET|POST /admin/api/workspace/sections, PATCH /sections/:id, PUT /sections/:id/access, DELETE /sections/:id/access/:userId
 *
 * Dostop (I75): vrstica v workspace_access ali vloga admin; strezniski preverja ob VSAKEM klicu (vloga je iz baze, ne iz zetona).
 * Brez dostopa je razdelek/naloga/objava 404 `not_found` (obstoj se ne razkrije, tudi ce obstaja). Arhiviran razdelek: za ne-admine 404.
 * Brez tujih kljucev na `users` (DECISIONS 2026-10-23 (3)): DELETE /me (index.js) ob izbrisu racuna pobrise dostop in anonimizira avtorstvo.
 *
 * Zanesljivost (Martin 1. 10.): SAMO glavni pool, nikoli skenPool; vsaka poizvedba po indeksu z LIMIT; vsaka transakcija z
 * `statement_timeout` in `lock_timeout`; pisanje je omejeno na uporabnika (omeji, poUporabniku). Sken na vratih ne bere ne pise nobene od teh tabel.
 * Uporabniski odgovori nikoli ne vsebujejo e-naslova (samo uporabnisko ime); admin odgovori ga smejo.
 */
const express = require("express");
const { preveriUrl } = require("./url_polja");
const { NEVIDNI } = require("./agent_predlogi");
const koledar = require("./workspace_koledar");

const STATUSI = ["todo", "doing", "review", "done"];
const ZA_VODJO = ["review", "done"];   // ob teh statusih obvestilo vodjem razdelka (I76); vrsta obvestila = status
const RAVNI = ["member", "lead"];
const PRIORITETE = ["low", "normal", "high", "urgent"];   // v bazi SMALLINT 0..3 (indeks v tem seznamu); privzeto normal = 1
const PRIVZETA_PRIORITETA = 1;
const NAJVEC_PODNALOG = 100;
const VRSTE_OBJAV = ["comment", "submission", "note"];   // `status` je sistemska: odjemalec je ne sme poslati
const MEJE = { ime: 80, opisRazdelka: 2000, nacela: 4000, naslov: 200, besedilo: 5000, povezav: 5, slik: 4, dolzinaUrl: 500 };
const NAJVEC_ODPRTIH = 500, NAJVEC_ZAKLJUCENIH = 100, NAJVEC_OBJAV = 500, NAJVEC_MOJIH = 200, NAJVEC_RAZDELKOV = 200, NAJVEC_CLANOV = 300;
const PG_INT_MAX = 2147483647;
const NAJVEC_NOSILCEV = 10;   // nosilcev na nalogo (083)

// Nevidni znaki: v naslovih in imenih vsi (NEVIDNI), v vecvrsticnem besedilu brez U+200D (ZWJ: sestavljeni emojiji).
const NEVIDNI_BESEDILO = /[\u00AD\u034F\u061C\u200B\u200C\u200E\u200F\u2028\u2029\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/;
const KONTROLNI_ENA_VRSTICA = /[\u0000-\u001f\u007f-\u009f]/;
const KONTROLNI_VEC_VRSTIC = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;
const OSAMLJEN_SUROGAT = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

class NapakaPoti extends Error {
  constructor(status, telo) { super(telo.error); this.status = status; this.telo = telo; }
}
const neveljavno = (polje, sporocilo) => new NapakaPoti(400, { error: "invalid_input", field: polje, message: sporocilo || `${polje} is not valid.` });
const nenajdeno = () => new NapakaPoti(404, { error: "not_found", message: "Not found." });

function celoId(v) { return /^\d+$/.test(String(v)) && Number(v) >= 1 && Number(v) <= PG_INT_MAX ? Number(v) : null; }

// Besedilo: vrne obrezan niz ali vrze 400 invalid_input s poljem. `vecVrstic` dovoli \n in \t; dolzina v znakih (kodnih tockah, kot char_length v bazi).
function besedilo(v, polje, { min = 0, max, vecVrstic = false }) {
  if (typeof v !== "string") throw neveljavno(polje);
  if (OSAMLJEN_SUROGAT.test(v)) throw neveljavno(polje);
  let t = vecVrstic ? v.replace(/\r\n?/g, "\n") : v;
  t = t.trim();
  if ((vecVrstic ? KONTROLNI_VEC_VRSTIC : KONTROLNI_ENA_VRSTICA).test(t)) throw neveljavno(polje);
  if ((vecVrstic ? NEVIDNI_BESEDILO : NEVIDNI).test(t)) throw neveljavno(polje);
  const n = [...t].length;
  if (n < min || n > max) throw neveljavno(polje, `${polje} must be ${min === 0 ? "at most" : `${min} to`} ${max} characters.`);
  return t;
}
function izbirnoBesedilo(v, polje, opcije) {   // undefined/null = prazen niz
  return v === undefined || v === null ? "" : besedilo(v, polje, opcije);
}
function datumDne(v, polje) {   // null = brez roka; sicer YYYY-MM-DD, ki res obstaja
  if (v === null) return null;
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v)) throw neveljavno(polje, `${polje} must be YYYY-MM-DD.`);
  const d = new Date(v + "T00:00:00Z");
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== v || d.getUTCFullYear() < 2000 || d.getUTCFullYear() > 2100) throw neveljavno(polje, `${polje} must be YYYY-MM-DD.`);
  return v;
}
function status(v, polje = "status") {
  if (typeof v !== "string" || !STATUSI.includes(v)) throw neveljavno(polje);
  return v;
}
function prioriteta(v, polje = "priority") {   // niz low|normal|high|urgent -> 0..3; karkoli drugega (tudi null in stevilo) je 400
  const i = typeof v === "string" ? PRIORITETE.indexOf(v) : -1;
  if (i < 0) throw neveljavno(polje, `${polje} must be one of low, normal, high, urgent.`);
  return i;
}
function uporabnikId(v, polje) {
  if (typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= PG_INT_MAX) return v;
  throw neveljavno(polje);
}

// Seznam nosilcev (083): polje celih ID-jev, 0-10 RAZLICNIH; vrstni red je vrstni red dodajanja.
function seznamNosilcev(v, polje) {
  if (!Array.isArray(v) || v.length > NAJVEC_NOSILCEV) throw neveljavno(polje, `${polje} must be a list of at most ${NAJVEC_NOSILCEV} distinct user ids.`);
  const out = v.map((x) => uporabnikId(x, polje));
  if (new Set(out).size !== out.length) throw neveljavno(polje, `${polje} must not contain duplicates.`);
  return out;
}

// Povezave: samo http(s) (url_polja.js: `new URL`, brez uporabnika/gesla, brez presledkov in `\`), do 500 znakov, do 5.
function povezave(v) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > MEJE.povezav) throw neveljavno("links");
  return v.map((x) => {
    if (typeof x !== "string" || x.trim() === "" || x.length > MEJE.dolzinaUrl) throw neveljavno("links");
    const r = preveriUrl(x, "links");
    if (r.napaka || !r.vrednost) throw neveljavno("links");
    const norm = new URL(r.vrednost).href;   // shrani se normaliziran zapis (kot ga razbere brskalnik)
    if (norm.length > MEJE.dolzinaUrl) throw neveljavno("links");
    return norm;
  });
}
// Slike: samo URL-ji NASEGA Cloudinary oblaka (https://res.cloudinary.com/<oblak>/...), do 500 znakov, do 4. Brez oblaka v okolju ni veljavne slike.
function slike(v, cloudName) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > MEJE.slik) throw neveljavno("images");
  return v.map((x) => {
    if (typeof x !== "string" || x.length > MEJE.dolzinaUrl || !cloudName || !/^[A-Za-z0-9_-]+$/.test(cloudName)) throw neveljavno("images");
    const r = preveriUrl(x, "images");
    if (r.napaka || !r.vrednost) throw neveljavno("images");
    const u = new URL(r.vrednost);
    // Normaliziran u.href: brez vrat (`:8443`), brez kodiranih poševnic (%2f, %5c) in obratnih poševnic v poti (izmik iz mape oblaka); samo /image/upload/ (ne /image/fetch/ ali /image/list: tuja vsebina prek nasega racuna); pot po razclenitvi (`..` je ze razresen) mora se vedno zaceti z nasim oblakom.
    if (u.protocol !== "https:" || u.hostname !== "res.cloudinary.com" || u.port !== "" || !u.pathname.startsWith(`/${cloudName}/image/upload/`) || /%2f|%5c|\\/i.test(u.pathname) || u.href.length > MEJE.dolzinaUrl) throw neveljavno("images", "images must be Cloudinary URLs from this account.");
    return u.href;
  });
}

const oseba = (id, ime) => ({ user_id: id === null || id === undefined ? null : Number(id), username: ime === null || ime === undefined ? "" : ime });

// SQL delci. Naloga: cas kot ISO (pg vrne Date), rok kot niz YYYY-MM-DD; stevila objav in opomba po indeksu (task_id, id).
const NALOGA_STOLPCI = `t.id, t.section_id, t.title, t.status, t.assignee_user_id, ua.username AS assignee_username,
  to_char(t.due_date, 'YYYY-MM-DD') AS due_date, t.created_by, uc.username AS creator_username, t.created_at, t.updated_at,
  t.parent_task_id, t.priority, pt.title AS parent_title,
  (SELECT COUNT(*)::int FROM workspace_tasks sn WHERE sn.parent_task_id = t.id AND sn.deleted_at IS NULL) AS subtasks_total,
  (SELECT COUNT(*)::int FROM workspace_tasks sn WHERE sn.parent_task_id = t.id AND sn.deleted_at IS NULL AND sn.status = 'done') AS subtasks_done,
  (SELECT COUNT(*)::int FROM workspace_posts p WHERE p.task_id = t.id AND p.deleted_at IS NULL AND p.kind <> 'status') AS posts_count,
  EXISTS (SELECT 1 FROM workspace_posts p WHERE p.task_id = t.id AND p.deleted_at IS NULL AND p.kind = 'note') AS has_note`;
const NALOGA_IZ = `FROM workspace_tasks t
  LEFT JOIN users ua ON ua.id = t.assignee_user_id
  LEFT JOIN users uc ON uc.id = t.created_by
  LEFT JOIN workspace_tasks pt ON pt.id = t.parent_task_id`;

// Razvrscanje (#461): prioriteta padajoce (nujno prvo), rok narascajoce (brez roka zadaj), id narascajoce. SQL (indeks workspace_tasks_section_priority_idx) in JS morata dati isti vrstni red.
const RAZVRSTI_NALOGE = "t.priority DESC, t.due_date ASC NULLS LAST, t.id ASC";
const primerjajNaloge = (a, b) => (b.priority - a.priority)
  || ((a.due_date === null) - (b.due_date === null))
  || (a.due_date === b.due_date ? 0 : a.due_date < b.due_date ? -1 : 1)
  || (a.id - b.id);

// `assignees` (083) = vrstica `nosilci` (ustavi jo `obogati`); `assignee` ostane za stare odjemalce in je vedno prvi nosilec ali null.
function nosilciJson(r) {
  const seznam = r.nosilci || (r.assignee_user_id === null ? [] : [oseba(r.assignee_user_id, r.assignee_username)]);
  return { assignee: seznam.length ? seznam[0] : null, assignees: seznam };
}

function nalogaJson(r, dodatno) {
  return {
    id: r.id, title: r.title, status: r.status,
    ...nosilciJson(r),
    due_date: r.due_date,
    created_by: oseba(r.created_by, r.creator_username),
    created_at: r.created_at, updated_at: r.updated_at,
    posts_count: r.posts_count, has_note: r.has_note,
    parent_task_id: r.parent_task_id, priority: PRIORITETE[r.priority],
    subtasks_total: r.subtasks_total, subtasks_done: r.subtasks_done,
    ...(r.parent_task_id === null ? {} : { parent: { id: r.parent_task_id, title: r.parent_title } }),
    ...(dodatno || {}),
  };
}

function ustvari({ pool, requireAuth, omeji, zapisiAdminDejanje, odgovoriNaNapako, cloudName = () => process.env.CLOUDINARY_CLOUD_NAME, pisanjaNaUro = 300,
  statementMs = 5000, zaklepMs = 3000, obvestila, agent = { vVrsto: async () => {} } }) {
  // Transakcija na glavnem poolu: `statement_timeout` (poizvedba, ki se zatakne, ne drzi povezave) in `lock_timeout` (55P03 -> 503, ne cakanje).
  // Branje je READ ONLY. Med BEGIN in SET je en krog (simple query z vec stavki).
  async function vTransakciji(pisanje, fn) {
    const c = await pool.connect();
    let pokvarjena = false;
    try {
      await c.query(`${pisanje ? "BEGIN" : "BEGIN READ ONLY"}; SET LOCAL statement_timeout = ${Number(statementMs)}; SET LOCAL lock_timeout = ${Number(zaklepMs)}`);
      const r = await fn(c);
      await c.query("COMMIT");
      return r;
    } catch (e) {
      try { await c.query("ROLLBACK"); } catch (_) { pokvarjena = true; }
      throw e;
    } finally {
      c.release(pokvarjena ? true : undefined);
    }
  }
  const pot = (kje, fn) => async (req, res) => {
    try { await fn(req, res); }
    catch (e) {
      if (e instanceof NapakaPoti) return res.status(e.status).json(e.telo);
      return odgovoriNaNapako(res, e, kje);
    }
  };
  const jeAdmin = (req) => req.user.role === "admin";

  // Dostop do razdelka: { id, name, description, principles, level } ali null (razdelka ni / arhiviran in ni admin / brez vrstice dostopa).
  async function dostopDoRazdelka(c, req, razdelekId) {
    const r = await c.query(
      `SELECT s.id, s.name, s.description, s.principles, s.archived_at, a.level
         FROM workspace_sections s LEFT JOIN workspace_access a ON a.section_id = s.id AND a.user_id = $2
        WHERE s.id = $1`, [razdelekId, req.user.userId]);
    const s = r.rows[0];
    if (!s) return null;
    if (jeAdmin(req)) return { ...s, level: "lead" };
    if (!s.level || s.archived_at) return null;
    return s;
  }
  // Naloga (brez izbrisane) z razdelkom in ravnjo klicatelja; null = 404. `zakleni`: FOR UPDATE vrstice naloge (PATCH, DELETE).
  async function nalogaZDostopom(c, req, nalogaId, zakleni) {
    const t = await c.query(
      `SELECT t.id, t.section_id, t.parent_task_id, t.title, t.body, t.status, t.priority, t.assignee_user_id, t.created_by, to_char(t.due_date, 'YYYY-MM-DD') AS due_date
         FROM workspace_tasks t WHERE t.id = $1 AND t.deleted_at IS NULL ${zakleni ? "FOR UPDATE OF t" : ""}`, [nalogaId]);
    if (!t.rows[0]) return null;
    const razdelek = await dostopDoRazdelka(c, req, t.rows[0].section_id);
    if (!razdelek) return null;
    return { naloga: t.rows[0], razdelek, vodja: razdelek.level === "lead", avtor: t.rows[0].created_by === req.user.userId };
  }
  // Ali sme biti uporabnik dodeljen v razdelek: SAMO z vrstico dostopa tega razdelka (tudi admin; doda se v panelu). Vsi ostali (neobstojec uporabnik, admin brez vrstice,
  // uporabnik brez dostopa) dobijo enak odgovor, da clan z ugibanjem ID-jev ne odkrije adminov ali drugih uporabnikov.
  // FOR KEY SHARE (L1): vrstica dostopa ostane zaklenjena do konca transakcije dodelitve, zato DELETE /me (ki dostop izbrise PRVI, nato popravi naloge in meta) caka, da se dodelitev
  // potrdi, in jo potem ocisti; brez zaklepa bi dodelitev izbrisanemu ID-ju lahko ostala. VEDNO s transakcijskim odjemalcem `c`. Vrstni red zaklepov mora biti povsod enak
  // (dostop -> naloga), sicer nastane zastoj: PATCH zato zaklene vrstico dostopa PRED vrstico naloge (glej `zakleniDostope` v PATCH), DELETE /me pa brise dostop pred posodobitvijo nalog.
  async function mozenDodeljeni(c, uporabnik, razdelekId) {
    const r = await c.query("SELECT 1 FROM workspace_access a WHERE a.section_id = $1 AND a.user_id = $2 FOR KEY SHARE", [razdelekId, uporabnik]);
    return r.rows.length === 1;
  }
  // Nosilci (083) vrstic nalog z enim poizvedbo po primarnem kljucu (task_id, user_id): r.nosilci = [{ user_id, username }] v vrstnem redu dodajanja.
  async function obogati(c, vrstice) {
    const ids = vrstice.map((r) => r.id);
    const po = new Map();
    if (ids.length) {
      const n = await c.query(
        `SELECT a.task_id, a.user_id, u.username FROM workspace_task_assignees a LEFT JOIN users u ON u.id = a.user_id
          WHERE a.task_id = ANY($1::int[]) ORDER BY a.task_id, a.created_at, a.user_id`, [ids]);
      for (const x of n.rows) { if (!po.has(x.task_id)) po.set(x.task_id, []); po.get(x.task_id).push(oseba(x.user_id, x.username)); }
    }
    // Med deployem ali po vrnitvi na staro kodo stara instanca zapise samo stolpec: prazna tabela + stolpec = edini nosilec. Neprazna tabela vedno velja (zamenjava prek stare kode ostane neopazena).
    for (const r of vrstice) r.nosilci = po.get(r.id) || (r.assignee_user_id === null || r.assignee_user_id === undefined ? [] : [oseba(r.assignee_user_id, r.assignee_username)]);
    return vrstice;
  }
  async function nalogaIzBaze(c, nalogaId, dodatniStolpci = "") {
    const r = await c.query(`SELECT ${NALOGA_STOLPCI}${dodatniStolpci} ${NALOGA_IZ} WHERE t.id = $1`, [nalogaId]);
    await obogati(c, r.rows);
    return r.rows[0];
  }
  // L1 (083): zaklep vrstic dostopa VSEH navedenih uporabnikov po NARASCAJOCEM user_id, PRED zaklepom naloge. Vrne Map user_id -> ali ima dostop.
  async function zakleniDostope(c, uporabniki, razdelekId) {
    const rez = new Map();
    for (const u of [...new Set(uporabniki)].sort((a, b) => a - b)) rez.set(u, await mozenDodeljeni(c, u, razdelekId));
    return rez;
  }
  // Nastavi nosilce naloge na `seznam` (zaklep vrstice naloge ze drzimo): odstranjeni se pobrisejo, novi dodajo (obstojeci obdrzijo mesto in cas), assignee_user_id = prvi.
  // Vrne { dodani, odstranjeni }. Novi dobijo created_at = NOW() + ord mikrosekund, da se vrstni red iz zahtevka ohrani.
  // Obstojeci nosilci v vrstnem redu dodajanja. Prazna tabela + stolpec (zapis stare kode) = [stolpec]; v tem primeru se stolpec PREPISE v tabelo (prvi), da je od tu naprej tabela resnica.
  async function trenutniNosilci(c, nalogaId) {
    const t = (await c.query("SELECT user_id FROM workspace_task_assignees WHERE task_id = $1 ORDER BY created_at, user_id", [nalogaId])).rows.map((x) => x.user_id);
    if (t.length) return t;
    const st = (await c.query("SELECT assignee_user_id, created_at FROM workspace_tasks WHERE id = $1", [nalogaId])).rows[0];
    if (!st || st.assignee_user_id === null) return [];
    await c.query("INSERT INTO workspace_task_assignees (task_id, user_id, created_at) VALUES ($1, $2, $3) ON CONFLICT (task_id, user_id) DO NOTHING", [nalogaId, st.assignee_user_id, st.created_at]);
    return [st.assignee_user_id];
  }
  async function nastaviNosilce(c, nalogaId, seznam, kdo) {
    const trenutni = await trenutniNosilci(c, nalogaId);
    const odstranjeni = trenutni.filter((u) => !seznam.includes(u)), dodani = seznam.filter((u) => !trenutni.includes(u));
    if (odstranjeni.length) await c.query("DELETE FROM workspace_task_assignees WHERE task_id = $1 AND user_id = ANY($2::int[])", [nalogaId, odstranjeni]);
    if (dodani.length) await c.query(
      `INSERT INTO workspace_task_assignees (task_id, user_id, added_by, created_at)
       SELECT $1, u, $3, NOW() + ord * INTERVAL '1 microsecond' FROM unnest($2::int[]) WITH ORDINALITY AS x(u, ord)`, [nalogaId, dodani, kdo]);
    await c.query(
      `UPDATE workspace_tasks SET assignee_user_id = (SELECT a.user_id FROM workspace_task_assignees a WHERE a.task_id = $1 ORDER BY a.created_at, a.user_id LIMIT 1) WHERE id = $1`, [nalogaId]);
    await agent.vVrsto(c, nalogaId, dodani);   // I78: samo, ce je med NOVIMI nosilci Martin; ista transakcija, napaka dodelitve ne podre
    return { dodani, odstranjeni };
  }
  async function dodajSistemskoObjavo(c, nalogaId, uporabnik, meta) {
    await c.query("INSERT INTO workspace_posts (task_id, user_id, kind, meta) VALUES ($1, $2, 'status', $3::jsonb)", [nalogaId, uporabnik, JSON.stringify(meta)]);
  }

  const omejiPisanje = omeji({ kljuc: "workspace-pisanje", najvec: pisanjaNaUro, oknoSekund: 3600, priNapaki: "lokalno", poUporabniku: true });

  // =====================================================================================================================
  // Uporabniske poti
  // =====================================================================================================================
  const router = express.Router();
  router.use(requireAuth);
  // Zvoncek in potisna obvestila (I76). Oznacevanje prebranega in prijava naprave imata svoj omejevalnik, da ne porabljata kvote pisanja nalog.
  obvestila.poti(router, { pot, vTransakciji, celoId, neveljavno, nenajdeno,
    omejiObvestila: omeji({ kljuc: "workspace-obvestila", najvec: 600, oknoSekund: 3600, priNapaki: "lokalno", poUporabniku: true }) });
  // Skupni koledar (I77): svoja datoteka, ista kvota pisanja kot naloge.
  koledar.poti(router, { pot, vTransakciji, celoId, neveljavno, nenajdeno, besedilo, izbirnoBesedilo, datumDne, omejiPisanje, meje: MEJE,
    prepovedano: (sporocilo) => new NapakaPoti(403, { error: "forbidden", message: sporocilo }) });

  // GET /workspace: razdelki z dostopom (admin: vsi nearhivirani) s stevci GLAVNIH nalog po statusu in »moje odprte« (glavne + podnaloge, dodeljene meni, ki niso done).
  router.get("/", pot("GET /workspace", async (req, res) => {
    const uid = req.user.userId;
    const out = await vTransakciji(false, async (c) => {
      const raz = jeAdmin(req)
        ? await c.query(`SELECT s.id, s.name, s.description, 'lead'::text AS level FROM workspace_sections s WHERE s.archived_at IS NULL ORDER BY s.sort_order, s.id LIMIT ${NAJVEC_RAZDELKOV}`)
        : await c.query(
          `SELECT s.id, s.name, s.description, a.level FROM workspace_access a JOIN workspace_sections s ON s.id = a.section_id
            WHERE a.user_id = $1 AND s.archived_at IS NULL ORDER BY s.sort_order, s.id LIMIT ${NAJVEC_RAZDELKOV}`, [uid]);
      if (!raz.rows.length) return [];
      const ids = raz.rows.map((s) => s.id);
      const st = await c.query(
        `SELECT t.section_id,
                COUNT(*) FILTER (WHERE t.parent_task_id IS NULL AND t.status = 'todo')::int AS todo, COUNT(*) FILTER (WHERE t.parent_task_id IS NULL AND t.status = 'doing')::int AS doing,
                COUNT(*) FILTER (WHERE t.parent_task_id IS NULL AND t.status = 'review')::int AS review, COUNT(*) FILTER (WHERE t.parent_task_id IS NULL AND t.status = 'done')::int AS done
           FROM workspace_tasks t WHERE t.section_id = ANY($1::int[]) AND t.deleted_at IS NULL GROUP BY t.section_id`, [ids]);
      // »Moje odprte« (083): naloge, kjer sem med nosilci (indeks workspace_task_assignees_user_idx), glavne in podnaloge.
      const moje = await c.query(
        `SELECT x.section_id, COUNT(*)::int AS n FROM (
           SELECT t.id, t.section_id FROM workspace_task_assignees a JOIN workspace_tasks t ON t.id = a.task_id
            WHERE a.user_id = $2 AND t.section_id = ANY($1::int[]) AND t.deleted_at IS NULL AND t.status <> 'done'
           UNION   -- zapis stare kode: samo stolpec, tabela prazna
           SELECT t.id, t.section_id FROM workspace_tasks t
            WHERE t.assignee_user_id = $2 AND t.section_id = ANY($1::int[]) AND t.deleted_at IS NULL AND t.status <> 'done'
              AND NOT EXISTS (SELECT 1 FROM workspace_task_assignees a WHERE a.task_id = t.id)) x GROUP BY x.section_id`, [ids, uid]);
      const po = new Map(st.rows.map((x) => [x.section_id, { ...x, my_open: 0 }]));
      for (const m of moje.rows) { if (!po.has(m.section_id)) po.set(m.section_id, { todo: 0, doing: 0, review: 0, done: 0 }); po.get(m.section_id).my_open = m.n; }
      return raz.rows.map((s) => {
        const x = po.get(s.id) || { todo: 0, doing: 0, review: 0, done: 0, my_open: 0 };
        return { id: s.id, name: s.name, description: s.description, level: s.level, counts: { todo: x.todo, doing: x.doing, review: x.review, done: x.done }, my_open: x.my_open };
      });
    });
    return res.json({ sections: out });
  }));

  // GET /workspace/mine: meni dodeljene odprte naloge (ne done) v razdelkih z dostopom; glavne IN podnaloge (te z `parent { id, title }`).
  router.get("/mine", pot("GET /workspace/mine", async (req, res) => {
    const uid = req.user.userId;
    const r = await vTransakciji(false, async (c) => obogati(c, (await c.query(
      `SELECT ${NALOGA_STOLPCI}, s.name AS section_name ${NALOGA_IZ} JOIN workspace_sections s ON s.id = t.section_id
        WHERE (t.id IN (SELECT a2.task_id FROM workspace_task_assignees a2 WHERE a2.user_id = $1)
               OR (t.assignee_user_id = $1 AND NOT EXISTS (SELECT 1 FROM workspace_task_assignees a3 WHERE a3.task_id = t.id))) AND t.deleted_at IS NULL AND t.status <> 'done' AND s.archived_at IS NULL
          AND ($2::boolean OR EXISTS (SELECT 1 FROM workspace_access a WHERE a.section_id = t.section_id AND a.user_id = $1))
        ORDER BY t.due_date NULLS LAST, t.updated_at DESC LIMIT ${NAJVEC_MOJIH}`, [uid, jeAdmin(req)])).rows));
    return res.json({ tasks: r.map((x) => nalogaJson(x, { section_id: x.section_id, section_name: x.section_name })) });
  }));

  // GET /workspace/sections/:id
  router.get("/sections/:id", pot("GET /workspace/sections/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const out = await vTransakciji(false, async (c) => {
      const razdelek = await dostopDoRazdelka(c, req, id);
      if (!razdelek) throw nenajdeno();
      const clani = await c.query(
        `SELECT a.user_id, u.username, a.level FROM workspace_access a JOIN users u ON u.id = a.user_id
          WHERE a.section_id = $1 ORDER BY (a.level = 'lead') DESC, lower(u.username) LIMIT ${NAJVEC_CLANOV}`, [id]);
      const odprte = await c.query(
        `SELECT ${NALOGA_STOLPCI} ${NALOGA_IZ} WHERE t.section_id = $1 AND t.parent_task_id IS NULL AND t.status <> 'done' AND t.deleted_at IS NULL ORDER BY ${RAZVRSTI_NALOGE} LIMIT ${NAJVEC_ODPRTIH}`, [id]);
      const zakljucene = await c.query(
        `SELECT ${NALOGA_STOLPCI} ${NALOGA_IZ} WHERE t.section_id = $1 AND t.parent_task_id IS NULL AND t.status = 'done' AND t.deleted_at IS NULL ORDER BY t.done_at DESC NULLS LAST, t.id DESC LIMIT ${NAJVEC_ZAKLJUCENIH}`, [id]);
      await obogati(c, [...odprte.rows, ...zakljucene.rows]);
      return {
        section: { id: razdelek.id, name: razdelek.name, description: razdelek.description, principles: razdelek.principles, level: razdelek.level },
        members: clani.rows.map((m) => ({ user_id: m.user_id, username: m.username, level: m.level })),
        tasks: [...odprte.rows, ...zakljucene.rows].sort(primerjajNaloge).map((x) => nalogaJson(x)),   // odprte (do 500) + zadnjih 100 done, skupaj po pogodbi #461
      };
    });
    return res.json(out);
  }));

  // POST /workspace/sections/:id/tasks (v2: izbirno `priority` in `parent_task_id`; podnaloga mora imeti glavno nalogo v ISTEM razdelku, brez podnalog pod podnalogo, najvec 100 podnalog na glavno)
  router.post("/sections/:id/tasks", omejiPisanje, pot("POST /workspace/sections/:id/tasks", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const b = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
    const nova = await vTransakciji(true, async (c) => {
      const razdelek = await dostopDoRazdelka(c, req, id);
      if (!razdelek) throw nenajdeno();
      const naslov = besedilo(b.title, "title", { min: 1, max: MEJE.naslov });
      const telo = izbirnoBesedilo(b.body, "body", { max: MEJE.besedilo, vecVrstic: true });
      const stanje = b.status === undefined ? "todo" : status(b.status);
      const rok = b.due_date === undefined ? null : datumDne(b.due_date, "due_date");
      // Nosilci (083): `assignee_user_ids` ima prednost; star `assignee_user_id` = en nosilec (polje v napaki ostane tisto, ki ga je poslal klicatelj).
      const polje = b.assignee_user_ids !== undefined ? "assignee_user_ids" : "assignee_user_id";
      const nosilciZ = b.assignee_user_ids !== undefined ? seznamNosilcev(b.assignee_user_ids, "assignee_user_ids")
        : (b.assignee_user_id === undefined || b.assignee_user_id === null ? [] : [uporabnikId(b.assignee_user_id, "assignee_user_id")]);
      const prio = b.priority === undefined ? PRIVZETA_PRIORITETA : prioriteta(b.priority);
      const nadrejena = b.parent_task_id === undefined || b.parent_task_id === null ? null : uporabnikId(b.parent_task_id, "parent_task_id");   // enaka pravila kot za ID (celo stevilo >= 1)
      // Vrstni red zaklepov (kot PATCH/DELETE /me): najprej vrstica dostopa (FOR KEY SHARE v mozenDodeljeni), SELE NATO nadrejena naloga; obratno bi lahko zastoj naredil DELETE /me.
      const dostopi = await zakleniDostope(c, nosilciZ, id);   // vsi nosilci po narascajocem user_id; kdorkoli brez dostopa = ISTI odgovor (brez razkritja)
      if (nosilciZ.some((u) => !dostopi.get(u))) throw new NapakaPoti(400, { error: "assignee_no_access", field: polje, message: "The assignee has no access to this section." });
      if (nadrejena !== null) {
        // FOR NO KEY UPDATE: dve sociasni ustvarjanji pod isto glavno se vrstita (druga po zaklepu prebere novo stanje in prešteje podnaloge), tuji kljuci drugih (FOR KEY SHARE) pa ne cakajo.
        // Neobstojeca, izbrisana in glavna iz DRUGEGA razdelka dobijo ISTI odgovor (I75: obstoj naloge v razdelku brez dostopa se ne razkrije).
        const g = await c.query("SELECT id, section_id, parent_task_id FROM workspace_tasks WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE", [nadrejena]);
        if (!g.rows[0] || g.rows[0].section_id !== id) throw neveljavno("parent_task_id", "The parent task does not exist in this section.");
        if (g.rows[0].parent_task_id !== null) throw neveljavno("parent_task_id", "A subtask cannot have subtasks.");
        const n = (await c.query("SELECT COUNT(*)::int AS n FROM workspace_tasks WHERE parent_task_id = $1 AND deleted_at IS NULL", [nadrejena])).rows[0].n;
        if (n >= NAJVEC_PODNALOG) throw neveljavno("parent_task_id", `A task can have at most ${NAJVEC_PODNALOG} subtasks.`);
      }
      const r = await c.query(
        `INSERT INTO workspace_tasks (section_id, title, body, status, assignee_user_id, due_date, created_by, done_at, parent_task_id, priority)
         VALUES ($1, $2, $3, $4, NULL, $5::date, $6, CASE WHEN $4 = 'done' THEN NOW() END, $7, $8) RETURNING id`,
        [id, naslov, telo, stanje, rok, req.user.userId, nadrejena, prio]);
      if (nosilciZ.length) await nastaviNosilce(c, r.rows[0].id, nosilciZ, req.user.userId);
      const t = await nalogaIzBaze(c, r.rows[0].id);
      return nalogaJson(t, { section_id: id, section_name: razdelek.name, body: telo });
    });
    obvestila.sprozi({ nalogaId: nova.id, razdelekId: id, kdo: req.user.userId, dogodki: [   // po commitu, brez await (I76)
      ...(nova.assignees.length ? [{ kind: "assigned", komu: nova.assignees.map((x) => x.user_id) }] : []), ...(ZA_VODJO.includes(nova.status) ? [{ kind: nova.status, komu: "vodje" }] : [])] });
    return res.status(201).json({ task: nova });
  }));

  // GET /workspace/tasks/:id
  router.get("/tasks/:id", pot("GET /workspace/tasks/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const out = await vTransakciji(false, async (c) => {
      const d = await nalogaZDostopom(c, req, id, false);
      if (!d) throw nenajdeno();
      const t = await nalogaIzBaze(c, id);
      // Glavna naloga: njene podnaloge (enaka oblika, enako razvrscene; po delnem indeksu workspace_tasks_parent_idx, najvec 100 = meja podnalog). Podnaloga ima namesto tega `parent`.
      const podnaloge = d.naloga.parent_task_id === null
        ? (await c.query(`SELECT ${NALOGA_STOLPCI} ${NALOGA_IZ} WHERE t.parent_task_id = $1 AND t.deleted_at IS NULL ORDER BY ${RAZVRSTI_NALOGE} LIMIT ${NAJVEC_PODNALOG}`, [id])).rows
        : null;
      if (podnaloge) await obogati(c, podnaloge);
      const objave = await c.query(
        `SELECT p.id, p.kind, p.body, p.links, p.images, p.meta, p.user_id, u.username, u.role, a.level, p.created_at
           FROM workspace_posts p LEFT JOIN users u ON u.id = p.user_id
           LEFT JOIN workspace_access a ON a.section_id = $2 AND a.user_id = p.user_id
          WHERE p.task_id = $1 AND p.deleted_at IS NULL ORDER BY p.id DESC LIMIT ${NAJVEC_OBJAV}`, [id, d.razdelek.id]);
      // Imena v sistemskih objavah dodelitve se izracunajo ob branju (v meta sta samo ID-ja); neobstojec uporabnik -> null.
      const idDodelitev = new Set();
      for (const p of objave.rows) if (p.kind === "status" && p.meta && p.meta.field === "assignee") for (const k of ["from_user_id", "to_user_id"]) if (Number.isInteger(p.meta[k])) idDodelitev.add(p.meta[k]);
      const imenaDodelitev = new Map();
      if (idDodelitev.size) for (const u of (await c.query("SELECT id, username FROM users WHERE id = ANY($1::int[])", [[...idDodelitev]])).rows) imenaDodelitev.set(u.id, u.username);
      const metaZaOdjemalca = (p) => {
        if (p.kind !== "status" || !p.meta || p.meta.field !== "assignee") return p.meta;
        const ime = (uid) => (Number.isInteger(uid) && imenaDodelitev.has(uid) ? imenaDodelitev.get(uid) : null);
        const od = Number.isInteger(p.meta.from_user_id) ? p.meta.from_user_id : null, doo = Number.isInteger(p.meta.to_user_id) ? p.meta.to_user_id : null;
        return { field: "assignee", from: ime(od), to: ime(doo), from_user_id: od, to_user_id: doo };
      };
      return {
        task: nalogaJson(t, { section_id: d.razdelek.id, section_name: d.razdelek.name, body: d.naloga.body }),
        ...(podnaloge ? { subtasks: podnaloge.map((x) => nalogaJson(x)) } : {}),
        posts: objave.rows.reverse().map((p) => ({
          id: p.id, kind: p.kind, body: p.body, links: p.links, images: p.images, meta: metaZaOdjemalca(p),
          author: oseba(p.user_id, p.username), author_level: p.role === "admin" ? "lead" : (p.level || null), created_at: p.created_at,
        })),
        can: { edit: d.vodja || d.avtor, delete: d.vodja || d.avtor, note: d.vodja },
      };
    });
    return res.json(out);
  }));

  // PATCH /workspace/tasks/:id
  router.patch("/tasks/:id", omejiPisanje, pot("PATCH /workspace/tasks/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const b = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
    const dogodki = [];
    const out = await vTransakciji(true, async (c) => {
      // L1: zaklep vrstic dostopa VSEH zahtevanih nosilcev (po narascajocem user_id) PRED zaklepom naloge (isti vrstni red kot DELETE /me: dostop, nato naloga).
      // Zaklenejo se tudi ze obstojeci (kdo je novi, se ugotovi sele po zaklepu naloge); razdelek naloge se ne spreminja. Vrednosti se tu samo preberejo, validacija je spodaj.
      const zahtevaniSeznam = b.assignee_user_ids !== undefined ? b.assignee_user_ids : undefined;
      const zaZaklep = Array.isArray(zahtevaniSeznam) ? zahtevaniSeznam.filter((x) => typeof x === "number" && Number.isInteger(x) && x >= 1 && x <= PG_INT_MAX)
        : (zahtevaniSeznam === undefined && typeof b.assignee_user_id === "number" && Number.isInteger(b.assignee_user_id) && b.assignee_user_id >= 1 && b.assignee_user_id <= PG_INT_MAX ? [b.assignee_user_id] : []);
      let dostopi = new Map();
      if (zaZaklep.length && zaZaklep.length <= NAJVEC_NOSILCEV) {
        const pr = await c.query("SELECT section_id FROM workspace_tasks WHERE id = $1 AND deleted_at IS NULL", [id]);
        if (pr.rows[0]) dostopi = await zakleniDostope(c, zaZaklep, pr.rows[0].section_id);
      }
      const d = await nalogaZDostopom(c, req, id, true);
      if (!d) throw nenajdeno();
      const star = d.naloga;
      const spremembe = {};   // stolpec -> nova vrednost
      // Naslov, besedilo in rok: samo avtor ali vodja; polje, ki je enako obstojecemu, se ne steje (odjemalec sme poslati celo nalogo).
      const urejanje = {};
      if (b.title !== undefined) urejanje.title = besedilo(b.title, "title", { min: 1, max: MEJE.naslov });
      if (b.body !== undefined) urejanje.body = izbirnoBesedilo(b.body, "body", { max: MEJE.besedilo, vecVrstic: true });
      if (b.due_date !== undefined) urejanje.due_date = datumDne(b.due_date, "due_date");
      if (b.priority !== undefined) urejanje.priority = prioriteta(b.priority);   // v2: tudi samo avtor ali vodja; `parent_task_id` se v PATCH NE bere (nastavi se samo ob ustvarjanju)
      for (const [k, v] of Object.entries(urejanje)) if (v !== star[k]) spremembe[k] = v;
      if (Object.keys(spremembe).length && !(d.vodja || d.avtor)) throw new NapakaPoti(403, { error: "forbidden", message: "Only the author or a lead can edit this task." });
      let novStatus = null, novSeznam = null;   // novSeznam: nov CEL seznam nosilcev (null = nosilci se ne spreminjajo)
      if (b.status !== undefined) { novStatus = status(b.status); if (novStatus !== star.status) spremembe.status = novStatus; }
      let poljeNosilcev = null, trenutni = [];
      if (b.assignee_user_ids !== undefined || b.assignee_user_id !== undefined) {
        trenutni = await trenutniNosilci(c, id);
        if (b.assignee_user_ids !== undefined) { poljeNosilcev = "assignee_user_ids"; novSeznam = seznamNosilcev(b.assignee_user_ids, "assignee_user_ids"); }
        else {   // star odjemalec: null = brez nosilcev; X = ce je ze prvi, brez spremembe, sicer [X]
          poljeNosilcev = "assignee_user_id";
          const x = b.assignee_user_id === null ? null : uporabnikId(b.assignee_user_id, "assignee_user_id");
          novSeznam = x === null ? [] : (trenutni[0] === x ? trenutni : [x]);
        }
        // Samo NOVI nosilci morajo imeti dostop (obstojeci, ki so dostop izgubili, lahko ostanejo ali odidejo). Dostop je bil zaklenjen pred nalogo (zgoraj).
        const novi = novSeznam.filter((u) => !trenutni.includes(u));
        if (novi.some((u) => dostopi.get(u) !== true)) throw new NapakaPoti(400, { error: "assignee_no_access", field: poljeNosilcev, message: "The assignee has no access to this section." });
        if (novi.length === 0 && novSeznam.length === trenutni.length && novSeznam.every((u) => trenutni.includes(u))) novSeznam = null;   // enak nabor: brez spremembe
      }
      if (Object.keys(spremembe).length || novSeznam !== null) {
        const polja = [], vrednosti = [];
        for (const k of ["title", "body", "due_date", "priority", "status"]) {
          if (!(k in spremembe)) continue;
          vrednosti.push(spremembe[k]);
          polja.push(k === "due_date" ? `due_date = $${vrednosti.length}::date` : `${k} = $${vrednosti.length}`);
        }
        if ("status" in spremembe) polja.push(`done_at = ${spremembe.status === "done" ? "NOW()" : "NULL"}`);
        vrednosti.push(id);
        await c.query(`UPDATE workspace_tasks SET ${polja.length ? polja.join(", ") + ", " : ""}updated_at = NOW() WHERE id = $${vrednosti.length}`, vrednosti);
        if ("status" in spremembe) await dodajSistemskoObjavo(c, id, req.user.userId, { field: "status", from: star.status, to: spremembe.status });
        if ("priority" in spremembe) await dodajSistemskoObjavo(c, id, req.user.userId, { field: "priority", from: PRIORITETE[star.priority], to: PRIORITETE[spremembe.priority] });
        if (novSeznam !== null) {
          const { dodani, odstranjeni } = await nastaviNosilce(c, id, novSeznam, req.user.userId);
          // Sistemska objava na OSEBO; v bazo SAMO ID-ja (imena izracuna branje iz `users`): ime izbrisanega ali preimenovanega uporabnika ne ostane v meta (S1); DELETE /me ID-ja nastavi na NULL.
          for (const u of odstranjeni) await dodajSistemskoObjavo(c, id, req.user.userId, { field: "assignee", from_user_id: u, to_user_id: null });
          for (const u of dodani) await dodajSistemskoObjavo(c, id, req.user.userId, { field: "assignee", from_user_id: null, to_user_id: u });
          if (dodani.length) dogodki.push({ kind: "assigned", komu: dodani });   // assigned samo NOVO dodanim (I76)
        }
        if (ZA_VODJO.includes(spremembe.status)) dogodki.push({ kind: spremembe.status, komu: "vodje" });
      }
      const t = await nalogaIzBaze(c, id);
      const telo = (await c.query("SELECT body FROM workspace_tasks WHERE id = $1", [id])).rows[0].body;
      return nalogaJson(t, { section_id: d.razdelek.id, section_name: d.razdelek.name, body: telo });
    });
    obvestila.sprozi({ nalogaId: id, razdelekId: out.section_id, kdo: req.user.userId, dogodki });   // po commitu, brez await (I76)
    return res.json({ task: out });
  }));

  // DELETE /workspace/tasks/:id: avtor ali vodja; mehko brisanje.
  router.delete("/tasks/:id", omejiPisanje, pot("DELETE /workspace/tasks/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    await vTransakciji(true, async (c) => {
      const d = await nalogaZDostopom(c, req, id, true);
      if (!d) throw nenajdeno();
      if (!(d.vodja || d.avtor)) throw new NapakaPoti(403, { error: "forbidden", message: "Only the author or a lead can delete this task." });
      // v2: izbris glavne mehko izbrise tudi njene podnaloge, v ISTI transakciji (delni indeks workspace_tasks_parent_idx; pri podnalogi ni vrstic).
      // Vrstice nalog se zaklepajo po NARASCAJOCEM id (glavna je ze zaklenjena, njen id je manjsi od id-jev podnalog); isti vrstni red ima DELETE /me (index.js), sicer bi
      // brisanje glavne in izbris racuna avtorja/dodeljenega hkrati naredila zastoj (40P01 -> 500).
      await c.query("SELECT id FROM workspace_tasks WHERE parent_task_id = $1 ORDER BY id FOR UPDATE", [id]);
      await c.query("UPDATE workspace_tasks SET deleted_at = NOW(), updated_at = NOW() WHERE id = $1", [id]);
      await c.query("UPDATE workspace_tasks SET deleted_at = NOW(), updated_at = NOW() WHERE parent_task_id = $1 AND deleted_at IS NULL", [id]);
    });
    return res.status(204).end();
  }));

  // POST /workspace/tasks/:id/posts
  router.post("/tasks/:id/posts", omejiPisanje, pot("POST /workspace/tasks/:id/posts", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const b = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
    let naloga = null, nosilciNaloge = [];
    const objava = await vTransakciji(true, async (c) => {
      const d = await nalogaZDostopom(c, req, id, false);
      if (!d) throw nenajdeno();
      naloga = d.naloga;
      nosilciNaloge = (await c.query("SELECT user_id FROM workspace_task_assignees WHERE task_id = $1 ORDER BY created_at, user_id", [id])).rows.map((x) => x.user_id);   // 083: vsi nosilci
      if (!nosilciNaloge.length && naloga.assignee_user_id !== null) nosilciNaloge = [naloga.assignee_user_id];   // zapis stare kode: samo stolpec
      if (typeof b.kind !== "string" || !VRSTE_OBJAV.includes(b.kind)) throw neveljavno("kind", "kind must be comment, submission or note.");   // tudi `status` (sistemska)
      if (b.kind === "note" && !d.vodja) throw new NapakaPoti(403, { error: "lead_only", message: "Only a lead can add a note." });
      const telo = izbirnoBesedilo(b.body, "body", { max: MEJE.besedilo, vecVrstic: true });
      const pov = povezave(b.links), sl = slike(b.images, cloudName());
      if (telo === "" && !pov.length && !sl.length) throw neveljavno("body", "Add text, a link or an image.");
      const r = await c.query(
        `INSERT INTO workspace_posts (task_id, user_id, kind, body, links, images) VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb) RETURNING id, kind, body, links, images, meta, created_at`,
        [id, req.user.userId, b.kind, telo, JSON.stringify(pov), JSON.stringify(sl)]);
      await c.query("UPDATE workspace_tasks SET updated_at = NOW() WHERE id = $1", [id]);
      const p = r.rows[0];
      return { id: p.id, kind: p.kind, body: p.body, links: p.links, images: p.images, meta: p.meta, author: oseba(req.user.userId, req.user.username), author_level: d.vodja ? "lead" : "member", created_at: p.created_at };
    });
    obvestila.sprozi({ nalogaId: id, razdelekId: naloga.section_id, kdo: req.user.userId, dogodki: [{ kind: objava.kind, komu: [...nosilciNaloge, naloga.created_by], postId: objava.id }] });
    return res.status(201).json({ post: objava });
  }));

  // DELETE /workspace/posts/:id: avtor ali vodja; sistemske objave (status) samo vodja. Mehko brisanje.
  router.delete("/posts/:id", omejiPisanje, pot("DELETE /workspace/posts/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    await vTransakciji(true, async (c) => {
      const p = await c.query("SELECT p.id, p.task_id, p.user_id, p.kind FROM workspace_posts p WHERE p.id = $1 AND p.deleted_at IS NULL FOR UPDATE OF p", [id]);
      if (!p.rows[0]) throw nenajdeno();
      const d = await nalogaZDostopom(c, req, p.rows[0].task_id, false);
      if (!d) throw nenajdeno();
      const avtor = p.rows[0].user_id === req.user.userId && p.rows[0].kind !== "status";
      if (!(d.vodja || avtor)) throw new NapakaPoti(403, { error: "forbidden", message: "Only the author or a lead can delete this post." });
      await c.query("UPDATE workspace_posts SET deleted_at = NOW() WHERE id = $1", [id]);
    });
    return res.status(204).end();
  }));

  // =====================================================================================================================
  // Admin poti (samo vloga admin: router `admin` v index.js ze ima requireAuth + requireRole("admin")); vsaka sprememba = vrstica admin_dejanja v ISTI transakciji.
  // =====================================================================================================================
  const adminRouter = express.Router();
  const skrajsaj = (s) => (typeof s === "string" && [...s].length > 200 ? [...s].slice(0, 200).join("") + "…" : s);
  const RAZDELEK_ADMIN = `s.id, s.name, s.description, s.principles, s.sort_order, s.archived_at, s.created_at, s.updated_at`;
  const RAZDELEK_VRNI = "id, name, description, principles, sort_order, archived_at, created_at, updated_at";   // RETURNING (brez predpone tabele)
  const razdelekJson = (s, dostopi, stevci) => ({
    id: s.id, name: s.name, description: s.description, principles: s.principles, sort_order: s.sort_order,
    archived: s.archived_at !== null, archived_at: s.archived_at, created_at: s.created_at, updated_at: s.updated_at,
    ...(dostopi ? { access: dostopi, members_count: dostopi.length } : {}),
    ...(stevci ? { counts: stevci } : {}),
  });
  const dostopJson = (a) => ({ user_id: a.user_id, username: a.username, email: a.email, level: a.level });

  adminRouter.get("/sections", pot("GET /admin/api/workspace/sections", async (req, res) => {
    const out = await vTransakciji(false, async (c) => {
      const raz = await c.query(`SELECT ${RAZDELEK_ADMIN} FROM workspace_sections s ORDER BY (s.archived_at IS NOT NULL), s.sort_order, s.id LIMIT ${NAJVEC_RAZDELKOV}`);
      const dos = await c.query(
        `SELECT a.section_id, a.user_id, u.username, u.email, a.level FROM workspace_access a JOIN users u ON u.id = a.user_id
          ORDER BY a.section_id, (a.level = 'lead') DESC, lower(u.username) LIMIT ${NAJVEC_RAZDELKOV * NAJVEC_CLANOV}`);
      const st = await c.query(
        `SELECT t.section_id, COUNT(*) FILTER (WHERE t.status = 'todo')::int AS todo, COUNT(*) FILTER (WHERE t.status = 'doing')::int AS doing,
                COUNT(*) FILTER (WHERE t.status = 'review')::int AS review, COUNT(*) FILTER (WHERE t.status = 'done')::int AS done
           FROM workspace_tasks t WHERE t.deleted_at IS NULL AND t.parent_task_id IS NULL GROUP BY t.section_id`);
      const stPo = new Map(st.rows.map((x) => [x.section_id, { todo: x.todo, doing: x.doing, review: x.review, done: x.done }]));
      return raz.rows.map((s) => razdelekJson(s, dos.rows.filter((a) => a.section_id === s.id).map(dostopJson), stPo.get(s.id) || { todo: 0, doing: 0, review: 0, done: 0 }));
    });
    return res.json({ sections: out });
  }));

  function preveriSteviloVrstnega(v) {
    if (typeof v !== "number" || !Number.isInteger(v) || v < -1000000 || v > 1000000) throw neveljavno("sort_order");
    return v;
  }
  adminRouter.post("/sections", pot("POST /admin/api/workspace/sections", async (req, res) => {
    const b = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
    const ime = besedilo(b.name, "name", { min: 1, max: MEJE.ime });
    const opis = izbirnoBesedilo(b.description, "description", { max: MEJE.opisRazdelka, vecVrstic: true });
    const nacela = izbirnoBesedilo(b.principles, "principles", { max: MEJE.nacela, vecVrstic: true });
    const vrstni = b.sort_order === undefined || b.sort_order === null ? 0 : preveriSteviloVrstnega(b.sort_order);
    const razdelek = await vTransakciji(true, async (c) => {
      const r = await c.query(
        `INSERT INTO workspace_sections (name, description, principles, sort_order) VALUES ($1, $2, $3, $4) RETURNING ${RAZDELEK_VRNI}`, [ime, opis, nacela, vrstni]);
      await zapisiAdminDejanje(c, req, "workspace.section.create", "workspace_section", r.rows[0].id, null, { name: ime, sort_order: vrstni });
      return razdelekJson(r.rows[0], [], { todo: 0, doing: 0, review: 0, done: 0 });
    });
    return res.status(201).json({ section: razdelek });
  }));

  adminRouter.patch("/sections/:id", pot("PATCH /admin/api/workspace/sections/:id", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const b = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
    const nove = {};
    if (b.name !== undefined) nove.name = besedilo(b.name, "name", { min: 1, max: MEJE.ime });
    if (b.description !== undefined) nove.description = izbirnoBesedilo(b.description, "description", { max: MEJE.opisRazdelka, vecVrstic: true });
    if (b.principles !== undefined) nove.principles = izbirnoBesedilo(b.principles, "principles", { max: MEJE.nacela, vecVrstic: true });
    if (b.sort_order !== undefined) nove.sort_order = preveriSteviloVrstnega(b.sort_order);
    if (b.archived !== undefined && typeof b.archived !== "boolean") throw neveljavno("archived");
    const razdelek = await vTransakciji(true, async (c) => {
      const r = await c.query(`SELECT ${RAZDELEK_ADMIN} FROM workspace_sections s WHERE s.id = $1 FOR UPDATE OF s`, [id]);
      const star = r.rows[0];
      if (!star) throw nenajdeno();
      const prej = {}, potem = {}, polja = [], vrednosti = [];
      for (const [k, v] of Object.entries(nove)) {
        if (v === star[k]) continue;
        prej[k] = skrajsaj(star[k]); potem[k] = skrajsaj(v);
        vrednosti.push(v); polja.push(`${k} = $${vrednosti.length}`);
      }
      const arhiviranje = b.archived !== undefined && b.archived !== (star.archived_at !== null);
      if (arhiviranje) polja.push(b.archived ? "archived_at = NOW()" : "archived_at = NULL");
      if (!polja.length) return razdelekJson(star);
      vrednosti.push(id);
      const nov = await c.query(`UPDATE workspace_sections SET ${polja.join(", ")}, updated_at = NOW() WHERE id = $${vrednosti.length} RETURNING ${RAZDELEK_VRNI}`, vrednosti);
      if (Object.keys(potem).length) await zapisiAdminDejanje(c, req, "workspace.section.update", "workspace_section", id, prej, potem);
      if (arhiviranje) await zapisiAdminDejanje(c, req, b.archived ? "workspace.section.archive" : "workspace.section.restore", "workspace_section", id, { archived: !b.archived }, { archived: b.archived });
      return razdelekJson(nov.rows[0]);
    });
    return res.json({ section: razdelek });
  }));

  // PUT /sections/:id/access { user_id | email | username, level }: doda ali spremeni raven.
  adminRouter.put("/sections/:id/access", pot("PUT /admin/api/workspace/sections/:id/access", async (req, res) => {
    const id = celoId(req.params.id);
    if (id === null) throw nenajdeno();
    const b = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
    if (typeof b.level !== "string" || !RAVNI.includes(b.level)) throw neveljavno("level", "level must be member or lead.");
    let iskanje;
    if (b.user_id !== undefined && b.user_id !== null) iskanje = { sql: "u.id = $1", vrednost: uporabnikId(b.user_id, "user_id") };
    else if (b.email !== undefined && b.email !== null) {
      if (typeof b.email !== "string" || b.email.length > 254 || b.email.trim() === "") throw neveljavno("email");
      // users.email je vedno z malimi crkami (000_osnova, index.js uporabnikIzSupabase); natancno iskanje, NE lower(u.email): prijava povezuje
      // po natancnem e-naslovu, zato bi morebitna vrstica z velikimi crkami bila osirotela (dostop bi dobil racun, ki ga nihce ne uporablja).
      iskanje = { sql: "u.email = $1", vrednost: b.email.trim().toLowerCase() };
    } else if (b.username !== undefined && b.username !== null) {
      // »@ana« = »ana« (ljudje uporabnisko ime pisejo z @; @ v imenu ni dovoljen).
      const ime = typeof b.username === "string" ? b.username.trim().replace(/^@+/, "") : "";
      if (typeof b.username !== "string" || b.username.length > 40 || ime === "") throw neveljavno("username");
      iskanje = { sql: "lower(u.username) = lower($1)", vrednost: ime };
    } else throw neveljavno("user_id", "Provide user_id, email or username.");
    const dostop = await vTransakciji(true, async (c) => {
      const s = await c.query("SELECT s.id FROM workspace_sections s WHERE s.id = $1 FOR SHARE OF s", [id]);
      if (!s.rows[0]) throw nenajdeno();
      const u = await c.query(`SELECT u.id, u.username, u.email FROM users u WHERE ${iskanje.sql} LIMIT 1`, [iskanje.vrednost]);
      if (!u.rows[0]) throw new NapakaPoti(404, { error: "user_not_found", message: "No Outly account with this email or username. The person must sign in to Outly (app or outly.si/app) once, then add them again." });
      const uporabnik = u.rows[0];
      const star = (await c.query("SELECT level FROM workspace_access WHERE section_id = $1 AND user_id = $2 FOR UPDATE", [id, uporabnik.id])).rows[0];
      if (!star || star.level !== b.level) {
        await c.query(
          `INSERT INTO workspace_access (section_id, user_id, level, added_by) VALUES ($1, $2, $3, $4)
           ON CONFLICT (section_id, user_id) DO UPDATE SET level = EXCLUDED.level`, [id, uporabnik.id, b.level, req.user.userId]);
        await zapisiAdminDejanje(c, req, star ? "workspace.access.change" : "workspace.access.add", "workspace_section", id,
          star ? { user_id: uporabnik.id, level: star.level } : null, { user_id: uporabnik.id, level: b.level });
      }
      return dostopJson({ user_id: uporabnik.id, username: uporabnik.username, email: uporabnik.email, level: b.level });
    });
    return res.json({ access: dostop });
  }));

  adminRouter.delete("/sections/:id/access/:userId", pot("DELETE /admin/api/workspace/sections/:id/access/:userId", async (req, res) => {
    const id = celoId(req.params.id), uid = celoId(req.params.userId);
    if (id === null || uid === null) throw nenajdeno();
    await vTransakciji(true, async (c) => {
      const r = await c.query("DELETE FROM workspace_access WHERE section_id = $1 AND user_id = $2 RETURNING level", [id, uid]);
      if (!r.rows[0]) throw nenajdeno();
      await zapisiAdminDejanje(c, req, "workspace.access.remove", "workspace_section", id, { user_id: uid, level: r.rows[0].level }, null);
    });
    return res.status(204).end();
  }));

  return { router, adminRouter };
}

module.exports = { ustvari, STATUSI, VRSTE_OBJAV };
