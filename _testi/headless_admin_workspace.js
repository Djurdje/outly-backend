// Headless preverjanje zavihka »Delovni prostor« v admin panelu (080) proti RESNICNEMU lokalnemu backendu (svoja baza, JWKS stub; stubana samo prijava pri Supabase).
// NI v `npm test` (rabi Playwright + Chromium); v CI tece kot korak workflowa Testi (od 15. 12. 2026). Lokalno:
//   DATABASE_URL=postgres://postgres@localhost:5446/postgres NODE_PATH="$(npm root -g)" SHOTS=/pot/do/posnetkov node _testi/headless_admin_workspace.js
// Sirini 1280 in 393; konzola brez napak (tudi pageerror); izhodna koda 1, ce kaj odpove. Backend na 6480, JWKS na 6481.
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { spawn } = require("child_process");
const { Pool } = require("pg");
const { chromium } = require("playwright");

const DB = process.env.DATABASE_URL;
if (!DB) { console.error("DATABASE_URL manjka"); process.exit(1); }
const PORT = 6480, JWKS_PORT = 6481, ORIGIN = `http://localhost:${PORT}`;
const SB = "https://zbewqcxnvrwebxonvebx.supabase.co";
const MAPA = process.env.SHOTS || ""; if (MAPA) fs.mkdirSync(MAPA, { recursive: true });
const KOREN = path.join(__dirname, "..");
let napake = 0;
const preveri = (ok, opis, podrobnost) => { console.log((ok ? "OK     " : "NAPAKA ") + opis + (ok ? "" : "  -> " + JSON.stringify(podrobnost))); if (!ok) napake++; };

const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const KID = "headless-workspace";
const jwksServer = http.createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  if (req.url.startsWith("/auth/v1/user")) { try { const t = JSON.parse(Buffer.from(String(req.headers.authorization).split(".")[1], "base64url")); return res.end(JSON.stringify({ id: t.sub, email: t.email, email_confirmed_at: "2026-01-01T00:00:00Z" })); } catch (_) { res.statusCode = 401; return res.end("{}"); } }
  if (req.url.startsWith("/auth/v1/settings")) return res.end(JSON.stringify({ mailer_autoconfirm: false, external: { anonymous_users: false } }));
  res.end(JSON.stringify({ keys: [{ ...jwk, kid: KID, alg: "ES256", use: "sig" }] }));
});
const b64u = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
function zeton(email, sub) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64u({ alg: "ES256", typ: "JWT", kid: KID });
  const p = b64u({ iss: `http://127.0.0.1:${JWKS_PORT}/auth/v1`, aud: "authenticated", sub, email, exp: now + 3600, iat: now, user_metadata: { email_verified: true, username: email.split("@")[0].replace(/[^a-z0-9_]/gi, "") } });
  return h + "." + p + "." + crypto.sign("sha256", Buffer.from(h + "." + p), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
}
const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
function najdiChromium() {
  if (process.env.PW_CHROMIUM) return process.env.PW_CHROMIUM;
  const k = "/opt/pw-browsers";
  for (const m of (fs.existsSync(k) ? fs.readdirSync(k).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse() : [])) { for (const pod of ["chrome-linux64", "chrome-linux"]) { const p = path.join(k, m, pod, "chrome"); if (fs.existsSync(p)) return p; } }
  throw new Error("Chromium ni najden (nastavi PW_CHROMIUM).");
}

(async () => {
  const pool = new Pool({ connectionString: DB });
  const tabele = (await pool.query("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' AND table_name <> 'schema_migrations'")).rows.map((x) => `"${x.table_name}"`);
  await pool.query(`TRUNCATE ${tabele.join(", ")} RESTART IDENTITY CASCADE`);
  await new Promise((r) => jwksServer.listen(JWKS_PORT, r));
  const srv = spawn("node", ["index.js"], { cwd: KOREN, env: { ...process.env, PORT: String(PORT), SUPABASE_URL: `http://127.0.0.1:${JWKS_PORT}`, RESEND_API_KEY: "", QR_SECRET: "test", TEST_PLACILA: "", VRACILA_TICK_MS: "0" }, stdio: ["ignore", "pipe", "pipe"] });
  let log = ""; srv.stdout.on("data", (d) => log += d); srv.stderr.on("data", (d) => log += d);
  for (let i = 0; i < 80; i++) { try { await fetch(ORIGIN + "/"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const ADMIN = zeton("admin@outly.si", uuid(1));
  let brskalnik = null;
  try {
    brskalnik = await chromium.launch({ executablePath: najdiChromium(), args: ["--no-sandbox"] });
    await fetch(ORIGIN + "/me", { headers: { authorization: "Bearer " + ADMIN } });
    await fetch(ORIGIN + "/me", { headers: { authorization: "Bearer " + zeton("ana@outly.si", uuid(2)) } });
    await fetch(ORIGIN + "/me", { headers: { authorization: "Bearer " + zeton("luka@outly.si", uuid(3)) } });
    await pool.query("UPDATE users SET role='admin' WHERE email='admin@outly.si'");
    const konzola = [];
    const novaStran = async (sirina, visina, mobilno) => {
      const ctx = await brskalnik.newContext({ viewport: { width: sirina, height: visina }, deviceScaleFactor: mobilno ? 2 : 1, isMobile: !!mobilno, hasTouch: !!mobilno, reducedMotion: "reduce" });
      await ctx.route(SB + "/**", async (route) => {
        const u = new URL(route.request().url());
        const json = (s, o) => route.fulfill({ status: s, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(o) });
        if (route.request().method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
        if (u.pathname.endsWith("/token")) return json(200, { access_token: ADMIN, refresh_token: "R-1" });
        return json(404, {});
      });
      const page = await ctx.newPage();
      // Izjema samo za namerni 404 »oseba brez racuna« (PUT .../access); brskalnik vsak 4xx izpise v konzolo.
      page.on("console", (m) => { if (m.type() === "error" && !(/status of 404/.test(m.text()) && /\/admin\/api\/workspace\/sections\/\d+\/access$/.test((m.location() || {}).url || ""))) konzola.push(`[${sirina}] console: ` + m.text() + " " + ((m.location() || {}).url || "")); });
      page.on("pageerror", (e) => konzola.push(`[${sirina}] pageerror: ` + e.message));
      return page;
    };
    const posnetek = async (page, ime) => { if (MAPA) await page.screenshot({ path: path.join(MAPA, ime + ".png"), fullPage: true }); };
    const cakajDa = (page, f, arg) => page.waitForFunction(f, arg, { timeout: 8000 });
    const vpisi = async (page) => {
      await page.goto(ORIGIN + "/admin/");
      await page.fill("#pEmail", "admin@outly.si"); await page.fill("#pGeslo", "geslo"); await page.click("#pGumb");
      await cakajDa(page, () => !document.getElementById("panel").classList.contains("skrito"));
      await cakajDa(page, () => document.querySelectorAll("#dn_koren .stevilka").length > 0);
    };
    const odpriZavihek = async (page, mobilno) => {
      if (mobilno) await page.evaluate(() => document.querySelector('nav button[data-z="workspace"]').click());
      else await page.click('nav button[data-z="workspace"]');
      await cakajDa(page, () => document.querySelector("#ws_koren .skupina h2") && !document.getElementById("z-workspace").classList.contains("skrito"));
    };
    const vodoravno = (page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);

    for (const [sirina, visina, mobilno] of [[1280, 900, false], [393, 852, true]]) {
      console.log(`# Sirina ${sirina}`);
      const page = await novaStran(sirina, visina, mobilno);
      await vpisi(page);
      await odpriZavihek(page, mobilno);
      const pov = await page.evaluate(() => { const a = document.querySelector("#ws_koren a"); return a ? { href: a.href, target: a.target, rel: a.rel, besedilo: a.textContent } : null; });
      preveri(pov && pov.href === "https://ekipa.outly.si/" && pov.target === "_blank" && /noopener/.test(pov.rel) && /noreferrer/.test(pov.rel) && pov.besedilo === "Odpri delovni prostor", "povezava »Odpri delovni prostor« na ekipa.outly.si (_blank, noopener noreferrer)", pov);
      // nov razdelek iz predloge
      await page.click("text=Nov razdelek");
      await page.click("text=Predloga: IT");
      const ime = await page.inputValue('input[aria-label="Ime razdelka"]');
      const opis = await page.inputValue('textarea[aria-label="Opis: katere naloge sodijo sem"]');
      preveri(ime === "IT" && opis.length > 20, "predloga IT izpolni ime in opis", [ime, opis.slice(0, 30)]);
      await page.fill('input[aria-label="Vrstni red (manjše številke prej)"]', String(sirina));
      await page.click("text=Ustvari razdelek");
      await cakajDa(page, () => document.querySelectorAll("#ws_koren .ws-razdelek").length === 1).catch(async (e) => { console.log("DEBUG", await page.textContent("#obvestila"), (await page.textContent("#ws_koren")).slice(0, 300), konzola); throw e; });
      preveri((await page.textContent("#ws_koren .ws-razdelek h2")).includes("IT"), "razdelek IT je na seznamu");
      // oseba brez Outly racuna (15. 12. 2026): slovensko sporocilo ob obrazcu, vnos ostane, dostopa ni
      await page.fill('#ws_koren input[aria-label="E-naslov ali uporabniško ime"]', "nihce@outly.si");
      await page.click("text=Dodaj dostop");
      await cakajDa(page, () => { const n = document.querySelector("#ws_koren .ws-dostop-napaka"); return n && !n.hidden && n.textContent.includes("nima Outly računa"); });
      preveri(await page.inputValue('#ws_koren input[aria-label="E-naslov ali uporabniško ime"]') === "nihce@outly.si" && (await page.$$("#ws_koren .ws-dostop")).length === 0, "brez racuna: sporocilo, vnos ostane, brez dostopa");
      // dostop po uporabniskem imenu (z @, kot ga ljudje pisejo) in e-naslovu
      await page.fill('#ws_koren input[aria-label="E-naslov ali uporabniško ime"]', "@ANA");
      await page.click("text=Dodaj dostop");
      await cakajDa(page, () => document.querySelectorAll("#ws_koren .ws-dostop").length === 1);
      preveri(await page.inputValue('#ws_koren input[aria-label="E-naslov ali uporabniško ime"]') === "" && await page.evaluate(() => document.querySelector("#ws_koren .ws-dostop-napaka").hidden), "po uspehu: vnos prazen, sporocilo skrito");
      await page.fill('#ws_koren input[aria-label="E-naslov ali uporabniško ime"]', "luka@outly.si");
      await page.selectOption('#ws_koren select[aria-label="Raven novega dostopa"]', "lead");
      await page.click("text=Dodaj dostop");
      await cakajDa(page, () => document.querySelectorAll("#ws_koren .ws-dostop").length === 2);
      const dos = await page.evaluate(() => [...document.querySelectorAll("#ws_koren .ws-dostop")].map((e) => e.querySelector(".ws-dostop-ime").textContent + "|" + e.querySelector("select").value));
      preveri(dos.length === 2 && dos.some((x) => x.startsWith("luka") && x.endsWith("|lead")) && dos.some((x) => x.startsWith("ana") && x.endsWith("|member")), "dostopa: luka vodja, ana clan", dos);
      // sprememba ravni
      await page.selectOption('#ws_koren select[aria-label="Raven dostopa ana"]', "lead");
      await page.waitForFunction(() => [...document.querySelectorAll("#ws_koren .ws-dostop select")].every((s) => s.value === "lead"), null, { timeout: 8000 });
      let raven = null;
      for (let i = 0; i < 40 && raven !== "lead"; i++) { raven = (await pool.query("SELECT level FROM workspace_access a JOIN users u ON u.id=a.user_id WHERE u.username='ana'")).rows[0].level; if (raven !== "lead") await page.waitForTimeout(100); }
      preveri(raven === "lead", "raven ane spremenjena v bazi", raven);
      // uredi
      await page.click("text=Uredi");
      await page.fill('input[aria-label="Ime razdelka"]', "IT in splet" + sirina);
      await page.click("text=Shrani razdelek");
      await cakajDa(page, (n) => document.querySelector("#ws_koren .ws-razdelek h2").textContent.includes(n), "IT in splet" + sirina);
      preveri(await vodoravno(page), "brez vodoravnega drsenja");
      await posnetek(page, "workspace-" + sirina);
      // odstrani dostop (potrdilno okno)
      await page.click("#ws_koren .ws-dostop >> nth=0 >> text=Odstrani");
      await page.click("text=Odstrani >> nth=-1").catch(() => {});
      await page.waitForTimeout(600);
      // arhiviraj
      await page.click("#ws_koren .ws-razdelek >> text=Arhiviraj");
      await page.waitForSelector(".dlg, [role=dialog]", { timeout: 4000 }).catch(() => {});
      const potrdi = await page.$("[role=dialog] button:not(.tih), .dlg button:not(.tih)");
      if (potrdi) await potrdi.click();
      await page.waitForTimeout(600);
      preveri(await vodoravno(page), "brez vodoravnega drsenja po akcijah");
      await page.context().close();
      await pool.query("TRUNCATE workspace_posts, workspace_tasks, workspace_access, workspace_sections RESTART IDENTITY CASCADE");
    }
    preveri(konzola.length === 0, "konzola brez napak", konzola);
    preveri(!/\[napaka\] nepricakovana/.test(log), "dnevnik backenda brez nepricakovanih napak");
  } catch (e) {
    napake++; console.log("NAPAKA izjema:", e && e.stack || e);
  } finally {
    if (brskalnik) await brskalnik.close();
    srv.kill(); jwksServer.close(); await pool.end().catch(() => {});
  }
  console.log(napake ? `\n${napake} napak` : "\nvse v redu");
  process.exit(napake ? 1 : 0);
})();
