"use strict";
// Potisna obvestila v brskalnik (Web Push) za delovni prostor ekipe (ekipa.outly.si; migracija 082, I76). Brez novih odvisnosti: vgrajena `crypto` in `https`.
//
// Kaj dela: vsebino zasifrira za eno napravo (RFC 8291 + RFC 8188, aes128gcm), zahtevek podpise z VAPID (RFC 8292, ES256) in ga poslje streznku za obvestila, ki ga je
// izbral brskalnik (Apple, Google, Mozilla, Microsoft). Vsebine ta streznik ne more prebrati.
//
// Kljuc: EN sam skrivni niz WEB_PUSH_SKRIVNOST (vsaj 32 znakov; Martin na Renderju klikne »Generate«). Par kljucev P-256 se iz njega izpelje (HKDF), zato zasebnega kljuca
// nihce ne izdeluje, ne prepisuje in ne shranjuje. Brez niza je push IZKLOPLJEN (ena vrstica ob zagonu), zvoncek v delovnem prostoru dela vseeno.
// Zamenjava niza = nov javni kljuc: naprave se ob naslednjem odprtju strani same prijavijo znova (ekipa/js/obvestila.js primerja kljuc).
//
// Pravila (I76): modul NIKOLI ne vrze izjeme navzven iz `poslji`; vsak zahtevek ima rok; naslova naprave (endpoint je skrivnost: kdor ga pozna, lahko poslje), kljucev in
// vsebine ne zapise v dnevnik. Endpoint poda odjemalec, zato SSRF: samo https na znane streznike za obvestila, brez vrat, brez preusmeritev.
const crypto = require("crypto");
const http = require("http");
const https = require("https");

const PRIPONE = [".push.apple.com", ".push.services.mozilla.com", ".notify.windows.com"];
const GOSTITELJI = new Set(["fcm.googleapis.com"]);
const RED_P256 = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const NAJVEC_ENDPOINT = 1000;
const NAJVEC_VSEBINE = 3000;          // bajtov nesifrirane vsebine; streznki zagotavljajo 4096 za sifrirano sporocilo
const JWT_VELJA_S = 12 * 3600;        // RFC 8292: najvec 24 h
const JWT_OSVEZI_S = 3600;
const NAJVEC_ZETONOV = 50;            // poddomene poda odjemalec, zato je predpomnilnik zetonov omejen

const b64u = (b) => Buffer.from(b).toString("base64url");
const hkdf = (sol, ikm, info, n) => Buffer.from(crypto.hkdfSync("sha256", ikm, sol, info, n));

// Par kljucev iz skrivnega niza: skalar = HKDF (48 bajtov, da je odstopanje zaradi ostanka zanemarljivo) mod (n - 1) + 1.
function kljucIzSkrivnosti(skrivnost) {
  const d = (BigInt("0x" + hkdf("outly-ekipa", skrivnost, "vapid-p256-v1", 48).toString("hex")) % (RED_P256 - 1n)) + 1n;
  const zasebni = Buffer.from(d.toString(16).padStart(64, "0"), "hex");
  const e = crypto.createECDH("prime256v1");
  e.setPrivateKey(zasebni);
  const javni = e.getPublicKey();   // 65 bajtov, nestisnjen
  const kljuc = crypto.createPrivateKey({ format: "jwk", key: { kty: "EC", crv: "P-256", x: b64u(javni.subarray(1, 33)), y: b64u(javni.subarray(33)), d: b64u(zasebni) } });
  return { javni: b64u(javni), kljuc };
}

// RFC 8291: vsebina -> telo zahtevka. `dolocen` (sol, zasebni kljuc posiljatelja) je samo za test z vektorjem iz standarda (dodatek A).
function sifriraj(vsebina, p256dh, auth, dolocen = {}) {
  const prejemnik = Buffer.from(p256dh, "base64url"), skrivnost = Buffer.from(auth, "base64url");
  const e = crypto.createECDH("prime256v1");
  if (dolocen.zasebni) e.setPrivateKey(dolocen.zasebni); else e.generateKeys();
  const posiljatelj = e.getPublicKey(), sol = dolocen.sol || crypto.randomBytes(16);
  const ikm = hkdf(skrivnost, e.computeSecret(prejemnik), Buffer.concat([Buffer.from("WebPush: info\0"), prejemnik, posiljatelj]), 32);
  const sifra = crypto.createCipheriv("aes-128-gcm", hkdf(sol, ikm, "Content-Encoding: aes128gcm\0", 16), hkdf(sol, ikm, "Content-Encoding: nonce\0", 12));
  const glava = Buffer.alloc(21);
  sol.copy(glava, 0); glava.writeUInt32BE(4096, 16); glava.writeUInt8(posiljatelj.length, 20);
  return Buffer.concat([glava, posiljatelj, sifra.update(Buffer.concat([Buffer.from(vsebina), Buffer.from([2])])), sifra.final(), sifra.getAuthTag()]);
}

// Naslov naprave: normaliziran URL ali null. `testniIzvor` (samo http://127.0.0.1:<vrata>) je izjema za lokalne teste.
function veljavenEndpoint(v, testniIzvor) {
  if (typeof v !== "string" || v.length > NAJVEC_ENDPOINT || /[\s\\]/.test(v)) return null;
  let u; try { u = new URL(v); } catch { return null; }
  if (u.username || u.password || u.href.includes("#") || u.href.endsWith("?")) return null;   // golo # ali ? bi isto napravo zapisalo dvakrat
  if (testniIzvor && u.origin === testniIzvor) return u.href;
  if (u.protocol !== "https:" || u.port !== "" || u.href.length > NAJVEC_ENDPOINT) return null;
  return GOSTITELJI.has(u.hostname) || PRIPONE.some((p) => u.hostname.endsWith(p)) ? u.href : null;
}
// Kljuca naprave: p256dh = tocka na krivulji P-256 (65 bajtov, 0x04), auth = 16 bajtov. Neveljavna tocka bi sicer padla sele ob posiljanju.
function veljavnaKljuca(p256dh, auth) {
  if (typeof p256dh !== "string" || typeof auth !== "string" || !/^[A-Za-z0-9_-]{87}=?$/.test(p256dh) || !/^[A-Za-z0-9_-]{22}(==)?$/.test(auth)) return null;
  const t = Buffer.from(p256dh, "base64url"), a = Buffer.from(auth, "base64url");
  if (t.length !== 65 || t[0] !== 4 || a.length !== 16) return null;
  try { crypto.ECDH.convertKey(t, "prime256v1", undefined, undefined, "uncompressed"); } catch { return null; }
  return { p256dh: b64u(t), auth: b64u(a) };
}

// POST brez trajne povezave (agent: false). NE `fetch`: undici za vsak nov streznik trajno obdrzi ~20 kB, poddomeno pa izbere odjemalec (izmerjeno pri pregledu #464).
// Preusmeritvam `https.request` ne sledi; telesa odgovora ne beremo. Vrne status.
function posljiZahtevek(url, headers, telo, timeoutMs) {
  return new Promise((resolve, reject) => {
    const r = (url.startsWith("https:") ? https : http).request(url, { method: "POST", agent: false, signal: AbortSignal.timeout(timeoutMs), headers: { ...headers, "content-length": telo.length } }, (o) => {
      o.on("error", () => {});
      resolve(o.statusCode);
      r.destroy();
    });
    r.on("error", reject);   // po resolve brez ucinka
    r.on("close", () => reject(new Error("zaprto brez odgovora")));   // npr. 101: ne pride ne odgovor ne napaka (po resolve brez ucinka)
    r.end(telo);
  });
}

function ustvariWebPush({ skrivnost = "", subjekt = "https://ekipa.outly.si", timeoutMs = 10000, testniIzvor = "", log = console, zdaj = Date.now } = {}) {
  const testni = /^http:\/\/127\.0\.0\.1:\d+$/.test(testniIzvor) ? testniIzvor : "";
  const niz = typeof skrivnost === "string" ? skrivnost.trim() : "";
  let par = null;
  if (niz.length >= 32) par = kljucIzSkrivnosti(niz);
  else log.log(niz ? "[web-push] izklopljen: niz za kljuc je prekratek (vsaj 32 znakov, glej .env.example); zvoncek dela" : "[web-push] izklopljen: niz za kljuc ni nastavljen (glej .env.example); zvoncek dela");
  const zetoni = new Map();   // izvor streznika -> { jwt, cas } (streznikov je pescica)

  function avtorizacija(izvor) {
    const t = Math.floor(zdaj() / 1000);
    let z = zetoni.get(izvor);
    if (!z || t - z.cas > JWT_OSVEZI_S) {
      const p = b64u(JSON.stringify({ typ: "JWT", alg: "ES256" })) + "." + b64u(JSON.stringify({ aud: izvor, exp: t + JWT_VELJA_S, sub: subjekt }));
      // ES256 za JWT: r || s (ieee-p1363), NE DER (ista past kot v push_apns.js).
      z = { cas: t, jwt: p + "." + b64u(crypto.sign("sha256", Buffer.from(p), { key: par.kljuc, dsaEncoding: "ieee-p1363" })) };
      if (zetoni.size >= NAJVEC_ZETONOV) zetoni.clear();
      zetoni.set(izvor, z);
    }
    return `vapid t=${z.jwt}, k=${par.javni}`;
  }

  // Vrne "ok" | "neveljavna" (naprava je odjavljena: 404/410, vrstico pobrisi) | "napaka" (zacasno ali nastavitev; naprava ostane). Nikoli ne vrze.
  async function poslji(naprava, vsebina, { ttl = 24 * 3600 } = {}) {
    if (!par) return "napaka";
    try {
      const url = veljavenEndpoint(naprava.endpoint, testni);
      if (!url) return "neveljavna";
      const telo = Buffer.from(JSON.stringify(vsebina));
      if (telo.length > NAJVEC_VSEBINE) return "napaka";
      const status = await posljiZahtevek(url, { authorization: avtorizacija(new URL(url).origin), "content-encoding": "aes128gcm", "content-type": "application/octet-stream", ttl: String(ttl), urgency: "high" },
        sifriraj(telo, naprava.p256dh, naprava.auth), timeoutMs);
      if (status >= 200 && status < 300) return "ok";
      if (status === 404 || status === 410) return "neveljavna";
      log.error(`[web-push] ${new URL(url).hostname} je zavrnil obvestilo: ${status}`);
      return "napaka";
    } catch (e) {
      log.error(`[web-push] posiljanje ni uspelo: ${(e && e.name) || "napaka"}`);   // brez e.message: lahko vsebuje naslov naprave
      return "napaka";
    }
  }
  return { javniKljuc: par ? par.javni : null, poslji, veljavenEndpoint: (v) => veljavenEndpoint(v, testni), veljavnaKljuca };
}

module.exports = { ustvariWebPush, sifriraj, kljucIzSkrivnosti, veljavenEndpoint, veljavnaKljuca };
