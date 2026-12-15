// Admin panel, zavihek »Delovni prostor« (080, I75; Martin 12. 12. 2026, outly-backend#455): razdelki ekipe Outly, njihov opis (katere naloge sodijo vanje), nacela
// in dostopi (kdo vidi razdelek: Clan | Vodja). Uporabniski vmesnik delovnega prostora je na https://ekipa.outly.si (povezava v zavihku), tu je samo upravljanje.
// API (workspace.js): GET/POST /admin/api/workspace/sections, PATCH /sections/:id, PUT /sections/:id/access, DELETE /sections/:id/access/:userId.
// Brez ogrodja in brez gradnje. Uporablja globalne funkcije iz index.html: klic, h, obvesti, varno, potrdi (dialog.js).
// XSS: podatki v DOM SAMO prek h() / textContent; brez innerHTML in brez inline-atributov (test_admin_xss.js preverja tudi ta modul).
(function () {
  "use strict";
  const POVEZAVA = "https://ekipa.outly.si";
  const PREDLOGE = {
    "IT": {
      name: "IT",
      description: "Naloge za aplikacijo in spletno stran: hrošči, nove funkcije, nadgradnje, težave z računi in plačili. Vsaka naloga naj ima kratek opis, kaj ne dela ali kaj naj dela.",
      principles: "Najprej opiši težavo, potem rešitev.\nKar se tiče denarja, vstopnic in prijave, ima prednost pred vsem drugim.\nNaloga je narejena šele, ko je preverjena na telefonu ali spletu.",
    },
    "Sodelovanja": {
      name: "Sodelovanja",
      description: "Naloge za pridobivanje partnerjev: klubi, organizatorji, ustvarjalci, sponzorji. Pri vsaki nalogi zapiši, s kom si govoril in kaj je naslednji korak.",
      principles: "Vsak stik zapiši v nalogo, da ga lahko nadaljuje kdorkoli.\nBrez obljub o ceni ali roku, dokler ni potrjeno z vodjo.\nNaslednji korak mora imeti rok.",
    },
    "Eventi": {
      name: "Eventi",
      description: "Naloge okoli dogodkov: priprava, objava, plakati, guest liste, vrata in poročilo po dogodku. Pri nalogi navedi dogodek in klub.",
      principles: "Dogodek mora biti objavljen vsaj teden dni prej.\nPo dogodku vsak poroča, kaj je šlo narobe.\nNa dan dogodka se v produkciji nič ne spreminja.",
    },
    "Marketing": {
      name: "Marketing",
      description: "Naloge za objave, družbena omrežja, plakate, promocijo in sporočila uporabnikom. Oddaj osnutek (besedilo, povezava ali slika) in počakaj na opombo vodje.",
      principles: "Nič ne gre ven brez potrditve vodje.\nSlog: kratko, naravnost, brez emojijev kot ikon.\nVsaka objava ima cilj (prijave, prodaja, prepoznavnost).",
    },
  };
  const RAVEN = { member: "Član", lead: "Vodja" };

  let razdelki = null;     // seznam iz API-ja (null = še ni naložen)
  let obrazec = null;      // { id|null, name, description, principles, sort_order } | null
  const dostopForma = {};  // id razdelka -> { vnos, level, napaka, tece } (tece prezivi ponovni izris, npr. »Osveži« med klicem)

  const besedilo = (v) => String(v === null || v === undefined ? "" : v);
  const cele = (n) => (Number.isSafeInteger(Number(n)) ? Number(n) : 0);

  function obrazecRazdelka() {
    const f = obrazec;
    const polje = (ime, oznaka, vrsta, omejitev, siroko) => {
      const e = vrsta === "textarea" ? h("textarea", { maxlength: String(omejitev), "aria-label": oznaka }) : h("input", { type: vrsta, maxlength: String(omejitev), autocomplete: "off", "aria-label": oznaka });
      e.value = besedilo(f[ime]);
      e.oninput = (ev) => { f[ime] = ev.currentTarget.value; };
      return h("label", { class: siroko ? "ws-siroko" : "" }, h("small", {}, oznaka), e);
    };
    const predloge = Object.keys(PREDLOGE).map((k) => h("button", { type: "button", class: "tih mali", onclick: () => { Object.assign(f, PREDLOGE[k]); narisi(); } }, "Predloga: " + k));
    return h("div", { class: "ws-obrazec" },
      polje("name", "Ime razdelka", "text", 80),
      polje("sort_order", "Vrstni red (manjše številke prej)", "number", 8),
      polje("description", "Opis: katere naloge sodijo sem", "textarea", 2000, true),
      polje("principles", "Načela", "textarea", 4000, true),
      h("div", { class: "ws-gumbi ws-siroko" }, predloge),
      h("div", { class: "ws-gumbi ws-siroko" },
        h("button", { type: "button", onclick: shrani }, f.id ? "Shrani razdelek" : "Ustvari razdelek"),
        h("button", { type: "button", class: "tih", onclick: () => { obrazec = null; narisi(); } }, "Prekliči")));
  }

  async function shrani() {
    const f = obrazec;
    const telo = { name: besedilo(f.name).trim(), description: besedilo(f.description), principles: besedilo(f.principles) };
    const vrstni = besedilo(f.sort_order).trim();
    if (vrstni !== "") {
      if (!/^-?\d{1,7}$/.test(vrstni)) { obvesti("Vrstni red mora biti celo število.", "slabo"); return; }
      telo.sort_order = Number(vrstni);
    }
    if (!telo.name) { obvesti("Vpiši ime razdelka.", "slabo"); return; }
    await varno(async () => {
      if (f.id) await klic("PATCH", "/admin/api/workspace/sections/" + cele(f.id), telo);
      else await klic("POST", "/admin/api/workspace/sections", telo);
      obvesti(f.id ? "Razdelek shranjen." : "Razdelek ustvarjen.", "ok");
      obrazec = null;
      await osvezi();
    });
  }

  async function arhiviraj(s) {
    const izid = await potrdi({
      naslov: s.archived ? "Vrni razdelek?" : "Arhiviraj razdelek?",
      vsebina: s.archived ? `Razdelek »${besedilo(s.name)}« bo spet viden članom.` : `Razdelek »${besedilo(s.name)}« ne bo več viden nikomur razen adminom. Naloge ostanejo.`,
      potrdiBesedilo: s.archived ? "Vrni" : "Arhiviraj",
    });
    if (!izid) return;
    await varno(async () => { await klic("PATCH", "/admin/api/workspace/sections/" + cele(s.id), { archived: !s.archived }); await osvezi(); });
  }

  // Vrne true ob uspehu. Napaka »oseba nima racuna« je najpogostejsa (vrstica users nastane sele ob prvi prijavi v Outly), zato jo pove po slovensko.
  async function nastaviDostop(s, telo) {
    let r;
    try {
      r = await klic("PUT", "/admin/api/workspace/sections/" + cele(s.id) + "/access", telo);
    } catch (e) {
      const sporocilo = e && e.koda === "user_not_found"
        ? "Ta oseba še nima Outly računa (ali je vnos napačen). Naj se enkrat prijavi v aplikacijo Outly ali na outly.si/app, nato jo dodaj znova."
        : besedilo(e && e.message);
      obvesti(sporocilo, "slabo");
      return { ok: false, sporocilo };
    }
    obvesti(`${besedilo(r.access.username)}: ${RAVEN[r.access.level] || r.access.level}.`, "ok");
    await osvezi();
    return { ok: true };
  }
  async function odstraniDostop(s, a) {
    const izid = await potrdi({ naslov: "Odstrani dostop?", vsebina: `${besedilo(a.username)} ne bo več videl razdelka »${besedilo(s.name)}«.`, potrdiBesedilo: "Odstrani", nevarno: true });
    if (!izid) return;
    await varno(async () => { await klic("DELETE", "/admin/api/workspace/sections/" + cele(s.id) + "/access/" + cele(a.user_id)); await osvezi(); });
  }

  function vrsticaDostopa(s, a) {
    const izbira = h("select", { "aria-label": "Raven dostopa " + besedilo(a.username) },
      Object.keys(RAVEN).map((k) => h("option", { value: k }, RAVEN[k])));
    izbira.value = a.level;
    izbira.onchange = async (ev) => { const izid = await nastaviDostop(s, { user_id: cele(a.user_id), level: ev.currentTarget.value }); if (!izid.ok) narisi(); };   // ob napaki nazaj na shranjeno raven
    return h("div", { class: "ws-dostop" },
      h("span", { class: "ws-dostop-ime" }, h("b", {}, besedilo(a.username)), " · ", besedilo(a.email)),
      izbira,
      h("button", { type: "button", class: "nevarno mali", onclick: () => odstraniDostop(s, a) }, "Odstrani"));
  }

  function obrazecDostopa(s) {
    const f = dostopForma[s.id] || (dostopForma[s.id] = { vnos: "", level: "member" });
    const vnos = h("input", { type: "text", maxlength: "254", placeholder: "E-naslov ali uporabniško ime", autocomplete: "off", autocapitalize: "off", spellcheck: "false", "aria-label": "E-naslov ali uporabniško ime" });
    vnos.value = f.vnos;
    vnos.oninput = (ev) => { f.vnos = ev.currentTarget.value; };
    const raven = h("select", { "aria-label": "Raven novega dostopa" }, Object.keys(RAVEN).map((k) => h("option", { value: k }, RAVEN[k])));
    raven.value = f.level;
    raven.onchange = (ev) => { f.level = ev.currentTarget.value; };
    const opomba = h("div", { class: "ws-dostop-napaka", role: "alert" }, besedilo(f.napaka));
    if (!f.napaka) opomba.hidden = true;
    const pokaziNapako = (t) => { f.napaka = t; opomba.textContent = t; opomba.hidden = !t; };
    const dodaj = async () => {
      if (f.tece) return;
      // »@ana« je uporabnisko ime (ne e-naslov); e-naslov ima @ v sredini in piko v domeni.
      const v = f.vnos.trim().replace(/^@+/, "");
      if (!v) { pokaziNapako("Vpiši e-naslov ali uporabniško ime."); return; }
      const jeEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
      if (!jeEmail && (v.length > 40 || /[\s@]/.test(v))) { pokaziNapako("To ni ne e-naslov ne uporabniško ime."); return; }
      f.tece = true; gumb.disabled = true; pokaziNapako("");
      const izid = await nastaviDostop(s, jeEmail ? { email: v, level: f.level } : { username: v, level: f.level });
      f.tece = false;
      if (izid.ok) { f.vnos = ""; f.napaka = ""; } else f.napaka = izid.sporocilo;   // ob napaki vnos ostane, da ga popraviš
      narisi();   // obrazec iz stanja f (velja tudi, ce je bil medtem ponovno izrisan)
    };
    vnos.onkeydown = (ev) => { if (ev.key === "Enter") { ev.preventDefault(); dodaj(); } };
    const gumb = h("button", { type: "button", onclick: dodaj }, "Dodaj dostop");
    gumb.disabled = !!f.tece;
    return h("div", { class: "ws-dostop-obrazec" },
      h("label", {}, h("small", {}, "Dodaj osebo"), vnos), h("label", {}, h("small", {}, "Raven"), raven),
      gumb, opomba);
  }

  function kartica(s) {
    const st = s.counts || {};
    const dostopi = Array.isArray(s.access) ? s.access : [];
    return h("div", { class: "skupina ws-razdelek" + (s.archived ? " ws-razdelek-arhiv" : "") },
      h("h2", {}, besedilo(s.name), s.archived ? " (arhiviran)" : "",
        h("span", { class: "desno ws-gumbi" },
          h("button", { type: "button", class: "tih mali", onclick: () => { obrazec = { id: s.id, name: s.name, description: s.description, principles: s.principles, sort_order: String(s.sort_order) }; narisi(); } }, "Uredi"),
          h("button", { type: "button", class: "tih mali", onclick: () => arhiviraj(s) }, s.archived ? "Vrni" : "Arhiviraj"))),
      h("div", { class: "telo" },
        s.description ? h("div", { class: "ws-opis" }, besedilo(s.description)) : null,
        s.principles ? h("div", { class: "ws-opis" }, h("b", {}, "Načela: "), besedilo(s.principles)) : null,
        h("div", { class: "ws-stevci" },
          h("span", {}, `članov: ${cele(s.members_count)}`), h("span", {}, `za narediti: ${cele(st.todo)}`), h("span", {}, `v delu: ${cele(st.doing)}`),
          h("span", {}, `v pregledu: ${cele(st.review)}`), h("span", {}, `narejeno: ${cele(st.done)}`)),
        h("div", { class: "ws-dostopi" },
          dostopi.length ? dostopi.map((a) => vrsticaDostopa(s, a)) : h("div", { class: "prazno" }, "Nihče nima dostopa (admin vidi vse)."),
          obrazecDostopa(s))));
  }

  function narisi() {
    const koren = document.getElementById("ws_koren");
    if (!koren) return;
    const seznam = Array.isArray(razdelki) ? razdelki : [];
    koren.replaceChildren(
      h("div", { class: "skupina" },
        h("h2", {}, "Delovni prostor",
          h("span", { class: "desno ws-gumbi" },
            h("a", { class: "ws-povezava", href: POVEZAVA, target: "_blank", rel: "noopener noreferrer" }, "Odpri delovni prostor"),
            h("button", { class: "tih mali", type: "button", onclick: () => window.naloziWorkspace() }, "Osveži"))),
        h("div", { class: "telo" },
          h("p", { class: "telo-opomba" }, "Razdelki ekipe Outly: vsak ima opis (katere naloge sodijo vanje), načela in seznam oseb z dostopom. Admin vidi vse razdelke. Ekipa dela na naslovu ekipa.outly.si s svojim Outly računom."),
          h("p", { class: "telo-opomba" }, "Dostop dodaš v kartici razdelka (»Dodaj osebo«): vpiši e-naslov ali uporabniško ime. Oseba mora imeti Outly račun (vsaj enkrat prijavljena v aplikacijo ali na outly.si/app)."),
          obrazec ? obrazecRazdelka() : h("button", { type: "button", onclick: () => { obrazec = { id: null, name: "", description: "", principles: "", sort_order: "" }; narisi(); } }, "Nov razdelek"))),
      ...(seznam.length ? seznam.map(kartica) : [h("div", { class: "prazno" }, razdelki ? "Še ni razdelkov. Najprej ustvari razdelek (gumb »Nov razdelek« in npr. »Predloga: IT«), nato v njem dodaj osebe." : "Nalagam …")]));
  }

  async function osvezi() {
    await varno(async () => {
      const r = await klic("GET", "/admin/api/workspace/sections");
      razdelki = Array.isArray(r.sections) ? r.sections : [];
      narisi();
    });
  }

  window.naloziWorkspace = async function () {
    if (!razdelki) narisi();
    await osvezi();
  };
})();
