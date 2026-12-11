/* WMD — écran d'ouverture du téléphone (ADR-039) : choix du fichier, phrase de passe, déchiffrement, affichage dans un cadre isolé.

   Format WMD_telephone.wmdt v1 (comme wmd/telephone/__init__.py) :
     WMDTEL(6) | version(1) | log2_n(1) | r(1) | p(1) | sel(16) | nonce(12) | chiffré + tag(16)   — en-tête authentifié (AES-GCM)
   Clé : scrypt(NFC(phrase), sel, 2^log2_n, r, p, 32) par scrypt-js 3.0.1 ; AES-256-GCM, SHA-256 et gzip : ceux du navigateur.
   Rien de secret n'est gardé : ni la phrase, ni la clé, ni la page déchiffrée (seulement le fichier chiffré, voir store.js). */
"use strict";
(function () {
  var MAGIC = "WMDTEL", VERSION = 1, FORMAT = 1, MIN_COST = 16, MAX_COST = 22, MAX_R = 32, MAX_P = 16;
  var PREFIX = 26, HEADER = 38, TAG = 16, LOCK_MS = 5 * 60 * 1000, STALE_H = 24;
  var $ = function (id) { return document.getElementById(id); };
  var pending = null, frame = null, hiddenAt = null;

  function fail(message) { $("error").textContent = message; $("progress").textContent = ""; }
  function seconds(ms) { return (ms / 1000).toFixed(1).replace(".", ",") + " s"; }
  function dmy(iso) { return iso.slice(8, 10) + "/" + iso.slice(5, 7) + "/" + iso.slice(0, 4); }

  /** En-tête lu et vérifié, comme crypto.parse_header (bornes comprises) ; erreur lisible sinon. */
  function header(bytes) {
    if (bytes.length < HEADER + TAG || String.fromCharCode.apply(null, bytes.subarray(0, 6)) !== MAGIC || bytes[6] !== VERSION) {
      throw new Error("Fichier non reconnu (signature ou version) : choisissez WMD_telephone.wmdt.");
    }
    var cost = bytes[7], r = bytes[8], p = bytes[9];
    if (cost > MAX_COST || r < 1 || r > MAX_R || p < 1 || p > MAX_P) throw new Error("Fichier non reconnu (paramètres hors limites).");
    if (cost < MIN_COST) throw new Error("Coût scrypt trop faible : fichier refusé.");
    return { cost: cost, r: r, p: p, salt: bytes.slice(10, PREFIX), prefix: bytes.slice(0, PREFIX), nonce: bytes.slice(PREFIX, HEADER), body: bytes.slice(HEADER) };
  }

  /** Déchiffre : { content, timings } ; la phrase et la clé brute sont effacées dès que possible. */
  function decrypt(bytes, phrase, progress) {
    var h = header(bytes), secret = new TextEncoder().encode(phrase.normalize("NFC")), started = performance.now(), derived;
    return window.scrypt.scrypt(secret, h.salt, Math.pow(2, h.cost), h.r, h.p, 32, progress).then(function (raw) {
      secret.fill(0);
      derived = performance.now();
      return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]).then(function (key) { raw.fill(0); return key; });
    }).then(function (key) {
      return crypto.subtle.decrypt({ name: "AES-GCM", iv: h.nonce, additionalData: h.prefix, tagLength: 128 }, key, h.body).catch(function () {
        throw new Error("Phrase de passe incorrecte, ou fichier modifié.");
      });
    }).then(function (plain) {
      return new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
    }).then(function (text) {
      var content = JSON.parse(text);
      if (content.format !== FORMAT) throw new Error("Format " + content.format + " inconnu : mettez à jour l'application.");
      return { content: content, timings: { cle: derived - started, dechiffrement: performance.now() - derived, cout: h.cost } };
    });
  }

  /** Politique de la page affichée, ajoutée à celle héritée de l'écran d'ouverture : aucun accès réseau (ni requête, ni image,
      ni police hors de la page), aucun formulaire, aucune adresse de base. */
  var VIEW_POLICY = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'";

  function withPolicy(page) {
    var meta = '<meta http-equiv="Content-Security-Policy" content="' + VIEW_POLICY + '">';
    return /<head[^>]*>/i.test(page) ? page.replace(/<head[^>]*>/i, function (head) { return head + meta; }) : meta + page;
  }

  /* Plein écran du tambour (11/12/2026) : la page de l'instantané, dans son cadre isolé, ne peut pas toucher à l'historique ; l'application
     ajoute une entrée quand la page ouvre un plein écran et lui relaie le geste retour (qui referme le plein écran, sans quitter l'application). */
  var pleinPushed = false;
  window.addEventListener("message", function (e) {
    if (!frame || e.source !== frame.contentWindow || !e.data) return;
    if (e.data.wmdPlein === "ouvert" && !pleinPushed) { history.pushState({ wmdPlein: 1 }, ""); pleinPushed = true; }
    if (e.data.wmdPlein === "ferme" && pleinPushed) { pleinPushed = false; history.back(); }
  });
  window.addEventListener("popstate", function () {
    if (!pleinPushed) return;
    pleinPushed = false;
    if (frame) frame.contentWindow.postMessage({ wmdRetour: 1 }, "*");
  });

  function lock() {
    if (pleinPushed) { pleinPushed = false; history.back(); }
    if (frame) { frame.remove(); frame = null; }
    pending = null;
    $("bar").hidden = true;
    $("home").hidden = false;
    $("phrase").value = "";
    showKept();
  }

  /* Mise en page du téléphone garantie (10/12/2026) : si Chrome affiche la page plus large que l'écran (« Version pour ordinateur »,
     980 px réduits à l'écran : blocs côte à côte, texte minuscule), l'application est agrandie à la largeur réelle de l'écran ; la page
     de l'instantané est alors composée à cette largeur (mise en page mobile, texte lisible). Sans effet dans le cas normal. */
  function fitToScreen() {
    var physical = window.screen && window.screen.width ? Math.min(window.screen.width, window.screen.height || window.screen.width) : 0;
    var ratio = physical ? document.documentElement.clientWidth / physical : 1;
    document.documentElement.style.zoom = ratio > 1.15 ? String(ratio) : "";
  }
  fitToScreen();
  window.addEventListener("resize", fitToScreen);

  function show(result) {
    var c = result.content, hours = (Date.now() - new Date(c.cree_le).getTime()) / 3600000, page = c.page;
    $("bar-date").textContent = "Instantané du " + dmy(c.cree_le) + " à " + c.cree_le.slice(11, 16) + (hours > STALE_H ? " — plus de 24 h" : "");
    $("bar").classList.toggle("stale", hours > STALE_H);
    $("bar-time").textContent = "clé " + seconds(result.timings.cle) + " · déchiffrement " + seconds(result.timings.dechiffrement) + " (coût " + result.timings.cout + ")";
    window.WMD_LAST_TIMINGS = result.timings;  // lu par les tests et pour la mesure sur le téléphone
    frame = document.createElement("iframe");
    frame.className = "view";
    frame.setAttribute("sandbox", "allow-scripts");  // origine opaque : la page n'accède ni au stockage de l'application ni au réseau
    frame.setAttribute("referrerpolicy", "no-referrer");
    frame.title = "WMD";
    frame.srcdoc = withPolicy(page);  // aucun fichier à charger : fonctionne hors ligne
    page = null;
    document.body.appendChild(frame);
    $("home").hidden = true;
    $("bar").hidden = false;
  }

  function unlock(event) {
    event.preventDefault();
    $("error").textContent = "";
    var phrase = $("phrase").value;
    $("phrase").value = "";
    var source = pending ? Promise.resolve({ octets: pending, nouveau: true }) : window.WMD_STORE.get();
    $("go").disabled = true;
    source.then(function (kept) {
      if (!kept) throw new Error("Choisissez d'abord le fichier WMD_telephone.wmdt.");
      var bytes = new Uint8Array(kept.octets);
      $("progress").textContent = "Calcul de la clé…";
      return decrypt(bytes, phrase, function (share) { $("progress").textContent = "Calcul de la clé… " + Math.round(share * 100) + " %"; return false; })
        .then(function (result) { return kept.nouveau ? window.WMD_STORE.put(bytes.buffer).then(function () { return result; }) : result; });
    }).then(function (result) {
      phrase = "";
      pending = null;
      $("progress").textContent = "";
      show(result);
    }).catch(function (error) {
      phrase = "";
      fail(error.message);
    }).then(function () { $("go").disabled = false; });
  }

  function pick() {
    var file = $("file").files[0];
    $("file").value = "";
    $("error").textContent = "";
    if (!file) return;
    file.arrayBuffer().then(function (buffer) {
      header(new Uint8Array(buffer));  // fichier reconnu avant de demander la phrase
      pending = buffer;
      $("kept").textContent = "Fichier choisi : " + file.name + " (" + Math.round(file.size / 1024) + " Ko, chiffré).";
      $("unlock").hidden = false;
      $("phrase").focus({ preventScroll: true });  // l'empreinte, au-dessus, reste à l'écran
      $("phrase").scrollIntoView({ block: "nearest" });
    }).catch(function (error) { fail(error.message); });
  }

  function showKept() {
    window.WMD_STORE.get().then(function (kept) {
      if (pending) return;  // un fichier a été choisi pendant la lecture : son formulaire reste affiché
      if (!kept) { $("kept").textContent = "Aucun instantané gardé sur ce téléphone."; $("unlock").hidden = true; return; }
      var at = kept.recu_le;
      $("kept").textContent = "Dernier fichier gardé (chiffré), reçu le " + dmy(at) + " à " + new Date(at).toTimeString().slice(0, 5) + ".";
      $("unlock").hidden = false;
    }).catch(function () { $("kept").textContent = ""; });
  }

  function update() {
    var msg = $("update-msg");
    if (!navigator.serviceWorker || !navigator.serviceWorker.controller) { msg.textContent = "Application non installée hors ligne."; return; }
    msg.textContent = "Recherche d'une nouvelle version…";
    navigator.serviceWorker.getRegistration().then(function (reg) {
      return reg.update().then(function () { return reg; });
    }).then(function (reg) {
      var next = reg.waiting || reg.installing;
      if (!next) { msg.textContent = "Déjà à jour."; return; }
      navigator.serviceWorker.addEventListener("controllerchange", function () { location.reload(); });
      var activate = function () { (reg.waiting || next).postMessage("activer"); };
      if (next.state === "installed") activate(); else next.addEventListener("statechange", function () { if (next.state === "installed") activate(); });
      msg.textContent = "Nouvelle version en cours d'installation…";
    }).catch(function () { msg.textContent = "Mise à jour impossible (réseau ?)."; });
  }

  document.addEventListener("visibilitychange", function () {  // verrouillage : 5 min en arrière-plan
    if (document.visibilityState === "hidden") { hiddenAt = Date.now(); return; }
    if (hiddenAt !== null && Date.now() - hiddenAt >= LOCK_MS) lock();
    hiddenAt = null;
  });
  window.addEventListener("pagehide", lock);
  $("file").addEventListener("change", pick);
  $("unlock").addEventListener("submit", unlock);
  $("lock").addEventListener("click", lock);
  $("update").addEventListener("click", update);
  window.WMD_TELEPHONE = { header: header, decrypt: decrypt };  // fonctions pures (aucun secret), appelées par les tests
  var app = self.WMD_APP || {};
  // comme telephone.grouped côté PC : 16 premiers caractères par groupes de 4 (« 7b78 c6f2 034d b378 »)
  $("app-print").textContent = app.empreinte ? app.empreinte.slice(0, 16).match(/.{4}/g).join(" ") : "inconnue";
  $("app-version").textContent = "version " + (app.version || "?");
  showKept();
  // portée : le sous-dossier publié (/wmd-mobile/), écrit dans version.js à la construction
  if (navigator.serviceWorker) navigator.serviceWorker.register("sw.js", { scope: app.base || "./" }).catch(function () { /* hors https : pas de hors ligne */ });
})();
