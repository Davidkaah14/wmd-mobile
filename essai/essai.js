/* WMD — page d'essai du déverrouillage par empreinte (ADR-052, étape 1) : WebAuthn + extension PRF sur ce téléphone.
   Aucune donnée de WMD. Rien n'est envoyé (politique connect-src 'none'). Seul l'identifiant de la clé d'essai (non secret) est
   gardé dans le stockage local de la page. Les sorties PRF ne sont jamais affichées ni gardées : seules leurs comparaisons le sont. */
"use strict";
(function () {
  var KEY = "wmd.essai.empreinte.id";
  var $ = function (id) { return document.getElementById(id); };
  var R = { navigateur: navigator.userAgent.match(/Chrome\/(\d+)/) ? "Chrome " + navigator.userAgent.match(/Chrome\/(\d+)/)[1] : navigator.userAgent };
  var firstDigest = null, attempts = 0;  // SHA-256 de la première sortie PRF (en mémoire seulement, pour la comparer à la seconde) ; essais faits

  function b64u(bytes) { return btoa(String.fromCharCode.apply(null, new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
  function unb64u(text) { var s = atob(text.replace(/-/g, "+").replace(/_/g, "/")); return Uint8Array.from(s, function (c) { return c.charCodeAt(0); }); }
  function random(n) { return crypto.getRandomValues(new Uint8Array(n)); }
  function same(a, b) { a = new Uint8Array(a); b = new Uint8Array(b); if (a.length !== b.length) return false; var d = 0; for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
  function digest(bytes) { return crypto.subtle.digest("SHA-256", bytes); }
  var prfSalt = digest(new TextEncoder().encode("WMD-essai-empreinte-v1"));

  function line(label, value) { return label + " : " + value; }
  function render() {
    var order = [["navigateur", "Navigateur"], ["plateforme", "Authentificateur intégré avec vérification"], ["capacites", "Capacités annoncées (PRF)"],
      ["creation", "Création de la clé"], ["prfCreation", "PRF activé à la création"], ["essai1", "Empreinte, essai 1"], ["essai2", "Empreinte, essai 2"],
      ["stable", "Sortie PRF stable (32 octets, identique)"], ["uv", "Vérification de l'utilisateur (UV)"], ["complet", "Essai complet (enveloppe puis ouverture)"]];
    $("recap").textContent = order.filter(function (o) { return R[o[0]] !== undefined; }).map(function (o) { return line(o[1], R[o[0]]); }).join("\n");
  }
  function status(text) { $("etat").textContent = text; }
  function failure(step, error) { R[step] = "ÉCHEC (" + (error && error.name ? error.name : "erreur") + (error && error.message ? " : " + error.message : "") + ")"; render(); status("Échec : voir le récapitulatif."); }
  function busy(on) { ["creer", "tester", "complet"].forEach(function (id) { $(id).disabled = on; }); }

  /** Une empreinte : sortie PRF (32 octets) pour le sel de la page, indicateur UV, durée. */
  function evaluate() {
    var id = localStorage.getItem(KEY);
    if (!id) return Promise.reject(new Error("créez d'abord la clé d'essai (bouton 1)"));
    var started = performance.now();
    return prfSalt.then(function (salt) {
      return navigator.credentials.get({ publicKey: { challenge: random(32), allowCredentials: [{ type: "public-key", id: unb64u(id) }],
        userVerification: "required", timeout: 60000, extensions: { prf: { eval: { first: salt } } } } });
    }).then(function (cred) {
      var ext = cred.getClientExtensionResults(), out = ext.prf && ext.prf.results && ext.prf.results.first;
      var flags = new Uint8Array(cred.response.authenticatorData)[32];
      return { output: out || null, uv: (flags & 0x04) !== 0, ms: Math.round(performance.now() - started) };
    });
  }

  function check() {
    var p = window.PublicKeyCredential && PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable
      ? PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable() : Promise.resolve(false);
    p.then(function (ok) { R.plateforme = ok ? "OK" : "ÉCHEC (aucun)"; render(); }).catch(function (e) { failure("plateforme", e); });
    if (window.PublicKeyCredential && PublicKeyCredential.getClientCapabilities) {
      PublicKeyCredential.getClientCapabilities().then(function (c) {
        R.capacites = c["extension:prf"] === true ? "OK" : (c["extension:prf"] === false ? "non annoncé" : "inconnu"); render();
      }).catch(function () { R.capacites = "inconnu"; render(); });
    } else { R.capacites = "inconnu (fonction absente)"; render(); }
    if (localStorage.getItem(KEY)) { R.creation = "clé d'essai déjà créée sur ce téléphone"; render(); }
  }

  function create() {
    busy(true); status("Création : posez le doigt quand le téléphone le demande…");
    navigator.credentials.create({ publicKey: {
      rp: { name: "WMD essai" }, user: { id: random(16), name: "wmd-essai-empreinte", displayName: "WMD essai empreinte" },
      challenge: random(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], timeout: 60000,
      authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "discouraged" },
      attestation: "none", extensions: { prf: {} } } }).then(function (cred) {
      localStorage.setItem(KEY, b64u(cred.rawId));
      var prf = cred.getClientExtensionResults().prf;
      R.creation = "OK"; R.prfCreation = prf && prf.enabled === true ? "OK" : (prf ? "ÉCHEC (enabled = " + prf.enabled + ")" : "ÉCHEC (extension ignorée)");
      firstDigest = null; attempts = 0; delete R.essai1; delete R.essai2; delete R.stable; delete R.uv; delete R.complet;
      render(); status("Clé d'essai créée. Bouton 2 ensuite.");
    }).catch(function (e) { failure("creation", e); }).then(function () { busy(false); });
  }

  function test() {
    busy(true); status("Posez le doigt…");
    var step = attempts % 2 === 0 ? "essai1" : "essai2";
    attempts++;
    if (step === "essai1") { firstDigest = null; delete R.essai2; delete R.stable; }
    evaluate().then(function (r) {
      R.uv = r.uv ? "OK" : "ÉCHEC (indicateur absent)";
      if (!r.output) {
        R[step] = "ÉCHEC (aucune sortie PRF) en " + r.ms + " ms";
        if (step === "essai2") R.stable = "ÉCHEC (pas de sortie PRF à comparer)";
        render(); status(step === "essai1" ? "Essai 1 sans sortie PRF. Appuyez de nouveau sur le bouton 2." : "Essais terminés."); return;
      }
      var size = r.output.byteLength;
      return digest(r.output).then(function (d) {
        R[step] = "OK en " + r.ms + " ms (" + size + " octets)";
        if (step === "essai1") { firstDigest = d; status("Essai 1 réussi. Appuyez de nouveau sur le bouton 2."); }
        else { R.stable = firstDigest && size === 32 && same(firstDigest, d) ? "OK" : "ÉCHEC (sorties différentes ou essai 1 sans sortie)"; firstDigest = null; status("Essais terminés. Bouton 3 ensuite."); }
        render();
      });
    }).catch(function (e) { failure(step, e); }).then(function () { busy(false); });
  }

  /** Comme le ferait WMD : clé aléatoire enveloppée sous HKDF(sortie PRF), puis rouverte après une seconde empreinte. */
  function wrapKey(output) {
    return crypto.subtle.importKey("raw", output, "HKDF", false, ["deriveKey"]).then(function (base) {
      return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("WMD-telephone-empreinte-v1") },
        base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    });
  }
  function full() {
    busy(true); status("Essai complet : première empreinte (enveloppe)…");
    var secret = random(32), nonce = random(12), sealed;
    evaluate().then(function (r) {
      if (!r.output) throw new Error("aucune sortie PRF");
      return wrapKey(r.output).then(function (k) { return crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, k, secret); });
    }).then(function (s) {
      sealed = s; status("Seconde empreinte (ouverture)…");
      return evaluate();
    }).then(function (r) {
      if (!r.output) throw new Error("aucune sortie PRF");
      return wrapKey(r.output).then(function (k) { return crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, k, sealed); });
    }).then(function (opened) {
      R.complet = same(opened, secret) ? "OK" : "ÉCHEC (clé différente)"; render(); status("Essai terminé : copiez le récapitulatif.");
    }).catch(function (e) { failure("complet", e); }).then(function () { secret.fill(0); busy(false); });
  }

  $("creer").addEventListener("click", create);
  $("tester").addEventListener("click", test);
  $("complet").addEventListener("click", full);
  $("copier").addEventListener("click", function () {
    navigator.clipboard.writeText($("recap").textContent).then(function () { status("Récapitulatif copié."); }, function () { status("Copie impossible : sélectionnez le texte."); });
  });
  $("oublier").addEventListener("click", function () {
    localStorage.removeItem(KEY); firstDigest = null; attempts = 0; R = { navigateur: R.navigateur }; render(); check();
    status("Identifiant oublié sur cette page. La clé d'essai reste dans le Gestionnaire de mots de passe Google : supprimez-la là-bas.");
  });
  window.WMD_ESSAI = { resultats: function () { return R; } };  // lu par les tests (aucun secret)
  render(); check();
})();
