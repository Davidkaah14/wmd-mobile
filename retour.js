/* WMD — relais du retour Enable Banking (ADR-040). Enable Banking exige une adresse de retour https : cette page publique reçoit
   le navigateur et le renvoie aussitôt vers le serveur local de WMD (http://127.0.0.1:47832/banque/retour), avec les seuls
   paramètres attendus. Elle n'écrit rien (ni stockage, ni journal), n'envoie rien ailleurs et ne charge rien d'extérieur.
   Le code reçu est à usage unique et inutilisable sans la clé privée de l'utilisateur ; WMD vérifie le paramètre `state`. */
"use strict";
(function () {
  var TARGET = "http://127.0.0.1:47832/banque/retour";
  var KEPT = ["code", "state", "error", "error_description"];
  var SAFE = /^[\x20-\x7E]{1,2048}$/;  // caractères imprimables, longueur bornée

  /** Paramètres retenus, dans l'ordre de KEPT ; tout autre paramètre est ignoré. Fonction pure (tests). */
  function relay(search) {
    var given = new URLSearchParams(search), out = new URLSearchParams();
    KEPT.forEach(function (name) {
      var value = given.get(name);
      if (value !== null && SAFE.test(value)) out.set(name, value);
    });
    return out.toString();
  }
  window.WMD_RELAIS = { relay: relay, target: TARGET };

  var nav = performance.getEntriesByType && performance.getEntriesByType("navigation")[0];
  if (nav && nav.type === "back_forward") {  // retour arrière depuis une page d'erreur : WMD n'a pas répondu, pas de nouvel envoi
    document.getElementById("relais-etat").textContent = "WMD ne répond pas sur cet ordinateur. Ouvrez WMD sur votre ordinateur, puis recommencez.";
    return;
  }
  var query = relay(location.search);
  if (!/(^|&)(code|error)=/.test(query)) {
    document.getElementById("relais-etat").textContent = "Aucune réponse de la banque dans cette adresse. Ouvrez WMD sur votre ordinateur, puis recommencez.";
    return;
  }
  // Après le chargement : un renvoi pendant le chargement remplacerait cette page dans l'historique ; ici « Précédent » (WMD fermé,
  // page d'erreur du navigateur) revient au relais, qui affiche alors le message ci-dessus sans renvoyer.
  window.addEventListener("load", function () { setTimeout(function () { location.assign(TARGET + "?" + query); }, 0); });
})();
