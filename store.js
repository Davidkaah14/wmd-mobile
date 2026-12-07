/* WMD — mémoire de l'application du téléphone (ADR-039) : le dernier fichier reçu, TOUJOURS CHIFFRÉ (octets tels quels), et
   l'heure de réception. Jamais de phrase de passe, de clé ni de contenu déchiffré. Partagé par la page et le service worker. */
"use strict";
self.WMD_STORE = (function () {
  var DB = "wmd-telephone", STORE = "instantane", KEY = "dernier";

  function open() {
    return new Promise(function (resolve, reject) {
      var request = indexedDB.open(DB, 1);
      request.onupgradeneeded = function () { request.result.createObjectStore(STORE); };
      request.onsuccess = function () { resolve(request.result); };
      request.onerror = function () { reject(request.error); };
    });
  }

  function run(mode, action) {
    return open().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction(STORE, mode), request = action(tx.objectStore(STORE));
        tx.oncomplete = function () { db.close(); resolve(request.result); };
        tx.onerror = function () { db.close(); reject(tx.error); };
      });
    });
  }

  return {
    put: function (bytes) { return run("readwrite", function (s) { return s.put({ octets: bytes, recu_le: new Date().toISOString() }, KEY); }); },
    get: function () { return run("readonly", function (s) { return s.get(KEY); }); },
    clear: function () { return run("readwrite", function (s) { return s.delete(KEY); }); }
  };
})();
