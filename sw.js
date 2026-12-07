/* WMD — service worker de l'application du téléphone (ADR-039) : code de l'application en cache (hors ligne) et réception d'un
   fichier partagé depuis Drive (« Partager → WMD »), gardé chiffré. Aucune donnée en cache ; aucune requête vers un autre site. */
"use strict";
importScripts("version.js", "store.js");
var CACHE = "wmd-app-" + self.WMD_APP.empreinte;

self.addEventListener("install", function (event) {
  event.waitUntil(caches.open(CACHE).then(function (cache) { return cache.addAll(self.WMD_APP.fichiers); }));
});

self.addEventListener("activate", function (event) {
  event.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) { return caches.delete(k); }));
  }).then(function () { return self.clients.claim(); }));
});

self.addEventListener("message", function (event) {  // « Mettre à jour l'application » : la version en attente prend la main
  if (event.data === "activer") self.skipWaiting();
});

function share(request) {
  return request.formData().then(function (form) {
    var file = form.get("fichier");
    if (!file || typeof file.arrayBuffer !== "function") return Response.redirect("./?partage=vide", 303);
    return file.arrayBuffer().then(function (bytes) { return self.WMD_STORE.put(bytes); }).then(function () {
      return Response.redirect("./?partage=1", 303);
    });
  });
}

self.addEventListener("fetch", function (event) {
  var url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  if (event.request.method === "POST" && url.pathname.endsWith("/partage")) { event.respondWith(share(event.request)); return; }
  if (event.request.method !== "GET") return;
  event.respondWith(caches.match(event.request, { ignoreSearch: true }).then(function (hit) { return hit || fetch(event.request); }));
});
