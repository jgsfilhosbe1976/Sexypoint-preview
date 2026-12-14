const CACHE_NAME='sexypoint-shell-v19';
const APP_SHELL=['/','/manifest.webmanifest','/icon.svg'];
const STATIC_ASSETS=new Set(['/manifest.webmanifest','/icon.svg']);
self.addEventListener('install',event=>{event.waitUntil(caches.open(CACHE_NAME).then(cache=>cache.addAll(APP_SHELL)));self.skipWaiting()});
self.addEventListener('activate',event=>{event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key!==CACHE_NAME).map(key=>caches.delete(key)))));self.clients.claim()});
self.addEventListener('fetch',event=>{
  const request=event.request;
  const url=new URL(request.url);
  if(request.method!=='GET'||url.origin!==self.location.origin)return;
  if(request.mode==='navigate'||url.pathname.startsWith('/api/')) {
    event.respondWith(fetch(request,{cache:'no-store'}).catch(()=>caches.match('/').then(cached=>cached||Response.error())));
    return;
  }
  if(!STATIC_ASSETS.has(url.pathname))return;
  event.respondWith(fetch(request,{cache:'no-store'}).then(response=>{
    if(response.ok){const copy=response.clone();caches.open(CACHE_NAME).then(cache=>cache.put(request,copy))}
    return response;
  }).catch(()=>caches.match(request)));
});
