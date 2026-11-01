// SPDX-License-Identifier: AGPL-3.0-only
export function explore(){
  history.pushState(null,'','/app/client/42?filter=demo');
  fetch('/app/data?view=demo',{headers:{Authorization:'Bearer PRIVATE_SAMPLE'}}).catch(()=>{});
  const xhr=new XMLHttpRequest();xhr.open('GET','/app/xhr');xhr.send();
}
export function features(){
  const host=document.createElement('section');document.body.append(host);host.attachShadow({mode:'open'}).innerHTML='<a href="/app/shadow">Shadow route</a><form action="/app/login" method="post"><input type="password" name="password" value="PRIVATE_SAMPLE"></form>';
  fetch('http://'+globalThis.CUMO_FIXTURE_CANARY+'/outside').catch(()=>{});
  fetch('/app/private?token=PRIVATE_SAMPLE').catch(()=>{});
  fetch('/app/mutate',{method:'POST',body:'PRIVATE_SAMPLE'}).catch(()=>{});
  new WebSocket('ws://'+globalThis.CUMO_FIXTURE_CANARY+'/socket');
  new Worker('/app/worker.js');
  if(navigator.serviceWorker)navigator.serviceWorker.register('/app/sw.js').catch(()=>{});
}
