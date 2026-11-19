// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
// Preview pixels and element references belong only to this closure and the live DOM.
(()=>{
 const activeStates=new Set(['preparing','waiting','executing','verifying']);
 let recording=null,preview=null,workspace='',generation=0,mutation=0,pending=false,polling=false,timer=null,message='',selectedElement='';
 const field=id=>document.getElementById('web-recorder-'+id);
 const active=()=>recording&&activeStates.has(recording.state);
 const validContext=(context,version)=>context===detectionContext()&&context===workspace&&version===generation;
 function visible(){const panel=document.getElementById('web-recorder');if(!panel||document.hidden||page!=='nvd')return false;for(let node=panel;node;node=node.parentElement)if(node.tagName==='DETAILS'&&!node.open)return false;return true;}
 function stateLabel(value){return ({preparing:dt('Preparing','Hazırlanıyor'),waiting:dt('Waiting for your command','Komutunuz bekleniyor'),executing:dt('Executing','Çalıştırılıyor'),verifying:dt('Verifying protected GET','Korumalı GET doğrulanıyor'),ready:dt('Ready','Hazır'),failed:dt('Failed','Başarısız'),revoked:dt('Revoked','İptal edildi'),expired:dt('Expired','Süresi doldu')})[value]||value;}
 function cancelRemote(id,context){
  // Cancellation must retain its original workspace even when a start reply arrives late.
  const headers={'Content-Type':'application/json','X-Cumo-Token':token};if(context)headers['X-Cumo-Workspace']=context;
  return fetch('/api/native/web-sessions/record/cancel',{method:'POST',headers,body:JSON.stringify({id}),keepalive:true,signal:AbortSignal.timeout(10000)}).then(response=>response.ok).catch(()=>false);
 }
 function reset(){
  const previous=recording,context=workspace;generation++;clearTimeout(timer);timer=null;recording=null;preview=null;selectedElement='';pending=false;polling=false;message='';workspace='';
  clearPrivateFields();
  if(field('preview'))field('preview').replaceChildren();if(field('control'))field('control').replaceChildren();
  if(previous)void cancelRemote(previous.id,context);
 }
 function clearPrivateFields(){for(const id of ['value','permit','path'])if(field(id))field(id).value='';}
 const elementKey=element=>JSON.stringify([element.frames||[],element.shadow||[],element.selector]);
 function checkedPreview(value){
  if(value==null)return null;
  if(typeof value.png!=='string'||value.png.length>12*1024*1024||!/^iVBORw0KGgo[A-Za-z0-9+/]*={0,2}$/.test(value.png)||value.png.length%4!==0)throw new Error(dt('Invalid private PNG preview.','Geçersiz özel PNG önizlemesi.'));
  let bytes;try{bytes=atob(value.png);}catch{throw new Error(dt('Invalid private PNG preview.','Geçersiz özel PNG önizlemesi.'));}
  if(bytes.slice(0,8)!=='\x89PNG\r\n\x1a\n'||!Array.isArray(value.controls))throw new Error(dt('Invalid private PNG preview.','Geçersiz özel PNG önizlemesi.'));
  const controls=value.controls.slice(0,100).filter(control=>{
   const element=control?.element;
   return element&&typeof element.selector==='string'&&element.selector.length<=256&&['frames','shadow'].every(key=>element[key]===undefined||Array.isArray(element[key])&&element[key].length<=4&&element[key].every(selector=>typeof selector==='string'&&selector.length<=256));
  }).map(control=>({element:{frames:control.element.frames||[],shadow:control.element.shadow||[],selector:control.element.selector},tag:String(control.tag||'').slice(0,32),kind:String(control.kind||'').slice(0,32),label:String(control.label||'').slice(0,1024)}));
  return {png:value.png,controls};
 }
 function controlLabel(control){const element=control.element;return [control.tag,control.kind,control.label,element.selector,element.frames?.length?dt('frame','çerçeve')+': '+element.frames.join(' > '):'',element.shadow?.length?dt('shadow','gölge')+': '+element.shadow.join(' > '):''].filter(Boolean).map(value=>String(value).slice(0,1024)).join(' · ');}
 function previewHtml(){return preview?`<img class="web-recorder-image" alt="${attr(dt('Private live login preview','Özel canlı giriş önizlemesi'))}" src="data:image/png;base64,${preview.png}">`:`<p class="muted">${dt('The private preview appears after the browser is ready.','Tarayıcı hazır olduğunda özel önizleme görüntülenir.')}</p>`;}
 function optionsHtml(){return `<option value="">${dt('Select a visible control','Görünür bir kontrol seçin')}</option>`+(preview?.controls||[]).map((control,index)=>`<option value="${index}">${esc(controlLabel(control))}</option>`).join('');}
 function update(){
  if(!document.getElementById('web-recorder')||workspace&&workspace!==detectionContext())return;
  if(field('status')){
   // Join only the parts that exist so an absent reason cannot leave a dangling separator.
   const parts=recording?[`${stateLabel(recording.state)}`,`${Number(recording.steps||0)}/8`,`${Number(recording.requests||0)} ${dt('requests','istek')}`,`${Number(recording.bytes||0)} B`,String(recording.reason||'').trim()].filter(Boolean):[];
   field('status').textContent=message||parts.join(' · ');
  }
  if(field('preview')){const html=previewHtml();if(field('preview').innerHTML!==html)field('preview').innerHTML=html;}
  if(field('control')){const select=field('control'),html=optionsHtml();if(select.innerHTML!==html)select.innerHTML=html;const index=selectedElement?(preview?.controls||[]).findIndex(control=>elementKey(control.element)===selectedElement):-1;select.value=index<0?'':String(index);if(index<0)selectedElement='';}
  const waiting=recording?.state==='waiting'&&!pending&&Number(recording.steps||0)<8;
  for(const button of document.querySelectorAll('[data-web-recorder-action]')){const action=button.dataset.webRecorderAction;button.disabled=action==='start'?pending||Boolean(active()):action==='cancel'?!recording&&!pending:action==='replay'?pending||recording?.state!=='ready':action==='finish'?pending||recording?.state!=='waiting'||!Number(recording.steps):!waiting||action!=='navigate'&&!selectedElement;}
  for(const id of ['control','value','permit','path'])if(field(id))field(id).disabled=!waiting;
 }
 function schedule(){clearTimeout(timer);timer=null;if(active()&&visible()&&!pending&&!polling)timer=setTimeout(view,400);}
 async function view(){
  if(!active()||!visible()||pending||polling)return;
  const context=workspace,version=generation,revision=mutation,id=recording.id;polling=true;
  try{const result=await api('/api/native/web-sessions/record/view',{id},15000);if(!validContext(context,version)||revision!==mutation)return;const nextPreview=checkedPreview(result.preview);recording=result.recording;preview=activeStates.has(recording.state)?nextPreview:null;message='';if(!active()){clearPrivateFields();selectedElement='';}}
  catch{if(validContext(context,version)&&revision===mutation){preview=null;selectedElement='';clearPrivateFields();message=dt('Unable to load the private recorder view. Cancel and retry.','Özel kayıt görünümü yüklenemedi. İptal edip yeniden deneyin.');clearTimeout(timer);timer=null;}}
  finally{if(validContext(context,version)){polling=false;update();if(!message)schedule();}}
 }
 function pathValue(value){if(!value||value.length>1024||!value.startsWith('/')||value.startsWith('//')||value.includes('\\'))throw new Error(dt('Enter a scoped path beginning with /.','/ ile başlayan kapsam içi bir yol girin.'));return value;}
 function permitShape(value,tally,depth=0){
  if(depth>8)return false;
  if(value===null){tally.leaves++;return tally.leaves<=32;}
  if(typeof value==='string'){if(value.length>8192)tally.leaves=Infinity;else tally.leaves++;return tally.leaves<=32;}
  if(Array.isArray(value))return value.length<=32&&value.every(item=>permitShape(item,tally,depth+1));
  if(value&&typeof value==='object'){const keys=Object.keys(value);return keys.length<=32&&keys.every(key=>key.length>0&&key.length<=128&&!/[\u0000-\u001f\u007f]/.test(key)&&permitShape(value[key],tally,depth+1));}
  return false;
 }
 function permitValue(required){
  const value=field('permit').value.trim();if(!value){if(required)throw new Error(dt('Submit requires an explicit POST permit JSON.','Gönderme için açık POST izin JSON verisi gerekir.'));return undefined;}
  const permit=privateDetectionJson(value,dt('Invalid private POST permit JSON.','Geçersiz özel POST izin JSON verisi.'));
  const has=key=>Object.prototype.hasOwnProperty.call(permit,key);
  if(!permit||Array.isArray(permit)||typeof permit!=='object'||Object.keys(permit).some(key=>!['path','encoding','fields','body'].includes(key))||!['form','json','multipart'].includes(permit.encoding)||has('fields')===has('body'))throw new Error(dt('Use permit path, form/json/multipart encoding and exactly one of fields or body.','İzin için path, form/json/multipart encoding ve fields ya da body seçeneklerinden tam olarak birini kullanın.'));
  if(has('fields')){
   if(!permit.fields||Array.isArray(permit.fields)||typeof permit.fields!=='object'||!Object.keys(permit.fields).length||Object.values(permit.fields).some(value=>value!==null&&typeof value!=='string'))throw new Error(dt('Use explicit null/string fields.','Açık null/metin fields kullanın.'));
  }else{
   const tally={leaves:0};if(permit.encoding!=='json'||!permit.body||typeof permit.body!=='object'||!permitShape(permit.body,tally)||!tally.leaves)throw new Error(dt('Declared body requires json encoding and nested null/string leaves.','Tanımlı body, json encoding ve iç içe null/metin yaprakları gerektirir.'));
  }
  pathValue(permit.path);return permit;
 }
 function commandValue(type){
  if(type==='navigate')return {type,path:pathValue(field('path').value.trim())};
  const index=field('control').value,control=index!==''?preview?.controls[Number(index)]:null;if(!control)throw new Error(dt('Select a visible control.','Görünür bir kontrol seçin.'));
  if(type==='fill')return {type,element:control.element,value:{source:'literal',value:field('value').value}};
  const permit=permitValue(type==='submit');return {type,element:control.element,...(permit?{permit}:{})};
 }
 async function action(type){
  if(pending&&type!=='cancel')return;
  if(type==='cancel'){reset();update();return;}
  let body,context=detectionContext(),version=generation;
  try{
   if(type==='start'){
    if(active())return;
    if(workspace&&workspace!==context)reset();
    const start=pathValue(field('start').value.trim());body={session:buildWebSessionRequest(),start};if(recording)void cancelRemote(recording.id,workspace);workspace=context;generation++;version=generation;preview=null;recording=null;selectedElement='';clearPrivateFields();
   }else{
    if(!recording||!validContext(context,version))return;
    if(type==='replay'){if(recording.state!=='ready')return;body={id:recording.id};}
    else if(type==='finish'){if(recording.state!=='waiting'||!Number(recording.steps))return;body={id:recording.id,sequence:recording.sequence};}
    else{if(recording.state!=='waiting'||Number(recording.steps||0)>=8)return;try{body={id:recording.id,sequence:recording.sequence,command:commandValue(type)};}finally{clearPrivateFields();}}
   }
   mutation++;pending=true;message=dt('Working…','İşleniyor…');clearTimeout(timer);if(type!=='start'&&type!=='replay'){clearPrivateFields();preview=null;selectedElement='';}update();
   const operation=type==='start'?'start':type==='finish'?'finish':type==='replay'?'replay':'command';
   const result=await api('/api/native/web-sessions/record/'+operation,body,40000);
   if(!validContext(context,version)){if(type==='start'&&result.recording?.id)void cancelRemote(result.recording.id,context);return;}
   if(result.recording)recording=result.recording;
   if(operation==='command'){preview=null;selectedElement='';}
   if(operation==='replay'){message=dt('Replay completed; native protected GET verification is required for a ready session.','Yeniden oynatma tamamlandı; hazır oturum için yerel korumalı GET doğrulaması gerekir.');await refreshDetection();if(validContext(context,version)){const draft=captureDetectionDraft();render();restoreDetectionDraft(draft);}}
   else message='';
  }catch{if(context===detectionContext()&&version===generation)message=dt('Recorder action failed. Check the scoped path, selected control and explicit POST permit.','Kayıt işlemi başarısız. Kapsam içi yolu, seçilen kontrolü ve açık POST iznini kontrol edin.');}
  finally{if(context===detectionContext()&&version===generation){pending=false;update();schedule();}}
 }
 window.webRecorderPanel=()=>{
  if(workspace&&workspace!==detectionContext())reset();
  return `<details class="space-top web-recorder" id="web-recorder"><summary>${dt('Record a live browser login','Canlı tarayıcı girişi kaydet')}</summary><p>${dt('Uses the session fields above and up to 8 explicit steps. Preview pixels, control references and typed values stay private in memory. Finish always verifies the protected GET configured above. Replay requires a separate click after verification.','Yukarıdaki oturum alanlarını ve en fazla 8 açık adımı kullanır. Önizleme pikselleri, kontrol başvuruları ve yazılan değerler bellekte özel kalır. Bitirme her zaman yukarıdaki korumalı GET yolunu doğrular. Yeniden oynatma, doğrulamadan sonra ayrı bir tıklama gerektirir.')}</p><div class="field"><label for="web-recorder-start">${dt('Login start path','Giriş başlangıç yolu')}</label><input id="web-recorder-start" value="/app/login" maxlength="1024" autocomplete="off"></div><div class="actions"><button type="button" class="button primary" data-web-recorder-action="start">${dt('Start recording','Kaydı başlat')}</button><button type="button" class="button" data-web-recorder-action="cancel" disabled>${dt('Cancel and clear','İptal et ve temizle')}</button></div><p id="web-recorder-status" role="status" aria-live="polite"></p><div id="web-recorder-preview" class="web-recorder-preview">${previewHtml()}</div><div class="field"><label for="web-recorder-control">${dt('Visible control · tag, kind, label and selector','Görünür kontrol · etiket, tür, ad ve seçici')}</label><select id="web-recorder-control" disabled>${optionsHtml()}</select></div><div class="field"><label for="web-recorder-value">${dt('Private fill value','Özel doldurma değeri')}</label><input id="web-recorder-value" type="password" maxlength="8192" autocomplete="new-password" disabled></div><div class="field"><label for="web-recorder-permit">${dt('Explicit one-use POST permit JSON (required for submit; optional for click)','Açık tek kullanımlık POST izin JSON verisi (gönderme için zorunlu; tıklama için isteğe bağlı)')}</label><textarea id="web-recorder-permit" rows="4" maxlength="32768" autocomplete="off" spellcheck="false" disabled placeholder='{"path":"/app/login","encoding":"form","fields":{"username":null,"password":null}}'></textarea><small>${dt('No POST is inferred. Enter every allowed field explicitly; null permits the submitted value, a string requires that exact value.','Hiçbir POST izni tahmin edilmez. İzin verilen her alanı açıkça girin; null gönderilen değere, metin ise yalnızca o değere izin verir.')}</small></div><div class="actions">${[['fill','Fill','Doldur'],['click','Click','Tıkla'],['submit','Submit with permit','İzinle gönder']].map(([type,en,tr])=>`<button type="button" class="button" data-web-recorder-action="${type}" disabled>${dt(en,tr)}</button>`).join('')}</div><div class="field"><label for="web-recorder-path">${dt('Navigate to scoped GET path','Kapsam içi GET yoluna git')}</label><input id="web-recorder-path" maxlength="1024" autocomplete="off" disabled></div><div class="actions"><button type="button" class="button" data-web-recorder-action="navigate" disabled>${dt('Navigate','Git')}</button><button type="button" class="button primary" data-web-recorder-action="finish" disabled>${dt('Finish and verify protected GET','Bitir ve korumalı GET doğrula')}</button><button type="button" class="button" data-web-recorder-action="replay" disabled>${dt('Replay verified login','Doğrulanmış girişi yeniden oynat')}</button></div></details>`;
 };
 window.webRecorderReset=reset;
 window.webRecorderLifecycle=()=>{if(workspace&&(workspace!==detectionContext()||page!=='nvd'||!document.getElementById('web-recorder'))){reset();return;}update();schedule();};
 document.addEventListener('click',event=>{const button=event.target.closest('[data-web-recorder-action]');if(!button||button.disabled)return;event.preventDefault();void action(button.dataset.webRecorderAction);});
 document.addEventListener('change',event=>{if(event.target.id==='web-recorder-control'){const control=preview?.controls[Number(event.target.value)];selectedElement=event.target.value!==''&&control?elementKey(control.element):'';update();}});
 document.addEventListener('toggle',event=>{const target=event.target;if(target.id==='web-recorder'||target.matches?.('.web-session-panel')||target.querySelector?.('#web-recorder')){if(!visible()&&(recording||pending)){reset();update();}else{update();schedule();}}},true);
 document.addEventListener('visibilitychange',()=>{if(document.hidden){clearTimeout(timer);timer=null;}else schedule();});
 window.addEventListener('pagehide',reset);
 window.addEventListener('hashchange',()=>{if(page!=='nvd')reset();});
})();
