// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const smbCategories=[
 ['private_key_labels','Private-key labels','Özel anahtar etiketleri'],
 ['credential_field_labels','Credential field labels','Kimlik bilgisi alanı etiketleri'],
 ['contact_field_labels','Contact field labels','İletişim alanı etiketleri']
];
let smbScope='',smbTask='',smbPostureResult=null,smbLocalResult=null,smbPage=0,smbPending='';
function smbText(en,tr){return state.settings.language==='tr'?tr:en;}
function resetSmbReview(){
 smbScope='';smbTask='';smbPostureResult=null;smbLocalResult=null;smbPage=0;smbPending='';
}
function smbReviewView(){
 return heading('SMB review','Review recorded SMB negotiation and inspect selected local text files.')+
  `<section class="panel"><header class="panel-header"><h2>${smbText('Recorded SMB posture','Kayıtlı SMB güvenlik durumu')}</h2></header>
  <div class="panel-body"><form id="smb-posture-form">
   <p>${smbText('Filter saved dialect, capability and signing observations. The IP scope applies to recorded endpoints.','Kayıtlı lehçe, yetenek ve imzalama gözlemlerini filtreleyin. IP kapsamı kayıtlı uç noktalara uygulanır.')}</p>
   <div class="field-row"><div class="field"><label for="smb-scope">${smbText('IP or subnet filter','IP veya alt ağ filtresi')}</label><input id="smb-scope" name="scope" maxlength="2048" placeholder="192.0.2.0/24" value="${attr(smbScope)}"></div>
   <div class="field"><label for="smb-task">${smbText('Source scan','Kaynak tarama')}</label><select id="smb-task" name="task_id"><option value="">${smbText('Latest per endpoint','Uç nokta başına son kayıt')}</option>${state.tasks.map(task=>`<option value="${attr(task.id)}" ${smbTask===task.id?'selected':''}>${esc(task.name)}</option>`).join('')}</select></div></div>
   <button class="button primary" type="submit">${smbText('Review saved observations','Kayıtlı gözlemleri incele')}</button>
   <p id="smb-posture-status" role="status" aria-live="polite"></p>
  </form>${smbPostureResult?smbPostureHtml(smbPostureResult):''}</div></section>
  <section class="panel space-top"><header class="panel-header"><h2>${smbText('Local text review','Yerel metin incelemesi')}</h2></header>
  <div class="panel-body"><form id="smb-local-form">
   <p>${smbText('Choose up to 20 UTF-8 files to count markers. File content is processed in memory.','Gösterge sayımı için en fazla 20 UTF-8 dosyası seçin. Dosya içeriği bellekte işlenir.')}</p>
   <div class="field"><label for="smb-files">${smbText('Local text files','Yerel metin dosyaları')}</label><input id="smb-files" name="files" type="file" multiple required></div>
   <div class="field-row"><div class="field"><label for="smb-keyword">${smbText('Search phrase','Aranacak ifade')}</label><input id="smb-keyword" name="keyword" maxlength="160"></div>
   <div class="field"><label for="smb-extensions">${smbText('File extensions','Dosya uzantıları')}</label><input id="smb-extensions" name="extensions" maxlength="220" placeholder="txt, log, csv"></div></div>
   <details class="space-top" data-view-key="smb-local-options"><summary>${smbText('Advanced marker settings','Gelişmiş gösterge ayarları')}</summary>
   ${smbCategories.map(([id,en,tr])=>`<label class="checkbox-label"><input type="checkbox" name="category" value="${id}" checked>${smbText(en,tr)}</label>`).join('')}</details>
   <button class="button primary space-top" type="submit">${smbText('Review selected files','Seçilen dosyaları incele')}</button>
   <p id="smb-local-status" role="status" aria-live="polite"></p>
  </form>${smbLocalResult?smbLocalHtml(smbLocalResult):''}</div></section>`;
}
function smbPostureHtml(report){
 const pages=Math.max(1,Math.ceil(report.observations.length/20));
 smbPage=Math.min(smbPage,pages-1);
 return `<div class="actions">${button('smb-posture-report',smbText('Download SMB report','SMB raporunu indir'),'download')}
 ${button('smb-posture-json',smbText('Download SMB JSON','SMB JSON indir'),'download')}
 ${button('smb-posture-csv',smbText('Download SMB CSV','SMB CSV indir'),'download')}</div>
 ${report.limited?`<p class="notice">${smbText('Result limit reached. Narrow the IP scope or select a specific task.','Sonuç sınırına ulaşıldı. IP kapsamını daraltın veya bir tarama seçin.')}</p>`:''}
 ${report.observations.length?report.observations.slice(smbPage*20,(smbPage+1)*20).map(row=>`<details class="space-top" data-view-key="${attr(JSON.stringify(['smb',row.task_id,row.host,row.port]))}">
  <summary><strong class="mono">${esc(row.host)} · ${esc(row.port)}</strong> · ${esc(row.task_name)}</summary>
  <p>${date(row.observed_at)} · ${esc(tr(row.task_status))}</p>${smbCheckEvidence(row)}
  </details>`).join(''):`<p>${smbText('No SMB negotiation observations in this scope.','Bu kapsamda SMB müzakere kaydı yok.')}</p>`}
 ${pages>1?`<div class="panel-footer"><span>${smbPage+1} / ${pages}</span><div class="actions">${button('smb-page',tr('Previous'),'arrow',false,`data-delta="-1" ${smbPage===0?'disabled':''}`)}${button('smb-page',tr('Next'),'arrow',false,`data-delta="1" ${smbPage+1===pages?'disabled':''}`)}</div></div>`:''}`;
}
function smbCheckEvidence(row){
 return Object.values(row.checks).map(check=>`<h3>${esc(check.title)}</h3><p>${esc(check.status)} · ${esc(check.evidence)}</p>
 <dl>${Object.entries(check.details||{}).map(([label,values])=>`<dt>${esc(label)}</dt><dd>${esc(values.join(' · '))}</dd>`).join('')}</dl>`).join('');
}
function smbLocalHtml(report){
 return `<p>${esc(report.inspected)} ${smbText('reviewed','incelendi')} · ${esc(report.skipped)} ${smbText('filtered out','filtrelendi')}</p>
 ${report.files.length?table([smbText('File','Dosya'),smbText('Phrase occurrences','İfade eşleşmeleri'),smbText('Indicators','Göstergeler')],report.files.map(file=>`<tr><td>${esc(file.name)}</td><td>${esc(file.matches)}</td><td>${
 smbCategories.filter(([id])=>Object.hasOwn(file.indicators,id)).map(([id,en,tr])=>`<div>${smbText(en,tr)} · ${esc(file.indicators[id])}</div>`).join('')||'—'}</td></tr>`),'analysis-record-table'):''}
 ${button('smb-local-json',smbText('Download local review summary','Yerel inceleme özetini indir'),'download')}`;
}
async function smbLocalInput(form){
 const files=Array.from(form.elements.files.files);
 if(!files.length||files.length>20||files.some(file=>file.size>256*1024)||files.reduce((total,file)=>total+file.size,0)>1024*1024){
  throw new Error(smbText('Choose up to 20 files, 256 KiB each and 1 MiB total.','En fazla 20 dosya seçin. Dosya başına 256 KiB, toplamda 1 MiB sınırı vardır.'));
 }
 const decoder=new TextDecoder('utf-8',{fatal:true});
 const selected=[];
 for(const file of files){
  let text;
  try{text=decoder.decode(await file.arrayBuffer());}
  catch{throw new Error(smbText('Every selected file must be valid UTF-8 text.','Seçilen her dosya geçerli UTF-8 metni olmalıdır.'));}
  selected.push({name:file.name,text});
 }
 return {files:selected,keyword:form.elements.keyword.value,extensions:form.elements.extensions.value.split(/[\s,]+/).filter(Boolean),
  categories:[...form.querySelectorAll('[name=category]:checked')].map(input=>input.value)};
}
document.addEventListener('submit',async event=>{
 const form=event.target;
 const posture=form.id==='smb-posture-form';
 if(!posture&&form.id!=='smb-local-form')return;
 event.preventDefault();
 if(smbPending)return;
 const generation=refreshGeneration,workspace=currentWorkspaceId();
 const current=()=>generation===refreshGeneration&&workspace===currentWorkspaceId();
 const submit=form.querySelector('[type=submit]'),status=form.querySelector('[role=status]');
 smbPending=form.id;
 submit.disabled=true;
 status.textContent=smbText('Preparing review…','İnceleme hazırlanıyor…');
 try{
  const request=posture?{scope:form.elements.scope.value,task_id:form.elements.task_id.value||null}:await smbLocalInput(form);
  if(!current()||!form.isConnected)return;
  const result=await api(posture?'/api/smb/posture':'/api/smb/local-review',request);
  if(!current())return;
  if(posture){
   smbScope=request.scope;smbTask=request.task_id||'';smbPostureResult=result;smbPage=0;
  }else{
   form.elements.files.value='';
   smbLocalResult=result;
  }
  if(page==='smb-review'){
   smbPending='';
   document.activeElement?.blur();
   render();
  }
 }catch(error){
  if(current()&&form.isConnected)status.textContent=error.message;
 }finally{
  if(current()){smbPending='';submit.disabled=false;}
 }
});
function smbPostureDocument(report){
 const title=smbText('SMB posture report','SMB güvenlik durumu raporu');
 const observations=report.observations.map(row=>`<section><h2>${esc(row.host)} · ${esc(row.port)}</h2><p>${esc(row.task_name)} · ${esc(date(row.observed_at))}</p>${smbCheckEvidence(row)}</section>`).join('');
 return `<!doctype html><html lang="${state.settings.language==='tr'?'tr':'en'}"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>${esc(title)}</title><style>body{margin:2rem auto;max-width:70rem;padding:0 1rem;font:16px system-ui;color:#17312c}section{border-top:1px solid #d0d9d5;padding:1rem 0;break-inside:avoid}dd{overflow-wrap:anywhere}dt{font-weight:600}</style><h1>${esc(title)}</h1><p>${esc(report.scope||smbText('All recorded endpoints','Tüm kayıtlı uç noktalar'))}</p>${report.limited?`<p>${smbText('Result limit reached.','Sonuç sınırına ulaşıldı.')}</p>`:''}${observations}</html>`;
}
function smbReviewAction(element){
 const action=element.dataset.action;
 if(action==='smb-page'){smbPage=Math.max(0,smbPage+Number(element.dataset.delta));render();return true;}
 if(action==='smb-posture-report'&&smbPostureResult){download('cumo-smb-posture.html','text/html;charset=utf-8',smbPostureDocument(smbPostureResult));return true;}
 if(action==='smb-posture-json'&&smbPostureResult){download('cumo-smb-posture.json','application/json',JSON.stringify(smbPostureResult,null,2));return true;}
 if(action==='smb-posture-csv'&&smbPostureResult){
  const fields=['Host','TCP port','Source task','Observed at (Unix seconds)','Check','Status','Evidence','Details'];
  const rows=smbPostureResult.observations.flatMap(row=>Object.values(row.checks).map(check=>[
   row.host,row.port,row.task_id,row.observed_at,check.id,check.status,check.evidence,JSON.stringify(check.details||{})
  ]));
  download('cumo-smb-posture.csv','text/csv;charset=utf-8',[fields,...rows].map(row=>row.map(csvCell).join(',')).join('\r\n'));
  return true;
 }
 if(action==='smb-local-json'&&smbLocalResult){download('cumo-local-text-review.json','application/json',JSON.stringify(smbLocalResult,null,2));return true;}
 return false;
}
