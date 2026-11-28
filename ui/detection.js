// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
let detectionRunning=false,detectionRequestGeneration=0;
let detectionData=null,detectionWorkspace='',detectionLoading=false,detectionMessage='',detectionCatalog=null,detectionNextOffset=0,detectionPackageEndpoint='';
function dt(en,trText){return state.settings.language==='tr'?trText:en;}
function detectionContext(){return typeof currentWorkspaceId==='function'?currentWorkspaceId():'';}
function detectionReassessmentText(status){
 if(!status)return '';
 if(!status.pending)return dt('Stored observations are evaluated against the current catalog.','Kayıtlı gözlemler geçerli katalogla değerlendirildi.');
 if(status.waiting_for==='workspace_busy')return dt('Offline reassessment will run when scans and verification finish.','Taramalar ve doğrulama bittiğinde çevrimdışı değerlendirme çalışacak.');
 if(status.waiting_for==='catalog_updating')return dt('Offline reassessment will run after the NVD update.','NVD güncellemesinden sonra çevrimdışı değerlendirme çalışacak.');
 return dt('Offline reassessment is pending for the current catalog or inventory.','Geçerli katalog veya envanter için çevrimdışı değerlendirme bekliyor.');
}
function detectionReportTiming(r){
 const label=value=>value==='stale'?dt('refresh recommended','yenileme önerilir'):value==='unknown'?dt('freshness unknown','güncellik bilinmiyor'):'';
 const withFreshness=(timestamp,freshness)=>[date(timestamp),label(freshness)].filter(Boolean).join(' · ');
 const inventory=r.inventory_observed_at!=null?` · ${dt('Package / CPE inventory','Paket / CPE envanteri')}: ${withFreshness(r.inventory_observed_at,r.inventory_freshness)}`:'';
 return `${dt('Observed','Gözlem')}: ${withFreshness(r.observed_at,r.evidence_freshness)}${inventory} · ${dt('Evaluated','Değerlendirme')}: ${date(r.evaluated_at)} · ${esc(r.revision)}`;
}
async function refreshDetection(){
 if(detectionLoading)return;
 const context=detectionContext(),generation=detectionRequestGeneration;
 detectionLoading=true;
 try{const result=await api('/api/detection');if(generation!==detectionRequestGeneration||context!==detectionContext())return;detectionData=result;detectionWorkspace=context;}
 catch(error){if(generation===detectionRequestGeneration&&context===detectionContext())detectionMessage=error.message;}
 finally{if(generation===detectionRequestGeneration)detectionLoading=false;}
}
let detectionStatusLoading=false;
async function refreshDetectionStatus(){
 if(typeof page==='undefined'||page!=='nvd'||document.hidden||detectionRunning||detectionLoading||detectionStatusLoading||!detectionData?.reassessment||document.activeElement?.closest('#detection-panel'))return;
 const context=detectionContext(),generation=detectionRequestGeneration;
 detectionStatusLoading=true;
 try{
  const latest=await api('/api/detection/reassessment');
  if(context!==detectionContext()||generation!==detectionRequestGeneration||page!=='nvd'||!detectionData)return;
  const old=detectionData.reassessment;
  if(old.evaluated_revision!==latest.evaluated_revision||old.evaluated_at!==latest.evaluated_at)await refreshDetection();
  else if(old.revision!==latest.revision||old.pending!==latest.pending||old.waiting_for!==latest.waiting_for)detectionData.reassessment=latest;
  else return;
  if(context===detectionContext()&&generation===detectionRequestGeneration&&page==='nvd'&&!document.activeElement?.closest('#detection-panel'))render();
 }catch(error){
  if(context===detectionContext()&&generation===detectionRequestGeneration){
   detectionMessage=error.message;
   if(page==='nvd'&&!document.activeElement?.closest('#detection-panel'))render();
  }
 }finally{detectionStatusLoading=false;}
}
if(typeof window!=='undefined'&&typeof window.setInterval==='function')window.setInterval(refreshDetectionStatus,15000);
function detectionEndpoints(){return state.tasks.filter(t=>!['queued','running','paused'].includes(t.status)).flatMap(t=>t.assets.flatMap(a=>a.services.map(s=>({task_id:t.id,host:a.host,port:s.port,label:`${t.name} · ${a.host}:${s.port}`}))));}
function detectionOptions(){return detectionEndpoints().map((e,n)=>`<option value="${n}">${esc(e.label)}</option>`).join('');}
function detectionReviewOptions(){
 return detectionEndpoints().map(({task_id,host,port,label})=>
  `<option value="${attr(JSON.stringify({task_id,host,port}))}">${esc(label)}</option>`).join('');
}
function detectionReviewEndpoint(id){
 const value=document.getElementById(id)?.value;
 if(!value)throw new Error(dt('Choose a recorded endpoint.','Kayıtlı bir uç nokta seçin.'));
 return JSON.parse(value);
}
function detectionApplicabilityPanel(){
 return `<details class="space-top"><summary>${dt('CVE applicability review','CVE uygulanabilirlik incelemesi')}</summary>
 <div class="field"><label for="detection-applicability-endpoint">${dt('Endpoint to review','İncelenecek uç nokta')}</label>
 <select id="detection-applicability-endpoint">${detectionReviewOptions()}</select></div>
 <button type="button" class="button" data-detection-action="applicability">${dt('Review CVE applicability','CVE uygulanabilirliğini incele')}</button></details>`;
}
function showDetectionApplicability(result){
 const label=status=>({affected:dt('Affected','Etkileniyor'),not_affected:dt('Not affected','Etkilenmiyor'),unknown:dt('Unverified','Doğrulanamadı')})[status]||dt('Unverified','Doğrulanamadı');
 const reasons={
  'Recorded versions for this product fall outside the catalog range':dt('Recorded versions fall outside the affected range.','Kayıtlı sürümler etkilenen aralığın dışında.'),
  'An exact comparable version from structured product inventory is required':dt('A comparable version from structured inventory is required.','Yapılandırılmış envanterden karşılaştırılabilir bir sürüm gerekiyor.'),
  'Recorded product, version and applicable catalog prerequisites match':dt('Recorded product, version and prerequisites match.','Kayıtlı ürün, sürüm ve ön koşullar eşleşiyor.'),
  'Recorded inventory contradicts a catalog prerequisite':dt('Recorded inventory contradicts a catalog prerequisite.','Kayıtlı envanter bir katalog ön koşuluyla çelişiyor.'),
  'A platform or configuration prerequisite could not be verified':dt('A platform or configuration prerequisite could not be verified.','Bir platform veya yapılandırma ön koşulu doğrulanamadı.')
 };
 const rows=result.rows||[];
 const details=rows.map(row=>`<details class="ops-detail"><summary>${esc(row.cve_id)} · ${esc(row.product)} · ${esc(label(row.status))}</summary>
 <p>${esc(reasons[row.reason]||row.reason)}</p><p>${dt('Affected range','Etkilenen sürüm aralığı')} · <code>${esc(row.affected_range)}</code></p>
 ${row.evidence?.length?`<p>${dt('Recorded inventory','Kayıtlı envanter')}</p><ul>${row.evidence.map(item=>`<li><code>${esc(item)}</code></li>`).join('')}</ul>`:''}
 ${row.missing_criteria?.length?`<p>${dt('Unverified criteria','Doğrulanmamış koşullar')}</p><ul>${row.missing_criteria.map(item=>`<li><code>${esc(item)}</code></li>`).join('')}</ul>`:''}</details>`).join('');
 const counts=Object.entries(result.counts||{}).map(([status,count])=>`${esc(label(status))} ${Number(count)}`).join(' · ');
 showDialog(dialogHeader(dt('CVE applicability review','CVE uygulanabilirlik incelemesi'),`${esc(result.host)}:${Number(result.port)}`)+
 `<div class="dialog-body"><p>${dt('Source observation','Kaynak gözlem')} · ${date(result.observed_at)}</p>
 ${result.inventory_observed_at?`<p>${dt('Attached inventory observation','Ekli envanter gözlemi')} · ${date(result.inventory_observed_at)}</p>`:''}
 <p>${counts}</p>${result.catalog_complete?'':`<p>${dt('Catalog coverage is partial.','Katalog kapsamı kısmi.')}</p>`}
 ${result.total>rows.length?`<p>${dt('Showing','Gösterilen')} ${rows.length} / ${Number(result.total)}</p>`:''}
 ${details||`<p>${dt('No comparable catalog records were found for the available inventory.','Mevcut envanter için karşılaştırılabilir katalog kaydı bulunamadı.')}</p>`}</div>`, 'comparison-dialog');
}
function detectionEndpoint(){const panel=document.getElementById('detection-panel');if(panel?.dataset?.detectionWorkspace!==undefined&&panel.dataset.detectionWorkspace!==detectionContext())throw new Error(dt('Reload the selected workspace before using this form.','Bu formu kullanmadan önce seçilen çalışma alanını yeniden yükleyin.'));const n=Number(document.getElementById('detection-endpoint')?.value);const e=detectionEndpoints()[n];if(!e)throw new Error(dt('Select an observed endpoint.','Gözlemlenen bir uç nokta seçin.'));return {task_id:e.task_id,host:e.host,port:e.port};}
function detectionPanel(){
 if(detectionWorkspace!==detectionContext()){detectionData=null;detectionCatalog=null;detectionNextOffset=0;detectionMessage='';detectionWorkspace=detectionContext();}
 if(!detectionData&&!detectionLoading)refreshDetection().then(()=>{if(page==='nvd'&&!document.activeElement?.closest('#detection-panel'))render();});
 const data=detectionData||{},schedules=data.schedules||{},reports=data.reports||[];
 const findings=state.tasks.flatMap(t=>t.findings.filter(f=>f.vulnerability_id).map(f=>({task_id:t.id,finding_id:f.id,label:`${t.name} · ${f.host}:${f.port} · ${f.title}`})));
 return `<section class="panel space-top" id="detection-panel" data-detection-workspace="${attr(detectionContext())}"><div class="panel-header"><div><h2>${dt('Detection maintenance','Algılama yönetimi')}</h2><p>${dt('Reassess inventory, manage updates and collect additional evidence.','Envanteri yeniden değerlendirin, güncellemeleri yönetin ve ek kanıt toplayın.')}</p></div><button class="button" data-detection-action="refresh">${dt('Refresh status','Durumu yenile')}</button></div><div class="panel-body">
 <p role="status" aria-live="polite"${detectionMessage?' class="notice"':' hidden'}>${esc(detectionMessage)}</p>
 <div class="actions"><button class="button primary" data-detection-action="reassess">${dt('Reassess existing inventory','Mevcut envanteri yeniden değerlendir')}</button><span>${dt('Last evaluation','Son değerlendirme')}: ${date(data.evaluated_at)}</span></div>
 ${data.reassessment?`<p class="muted" role="status">${esc(detectionReassessmentText(data.reassessment))}</p>`:''}
 <details class="space-top"><summary>${dt('Feed schedules and freshness','Kaynak takvimleri ve güncellik')}</summary><form id="detection-schedules">${['nvd','kev','epss','nuclei'].map(name=>{const s=schedules[name]||{};return `<div class="field"><label for="detection-feed-${name}">${esc(name.toUpperCase())} · ${dt('interval in hours (0 disables)','saat aralığı (0 kapatır)')}</label><input id="detection-feed-${name}" name="${name}" type="number" min="0" max="720" value="${Number(s.interval_hours??24)}"><small>${dt('Attempt','Deneme')}: ${date(s.last_attempt)} · ${dt('Success','Başarılı')}: ${date(s.last_success)} ${esc(s.error||'')}</small></div>`;}).join('')}<button class="button" type="submit">${dt('Save schedules','Takvimleri kaydet')}</button></form></details>
 <details class="space-top"><summary>${dt('Software inventory and package assessment','Yazılım envanteri ve paket değerlendirmesi')}</summary><div class="field"><label for="detection-endpoint">${dt('Observed endpoint','Gözlemlenen uç nokta')}</label><select id="detection-endpoint">${detectionOptions()}</select></div><details><summary>${dt('Authenticated SSH / WinRM collection','Kimlik doğrulamalı SSH / WinRM toplama')}</summary><p>${dt('Fixed read-only package and configuration scripts on this observed endpoint only. SSH: existing agent/keys and trusted host key. WinRM: current process Kerberos identity over trusted HTTPS; IP SPN and certificate IP SAN are required for the pinned address. No passwords are submitted.','Yalnızca seçilen uç noktada sabit, salt okunur paket ve yapılandırma betikleri. SSH: mevcut agent/anahtar ve güvenilen host key. WinRM: güvenilen HTTPS üzerinden işlem hesabının Kerberos kimliği; sabit IP için SPN ve sertifikada IP SAN gerekir. Parola gönderilmez.')}</p><div class="field"><label for="detection-transport">${dt('Transport','Bağlantı')}</label><select id="detection-transport"><option value="ssh">SSH</option><option value="winrm">WinRM HTTPS</option></select></div><div class="field"><label for="detection-user">${dt('SSH username · leave empty for WinRM','SSH kullanıcı adı · WinRM için boş bırakın')}</label><input id="detection-user" maxlength="128" autocomplete="off"></div><label class="checkbox-label"><input id="detection-configuration" type="checkbox">${dt('Also read fixed SSH / SMB signing / RDP NLA settings','Sabit SSH / SMB signing / RDP NLA ayarlarını da oku')}</label><label class="checkbox-label"><input id="detection-authorized" type="checkbox">${dt('I authorize authenticated collection on the selected endpoint.','Seçilen uç noktada kimlik doğrulamalı toplamaya yetkiliyim.')}</label><div class="actions space-top"><button class="button" data-detection-action="collect">${dt('Collect inventory and selected checks','Envanteri ve seçilen kontrolleri topla')}</button></div></details><div class="field"><label for="detection-sbom">${dt('CycloneDX / SPDX JSON','CycloneDX / SPDX JSON')}</label><input type="file" id="detection-sbom" accept=".json,application/json"></div><div class="actions"><button class="button" data-detection-action="sbom">${dt('Import SBOM','SBOM içe aktar')}</button><button class="button" data-detection-action="packages">${dt('Assess next 8 packages with OSV','Sonraki 8 paketi OSV ile değerlendir')}</button></div> ${(data.inventory||[]).map(i=>`<p>${esc(i.host)}:${i.port} · ${esc(i.source)} · ${i.packages.length} ${dt('packages','paket')} · ${i.cpes.length} CPE · ${date(i.observed_at)} · ${i.skipped} ${dt('components without package mapping','paket eşlemesi olmayan bileşen')}</p>`).join('')}</details>
 <details class="space-top"><summary>${dt('Candidate verification','Aday doğrulama')}</summary><div class="field"><label for="detection-finding">${dt('CVE candidate','CVE adayı')}</label><select id="detection-finding">${findings.map((f,n)=>`<option value="${n}">${esc(f.label)}</option>`).join('')}</select></div><div class="field"><label for="detection-rule">${dt('Optional independent exposure rule','İsteğe bağlı bağımsız maruziyet kuralı')}</label><input id="detection-rule" placeholder="${attr(dt('Empty: refresh product/version evidence','Boş: ürün/sürüm kanıtını yenile'))}" maxlength="160"></div><button class="button" data-detection-action="verify">${dt('Verify evidence','Kanıtı doğrula')}</button><p>${dt('Exposure verification records its rule revision separately and does not confirm CVE exploitability.','Maruziyet doğrulaması kural sürümünü ayrı kaydeder; CVE sömürülebilirliğini doğrulamaz.')}</p></details>
 <details class="space-top"><summary>${dt('Authenticated API and role checks','Oturumlu API ve rol kontrolleri')}</summary><p>${dt('Uses the observed endpoint selected above. Role collection uses concrete same-origin GET paths; a selected session may also run its explicit refresh steps. Redirects are not followed. Values stay in memory. Limits: 20 GET paths, 32 KiB per response, 80 attempts and 90 seconds including session maintenance.','Yukarıda seçilen uç noktayı kullanır. Rol toplama aynı kaynaktaki somut yollara GET gönderir; seçilen oturum kendi açık yenileme adımlarını da çalıştırabilir. Yönlendirmeler izlenmez. Değerler bellekte kalır. Sınırlar: 20 GET yolu, yanıt başına 32 KiB; oturum bakımı dahil 80 deneme ve 90 saniye.')}</p><div class="field"><label for="detection-scheme">HTTP(S)</label><select id="detection-scheme"><option value="https">HTTPS</option><option value="http">HTTP · ${dt('loopback','yerel')}</option></select></div><div class="field"><label for="detection-roles">${dt('Roles JSON: name and authorization, cookie or session_id','Roller JSON: name ve authorization, cookie veya session_id')}</label><textarea id="detection-roles" rows="4" autocomplete="off" spellcheck="false" placeholder='[{"name":"admin","authorization":"Bearer …"}]'></textarea></div><div class="field"><label for="detection-routes">${dt('GET routes JSON: path and denied_roles','GET yolları JSON: path ve denied_roles')}</label><textarea id="detection-routes" rows="4" spellcheck="false" placeholder='[{"path":"/api/users","denied_roles":["anonymous","viewer"]}]'></textarea></div><div class="field"><label for="detection-openapi">OpenAPI / Swagger JSON</label><input id="detection-openapi" type="file" accept=".json,application/json"></div><div class="actions"><button class="button" data-detection-action="openapi">${dt('Preview GET routes','GET yollarını önizle')}</button><button class="button primary" data-detection-action="web">${dt('Run API assessment','API değerlendirmesini çalıştır')}</button></div>
 ${webSessionPanel(data.web_sessions||[])}
 ${(data.web_reports||[]).slice(-10).reverse().map(r=>`<details><summary>${esc(r.host)}:${r.port} · ${date(r.assessed_at)}</summary>${r.transport?`<p>${dt('Pinned, verified session transport','Sabit adresli, doğrulanmış oturum bağlantısı')} · ${Number(r.requests||0)} ${dt('attempts','deneme')} · ${Number(r.bytes||0)} B · ${Number(r.unknown_bytes||0)} B ${dt('unassessed reserve','değerlendirilemeyen sınır')}</p>`:''}${nativeApiRoleInventory(r)}${r.checks.map(c=>`<p><strong>${esc(c.outcome)}</strong> · ${esc(c.role)} · ${esc(c.path)} · HTTP ${c.status_code??'—'}<br>${esc(c.reason)}</p>`).join('')}</details>`).join('')}</details>
 ${detectionApplicabilityPanel()}
 ${detectionVexPanel(data)}
 <details class="space-top"><summary>${dt('Detection coverage and evidence outcomes','Algılama kapsamı ve kanıt sonuçları')} · ${reports.length}</summary><p>${dt('No match applies only to supported checks. Missing evidence and transport errors do not establish safety. The most recent 200 results are shown.','Eşleşme yok sonucu yalnızca desteklenen kontroller için geçerlidir. Eksik kanıt ve bağlantı hataları güvenli olunduğunu göstermez. Son 200 sonuç gösterilir.')}</p>${reports.slice(0,200).map(r=>`<details><summary>${esc(r.outcome)} · ${esc(r.host)}:${r.port} · ${esc(r.engine)}</summary><p>${esc(r.reason)}</p><small>${detectionReportTiming(r)}</small></details>`).join('')}</details>
 </div></section>`;
}
async function detectionReadFile(id){const file=document.getElementById(id)?.files?.[0];if(!file)throw new Error(dt('Select a JSON file.','Bir JSON dosyası seçin.'));if(file.size>7*1024*1024)throw new Error(dt('File exceeds 7 MiB.','Dosya 7 MiB sınırını aşıyor.'));return JSON.parse(await file.text());}
let detectionVexResult=null;
const vexEndpointKey=endpoint=>JSON.stringify([endpoint.task_id,endpoint.host,endpoint.port]);
function detectionVexKey(data,endpoint){
 const inventory=(data.inventory||[]).find(i=>vexEndpointKey(i)===vexEndpointKey(endpoint));
 return JSON.stringify([data.vex_documents?.map(d=>d.digest)||[],inventory?.observed_at,
  inventory?.packages?.map(p=>p.purl).filter(Boolean)||[]]);
}
function detectionVexPanel(data){
 const documents=data.vex_documents||[];
 const saved=detectionVexResult;
 const result=saved&&saved.generation===detectionRequestGeneration&&saved.workspace===detectionContext()&&
  saved.key===detectionVexKey(data,saved.endpoint)?saved.result:null;
 const statuses={
  affected:dt('Publisher reports affected','Üretici etkilendiğini bildiriyor'),
  fixed:dt('Publisher reports fixed','Üretici düzeltildiğini bildiriyor'),
  not_affected:dt('Publisher reports not affected','Üretici etkilenmediğini bildiriyor'),
  under_investigation:dt('Under investigation','İnceleniyor')
 };
 return `<details class="space-top"><summary>${dt('Reviewed OpenVEX advisories','İncelenmiş OpenVEX bildirimleri')} · ${documents.length}</summary>
 <p>${dt('Assertions match the exact versioned package URL in the attached inventory, including its qualifiers. Review the source before import. Advisory results leave existing findings and decisions intact.','Beyanlar ekli envanterdeki sürümlü paket URL’siyle, niteleyicileri dahil birebir eşleşir. İçe aktarmadan önce kaynağı inceleyin. Bildirim sonuçları mevcut bulguları ve kararları korur.')}</p>
 <div class="field"><label for="detection-vex-file">${dt('OpenVEX v0.2.0 JSON (up to 1 MiB)','OpenVEX v0.2.0 JSON (en fazla 1 MiB)')}</label><input id="detection-vex-file" type="file" accept=".json,application/json"></div>
 <label class="checkbox-label"><input id="detection-vex-reviewed" type="checkbox">${dt('I reviewed the publisher and source of this advisory.','Bu bildirimin yayıncısını ve kaynağını inceledim.')}</label>
 <div class="field"><label for="detection-vex-endpoint">${dt('Endpoint for advisory matching','Bildirim eşleştirilecek uç nokta')}</label>
 <select id="detection-vex-endpoint">${detectionReviewOptions()}</select></div>
 <div class="actions space-top"><button class="button" data-detection-action="vex-import">${dt('Import reviewed advisory','İncelenen bildirimi içe aktar')}</button><button class="button" data-detection-action="vex-assess" ${documents.length?'':'disabled'}>${dt('Match advisories for selected endpoint','Seçili uç nokta için bildirimleri eşleştir')}</button></div>
 ${documents.map(d=>`<article class="log-row"><strong data-no-translate>${esc(d.author)}</strong><span data-no-translate>${esc(d.id)}</span><small>${esc(d.timestamp)} · v${Number(d.version)} · ${Number(d.assertions)} ${dt('assertions','beyan')}</small><button class="button" data-detection-action="vex-remove" data-document="${attr(d.id)}" data-digest="${attr(d.digest)}">${dt('Remove advisory','Bildirimi kaldır')}</button></article>`).join('')}
 ${result?`<div aria-live="polite"><h3>${dt('Advisory matches','Bildirim eşleşmeleri')} · <span data-no-translate>${esc(saved.endpoint.host)}:${Number(saved.endpoint.port)}</span></h3>
 <p>${dt('Inventory observation','Envanter gözlemi')} · ${date(result.observed_at)} · ${Number(result.assessment.exact_inventory_ids)} ${dt('exact package identifiers','birebir paket kimliği')}</p>
 ${result.assessment.rows.length?result.assessment.rows.map(row=>`<details><summary><span data-no-translate>${esc(row.cve)} · ${esc(row.package_id)}</span> · ${esc(row.conflict?dt('Conflicting assertions','Çelişkili beyanlar'):statuses[row.status]||row.status)}</summary>
 ${row.sources.map(source=>`<p><strong>${esc(statuses[source.status]||source.status)}</strong> · <span data-no-translate>${esc(source.author)} · ${esc(source.document_id)} · ${esc(source.timestamp)}</span>${source.rationale?`<br><span data-no-translate>${esc(source.rationale)}</span>`:''}</p>`).join('')}
 ${row.source_count>row.sources.length?`<p>${Number(row.source_count)} ${dt('total assertions','toplam beyan')}</p>`:''}</details>`).join(''):`<p>${dt('No exact advisory match. Coverage remains unknown.','Birebir bildirim eşleşmesi yok. Kapsam bilinmiyor.')}</p>`}
 ${result.assessment.truncated?`<p>${dt('Showing the first 100 matches. Total','İlk 100 eşleşme gösteriliyor. Toplam')} · ${Number(result.assessment.total)}</p>`:''}</div>`:''}
 </details>`;
}
document.addEventListener('change',event=>{
 if(event.target.id==='detection-vex-file')document.getElementById('detection-vex-reviewed').checked=false;
});
document.addEventListener('submit',async event=>{if(event.target.id!=='detection-schedules')return;event.preventDefault();const body={};for(const name of ['nvd','kev','epss','nuclei'])body[name]={interval_hours:Number(event.target.elements[name].value)};await detectionRun(()=>api('/api/detection/schedules',body));});
async function detectionRun(work){if(detectionRunning)return;detectionRunning=true;const context=detectionContext();try{detectionMessage=dt('Working…','İşleniyor…');const result=await work();if(context!==detectionContext())return;detectionMessage=JSON.stringify(result);await refreshDetection();await refresh();}catch(error){if(context===detectionContext())detectionMessage=error.message;}finally{detectionRunning=false;if(context===detectionContext()&&page==='nvd'){document.activeElement?.blur();render();}}}
document.addEventListener('click',async event=>{
 const el=event.target.closest('[data-detection-action]');if(!el?.dataset?.detectionAction)return;event.preventDefault();if(el.disabled)return;el.disabled=true;
 if(el.dataset.detectionAction==='session-scan'){try{prepareNativeSessionDiscovery(el.dataset.session);}catch(error){toast(error.message);}finally{el.disabled=false;}return;}
 if(el.dataset.detectionAction==='session-revoke'){el.disabled=false;confirmRevokeWebSession(el.dataset.session);return;}
 if(el.dataset.detectionAction==='session-revoke-confirm'){dialog.close();await revokeWebSession(el);return;}
 if(el.dataset.detectionAction==='applicability'){
  const context=detectionContext(),generation=detectionRequestGeneration;
  try{
   const result=await api('/api/detection/applicability',detectionReviewEndpoint('detection-applicability-endpoint'),120000);
   if(context===detectionContext()&&generation===detectionRequestGeneration&&page==='nvd')showDetectionApplicability(result);
  }catch(error){
   if(context===detectionContext()&&generation===detectionRequestGeneration)toast(error.message);
  }finally{el.disabled=false;}
  return;
 }
 await detectionRun(async()=>{switch(el.dataset.detectionAction){
 case 'refresh': await refreshDetection();return {ok:true};
 case 'reassess':return api('/api/detection/reassess',{},120000);
 case 'vex-import':{
  const confirmation=document.getElementById('detection-vex-reviewed');
  const file=document.getElementById('detection-vex-file').files[0];
  if(!file||file.size>1024*1024||!confirmation.checked)throw new Error(dt('Select an OpenVEX JSON file up to 1 MiB and confirm the source review.','En fazla 1 MiB olan bir OpenVEX JSON dosyası seçin ve kaynak incelemesini onaylayın.'));
  const context=detectionContext(),generation=detectionRequestGeneration;
  const raw=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
  if(context!==detectionContext()||generation!==detectionRequestGeneration)return {discarded:true};
  const result=await api('/api/detection/vex/import',{reviewed:true,document:raw});
  confirmation.checked=false;
  detectionVexResult=null;
  return {assertions:result.document.assertions,skipped:result.skipped};
 }
 case 'vex-remove':{
  const result=await api('/api/detection/vex/remove',{id:el.dataset.document,digest:el.dataset.digest});
  detectionVexResult=null;
  return result;
 }
 case 'vex-assess':{
  const endpoint=detectionReviewEndpoint('detection-vex-endpoint'),workspace=detectionContext(),generation=detectionRequestGeneration;
  const key=detectionVexKey(detectionData||{},endpoint);
  const result=await api('/api/detection/vex/assess',endpoint);
  if(workspace!==detectionContext()||generation!==detectionRequestGeneration)return {discarded:true};
  detectionVexResult={workspace,generation,endpoint,key,result};
  return {matches:result.assessment.total};
 }
 case 'collect':return api('/api/detection/inventory/collect',{...detectionEndpoint(),transport:document.getElementById('detection-transport').value,username:document.getElementById('detection-user').value.trim(),configuration:document.getElementById('detection-configuration').checked,authorized:document.getElementById('detection-authorized').checked},60000);
 case 'sbom':{const endpoint=detectionEndpoint();return api('/api/detection/inventory/import',{...endpoint,document:await detectionReadFile('detection-sbom')},120000);}
 case 'packages':{const endpoint=detectionEndpoint(),key=JSON.stringify(endpoint);if(key!==detectionPackageEndpoint){detectionPackageEndpoint=key;detectionNextOffset=0;}const result=await api('/api/detection/packages/assess',{...endpoint,offset:detectionNextOffset},300000);if(result.next_offset!=null)detectionNextOffset=result.next_offset;else detectionNextOffset=0;return result;}
 case 'verify':{const findings=state.tasks.flatMap(t=>t.findings.filter(f=>f.vulnerability_id).map(f=>({task_id:t.id,finding_id:f.id})));const f=findings[Number(document.getElementById('detection-finding').value)];if(!f)throw new Error(dt('Select a candidate.','Bir aday seçin.'));const rule=document.getElementById('detection-rule').value.trim();return api('/api/detection/verify',{...f,...(rule?{rule_id:rule}:{})},120000);}
 case 'openapi':{const context=detectionContext();const spec=await detectionReadFile('detection-openapi');const result=await api('/api/detection/openapi/preview',spec);if(context!==detectionContext())return {discarded:true};document.getElementById('detection-routes').value=JSON.stringify(result.routes.slice(0,20),null,2);detectionCatalog=result.catalog;return {routes:result.routes.length,selected:Math.min(20,result.routes.length),declared_operations:result.catalog.operations.length,omitted:result.catalog.omitted,blocked_refs:result.catalog.blocked_refs};}
 case 'session-create':return createWebSession();
 case 'session-refresh':return api('/api/native/web-sessions/refresh',{id:el.dataset.session},40000);
 case 'session-use':return useWebSession(el.dataset.session);
 case 'web':{const input=document.getElementById('detection-roles');const roles=privateDetectionJson(input.value,dt('Invalid private role JSON.','Geçersiz özel rol JSON verisi.'));const routes=JSON.parse(document.getElementById('detection-routes').value||'[]');const body={...detectionEndpoint(),scheme:document.getElementById('detection-scheme').value,roles,routes,api_catalog:detectionCatalog};input.value='';return api('/api/detection/web/assess',body,120000);}
 default:throw new Error('Unknown detection action');
 }});
});

function captureDetectionDraft(){const panel=document.getElementById('detection-panel');if(!panel||panel.dataset?.detectionWorkspace!==detectionContext())return null;return {workspace:panel.dataset.detectionWorkspace,values:Array.from(panel.querySelectorAll('input:not([type="file"]),select,textarea')).filter(e=>e.id&&!e.closest('#web-recorder')).map(e=>[e.id,e.value,e.type==='checkbox'?e.checked:null]),open:Array.from(panel.querySelectorAll('details')).map(e=>e.open)};}
function restoreDetectionDraft(draft){if(!draft||draft.workspace!==detectionContext())return;const panel=document.getElementById('detection-panel');if(!panel)return;for(const [id,value,checked] of draft.values){const element=document.getElementById(id);if(element){element.value=value;if(checked!==null)element.checked=checked;}}Array.from(panel.querySelectorAll('details')).forEach((e,i)=>e.open=Boolean(draft.open[i]));}

function webSessionPanel(sessions){
 const labels={preparing:dt('Preparing','Hazırlanıyor'),ready:dt('Ready','Hazır'),failed:dt('Failed','Başarısız'),expired:dt('Expired','Süresi doldu'),revoked:dt('Revoked','İptal edildi')};
 return `<details class="space-top web-session-panel"><summary>${dt('Verified temporary sessions','Doğrulanmış geçici oturumlar')} · ${sessions.length}</summary><p>${dt('Sessions belong to this workspace and one observed origin/path scope. Values stay in memory and disappear on restart. A response marker must verify login; HTTP 200 alone is insufficient.','Oturumlar bu çalışma alanına ve gözlemlenmiş tek bir kaynak/yol kapsamına bağlıdır. Değerler bellekte kalır ve yeniden başlatmada silinir. Giriş bir yanıt işaretiyle doğrulanmalıdır; yalnızca HTTP 200 yeterli değildir.')}</p>
 <div class="field"><label for="detection-session-role">${dt('Role name','Rol adı')}</label><input id="detection-session-role" maxlength="50" placeholder="viewer" autocomplete="off"></div>
 <div class="field"><label for="detection-session-root">${dt('Allowed path scope','İzin verilen yol kapsamı')}</label><input id="detection-session-root" value="/" maxlength="1024" placeholder="/app"></div>
 <div class="field"><label for="detection-session-ttl">${dt('Lifetime in seconds (1–1800)','Geçerlilik süresi, saniye (1–1800)')}</label><input id="detection-session-ttl" type="number" min="1" max="1800" value="300"></div>
 <div class="field"><label for="detection-session-authorization">${dt('Existing Authorization header (optional with login program)','Mevcut Authorization başlığı (giriş akışı varsa isteğe bağlı)')}</label><input id="detection-session-authorization" type="password" maxlength="8192" autocomplete="new-password" spellcheck="false"></div>
 <div class="field"><label for="detection-session-cookie">${dt('Existing Cookie header','Mevcut Cookie başlığı')}</label><input id="detection-session-cookie" type="password" maxlength="8192" autocomplete="new-password" spellcheck="false"></div>
 <div class="field"><label for="detection-session-assert-path">${dt('GET path that verifies identity','Kimliği doğrulayan GET yolu')}</label><input id="detection-session-assert-path" maxlength="1024" placeholder="/app/me"></div>
 <div class="field"><label for="detection-session-status">${dt('Expected success status','Beklenen başarı kodu')}</label><input id="detection-session-status" type="number" min="200" max="299" value="200"></div>
 <div class="field"><label for="detection-session-marker">${dt('Required response text','Yanıtta bulunması gereken metin')}</label><input id="detection-session-marker" type="password" maxlength="256" autocomplete="new-password" spellcheck="false"></div>
 <details><summary>${dt('Explicit login/refresh program and private CA','Açık giriş/yenileme akışı ve özel CA')}</summary><p>${dt('Optional JSON: login and refresh arrays, authorization_variable, browser_storage, browser_login, browser_journey and absent text markers. Only configured same-origin GET or form/JSON POST steps run; redirects are not followed. MFA or federated flows require an existing operator session. A browser_login runs at creation with explicit fill/click/submit actions and one-use form/JSON POST permits; protected GET verification is still required. It is not repeated during refresh. Use the live recorder below to build a login interactively. A browser_journey declares initial and per-step URL/DOM checkpoints plus scoped navigate, click or fill actions. It runs only with browser discovery; it does not authorize browser POSTs or form submission.','İsteğe bağlı JSON: login ve refresh dizileri, authorization_variable, browser_storage, browser_login, browser_journey ve absent metin işaretleri. Yalnızca yapılandırılan aynı kaynak GET veya form/JSON POST adımları çalışır; yönlendirmeler izlenmez. MFA veya federasyon akışları için mevcut operatör oturumu gerekir. browser_login, oluşturma sırasında açık fill/click/submit eylemleri ve tek kullanımlık form/JSON POST izinleriyle çalışır; korumalı GET doğrulaması yine zorunludur. Yenilemede tekrarlanmaz. Etkileşimli bir giriş oluşturmak için aşağıdaki canlı kayıt aracını kullanın. browser_journey, başlangıç ve adım başına URL/DOM kontrol noktaları ile kapsam içi navigate, click veya fill eylemlerini tanımlar. Yalnızca tarayıcı keşfinde çalışır; tarayıcı POST isteklerine veya form gönderimine izin vermez.')}</p><div class="field"><label for="detection-session-program">${dt('Login/refresh JSON (memory only)','Giriş/yenileme JSON (yalnızca bellekte)')}</label><textarea id="detection-session-program" rows="5" autocomplete="off" spellcheck="false" placeholder='{"login":[],"refresh":[]}'></textarea></div><div class="field"><label for="detection-session-ca">${dt('Public CA PEM (empty uses system trust)','Açık CA PEM (boşsa sistem güveni kullanılır)')}</label><textarea id="detection-session-ca" rows="3" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div></details>
 <button class="button primary" data-detection-action="session-create">${dt('Create and verify session','Oturum oluştur ve doğrula')}</button>
 ${typeof webRecorderPanel==='function'?webRecorderPanel():''}
 ${sessions.map(session=>`<article class="web-session-metadata"><p><strong>${esc(session.role)}</strong> · ${esc(labels[session.state]||session.state)} · ${esc(session.origin)}${esc(session.root)}</p><p>${dt('Expires','Son geçerlilik')}: ${date(session.expires_at)} · ${dt('Last assertion','Son doğrulama')}: ${date(session.asserted_at)} · ${Number(session.requests||0)} ${dt('attempts','deneme')} · ${Number(session.bytes||0)} B</p>${session.browser_login_steps?`<p>${dt('Browser login steps','Tarayıcı giriş adımları')}: ${Number(session.browser_login_steps)}</p>`:''}${session.browser_journey_steps?`<p>${dt('Browser journey steps','Tarayıcı akış adımları')}: ${Number(session.browser_journey_steps)}</p>`:''}<small>${esc(session.reason)}</small><p><code>${esc(session.id)}</code></p><div class="actions"><button class="button" data-detection-action="session-use" data-session="${attr(session.id)}" ${session.state==='ready'?'':'disabled'}>${dt('Use for role check','Rol kontrolünde kullan')}</button><button class="button" data-detection-action="session-scan" data-session="${attr(session.id)}" ${session.state==='ready'?'':'disabled'}>${dt('Prepare static discovery','Statik keşif hazırla')}</button><button class="button" data-detection-action="session-refresh" data-session="${attr(session.id)}" ${session.state==='ready'&&session.can_refresh?'':'disabled'}>${dt('Refresh and verify','Yenile ve doğrula')}</button><button class="button" data-detection-action="session-revoke" data-session="${attr(session.id)}" ${['revoked','expired','failed'].includes(session.state)?'disabled':''}>${dt('Revoke','İptal et')}</button></div></article>`).join('')}
 </details>`;
}
function buildWebSessionRequest(){
 const endpoint=detectionEndpoint();
 const read=id=>document.getElementById('detection-session-'+id).value;
 const program=privateDetectionJson(read('program')||'{}',dt('Invalid login/refresh JSON.','Geçersiz giriş/yenileme JSON verisi.'));
 if(!program||Array.isArray(program)||typeof program!=='object'||Object.keys(program).some(key=>!['login','refresh','authorization_variable','absent','browser_storage','browser_login','browser_journey'].includes(key)))throw new Error(dt('Use only the documented login/refresh fields.','Yalnızca belgelenen giriş/yenileme alanlarını kullanın.'));
 const {absent=[],...steps}=program;
 const body={...endpoint,scheme:document.getElementById('detection-scheme').value,root:read('root'),ttl_seconds:Number(read('ttl')),role:{name:read('role'),authorization:read('authorization'),cookie:read('cookie')},assertion:{path:read('assert-path'),status:Number(read('status')),contains:read('marker'),absent},ca_pem:read('ca'),...steps};
 for(const id of ['authorization','cookie','marker','program','ca'])document.getElementById('detection-session-'+id).value='';
 return body;
}
function createWebSession(){return api('/api/native/web-sessions/create',buildWebSessionRequest(),40000);}
function useWebSession(id){
 const session=(detectionData?.web_sessions||[]).find(session=>session.id===id),endpoint=detectionEndpoint();
 if(!session||session.state!=='ready'||session.task_id!==endpoint.task_id||session.host!==endpoint.host||new URL(session.origin).protocol!==document.getElementById('detection-scheme').value+':'||Number(new URL(session.origin).port||(session.origin.startsWith('https:')?443:80))!==endpoint.port)throw new Error(dt('Select the session’s observed endpoint and scheme first.','Önce oturumun gözlemlenen uç noktasını ve protokolünü seçin.'));
 const input=document.getElementById('detection-roles'),roles=privateDetectionJson(input.value||'[]',dt('Invalid private role JSON.','Geçersiz özel rol JSON verisi.'));
 if(!Array.isArray(roles)||roles.length>3)throw new Error(dt('Use a JSON array with at most three roles.','En fazla üç rol içeren bir JSON dizisi kullanın.'));
 const next=roles.filter(role=>role.name!==session.role);next.push({name:session.role,session_id:session.id});
 if(next.length>3)throw new Error(dt('Remove a role before adding another session.','Başka bir oturum eklemeden önce bir rolü kaldırın.'));
 input.value=JSON.stringify(next,null,2);return {selected_role:session.role,session_id:session.id,task_created:false,network_requests:0};
}
function confirmRevokeWebSession(id){
 const session=(detectionData?.web_sessions||[]).find(session=>session.id===id);if(!session)return;
 showDialog(dialogHeader(dt('Revoke web session','Web oturumunu iptal et'),esc(session.role)+' · '+esc(session.origin))+`<div class="dialog-body"><div class="notice">${icon('close')}<span>${dt('Scans using this session lose authentication at their next cancellation check. A revoked session cannot be restored.','Bu oturumu kullanan taramalar sonraki iptal kontrolünde kimlik doğrulamasını kaybeder. İptal edilen oturum geri yüklenemez.')}</span></div></div><div class="dialog-footer"><button class="button" type="button" data-action="close">${dt('Cancel','Vazgeç')}</button><button class="button primary" type="button" data-detection-action="session-revoke-confirm" data-session="${attr(session.id)}">${dt('Revoke session','Oturumu iptal et')}</button></div>`);
}
async function revokeWebSession(button){
 const context=detectionContext(),draft=captureDetectionDraft();
 try{await api('/api/native/web-sessions/revoke',{id:button.dataset.session});if(context!==detectionContext())return;detectionMessage=dt('Session revoked. In-flight requests stop at their next cancellation check.','Oturum iptal edildi. Devam eden istekler sonraki iptal kontrolünde durur.');await refreshDetection();}
 catch(error){if(context===detectionContext())detectionMessage=error.message;}
 finally{if(context===detectionContext()&&page==='nvd'){render();restoreDetectionDraft(draft);}else if(button.isConnected)button.disabled=false;}
}

function privateDetectionJson(value,message){try{return JSON.parse(value);}catch{throw new Error(message);}}
