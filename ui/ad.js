// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
let adLastRefresh=0,adReportSelection='',adRerunDraft=null;
let adData=null,adLoading=false,adWorkspace='',adMessage='',adBusy=false,adRequestGeneration=0;
function currentAdReports(){return adWorkspace===detectionContext()?adData?.reports||[]:[];}
function adText(en,turkish){return state.settings.language==='tr'?turkish:en;}
async function refreshAd(force=false){
 if(adLoading||(!force&&Date.now()-adLastRefresh<5000))return;
 const workspace=detectionContext(),generation=adRequestGeneration;
 adLoading=true;
 try{
  const result=await api('/api/ad');
  if(generation!==adRequestGeneration||workspace!==detectionContext())return;
  const changed=adWorkspace!==workspace||JSON.stringify(adData)!==JSON.stringify(result);
  adData=result;adWorkspace=workspace;
  if(changed&&(page==='active-directory'||page==='analysis'))render();
 }catch(error){
  if(generation!==adRequestGeneration||workspace!==detectionContext())return;
  adMessage=error.message;
  if(page==='active-directory'||page==='analysis')render();
 }finally{
  if(generation===adRequestGeneration){adLoading=false;adLastRefresh=Date.now();}
 }
}
function adStatus(status){return {confirmed_misconfiguration:adText('Confirmed misconfiguration','Doğrulanmış yanlış yapılandırma'),risk_indicator:adText('Risk indicator','Risk göstergesi'),not_assessed:adText('Not assessed','Denetlenemedi')}[status]||status;}
function adScanView(){
 const workspace=detectionContext();
 if((!adData||adWorkspace!==workspace)&&!adLoading)refreshAd();
 return heading('Active Directory scan','Assess domain controllers, discover directory services and review saved AD reports.',
  '<button type="button" class="button" data-ad-analysis-action="open">'+adText('Analyze AD findings','AD bulgularını analiz et')+'</button>')+
  `<section class="panel"><div class="panel-header"><h2>${adText('Domain controller assessment','Etki alanı denetleyicisi değerlendirmesi')}</h2></div>
  <form id="ad-form" class="panel-body">
   <input type="hidden" name="task_id" value="${attr(adRerunDraft?.id||'')}">
   <div class="field"><label for="ad-task-name">${adText('Scan name','Tarama adı')}</label><input id="ad-task-name" name="name" maxlength="120" value="${attr(adRerunDraft?.name||'')}" placeholder="${attr(adText('AD assessment','AD denetimi'))}"></div>
   <p>${adText('Enter a DC IP and a directory read account. Leave both credentials empty for unauthenticated discovery.','DC IP adresini ve bir dizin okuma hesabını girin. Kimlik doğrulamasız keşif için iki kimlik bilgisi alanını da boş bırakın.')}</p>
   <div class="field"><label for="ad-dc-ip">${adText('DC IP address','DC IP adresi')}</label><input id="ad-dc-ip" name="dc_ip" value="${attr(adRerunDraft?.controllers?.[0]?.address||'')}" placeholder="192.0.2.10" maxlength="45" spellcheck="false"></div>
   <div class="field-row">
    <div class="field"><label for="ad-user">${adText('Directory username','Dizin kullanıcı adı')}</label><input id="ad-user" name="username" autocomplete="off" maxlength="512" spellcheck="false"><small>${adText('A short username uses the verified DC domain. Enter a full UPN when the account uses a different suffix.','Kısa kullanıcı adı için doğrulanmış DC etki alanı kullanılır. Hesabın UPN son eki farklıysa tam UPN girin.')}</small></div>
    <div class="field"><label for="ad-password">${adText('Password','Parola')}</label><input id="ad-password" name="password" type="password" autocomplete="new-password" maxlength="1024"></div>
   </div>
   <details data-view-key="ad-tls"><summary>${adText('TLS certificate settings','TLS sertifika ayarları')}</summary>
    <p>${adText('Supply the certificate DNS name and the enterprise CA when required.','Gerektiğinde sertifikadaki DNS adını ve kurumsal CA’yı girin.')}</p>
    <div class="field"><label for="ad-dc-hostname">${adText('DC certificate DNS name','DC sertifikasının DNS adı')}</label><input id="ad-dc-hostname" name="hostname" value="${attr(adRerunDraft?.controllers?.[0]?.hostname||'')}" placeholder="dc.example.test" maxlength="253" spellcheck="false"></div>
    <div class="field"><label for="ad-ca">${adText('Enterprise CA certificates (PEM)','Kurumsal CA sertifikaları (PEM)')}</label><textarea id="ad-ca" name="ca_certificate" rows="3" maxlength="65536">${esc(adRerunDraft?.ca_certificate||'')}</textarea></div>
   </details>
   <details data-view-key="ad-discovery-options"><summary>${adText('Domain discovery and additional controllers','Domain keşfi ve ek denetleyiciler')}</summary>
    <div class="field"><label for="ad-domains">${adText('Authorized domains, one per line','Yetkili domainler, her satıra bir tane')}</label><textarea id="ad-domains" name="domains" rows="2" placeholder="example.test">${esc(adRerunDraft?.domains?.join('\n')||'')}</textarea></div>
    <div class="field"><label for="ad-controllers">${adText('Additional controllers (IP and optional certificate DNS name per line)','Ek denetleyiciler (her satıra IP ve isteğe bağlı sertifika DNS adı)')}</label><textarea id="ad-controllers" name="controllers" rows="2" placeholder="192.0.2.11 dc2.example.test">${esc(adRerunDraft?.controllers?.slice(1).map(dc=>[dc.address,dc.hostname].filter(Boolean).join(' ')).join('\n')||'')}</textarea></div>
    <div class="field"><label for="ad-scope">${adText('DC IP/network allowlist (required for DNS discovery)','DC IP/ağ izin listesi (DNS keşfinde zorunlu)')}</label><textarea id="ad-scope" name="scope" rows="2" placeholder="192.0.2.0/24">${esc(adRerunDraft?.allowed_networks||'')}</textarea></div>
    <div class="field"><label for="ad-dns">${adText('Authorized DNS resolver IP','Yetkili DNS çözümleyici IP adresi')}</label><input id="ad-dns" name="dns" value="${attr(adRerunDraft?.dns_server||'')}" maxlength="45" placeholder="192.0.2.53"></div>
   </details>
   <label class="checkbox-label"><input name="allow_ntlm_fallback" type="checkbox" ${adRerunDraft?.allow_ntlm_fallback===false?'':'checked'}>${adText('Try LDAP/NTLM if TLS is unavailable','TLS kullanılamazsa LDAP/NTLM dene')}</label>
   <p class="muted">${adText('LDAP/NTLM keeps the password out of the LDAP bind message. Directory traffic on this connection is unencrypted.','LDAP/NTLM parolayı LDAP bind mesajında göndermez. Bu bağlantıda dizin trafiği şifrelenmez.')}</p>
   <label class="checkbox-label"><input name="directory_inventory" type="checkbox" ${adRerunDraft?.directory_inventory===false?'':'checked'}>${adText('Include directory inventory when signed in','Dizin hesabıyla envanteri de topla')}</label>
   <label class="checkbox-label"><input name="named_inventory" type="checkbox" ${adRerunDraft?.named_inventory?'checked':''}>${adText('Save named directory inventory and admin group memberships','Adlı dizin envanterini ve yönetici grubu üyeliklerini kaydet')}</label>
   <p class="muted">${adText('The saved report will include account names and group members.','Kayıtlı raporda hesap adları ve grup üyeleri yer alır.')}</p>
   <label class="checkbox-label"><input name="healthcheck" type="checkbox" ${adRerunDraft?.healthcheck===false?'':'checked'}>${adText('Run the PingCastle-compatible directory healthcheck','PingCastle uyumlu dizin sağlık denetimini çalıştır')}</label>
   <p class="muted">${adText('Evaluates the PingCastle rule catalog against bounded read-only directory evidence and lists every rule that needs evidence outside this scope.','PingCastle kural kataloğunu sınırlı salt okunur dizin kanıtıyla değerlendirir ve bu kapsam dışında kanıt gerektiren her kuralı listeler.')}</p>
   <label class="checkbox-label"><input name="authorized" type="checkbox" required>${adText('I am authorized to assess these targets.','Bu hedefleri denetlemeye yetkiliyim.')}</label>
   <div class="actions space-top"><button class="button" type="submit" name="operation" value="test" ${adBusy?'disabled':''}>${adText('Test connection','Bağlantıyı test et')}</button><button class="button primary" type="submit" name="operation" value="run" ${adBusy?'disabled':''}>${adText('Run read-only assessment','Salt okunur denetimi çalıştır')}</button>${adRerunDraft?button('ad-task-new',adText('New AD assessment','Yeni AD denetimi'),'plus'):''}</div>
  </form></section>${adSubnetPanel(workspace)}
  <p role="status" id="ad-status" aria-live="polite">${esc(adMessage||(!adData&&adLoading?adText('Loading AD reports…','AD raporları yükleniyor…'):''))}</p>${adReportsPanel()}`;
}
function adSubnetPanel(workspace){
 const discoveries=adWorkspace===workspace?adData?.discoveries||[]:[];
 return `<details class="panel space-top" data-view-key="ad-subnet-discovery" ${discoveries.some(j=>!['completed','failed','blocked_policy'].includes(j.status))?'open':''}>
  <summary class="panel-header">${adText('IP/subnet discovery','IP/subnet keşfi')}</summary><div class="panel-body">
   <form id="ad-subnet-form">
    <div class="field"><label for="ad-subnet-name">${adText('Discovery name','Keşif adı')}</label><input id="ad-subnet-name" name="name" maxlength="120"></div>
    <div class="field"><label for="ad-subnet">${adText('IP addresses, CIDRs or ranges (up to 4096 targets)','IP, CIDR veya aralık (en fazla 4096 hedef)')}</label><textarea id="ad-subnet" name="targets" required rows="2" placeholder="192.0.2.0/24"></textarea></div>
    <div class="field"><label for="ad-subnet-exclusions">${adText('Excluded IPs/networks','Hariç IP/ağlar')}</label><textarea id="ad-subnet-exclusions" name="exclusions" rows="2"></textarea></div>
    <div class="field"><label for="ad-subnet-ports">${adText('TCP ports (blank uses AD and common service ports)','TCP portları (boşsa AD ve yaygın servis portları)')}</label><input id="ad-subnet-ports" name="ports" placeholder="53,88,389,445,636,3268"></div>
    <label class="checkbox-label"><input type="checkbox" name="authorized" required>${adText('I am authorized to scan every included IP.','Kapsamdaki tüm IP adreslerini taramaya yetkiliyim.')}</label>
    <button class="button primary space-top" type="submit" ${adBusy?'disabled':''}>${adText('Queue subnet discovery','Subnet keşfini kuyruğa ekle')}</button>
   </form>
   ${discoveries.map(j=>`<p><strong>${esc(adJobStatus(j.status))}</strong> · ${esc(j.scope)} · ${j.processed}/${j.total} ${adText('AD candidates','AD adayı')} · ${esc(j.scan_status||'—')}<br>${esc(j.error||'')} <button type="button" class="text-link" data-action="task-detail" data-id="${attr(j.task_id)}">${adText('View scan task','Tarama görevini gör')}</button></p>`).join('')}
  </div></details>`;
}
function adAssessmentRequest(fields){
 const lines=value=>String(value||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
 const controllers=lines(fields.get('controllers')).map(line=>{
  const [address,hostname='',...extra]=line.split(/\s+/);
  if(extra.length)throw new Error(adText('Use one IP and optional certificate DNS name per line.','Her satırda bir IP ve isteğe bağlı sertifika DNS adı kullanın.'));
  return {address,hostname};
 });
 const address=fields.get('dc_ip').trim(),hostname=fields.get('hostname').trim();
 if(hostname&&!address)throw new Error(adText('Enter the DC IP for this certificate DNS name.','Bu sertifika DNS adı için DC IP adresini girin.'));
 if(address)controllers.unshift({address,hostname});
 const domains=lines(fields.get('domains')),scope=String(fields.get('scope')||'').trim(),dns=String(fields.get('dns')||'').trim();
 if(!domains.length&&!controllers.length)throw new Error(adText('Enter a DC IP or an authorized domain.','DC IP adresini veya yetkili bir domain girin.'));
 if(domains.length&&(!controllers.length||dns)&&!scope)throw new Error(adText('DNS discovery requires a DC IP/network allowlist.','DNS keşfi için DC IP/ağ izin listesi gereklidir.'));
 if(!controllers.length&&!dns)throw new Error(adText('DNS discovery requires a resolver IP.','DNS keşfi için çözümleyici IP adresi gereklidir.'));
 return {authorized:fields.has('authorized'),domains,controllers,
  allowed_networks:scope||controllers.map(dc=>dc.address).join('\n'),dns_server:dns||null,
  username:fields.get('username'),password:fields.get('password'),ca_certificate:fields.get('ca_certificate'),
  allow_ntlm_fallback:fields.has('allow_ntlm_fallback'),
  named_inventory:fields.has('named_inventory')&&Boolean(fields.get('username')&&fields.get('password')),
  healthcheck:fields.has('healthcheck')&&Boolean(fields.get('username')&&fields.get('password')),
  directory_inventory:fields.has('directory_inventory')&&Boolean(fields.get('username')&&fields.get('password'))};
}
function adDirectoryAccess(status){
 return {
  discovery_only:adText('Discovery only. Supply a directory read account to collect inventory.','Yalnızca keşif yapıldı. Envanter için bir dizin okuma hesabı girin.'),
  tls_required:adText('Directory queries blocked. The DC must present a trusted certificate on LDAPS or StartTLS.','Dizin sorguları engellendi. DC, LDAPS veya StartTLS üzerinde güvenilir bir sertifika sunmalı.'),
  directory_unconfirmed:adText('Directory queries blocked. RootDSE did not confirm AD DS.','Dizin sorguları engellendi. RootDSE, AD DS kimliğini doğrulamadı.'),
  outside_domain_scope:adText('Directory queries blocked. The detected DNS domain is outside the entered scope.','Dizin sorguları engellendi. Algılanan DNS etki alanı girilen kapsamın dışında.'),
  context_unavailable:adText('Directory queries blocked. The default naming context is unavailable.','Dizin sorguları engellendi. Varsayılan adlandırma bağlamı okunamadı.'),
  queries_unavailable:adText('Directory queries produced no results. Check the account, permissions and connection.','Dizin sorguları sonuç üretemedi. Hesabı, izinleri ve bağlantıyı kontrol edin.'),
  queries_partial:adText('Directory collection was partial. Review query coverage.','Dizin verileri kısmen toplandı. Sorgu kapsamını inceleyin.'),
  queries_completed:adText('Directory queries completed.','Dizin sorguları tamamlandı.'),
  bind_verified:adText('Connection and account verified.','Bağlantı ve hesap doğrulandı.'),
  bind_query_incomplete:adText('The account connected, but the test query was incomplete. Review directory permissions.','Hesap bağlandı ancak test sorgusu tamamlanamadı. Dizin izinlerini kontrol edin.'),
  bind_failed:adText('Account verification failed. Check the username, account domain and password.','Hesap doğrulanamadı. Kullanıcı adını, hesap etki alanını ve parolayı kontrol edin.'),
 }[status]||'';
}
function adAssessmentMessage(report){
 const statuses=[...new Set((report.controllers||[]).map(dc=>dc.services?.directory_access).filter(Boolean))];
 if(statuses.length===1)return adDirectoryAccess(statuses[0]);
 if(statuses.length>1)return adText('Controller results differ. Review directory access and coverage for each DC.','Denetleyici sonuçları farklı. Her DC için dizin erişimini ve kapsamı inceleyin.');
 return adText('Review the saved report for controller discovery and coverage.','Denetleyici keşfi ve kapsamı için kayıtlı raporu inceleyin.');
}
async function openAdTask(id, rerun){
 const task=state.tasks.find(row=>row.id===id),workspace=detectionContext();
 if(!task)return;
 if(rerun){
  const saved=await api('/api/ad/tasks/'+encodeURIComponent(id));
  if(workspace!==detectionContext())return;
  adRerunDraft={...saved,id,name:task.name};
  adMessage=saved.requires_credentials?adText('Re-enter the directory account and password to run this task again.','Yeniden taramak için dizin hesabını ve parolayı tekrar girin.'):'';
 }else{
  await refreshAd(true);
  if(workspace!==detectionContext())return;
  const report=currentAdReports().filter(report=>report.task_id===id).sort((a,b)=>b.created_at-a.created_at||String(b.id).localeCompare(String(a.id)))[0];
  if(!report){toast(adText('No saved AD report for this task.','Bu görev için kayıtlı AD raporu yok.'));return;}
  adReportSelection=report.id;adHistoryPage=0;
 }
 if(dialog.open)dialog.close();
 if(page==='active-directory')render();else location.hash='active-directory';
}
document.addEventListener('submit',async event=>{
 const form=event.target,direct=form.id==='ad-form';
 if(!direct&&form.id!=='ad-subnet-form')return;
 event.preventDefault();
 if(adBusy)return;
 const generation=adRequestGeneration,workspace=detectionContext(),fields=new FormData(form);
 const current=()=>generation===adRequestGeneration&&workspace===detectionContext();
 const announce=message=>{
  if(!current())return;
  adMessage=message;
  const status=document.getElementById('ad-status');
  if(status&&page==='active-directory')status.textContent=message;
 };
 const testing=direct&&event.submitter?.value==='test';
 let body;
 try{body=direct?adAssessmentRequest(fields):{authorized:fields.has('authorized'),name:fields.get('name'),targets:fields.get('targets'),exclusions:fields.get('exclusions'),ports:fields.get('ports')};
  if(direct&&!testing){body.name=String(fields.get('name')||'').trim()||`AD · ${body.controllers[0]?.address||body.domains[0]}`;const id=fields.get('task_id');if(id)body.task_id=id;}
 }
 catch(error){announce(error.message);return;}
 fields.delete('password');fields.delete('username');
 adBusy=true;
 form.querySelectorAll('[type=submit]').forEach(button=>button.disabled=true);
 if(direct&&!testing){form.elements.password.value='';form.elements.username.value='';}
 announce(direct?adText('Assessment running…','Denetim çalışıyor…'):adText('Queuing discovery…','Keşif kuyruğa alınıyor…'));
 try{
  const endpoint=direct?(testing?'/api/ad/test-connection':'/api/ad/tasks'):'/api/ad/discover';
  const pending=api(endpoint,body,120000);
  if(direct){body.password='';body.username='';}
  const result=await pending;
  if(!current())return;
  if(testing){
   const diagnostics=(result.controllers||[]).map(dc=>[dc.address,dc.domain,dc.services?.authentication_transport,dc.services?.bind_error,dc.services?.directory_access==='tls_required'?dc.services?.ldaps_error:'',dc.services?.directory_access==='tls_required'?dc.services?.starttls_error:''].filter(Boolean).join(' · '));
   announce([adAssessmentMessage(result),...diagnostics,...(!diagnostics.length?[(result.findings||[])[0]?.evidence]:[])].filter(Boolean).join(' '));
  }else if(direct){
   adRerunDraft=null;
   announce(adText('AD assessment started. Follow its progress in Scan tasks.','AD taraması başladı. İlerlemeyi Tarama görevleri ekranında izleyin.'));
   await refresh(true,true);
  }else{
   announce(adText('Discovery queued.','Keşif kuyruğa alındı.'));
   await refresh();
  }
  if(!testing)await refreshAd(true);
 }catch(error){announce(error.message);}
 finally{
  if(current()){
   adBusy=false;
   form.querySelectorAll('[type=submit]').forEach(button=>button.disabled=false);
   if(!testing&&page==='active-directory'){if(form.contains(document.activeElement))document.activeElement.blur();render();}
  }
 }
});

function adFindingList(findings){
 return findings.map(f=>`<details class="ad-finding space-top" data-view-key="${attr(JSON.stringify(['ad-finding',f.reportId||'',f.controller,f.check_id,f.affected_object,f.index??0]))}"><summary><span class="ad-finding-title">${badge(f.severity)}<strong>${esc(f.title)}</strong></span><span class="ad-finding-status">${esc(adStatus(f.status))}</span></summary><div class="ad-finding-body"><p>${esc(f.description)}</p><dl class="ad-finding-context"><div><dt>Domain / DC</dt><dd>${esc(f.domain||'—')} · ${esc(f.controller||'—')}</dd></div><div><dt>${adText('Affected object','Etkilenen nesne')}</dt><dd>${esc(f.affected_object||'—')}</dd></div><div><dt>${adText('Severity rationale','Önem gerekçesi')}</dt><dd>${esc(f.severity_reason||'—')}</dd></div><div><dt>${adText('Read-only check','Salt okunur kontrol')}</dt><dd>${esc(f.readonly_check||'—')}</dd></div></dl><section class="ad-evidence"><h3>${adText('Observed evidence','Gözlenen kanıt')}</h3><pre>${esc(f.evidence)}</pre></section><div class="ad-finding-guidance"><section><h3>${adText('Impact','Etki')}</h3><p>${esc(f.impact||'—')}</p></section><section class="ad-remediation"><h3>${adText('Remediation','Düzeltme')}</h3><p>${esc(f.remediation||'—')}</p></section></div></div></details>`).join('');
}
function adControllerHtml(dc,reportId,index,policy=''){
 const checks=Object.entries(dc.checks||{});
 const coverage=Object.entries(dc.coverage||{}).map(([name,c])=>`<p>${esc(name)}: ${Number(c.entries)||0} ${adText('entries','kayıt')} · ${Number(c.pages)||0} ${adText('pages','sayfa')} · ${Number(c.range_requests)||0} ${adText('membership continuations','üyelik devam sorgusu')} · ${Number(c.response_bytes)||0} B · ${esc(c.limit_reason||(c.complete?adText('complete','tamamlandı'):adText('partial','kısmi')))}</p>`).join('');
 return `<details class="space-top" data-view-key="${attr(JSON.stringify(['ad-report-dc',reportId,dc.address]))}"><summary><strong>${esc(dc.hostname||dc.address)}</strong> · ${esc(dc.domain)} · ${esc(dc.directory_type||'ldap_unconfirmed')}</summary><p>${adText('Forest','Forest')}: ${esc(dc.forest||'—')} · IP ${esc(dc.address)}</p>${Object.entries(dc.services||{}).map(([name,status])=>`<p>${esc(name)}: ${esc(status)}</p>`).join('')}<p>${adText('Directory searches completed','Tamamlanan dizin sorguları')}: ${checks.filter(([,status])=>status==='search_completed').length}/${checks.length||7}. ${adText('A completed search does not prove every object is visible or every policy is compliant.','Tamamlanan sorgu, tüm nesnelerin görünür olduğunu veya tüm politikaların uygun olduğunu kanıtlamaz.')}</p>${coverage}${checks.map(([name,status])=>`<p>${esc(name)}: ${esc({search_completed:adText('Search completed','Sorgu tamamlandı'),search_incomplete:adText('Partial search','Eksik sorgu'),not_assessed:adText('Not assessed','Denetlenemedi')}[status]||status)}</p>`).join('')}${policy}<button type="button" class="button" data-ad-controller="${index}" data-ad-report="${attr(reportId)}">${adText('Assess this controller','Bu DC için denetim aç')}</button><details><summary>RootDSE</summary><pre>${esc(JSON.stringify(dc.root_dse,null,2))}</pre></details></details>`;
}
function adHealthcheckHtml(dc){
 const summary=dc.healthcheck;
 if(!summary)return '';
 const rules=summary.rules||[];
 const triggered=rules.filter(rule=>rule.status==='risk');
 const gaps=rules.filter(rule=>rule.status==='not_assessed');
 const label=rule=>`${esc(rule.id)} · ${esc(rule.title)}`;
 const detail=rule=>rule.details&&rule.details.length?`<details><summary>${adText('Observed items','Gözlenen kayıtlar')} (${rule.details.length})</summary><ul>${rule.details.map(value=>`<li class="mono">${esc(value)}</li>`).join('')}</ul></details>`:'';
 const categoryLine=Object.entries(summary.categories||{}).map(([name,score])=>`${esc(name)} ${Number(score)||0}`).join(' · ');
 const triggeredHtml=triggered.length?`<h4>${adText('Triggered rules','Tetiklenen kurallar')} · ${triggered.length}</h4>${table([adText('Rule','Kural'),adText('Category','Kategori'),adText('Points','Puan'),adText('Observed value','Gözlenen değer')],triggered.map(rule=>`<tr><td>${label(rule)}${detail(rule)}</td><td>${esc(rule.category)}</td><td>${Number(rule.points)||0}</td><td>${esc(rule.value===null||rule.value===undefined?'—':String(rule.value))}</td></tr>`))}`:`<p class="muted">${adText('No rule was triggered by the collected evidence.','Toplanan kanıtla hiçbir kural tetiklenmedi.')}</p>`;
 const gapsHtml=gaps.length?`<details><summary>${adText('Rules that need evidence outside this assessment','Bu değerlendirme kapsamı dışında kanıt gerektiren kurallar')} (${gaps.length})</summary><ul>${gaps.map(rule=>`<li>${label(rule)} — ${esc(rule.note)}</li>`).join('')}</ul></details>`:'';
 const coverageHtml=Object.entries(dc.coverage||{}).filter(([name])=>!['VisibleUsers','VisibleComputers','VisibleGroups','VisibleGroupPolicies','VisibleOrganizationalUnits'].includes(name)).map(([name,row])=>`<li>${esc(name)}: ${Number(row.entries)||0} ${adText('entries','kayıt')} · ${row.complete?adText('complete','tamamlandı'):adText('partial','kısmi')}${row.limit_reason?' · '+esc(row.limit_reason):''}</li>`).join('');
 return `<section class="space-top"><h3>${adText('PingCastle-compatible healthcheck','PingCastle uyumlu sağlık denetimi')}</h3>
  <dl class="ad-finding-context"><div><dt>${adText('Risk score','Risk puanı')}</dt><dd>${Number(summary.score)||0}</dd></div><div><dt>${adText('Maturity level','Olgunluk düzeyi')}</dt><dd>${Number(summary.maturity)||0}</dd></div><div><dt>${adText('Assessed rules','Değerlendirilen kurallar')}</dt><dd>${Number(summary.assessed)||0} / ${rules.length}</dd></div><div><dt>${adText('Rules without collected evidence','Kanıtı toplanmayan kurallar')}</dt><dd>${gaps.length}</dd></div></dl>
  ${categoryLine?`<p class="muted">${adText('Category scores','Kategori puanları')}: ${categoryLine}</p>`:''}
  ${triggeredHtml}${gapsHtml}
  ${coverageHtml?`<details><summary>${adText('Healthcheck collection coverage','Sağlık denetimi toplama kapsamı')}</summary><ul>${coverageHtml}</ul></details>`:''}
  <p class="muted">${adText('Rule identifiers, thresholds and maturity levels follow PingCastle 3.5.1.33. Evidence sources outside this read-only module are listed per rule and are never reported as compliant.','Kural kimlikleri, eşikler ve olgunluk düzeyleri PingCastle 3.5.1.33 ile uyumludur. Bu salt okunur modül dışındaki kanıt kaynakları kural bazında listelenir ve hiçbir zaman uygun olarak bildirilmez.')}</p>
 </section>`;
}
function adInventoryHtml(dc){
 const categories=[['VisibleUsers','Users','Kullanıcılar'],['VisibleComputers','Computers','Bilgisayarlar'],
  ['VisibleGroups','Groups','Gruplar'],['VisibleGroupPolicies','Group policies','Grup ilkeleri'],
  ['VisibleOrganizationalUnits','Organizational units','Kuruluş birimleri']];
 const metrics=[['disabled_users','Disabled users','Devre dışı kullanıcılar'],['inactive_enabled_users_180d','Enabled users with last logon at least 180 days ago','Son oturumu en az 180 gün önce olan etkin kullanıcılar'],
  ['enabled_users_password_age_365d','Enabled users with password age of at least 365 days','Parola yaşı en az 365 gün olan etkin kullanıcılar'],
  ['disabled_computers','Disabled computers','Devre dışı bilgisayarlar'],['inactive_computers_90d','Computers with last logon at least 90 days ago','Son oturumu en az 90 gün önce olan bilgisayarlar'],
  ['inactive_computers_180d','Computers with last logon at least 180 days ago','Son oturumu en az 180 gün önce olan bilgisayarlar'],
  ['security_groups','Security groups','Güvenlik grupları'],['disabled_group_policies','Group policies with both sections disabled','İki bölümü de devre dışı grup ilkeleri']];
 if(!categories.some(([key])=>Object.hasOwn(dc.checks||{},key)))return '';
 return `<h3>${adText('Visible directory objects','Görünür dizin nesneleri')}</h3><dl class="ad-finding-context">${categories.filter(([key])=>Object.hasOwn(dc.checks,key)).map(([key,en,tr])=>{
  const result=dc.coverage?.[key],status=dc.checks?.[key];
  const count=result?`${Number(result.entries)||0} · ${status==='search_completed'?adText('Completed search','Sorgu tamamlandı'):adText('Partial count','Kısmi sayı')}`:adText('Not assessed','Denetlenemedi');
  return `<div><dt>${adText(en,tr)}</dt><dd>${count}</dd></div>`;
 }).join('')}${metrics.flatMap(([key,en,tr])=>{
  const metric=dc.inventory_metrics?.[key];
  if(!metric)return [];
  const value=metric.readable?`${Number(metric.matched)} / ${Number(metric.readable)} ${adText('readable','okunabilir')}`:adText('No readable values','Okunabilir değer yok');
  return [`<div><dt>${adText(en,tr)}</dt><dd>${value}</dd></div>`];
 }).join('')}</dl>`;
}
function adNamedInventoryHtml(dc){
 const roster=dc.named_inventory;
 if(!roster)return '';
 const users=roster.users||[];
 const stateLabel=value=>value===true?adText('Enabled','Etkin'):value===false?adText('Disabled','Devre dışı'):adText('Not recorded','Kaydedilmedi');
 const pages=(rows,render)=>Array.from({length:Math.ceil(rows.length/50)},(_,index)=>{
  const start=index*50;
  return `<details><summary>${start+1}–${Math.min(start+50,rows.length)}</summary>${render(rows.slice(start,start+50))}</details>`;
 }).join('');
 const membership=(title,members,unavailable=adText('Group membership was not assessed.','Grup üyeliği değerlendirilemedi.'))=>`<h3>${title}</h3>
${members?`<p class="muted">${esc(members.group_dn)} · ${(members.direct_members||[]).length} · ${members.complete?adText('Complete for direct members','Doğrudan üyeler için tamamlandı'):adText('Partial or unreadable membership','Kısmi veya okunamayan üyelik')}</p>${pages(members.direct_members||[],rows=>`<ul>${rows.map(value=>`<li class="mono">${esc(value)}</li>`).join('')}</ul>`)}`:`<p class="muted">${unavailable}</p>`}`;
 return `<section class="space-top"><h3>${adText('Directory users','Dizin kullanıcıları')} · ${users.length}</h3>
  ${dc.checks?.VisibleUsers!=='search_completed'||roster.omitted_users?`<p class="muted">${adText('Partial coverage or unreadable names','Kısmi kapsam veya okunamayan adlar')} · ${Number(roster.omitted_users)||0} ${adText('omitted','atlanmış')}</p>`:''}
  ${pages(users,rows=>table([adText('Account','Hesap'),adText('Display name','Görünen ad'),'UPN',adText('Status','Durum')],rows.map(user=>`<tr><td>${esc(user.account)}</td><td>${esc(user.display_name||'—')}</td><td>${esc(user.principal_name||'—')}</td><td>${esc(stateLabel(user.enabled))}</td></tr>`)))}
  ${membership(adText('Direct Domain Admins membership','Doğrudan Domain Admins üyeliği'),roster.domain_admins)}
  ${membership(adText('Direct Enterprise Admins membership','Doğrudan Enterprise Admins üyeliği'),roster.enterprise_admins,dc.forest&&dc.domain?.toLowerCase()!==dc.forest.toLowerCase()?adText('Assess a controller in the forest root domain to read this group.','Bu grubu okumak için orman kökündeki etki alanının denetleyicisini tarayın.'):undefined)}
  ${[['VisibleComputers','Computers','Bilgisayarlar'],['VisibleGroups','Groups','Gruplar'],['VisibleGroupPolicies','Group policies','Grup ilkeleri'],['VisibleOrganizationalUnits','Organizational units','Kuruluş birimleri']].map(([key,en,tr])=>{
   const list=roster.objects?.[key];if(!list)return '';
   const rows=list.entries||[];
   return `<h3>${adText(en,tr)} · ${rows.length}</h3>${dc.checks?.[key]!=='search_completed'||list.omitted?`<p class="muted">${adText('Partial coverage or unreadable names','Kısmi kapsam veya okunamayan adlar')} · ${Number(list.omitted)||0} ${adText('omitted','atlanmış')}</p>`:''}${pages(rows,current=>`<ul>${current.map(entry=>`<li>${esc(entry.name)}${entry.detail?' · '+esc(entry.detail):''}</li>`).join('')}</ul>`)}`;
  }).join('')}
  </section>`;
}
document.addEventListener('click',event=>{
 const button=event.target.closest('[data-ad-controller]');if(!button)return;
 const report=currentAdReports().find(r=>r.id===button.dataset.adReport);
 const dc=report?.controllers[Number(button.dataset.adController)];if(!dc)return;
 const form=document.getElementById('ad-form');if(!form)return;
 form.elements.dc_ip.value=dc.address;
 form.elements.hostname.value='';
 for(const name of ['controllers','scope','domains','dns','username','password'])form.elements[name].value='';
 form.elements.authorized.checked=false;
 form.elements.username.focus();
});

function adJobStatus(status){
 return {waiting_scan:adText('Waiting for network scan','Ağ taraması bekleniyor'),queued:adText('Queued for AD analysis','AD analizi kuyruğunda'),running:adText('Analyzing controllers','DC analizi çalışıyor'),completed:adText('Completed','Tamamlandı'),failed:adText('Failed','Başarısız'),blocked_policy:adText('Blocked by scan policy','Tarama politikası engelledi')}[status]||status;
}
function buildAdOverview(reports,{status='all',severity='all'}={}){
 const latest=new Map();
 for(const report of reports.slice().sort((a,b)=>Number(b.created_at)-Number(a.created_at)||String(b.id).localeCompare(String(a.id)))){
  const byController=new Map();
  for(const finding of report.findings||[]){if(!byController.has(finding.controller))byController.set(finding.controller,[]);byController.get(finding.controller).push(finding);}
  for(const dc of report.controllers||[]){
   if(!dc.address||latest.has(dc.address))continue;
   latest.set(dc.address,{...dc,reportId:report.id,observedAt:report.created_at,truncated:Boolean(report.truncated),findings:byController.get(dc.address)||[]});
  }
 }
 const controllers=Array.from(latest.values()).sort((a,b)=>a.address.localeCompare(b.address));
 const findings=controllers.flatMap(dc=>dc.findings.map(f=>({...f,reportId:dc.reportId,observedAt:dc.observedAt})));
 const risks=findings.filter(f=>['confirmed_misconfiguration','risk_indicator'].includes(f.status));
 const rank=s=>({critical:0,high:1,medium:2,low:3,info:4}[s]??5);
 const priorities=risks.filter(f=>(status==='all'||f.status===status)&&(severity==='all'||f.severity===severity))
  .sort((a,b)=>rank(a.severity)-rank(b.severity)||(a.status===b.status?0:a.status==='confirmed_misconfiguration'?-1:1)||a.controller.localeCompare(b.controller)||a.check_id.localeCompare(b.check_id));
 return {controllers,priorities,domains:Array.from(new Set(controllers.filter(dc=>dc.directory_type==='active_directory').map(dc=>dc.domain).filter(Boolean))),
  confirmed:risks.filter(f=>f.status==='confirmed_misconfiguration').length,indicators:risks.filter(f=>f.status==='risk_indicator').length,
  unassessed:findings.filter(f=>f.status==='not_assessed').length,
  verifiedControllers:controllers.filter(dc=>dc.directory_type==='active_directory').length,
  queriesCompleted:controllers.reduce((n,dc)=>n+Object.values(dc.checks||{}).filter(v=>v==='search_completed').length,0)};
}
const adExportFormats=[
 ['technical-html','Technical HTML','Teknik HTML'],['executive-html','Executive HTML','Yönetici özeti HTML'],
 ['technical-pdf','Technical PDF','Teknik PDF'],['executive-pdf','Executive PDF','Yönetici özeti PDF'],
 ['technical-docx','Technical DOCX','Teknik DOCX'],['executive-docx','Executive DOCX','Yönetici özeti DOCX'],
 ['xlsx','Excel (.xlsx)','Excel (.xlsx)'],['json','JSON','JSON'],['csv','CSV','CSV'],['jsonl','JSONL','JSONL'],['cef','CEF','CEF'],['xml','XML','XML'],
];
function adPolicyFields(){
 return [
  ['minimum_length',adText('Minimum password length','Asgari parola uzunluğu')],
  ['history_length',adText('Password history length','Parola geçmişi uzunluğu')],
  ['lockout_threshold',adText('Account lockout threshold','Hesap kilitleme eşiği')],
  ['maximum_age_seconds',adText('Maximum password age (seconds)','Azami parola yaşı (saniye)')],
  ['lockout_duration_seconds',adText('Account lockout duration (seconds)','Hesap kilidi süresi (saniye)')],
  ['machine_account_quota',adText('Machine account quota','Makine hesabı kotası')],
  ['minimum_age_seconds',adText('Minimum password age (seconds)','Asgari parola yaşı (saniye)')],
  ['lockout_window_seconds',adText('Lockout observation window (seconds)','Kilitlenme gözlem aralığı (saniye)')],
  ['complexity_enabled',adText('Password complexity','Parola karmaşıklığı')],
  ['reversible_encryption_enabled',adText('Reversible password encryption','Tersine çevrilebilir parola şifrelemesi')],
 ];
}
function adPolicyHtml(dc,report,reports){
 if(!dc.password_policy)return '';
 const comparable=reports
  .filter(other=>other.created_at<report.created_at&&other.scope===report.scope&&!other.truncated)
  .sort((a,b)=>b.created_at-a.created_at)
  .map(other=>({other,dc:other.controllers.find(previous=>previous.address===dc.address&&previous.domain===dc.domain&&previous.checks?.Policy==='search_completed'&&previous.password_policy)}))
  .find(pair=>pair.dc);
 const previous=!report.truncated&&dc.checks?.Policy==='search_completed'?comparable:null;
 return `<h3>${adText('Recorded domain password policy','Kayıtlı domain parola ilkesi')}</h3>
  <dl class="ad-finding-context">${adPolicyFields().filter(([key])=>dc.password_policy[key]!=null).map(([key,label])=>{
    const current=dc.password_policy[key],before=previous?.dc.password_policy[key];
    const display=value=>typeof value==='boolean'?(value?adText('Enabled','Etkin'):adText('Disabled','Devre dışı')):value;
    return `<div><dt>${esc(label)}</dt><dd>${esc(display(current))}${before!=null&&before!==current?` <small>${adText('Previous value','Önceki değer')} ${esc(display(before))} · ${date(previous.other.created_at)}</small>`:''}</dd></div>`;
  }).join('')}</dl>`;
}
function adReportsPanel(){
 const reports=currentAdReports().slice().sort((a,b)=>b.created_at-a.created_at||String(b.id).localeCompare(String(a.id)));
 const report=reports.find(r=>r.id===adReportSelection)||reports[0];
 if(!report)return '<section class="panel space-top">'+empty('reports',adText('No saved AD reports','Kayıtlı AD raporu yok'),adText('Run an assessment or IP/subnet discovery to collect evidence.','Kanıt toplamak için bir denetim veya IP/subnet keşfi çalıştırın.'))+'</section>';
 const model=buildAdOverview(reports);
 const counts=[
  [adText('Verified DCs','Doğrulanmış DC'),model.verifiedControllers],
  [adText('Confirmed misconfigurations','Doğrulanmış yanlış yapılandırma'),model.confirmed],
  [adText('Risk indicators','Risk göstergesi'),model.indicators],
  [adText('Unassessed controls','Denetlenemeyen kontrol'),model.unassessed],
 ];
 const controllers=report.controllers||[],findings=report.findings||[];
 const pageCount=Math.max(1,Math.ceil(controllers.length/25));
 adHistoryPage=Math.min(adHistoryPage,pageCount-1);
 return `<section class="panel space-top" id="ad-history"><div class="panel-header"><div><h2>${adText('AD reports','AD raporları')}</h2><p>${adText('Summary from the latest report for each controller.','Her denetleyicinin son raporundan özet.')}</p></div></div>
  <div class="panel-body">
   <div class="analysis-metrics">${counts.map(([label,value])=>`<div class="analysis-metric-card"><span>${esc(label)}</span><strong class="analysis-metric-value">${value}</strong></div>`).join('')}</div>
   ${model.priorities.length?`<details class="space-top" data-view-key="ad-latest-priorities"><summary>${adText('Priority findings from the latest controller reports','Denetleyicilerin son raporlarındaki öncelikli bulgular')}</summary>
     ${model.priorities.slice(0,5).map(f=>`<button type="button" class="finding-row" data-ad-source-analysis="${attr(f.reportId)}">
      ${badge(f.severity)}<span>${esc(f.title)}<small>${esc(f.controller)} · ${esc(adStatus(f.status))}</small></span>${icon('arrow')}</button>`).join('')}
   </details>`:''}
   <div class="toolbar"><div class="toolbar-left">
    <label for="ad-report-select">${adText('Saved report','Kayıtlı rapor')}</label><select id="ad-report-select">${reports.map(r=>`<option value="${attr(r.id)}" ${r.id===report.id?'selected':''}>${r.name?esc(r.name)+' · ':''}${date(r.created_at)} · ${esc(r.domains?.join(', ')||r.scope)} · ${r.controllers.length} DC</option>`).join('')}</select>
    <button type="button" class="button" data-ad-source-analysis="${attr(report.id)}">${adText('Analyze this report','Bu raporu analiz et')}</button>
   </div>
   <form id="ad-report-export" class="actions" data-report="${attr(report.id)}">
    <label for="ad-export-format">${adText('Report format','Rapor biçimi')}</label><select id="ad-export-format" name="format">${adExportFormats.map(([format,en,tr])=>`<option value="${format}">${adText(en,tr)}</option>`).join('')}</select>
    <button class="button" type="submit">${adText('Download report','Raporu indir')}</button>
   </form></div>
   <p>${adText('Report scope','Rapor kapsamı')} <span class="mono">${esc(report.scope||'—')}</span> · ${controllers.length} DC · ${findings.length} ${adText('control results','kontrol sonucu')}</p>
   ${controllers.some(dc=>dc.services?.directory_access)?`<p><strong>${esc(adAssessmentMessage(report))}</strong></p>`:''}
   ${report.truncated?`<p role="note">${adText('This report reached a collection limit.','Bu raporda veri toplama sınırına ulaşıldı.')} ${Number(report.omitted_findings)||0} ${adText('omitted control results','atlanmış kontrol sonucu')}</p>`:''}
   ${controllers.slice(adHistoryPage*25,(adHistoryPage+1)*25).map((dc,index)=>adControllerHtml(dc,report.id,adHistoryPage*25+index,adPolicyHtml(dc,report,reports)+adInventoryHtml(dc)+adNamedInventoryHtml(dc)+adHealthcheckHtml(dc))).join('')}
   ${pageCount>1?`<div class="panel-footer"><span>${adHistoryPage+1} / ${pageCount}</span><div class="actions">
     <button type="button" class="button" data-ad-history-page="-1" ${adHistoryPage===0?'disabled':''}>${adText('Previous','Önceki')}</button>
     <button type="button" class="button" data-ad-history-page="1" ${adHistoryPage+1===pageCount?'disabled':''}>${adText('Next','Sonraki')}</button>
   </div></div>`:''}
  </div></section>`;
}
let adHistoryPage=0;
document.addEventListener('change',event=>{
 if(event.target.id!=='ad-report-select')return;
 adReportSelection=event.target.value;adHistoryPage=0;render();
});
document.addEventListener('click',event=>{
 const step=event.target.closest('[data-ad-history-page]')?.dataset.adHistoryPage;
 if(step){adHistoryPage+=Number(step);render();return;}
 const report=event.target.closest('[data-ad-source-analysis]')?.dataset.adSourceAnalysis;
 if(!report)return;
 adAnalysisFilters={...adAnalysisDefaults(),history:'all',report};
 adAnalysisPage=0;adCoveragePage=0;analysisTab='ad';location.hash='analysis';
});
async function downloadAdReport(id,format){
 const language=state.settings.language==='tr'?'tr':'en',workspace=currentWorkspaceId();
 const route='/api/ad/reports/'+encodeURIComponent(id);
 if(format==='json'){
  const report=await api(route);
  if(workspace===currentWorkspaceId())download('cumo-ad-'+id+'.json','application/json',JSON.stringify(report,null,2));
  return;
 }
 const exportRoute=route+'/export/'+format+'?language='+language;
 if(format==='xlsx'||format.endsWith('-pdf')||format.endsWith('-docx')){
  const headers={'X-Cumo-Token':token};
  if(workspace)headers['X-Cumo-Workspace']=workspace;
  const response=await fetch(exportRoute,{headers,signal:AbortSignal.timeout(120000)});
  if(!response.ok)throw new Error((await response.text()).slice(0,300)||adText('Report export failed.','Rapor dışa aktarılamadı.'));
  const blob=await response.blob();
  if(workspace!==currentWorkspaceId())return;
  const url=URL.createObjectURL(blob),link=document.createElement('a');
  link.href=url;link.download='cumo-ad-'+id+(format==='xlsx'?'.xlsx':'-'+format.replace(/-(pdf|docx)$/,'.$1'));
  link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  return;
 }
 const result=await api(exportRoute,undefined,120000);
 if(workspace===currentWorkspaceId())download(result.filename,result.mime,result.document);
}
document.addEventListener('submit',async event=>{
 const form=event.target;
 if(form.id!=='ad-report-export')return;
 event.preventDefault();
 const submit=form.querySelector('[type=submit]'),format=form.elements.format.value,workspace=currentWorkspaceId();
 if(submit.disabled||!adExportFormats.some(([id])=>id===format))return;
 submit.disabled=true;
 try{await downloadAdReport(form.dataset.report,format);}
 catch(error){if(workspace===currentWorkspaceId())toast(error.message);}
 finally{submit.disabled=false;}
});
document.addEventListener('click',event=>{
 const report=event.target.closest('[data-ad-export]')?.dataset.adExport;
 if(report)downloadAdReport(report,'json').catch(error=>toast(error.message));
});

const adAnalysisDefaults=()=>({history:'latest',report:'all',days:'all',domain:'all',controller:'all',check:'all',status:'all',severity:'all'});
let adAnalysisFilters=adAnalysisDefaults(),adAnalysisPage=0,adCoveragePage=0;
// Select snapshots before filtering findings, so an older risk cannot masquerade as current.
function buildAdAnalysis(reports,filters={},now=Date.now()/1000){
 const f={...adAnalysisDefaults(),search:'',...filters},selected=[],seen=new Set();
 for(const report of reports.slice().sort((a,b)=>Number(b.created_at)-Number(a.created_at)||String(b.id).localeCompare(String(a.id)))){
  if(f.report!=='all'&&report.id!==f.report)continue;
  if(f.days!=='all'&&(Number(report.created_at)<now-Number(f.days)*86400||Number(report.created_at)>now))continue;

  const byController=new Map(),addresses=new Set((report.controllers||[]).map(dc=>dc.address));
  for(const row of report.findings||[]){if(!byController.has(row.controller))byController.set(row.controller,[]);byController.get(row.controller).push(row);}
  for(const dc of report.controllers||[]){
   if(f.history==='latest'&&seen.has(dc.address))continue;
   seen.add(dc.address);
   selected.push({report,dc,findings:byController.get(dc.address)||[]});
  }
  // Discovery/scope errors can exist without any controller object.
  const unmatched=(report.findings||[]).filter(row=>!addresses.has(row.controller));
  if(unmatched.length)selected.push({report,dc:null,findings:unmatched});
 }
 const options={domain:new Set(),controller:new Set(),check:new Set()};
 for(const item of selected){if(item.dc?.domain)options.domain.add(item.dc.domain);if(item.dc?.address)options.controller.add(item.dc.address);for(const row of item.findings){if(row.domain)options.domain.add(row.domain);if(row.controller)options.controller.add(row.controller);options.check.add(row.check_id);}}
 const needle=f.search.trim().toLowerCase(),rows=[],controllers=[];
 for(const {report,dc,findings} of selected){
  const matchContext=row=>(f.domain==='all'||(row?.domain||dc?.domain)===f.domain)&&(f.controller==='all'||(row?.controller||dc?.address)===f.controller);
  if(dc&&matchContext(null)&&(!needle||[dc.address,dc.hostname,dc.domain,dc.forest,JSON.stringify(dc.services),...findings.flatMap(row=>[row.title,row.check_id,row.evidence,row.remediation])].join(' ').toLowerCase().includes(needle)))controllers.push({reportId:report.id,observedAt:report.created_at,limited:!!report.truncated,dc});
  findings.forEach((row,index)=>{
   if(!matchContext(row)||(f.check!=='all'&&row.check_id!==f.check)||(f.status!=='all'&&row.status!==f.status)||(f.severity!=='all'&&row.severity!==f.severity))return;
   if(needle&&![dc?.hostname,dc?.forest,...Object.values(row)].join(' ').toLowerCase().includes(needle))return;
   rows.push({...row,reportId:report.id,observedAt:report.created_at,limited:!!report.truncated,omitted:report.omitted_findings||0,index});
  });
 }
 const rank=s=>({critical:0,high:1,medium:2,low:3,info:4}[s]??5);
 rows.sort((a,b)=>rank(a.severity)-rank(b.severity)||Number(b.observedAt)-Number(a.observedAt)||String(a.controller).localeCompare(String(b.controller))||String(a.check_id).localeCompare(String(b.check_id)));
 return {rows,controllers,options:Object.fromEntries(Object.entries(options).map(([key,values])=>[key,Array.from(values).sort()])),confirmed:rows.filter(r=>r.status==='confirmed_misconfiguration').length,risks:rows.filter(r=>r.status==='risk_indicator').length,unknown:rows.filter(r=>r.status==='not_assessed').length};
}
// Visual summary for the Analysis tab. Every bar is a real button that either
// narrows the observation table or jumps to the detailed section, and the exact
// numbers stay printed next to the bar, so nothing is only encoded by colour or
// width. The full rule table, evidence text and coverage records remain below.
function adAnalysisCharts(model){
 const controllers=model.controllers||[],rows=model.rows||[];
 const summaries=controllers.map(c=>c.dc&&c.dc.healthcheck).filter(Boolean);
 if(!controllers.length&&!rows.length)return '';
 const num=value=>Number(value)||0;
 const pct=(value,total)=>total?Math.max(0,Math.min(100,Math.round(value/total*100))):0;
 const barRow=(label,count,total,tone,attrs='',note='')=>`<button type="button" class="analysis-bar ${attrs.includes('data-ad-analysis-filter')?'':''} ${tone||''}" ${attrs} aria-label="${attr(`${label}: ${count}${total?` / ${total}`:''}`)}"><span class="analysis-bar-label">${esc(label)}</span><span class="analysis-bar-track" aria-hidden="true"><i style="width:${total?pct(count,total):(count?100:0)}%"></i></span><strong class="mono">${count.toLocaleString()}</strong>${note?`<small class="ad-bar-note">${esc(note)}</small>`:''}</button>`;
 const bars=body=>`<div class="analysis-bars">${body}</div>`;
 const sectionIndex=index=>`${index} / ${adText('AD','AD')}`;

 // 1. Risk score by category, averaged over the selected controllers.
 const categories={};
 for(const summary of summaries){
  for(const [name,score] of Object.entries(summary.categories||{})){
   const entry=categories[name]||(categories[name]={total:0,count:0,peak:0});
   entry.total+=num(score);entry.count+=1;entry.peak=Math.max(entry.peak,num(score));
  }
 }
 const categoryOrder=['stale_objects','privileged_accounts','trusts','anomalies'];
 const categoryLabel={stale_objects:'Stale objects',privileged_accounts:'Privileged accounts',trusts:'Trusts',anomalies:'Anomalies'};
 const categoryRows=categoryOrder.filter(name=>categories[name]).map(name=>{
  const entry=categories[name],average=Math.round(entry.total/entry.count);
  const tone=average>=70?'critical':average>=40?'high':average>=20?'medium':'low';
  return barRow(adText(categoryLabel[name],adText(categoryLabel[name],categoryLabel[name])),average,100,tone,'',average===entry.peak?adText('peak','tepe'):`${adText('peak','tepe')} ${entry.peak}`);
 });
 const globalScore=Math.max(0,...Object.values(categories).map(entry=>Math.round(entry.total/entry.count)));
 const maturities=summaries.map(summary=>num(summary.maturity)).filter(value=>value>0);
 const maturity=Math.min(5,...(maturities.length?maturities:[5]));
 const scoreTone=globalScore>=70?'critical':globalScore>=40?'high':globalScore>=20?'medium':'low';
 const scorePanel=`<section class="panel analysis-panel"><div class="panel-header"><div><div class="section-index">${sectionIndex('02')}</div><h2>${adText('Directory risk score','Dizin risk puanı')}</h2></div><span class="badge ${scoreTone==='critical'?'critical':scoreTone}">${globalScore} / 100</span></div>
  <p class="analysis-caption">${adText('PingCastle-compatible score from the saved healthcheck of the selected controllers. A category is the average of the saved reports; the peak stays listed. Maturity is the lowest affected level.','Seçili denetleyicilerin kayıtlı sağlık denetiminden PingCastle uyumlu puan. Kategori, kayıtlı raporların ortalamasıdır; tepe değer ayrıca yazılır. Olgunluk, etkilenen en düşük düzeydir.')}</p>
  <div class="ad-score-hero"><div class="ad-score-dial ${scoreTone}" role="img" aria-label="${attr(`${adText('Directory risk score','Dizin risk puanı')}: ${globalScore} / 100`)}"><strong class="mono">${globalScore}</strong><small>${adText('of 100','/ 100')}</small></div>
   <dl class="ad-score-facts"><div><dt>${adText('Maturity level','Olgunluk düzeyi')}</dt><dd class="mono">${maturity} / 5</dd></div><div><dt>${adText('Controllers with a healthcheck','Sağlık denetimi olan DC')}</dt><dd class="mono">${summaries.length} / ${controllers.length}</dd></div><div><dt>${adText('Triggered rules','Tetiklenen kurallar')}</dt><dd class="mono">${summaries.reduce((n,summary)=>n+num(summary.risky),0)}</dd></div><div><dt>${adText('Rules without evidence','Kanıtsız kurallar')}</dt><dd class="mono">${summaries.reduce((n,summary)=>n+num(summary.not_assessed),0)}</dd></div></dl></div>
  ${categoryRows.length?bars(categoryRows.join('')):`<p class="analysis-no-data">${adText('No saved healthcheck score yet. Run an assessment with the healthcheck enabled to chart directory risk.','Henüz kayıtlı sağlık denetimi puanı yok. Dizin riskini grafiklemek için sağlık denetimi açık bir değerlendirme çalıştırın.')}</p>`}
  ${categoryRows.length?'':''}</section>`;

 // 2. Observation severity and status, each row narrows the table below.
 const severityOrder=['critical','high','medium','low','info'];
 const bySeverity=severityOrder.map(severity=>({severity,count:rows.filter(row=>row.severity===severity).length}));
 const severityTotal=rows.length;
 const statusOrder=['confirmed_misconfiguration','risk_indicator','not_assessed'];
 const byStatus=statusOrder.map(status=>({status,count:rows.filter(row=>row.status===status).length}));
 const severityPanel=`<section class="panel analysis-panel"><div class="panel-header"><div><div class="section-index">${sectionIndex('03')}</div><h2>${adText('Observation mix','Gözlem dağılımı')}</h2></div><span class="badge outline">${severityTotal} ${adText('observations','gözlem')}</span></div>
  <p class="analysis-caption">${adText('Selecting a bar applies that filter to the observation table below. The same counts are printed as numbers.','Bir çubuğa basmak aşağıdaki gözlem tablosuna o filtreyi uygular. Aynı sayılar metin olarak da yazılıdır.')}</p>
  <h3 class="ad-chart-title">${adText('By severity','Önem düzeyine göre')}</h3>${bars(bySeverity.map(row=>barRow(tr(row.severity.charAt(0).toUpperCase()+row.severity.slice(1)),row.count,severityTotal,row.severity,`data-ad-analysis-action="severity" data-value="${attr(row.severity)}"`)).join('')||`<p class="analysis-no-data">${adText('No observations in this scope.','Bu kapsamda gözlem yok.')}</p>`)}
  <h3 class="ad-chart-title">${adText('By control status','Kontrol durumuna göre')}</h3>${bars(byStatus.map(row=>barRow(adStatus(row.status),row.count,severityTotal,row.status==='confirmed_misconfiguration'?'critical':row.status==='risk_indicator'?'medium':'low',`data-ad-analysis-action="status" data-value="${attr(row.status)}"`)).join(''))}</section>`;

 // 3. Domain exposure: confirmed and indicator counts per domain.
 const domains={};
 for(const row of rows){
  const key=row.domain||adText('Unknown domain','Bilinmeyen etki alanı');
  const entry=domains[key]||(domains[key]={confirmed:0,indicators:0,unassessed:0,total:0});
  entry.total+=1;
  if(row.status==='confirmed_misconfiguration')entry.confirmed+=1;
  else if(row.status==='risk_indicator')entry.indicators+=1;
  else entry.unassessed+=1;
 }
 const domainNames=Object.keys(domains).sort((a,b)=>domains[b].total-domains[a].total);
 const domainPeak=Math.max(1,...domainNames.map(name=>domains[name].total));
 const domainPanel=domainNames.length?`<section class="panel analysis-panel"><div class="panel-header"><div><div class="section-index">${sectionIndex('04')}</div><h2>${adText('Exposure by domain','Etki alanına göre maruziyet')}</h2></div><span class="badge outline">${domainNames.length} ${adText('domains','etki alanı')}</span></div>
  <p class="analysis-caption">${adText('Total observation count per domain, split into confirmed misconfigurations, risk indicators and unassessed controls. Selecting a domain narrows the table.','Etki alanı başına toplam gözlem sayısı; doğrulanmış yanlış yapılandırma, risk göstergesi ve denetlenemeyen kontroller olarak ayrılır. Etki alanına basmak tabloyu daraltır.')}</p>
  <div class="analysis-bars">${domainNames.map(name=>{
   const entry=domains[name];
   return `<button type="button" class="analysis-bar" data-ad-analysis-action="domain" data-value="${attr(name)}" aria-label="${attr(`${name}: ${entry.total}`)}"><span class="analysis-bar-label mono">${esc(name)}</span><span class="analysis-bar-track ad-stack" aria-hidden="true"><i class="critical" style="width:${entry.confirmed/domainPeak*100}%"></i><i class="medium" style="width:${entry.indicators/domainPeak*100}%"></i><i class="low" style="width:${entry.unassessed/domainPeak*100}%"></i></span><strong class="mono">${entry.total}</strong></button>`;
  }).join('')}</div>
  <div class="analysis-metric-split-legend"><span class="critical">${adText('Confirmed','Doğrulanmış')} <b class="mono">${domainNames.reduce((n,name)=>n+domains[name].confirmed,0)}</b></span><span class="medium">${adText('Indicators','Göstergeler')} <b class="mono">${domainNames.reduce((n,name)=>n+domains[name].indicators,0)}</b></span><span class="low">${adText('Unassessed','Denetlenmemiş')} <b class="mono">${domainNames.reduce((n,name)=>n+domains[name].unassessed,0)}</b></span></div></section>`:'';

 // 4. Collection completeness per controller, from the recorded coverage rows.
 const coverageRows=controllers.map(({dc,observedAt})=>{
  const rows=Object.values(dc.coverage||{}),complete=rows.filter(row=>row.complete).length;
  return {name:dc.hostname||dc.address,domain:dc.domain||'',complete,total:rows.length,observedAt};
 });
 const coveragePanel=coverageRows.some(row=>row.total)?`<section class="panel analysis-panel"><div class="panel-header"><div><div class="section-index">${sectionIndex('05')}</div><h2>${adText('Collection completeness','Veri toplama tamlığı')}</h2></div></div>
  <p class="analysis-caption">${adText('Completed directory searches per controller. A partial search is not a clean result; open the coverage section for the per-query limit reasons.','Denetleyici başına tamamlanan dizin sorguları. Eksik sorgu temiz sonuç değildir; sorgu bazlı sınır nedenleri için kapsam bölümünü açın.')}</p>
  <div class="analysis-bars">${coverageRows.map(row=>barRow(`${row.name}${row.domain?` · ${row.domain}`:''}`,row.complete,row.total||0,row.total&&row.complete===row.total?'low':'high','',`${row.complete} / ${row.total}`)).join('')}</div></section>`:'';

 const chartGrid=`<div class="analysis-grid ad-analysis-grid">${scorePanel}${severityPanel}${domainPanel}${coveragePanel}</div>`;
 return chartGrid;
}
function adAnalysisModel(){return buildAdAnalysis(currentAdReports(),{...adAnalysisFilters,search:query});}
function adAnalysisView(){
 if(!adData&&!adLoading)refreshAd();
 const reports=currentAdReports(),model=adAnalysisModel(),f=adAnalysisFilters;
 const select=(key,label,options)=>`<label class="analysis-filter"><span>${esc(label)}</span><select data-ad-analysis-filter="${key}" aria-label="${attr(label)}">${options.map(([value,label])=>`<option value="${attr(value)}" ${f[key]===value?'selected':''}>${esc(label)}</option>`).join('')}</select></label>`;
 const all=adText('All','Tümü'),options=key=>[['all',all],...Array.from(new Set([...model.options[key],...(f[key]==='all'?[]:[f[key]])])).map(value=>[value,value])];
 const coveragePages=Math.max(1,Math.ceil(model.controllers.length/25));adCoveragePage=Math.min(adCoveragePage,coveragePages-1);
 const pages=Math.max(1,Math.ceil(model.rows.length/25));adAnalysisPage=Math.min(adAnalysisPage,pages-1);
 return `<section class="panel ad-analysis-controls"><div class="panel-header"><h2>${adText('AD findings analysis','AD bulgu analizi')}</h2><a class="button" href="#active-directory">${adText('DC discovery and assessment','DC keşfi ve denetimi')}</a></div><div class="panel-body"><p>${adText('Analyze saved AD reports. Global search searches AD evidence; the controls below scope this view independently of network scan filters.','Kayıtlı AD raporlarını inceleyin. Genel arama AD kanıtlarını arar; aşağıdaki filtreler bu görünümü ağ taraması filtrelerinden bağımsız sınırlar.')}</p><p>${adText('Latest uses the newest report per DC within the selected time window. Missing findings do not prove remediation. History shows separate observations, not unique risks.','Son durum, seçili zaman aralığındaki her DC’nin en yeni raporunu kullanır. Eksik bulgu giderildiğini kanıtlamaz. Geçmiş, tekil riskleri değil ayrı gözlemleri gösterir.')}</p><div class="analysis-controls">
 ${select('history',adText('Report mode','Rapor görünümü'),[['latest',adText('Latest per DC','DC başına son rapor')],['all',adText('All observations','Tüm gözlemler')]])}
 ${select('report',adText('Source report','Kaynak rapor'),[['all',all],...reports.map(r=>[r.id,`${date(r.created_at)} · ${r.scope} · ${r.id}`])])}
 ${select('days',adText('AD observation window','AD gözlem aralığı'),[['all',all],['7',adText('Last 7 days','Son 7 gün')],['30',adText('Last 30 days','Son 30 gün')],['90',adText('Last 90 days','Son 90 gün')]])}
 ${select('domain','Domain',options('domain'))}${select('controller','DC',options('controller'))}${select('check',adText('AD control','AD kontrolü'),options('check'))}
 ${select('status',adText('AD control status','AD kontrol durumu'),[['all',all],...['confirmed_misconfiguration','risk_indicator','not_assessed'].map(s=>[s,adStatus(s)])])}
 ${select('severity',adText('AD severity','AD önem düzeyi'),[['all',all],...['critical','high','medium','low','info'].map(s=>[s,tr(s)])])}
 <button class="button" data-ad-analysis-action="reset">${adText('Reset AD filters','AD filtrelerini sıfırla')}</button></div>
 <div class="analysis-metrics">${[[adText('Matching observations','Eşleşen gözlemler'),model.rows.length],[adText('Confirmed misconfigurations','Doğrulanmış yanlış yapılandırma'),model.confirmed],[adText('Risk indicators','Risk göstergeleri'),model.risks],[adText('Unassessed controls','Denetlenemeyen kontroller'),model.unknown]].map(([label,count])=>`<div class="analysis-metric-card"><span>${esc(label)}</span><strong class="mono analysis-metric-value">${count}</strong></div>`).join('')}</div>
 ${adAnalysisCharts(model)}
 <p role="status">${esc(adMessage||(!adData?adText('Loading AD reports…','AD raporları yükleniyor…'):''))}</p><button class="button" data-ad-analysis-action="refresh">${adText('Refresh reports','Raporları yenile')}</button>
 <button class="button" data-ad-analysis-action="csv">${adText('Export filtered AD CSV','Filtrelenmiş AD CSV aktar')}</button> <button class="button" data-ad-analysis-action="json">${adText('Export filtered AD JSON','Filtrelenmiş AD JSON aktar')}</button></div></section>
 <section class="panel space-top"><div class="panel-header"><h2>${adText('AD evidence and remediation','AD kanıtları ve düzeltme')}</h2></div><div class="panel-body">${model.rows.slice(adAnalysisPage*25,(adAnalysisPage+1)*25).map(row=>`<article class="ad-observation space-top"><p class="ad-source">${date(row.observedAt)} · ${adText('Source report','Kaynak rapor')}: ${esc(row.reportId)} · ${esc(row.check_id)}${row.limited?` · ${adText('Limited report','Sınırlı rapor')} (${Number(row.omitted)} ${adText('omitted results','atlanmış sonuç')})`:''}</p>${adFindingList([row])}</article>`).join('')||`<p>${reports.length?adText('No AD observations match these filters. Unassessed controls are not a clean result.','Bu filtrelerle eşleşen AD gözlemi yok. Denetlenemeyen kontroller temiz sonuç anlamına gelmez.'):adText('No saved AD reports yet. Open DC discovery and assessment to collect evidence.','Henüz kayıtlı AD raporu yok. Kanıt toplamak için DC keşfi ve denetimini açın.')}</p>`}
 <div class="panel-header"><button class="button" data-ad-analysis-action="prev" ${adAnalysisPage===0?'disabled':''}>${adText('Previous','Önceki')}</button><span>${adAnalysisPage+1} / ${pages} · ${model.rows.length}</span><button class="button" data-ad-analysis-action="next" ${adAnalysisPage+1>=pages?'disabled':''}>${adText('Next','Sonraki')}</button></div></div></section>
 <section class="panel space-top"><div class="panel-header"><h2>${adText('DC collection coverage','DC veri toplama kapsamı')}</h2></div><div class="panel-body"><p>${adText('Domain, DC, report, time and search filters apply here. Finding status, severity and control filters apply to observations above.','Burada domain, DC, rapor, zaman ve arama filtreleri geçerlidir. Bulgu durumu, önem ve kontrol filtreleri yukarıdaki gözlemlere uygulanır.')}</p>${model.controllers.slice(adCoveragePage*25,(adCoveragePage+1)*25).map(({dc,reportId,observedAt,limited})=>`<details class="space-top ad-coverage" data-view-key="${attr(JSON.stringify(['ad-coverage',reportId,dc.address]))}"><summary>${esc(dc.hostname||dc.address)} · ${esc(dc.domain)} · ${date(observedAt)}</summary><p>${esc(dc.address)} · ${esc(reportId)}${limited?' · '+adText('Limited report','Sınırlı rapor'):''}</p>${Object.entries(dc.services||{}).map(([key,value])=>`<p>${esc(key)}: ${esc(value)}</p>`).join('')}${Object.entries(dc.checks||{}).map(([key,value])=>`<p>${esc(key)}: ${esc(value)}</p>`).join('')}<p>${adText('Forest','Forest')}: ${esc(dc.forest||'—')} · ${esc(dc.directory_type||'ldap_unconfirmed')}</p>${Object.entries(dc.coverage||{}).map(([key,c])=>`<p>${esc(key)}: ${Number(c.entries)||0} ${adText('entries','kayıt')} · ${Number(c.pages)||0} ${adText('pages','sayfa')} · ${Number(c.range_requests)||0} ${adText('membership continuations','üyelik devam sorgusu')} · ${Number(c.response_bytes)||0} B · ${esc(c.limit_reason||(c.complete?adText('complete','tamamlandı'):adText('incomplete','eksik')))}</p>`).join('')}<details><summary>RootDSE</summary><pre>${esc(JSON.stringify(dc.root_dse||{},null,2))}</pre></details><button class="button" data-ad-export="${attr(reportId)}">${adText('Export source report JSON','Kaynak raporu JSON aktar')}</button></details>`).join('')||`<p>${adText('No controller coverage in this selection.','Bu seçimde DC kapsam bilgisi yok.')}</p>`}<div class="panel-header"><button class="button" data-ad-analysis-action="coverage-prev" ${adCoveragePage===0?'disabled':''}>${adText('Previous DCs','Önceki DC’ler')}</button><span>${adCoveragePage+1} / ${coveragePages}</span><button class="button" data-ad-analysis-action="coverage-next" ${adCoveragePage+1>=coveragePages?'disabled':''}>${adText('Next DCs','Sonraki DC’ler')}</button></div></div></section>`;
}
function exportAdAnalysis(format){
 const model=adAnalysisModel(),filters={...adAnalysisFilters,search:query};
 if(format==='json'){download('cumo-ad-analysis.json','application/json',JSON.stringify({filters,findings:model.rows,controllers:model.controllers},null,2));return;}
 const fields=['reportId','observedAt','domain','controller','check_id','title','severity','status','affected_object','description','severity_reason','evidence','readonly_check','impact','remediation','limited','omitted'];
 download('cumo-ad-analysis.csv','text/csv;charset=utf-8','\uFEFF'+[fields,...model.rows.map(row=>fields.map(key=>row[key]))].map(row=>row.map(csvCell).join(',')).join('\r\n'));
}
document.addEventListener('change',event=>{const key=event.target.dataset?.adAnalysisFilter;if(!Object.hasOwn(adAnalysisFilters,key))return;adAnalysisFilters[key]=event.target.value;adAnalysisPage=0;adCoveragePage=0;render();});
document.addEventListener('click',event=>{
 const button=event.target.closest('[data-ad-analysis-action]');if(!button)return;
 const action=button.dataset.adAnalysisAction;
 if(action==='open'){analysisTab='ad';location.hash='analysis';if(page==='analysis')render();return;}
 if(action==='refresh'){refreshAd(true).then(()=>{if(page==='analysis')render();});return;}
 if(action==='csv'||action==='json'){exportAdAnalysis(action);return;}
 if(action==='reset'){adAnalysisFilters=adAnalysisDefaults();query='';document.getElementById('global-search').value='';adAnalysisPage=0;adCoveragePage=0;}
 if(action==='severity'){adAnalysisFilters.severity=button.dataset.value==='all'?'all':button.dataset.value;adAnalysisPage=0;}
 if(action==='status'){adAnalysisFilters.status=button.dataset.value;adAnalysisPage=0;}
 if(action==='domain'){adAnalysisFilters.domain=button.dataset.value;adAnalysisPage=0;}
 if(action==='prev')adAnalysisPage=Math.max(0,adAnalysisPage-1);
 if(action==='next')adAnalysisPage++;
 if(action==='coverage-prev')adCoveragePage=Math.max(0,adCoveragePage-1);
 if(action==='coverage-next')adCoveragePage++;
 render();
});
