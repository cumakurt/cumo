// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
let surfaceProtocol='all',surfaceVerification='all',surfaceDomain='all',surfaceRange='',surfaceSelected='',surfacePage=0,surfacePreview=null,surfacePreviewInput='',surfaceError='';
const surfaceText=(en,turkish)=>typeof state!=='undefined'&&state.settings.language==='tr'?turkish:en;
// Graph node kinds and edge evidence are model data; only the rendered labels are localized.
const surfaceKindLabels={domain:'alan adı',host:'sunucu',address:'adres',service:'servis',finding:'bulgu',evidence:'kanıt',scope:'kapsam'};
const surfaceEvidenceTr={
 'The scanner resolved this hostname to this pinned IP for the recorded connection':'Tarayıcı, kaydedilen bağlantı için bu sunucu adını bu sabit IP adresine çözdü',
 'An open service was observed on this host/port':'Bu sunucu/portta açık bir servis gözlemlendi',
 'RootDSE supplied an AD DS capability OID and default naming context':'RootDSE, AD DS yetenek OID’si ve varsayılan adlandırma bağlamını bildirdi',
 'Authenticated fixed read-only script':'Kimlik doğrulamalı sabit salt okunur betik',
 'Explicit authenticated fixed configuration read on this endpoint':'Bu uç noktada açık, kimlik doğrulamalı sabit yapılandırma okuması',
 'The recorded finding references this observed TCP host and service port':'Kayıtlı bulgu, gözlemlenen bu TCP sunucu ve servis portuna işaret ediyor',
 'Host-scoped observation; no open transport port is implied':'Sunucu kapsamlı gözlem; açık bir taşıma portu anlamına gelmez',
 'Local-link advertisement; no host or transport service is established':'Yerel bağlantı ilanı; bir sunucu veya taşıma servisi kurulmuş sayılmaz',
 'An AD report recorded RootDSE AD DS capability and domain naming context':'Bir AD raporu RootDSE AD DS yeteneğini ve etki alanı adlandırma bağlamını kaydetti',
 'The read-only AD report references this controller':'Salt okunur AD raporu bu denetleyiciye işaret ediyor',
 'Historical inventory observation':'Geçmiş envanter gözlemi',
 'Version matches are candidates and require validation':'Sürüm eşleşmeleri adaydır ve doğrulama gerektirir'
};
const surfaceEvidence=value=>typeof state!=='undefined'&&state.settings.language==='tr'?(surfaceEvidenceTr[value]||value):value;
const surfaceKind=kind=>surfaceText(kind,surfaceKindLabels[kind]||kind);
const surfaceVerificationLabels={protocol_verified:['Protocol verified','Protokol doğrulandı'],protocol_indicator:['Protocol indicator','Protokol göstergesi'],possible_service:['Possible service','Olası servis']};
const surfaceVerificationLabel=value=>{const pair=surfaceVerificationLabels[value];return pair?surfaceText(pair[0],pair[1]):String(value??'');};
// The evidence list mixes identifiers and prose: kinds and verification states get a
// caption, everything else (hosts, ports, task ids) is shown verbatim.
const surfaceNodeValue=(key,value)=>key==='kind'?surfaceKind(value):key==='verification'?surfaceVerificationLabel(value):surfaceEvidence(value);
// Node captions sit in a 200px box; clip at a word boundary so a truncated title
// still reads as a phrase instead of ending mid-word.
const surfaceNodeSummary=label=>{const text=String(label||'');if(text.length<=25)return text;const cut=text.slice(0,25),space=cut.lastIndexOf(' ');return (space>=12?cut.slice(0,space):cut.slice(0,24)).trimEnd()+'…';};
const surfaceScoreMethodEn='min(100, sum severity weights × evidence factor × 10); critical=10 high=7 medium=4 low=1 info=0; confirmed configuration=1, version candidate=0.25, other observed risk=0.5. Correlated issues use the highest contribution across active affected services. Open ports, accepted/resolved findings and unassessed checks add zero. Triage score, not exploitation probability.';
const surfaceScoreMethodTr='min(100, önem ağırlıkları toplamı × kanıt faktörü × 10); kritik=10 yüksek=7 orta=4 düşük=1 bilgi=0; doğrulanmış yapılandırma=1, sürüm adayı=0.25, diğer gözlenen risk=0.5. İlişkilendirilmiş sorunlarda etkin hizmetler arasındaki en yüksek katkı kullanılır. Açık portlar, kabul edilen/çözülmüş bulgular ve değerlendirilmemiş kontroller sıfır ekler. Öncelik puanı; sömürü olasılığı değildir.';
function surfaceInRange(address,range){
 if(!range)return true;if(address===range)return true;
 const parts=range.split('/');if(parts.length!==2)return address.startsWith(range);
 const ipv4=s=>{const p=s.split('.');if(p.length!==4||p.some(v=>!/^\d{1,3}$/.test(v)||Number(v)>255))return null;return p.reduce((v,x)=>(v*256+Number(x))>>>0,0);};
 const ip=ipv4(address),network=ipv4(parts[0]),bits=Number(parts[1]);if(ip==null||network==null){
  const ipv6=s=>{const sides=s.split('::');if(sides.length>2)return null;const left=sides[0]?sides[0].split(':'):[],right=sides.length===2&&sides[1]?sides[1].split(':'):[];const gap=8-left.length-right.length;if((sides.length===1&&left.length!==8)||(sides.length===2&&gap<1))return null;const groups=sides.length===2?[...left,...Array(gap).fill('0'),...right]:left;if(groups.some(g=>!/^[0-9a-f]{1,4}$/i.test(g)))return null;return groups.reduce((n,g)=>(n<<16n)|BigInt(parseInt(g,16)),0n);};
  const a=ipv6(address),b=ipv6(parts[0]);if(a==null||b==null||!Number.isInteger(bits)||bits<0||bits>128)return false;const shift=BigInt(128-bits);return (a>>shift)===(b>>shift);
 }if(!Number.isInteger(bits)||bits<0||bits>32)return false;const mask=bits===0?0:(0xffffffff<<(32-bits))>>>0;return (ip&mask)===(network&mask);
}
function buildSurfaceGraph(data,adReports=[],filters={}){
 const nodes=new Map(),edges=new Map(),issues=new Map(),unknown=new Set();
 const weights={critical:10,high:7,medium:4,low:1,info:0};
 const active=f=>['open','reviewed'].includes(f.status||'open');
 const factor=f=>{const type=f.finding_type||f.verification||'risk_indicator';return type.includes('candidate')?0.25:['confirmed_misconfiguration','verified_vulnerability'].includes(type)?1:0.5;};
 const points=f=>active(f)?(weights[f.severity]||0)*factor(f)*10:0;
 const remember=(key,f)=>{const old=issues.get(key);if(!old||points(f)>points(old))issues.set(key,f);};
 // Severity and review are separate scopes. Checks record an assessment state
 // (observed / risk_indicator / not_assessed), not a triage decision, so the review
 // scope must not be applied to them — and it must honour every review value, not
 // just "open", or selecting "Reviewed" empties the whole graph.
 const severityVisible=c=>!filters.severity||filters.severity==='all'||c.severity===filters.severity;
 const reviewVisible=f=>!filters.review||filters.review==='all'||(f.status||'open')===filters.review;
 const visible=c=>severityVisible(c)&&reviewVisible(c);
 const withinTime=time=>(!filters.since||time>=filters.since)&&(!filters.until||time<=filters.until);
 const reports=adReports.filter(r=>withinTime(r.created_at)).slice().sort((a,b)=>b.created_at-a.created_at);
 const domainsByHost=new Map();
 for(const report of reports)for(const dc of report.controllers||[]){if(dc.directory_type!=='active_directory'||!dc.domain)continue;for(const name of [dc.address,dc.hostname].filter(Boolean)){if(!domainsByHost.has(name))domainsByHost.set(name,new Set());domainsByHost.get(name).add(dc.domain);}}
 const add=(id,kind,label,details={})=>{if(!nodes.has(id))nodes.set(id,{id,kind,label,...details});return nodes.get(id);};
 const link=(from,to,kind,evidence)=>edges.set(JSON.stringify([from,to,kind]),{from,to,kind,evidence,confidence:'observed'});
 const aliases=new Map(),byEndpoint=new Map();
 for(const f of data.findings){const key=JSON.stringify([f.host,Number(f.port)]);if(!byEndpoint.has(key))byEndpoint.set(key,[]);byEndpoint.get(key).push(f);}
 const endpoints=data.endpoints.filter(e=>{
  const o=e.fingerprint?.safe_observation,protocol=o?.protocol||e.fingerprint?.service_name||e.name||'Unknown';
  const verification=o?.verification||(e.fingerprint?.service_name?'protocol_indicator':'possible_service');
  const domains=new Set([o?.domain,...(domainsByHost.get(e.host)||[]),...(domainsByHost.get(e.fingerprint?.resolved_address)||[])]);
  return (!filters.protocol||filters.protocol==='all'||protocol===filters.protocol)&&(!filters.verification||filters.verification==='all'||verification===filters.verification)&&(!filters.domain||filters.domain==='all'||domains.has(filters.domain))&&surfaceInRange(e.fingerprint?.resolved_address||e.host,filters.range||'');
 });
 for(const e of endpoints){
  const o=e.fingerprint?.safe_observation,hostId='host:'+e.host,serviceId=JSON.stringify(['service',e.host,e.transport,e.port]);
  const h=add(hostId,'host',e.host,{host:e.host,observed_at:e.last,task_id:e.taskId});h.observed_at=Math.max(h.observed_at,e.last);
  const ip=e.fingerprint?.resolved_address;
  for(const name of [e.host,ip].filter(Boolean)){if(!aliases.has(name))aliases.set(name,new Set());aliases.get(name).add(hostId);}
  if(ip&&ip!==e.host){const ipId='address:'+ip;add(ipId,'address',ip,{host:ip});link(hostId,ipId,'dns_resolution','The scanner resolved this hostname to this pinned IP for the recorded connection');}
  const checks=(o?.checks||[]).filter(severityVisible),inventory=(e.fingerprint?.inventory_checks||[]).filter(c=>severityVisible(c)&&withinTime(c.observed_at));
  add(serviceId,'service',`${o?.protocol||e.name} · ${e.transport}/${e.port}`,{host:e.host,port:e.port,protocol:o?.protocol||e.fingerprint?.service_name||e.name,verification:o?.verification||(e.fingerprint?.service_name?'protocol_indicator':'possible_service'),version:o?.version||e.fingerprint?.version||'',tls:o?.tls||'not_assessed',method:o?.method||e.basis||'Historical inventory observation',checks:[...checks,...inventory],observed_at:o?.observed_at||e.last,task_id:e.taskId});
  link(hostId,serviceId,'host_service','An open service was observed on this host/port');
  if(o?.ad_controller&&o.domain){const domainId='domain:'+o.domain;add(domainId,'domain',o.domain);link(domainId,hostId,'domain_dc','RootDSE supplied an AD DS capability OID and default naming context');}
  for(const c of checks){if(c.status==='not_assessed')unknown.add(JSON.stringify(['protocol',serviceId,c.id]));}
  for(const c of inventory){
   const key=JSON.stringify(['inventory_check',e.host,c.id]);
   add(key,'finding',c.id,{host:e.host,severity:c.severity,verification:c.status,evidence:c.evidence,impact:c.impact,remediation:c.remediation,method:'Authenticated fixed read-only script',observed_at:c.observed_at||0,task_id:e.taskId});link(serviceId,key,'service_finding','Explicit authenticated fixed configuration read on this endpoint');
   if(c.status==='not_assessed')unknown.add(key);
   if(['risk_indicator','confirmed_misconfiguration'].includes(c.status))remember(key,{...c,finding_type:c.status,status:'open'});
  }
  // Task findings are generated by TCP analysis. UDP evidence must not inherit a TCP finding.
  if(e.transport==='UDP')continue;
  for(const f of byEndpoint.get(JSON.stringify([e.host,Number(e.port)]))||[]){
   const correlation=JSON.stringify(['finding',f.host,f.vulnerability_id||f.rule_id||f.id]);
   const key=JSON.stringify(['finding',f.host,e.port,f.id||f.rule_id]);
   add(key,'finding',f.title,{host:f.host,severity:f.severity,status:f.status,verification:f.finding_type,confidence:f.confidence||'unknown',vulnerability_id:f.vulnerability_id||'',evidence:f.evidence,remediation:f.recommendation,observed_at:f.last,task_id:f.taskId,finding_id:f.id,correlation_key:correlation});
   link(serviceId,key,'service_finding','The recorded finding references this observed TCP host and service port');
   remember(correlation,f);
  }
 }
 // Host/link evidence is visible without manufacturing a transport endpoint.
 if((!filters.protocol||filters.protocol==='all')&&(!filters.domain||filters.domain==='all')){
  for(const host of data.hosts||[]){
   if(!surfaceInRange(host.host,filters.range||''))continue;
   const checks=host.hostChecks||[];if(!checks.length)continue;
   const hostId='host:'+host.host;add(hostId,'host',host.host,{host:host.host,task_id:host.taskId});
   for(const check of checks){const id=JSON.stringify(['host_evidence',host.host,check.id]);add(id,'evidence',check.title,{host:host.host,verification:check.status,evidence:check.evidence,checks:[check],task_id:host.taskId});link(hostId,id,'host_evidence','Host-scoped observation; no open transport port is implied');if(check.status==='not_assessed')unknown.add(id);}
  }
  if(!filters.range)for(const scope of data.linkScopes||[]){
   const scopeId='scope:'+scope.host;add(scopeId,'scope',scope.host,{task_id:scope.taskId});
   for(const check of scope.checks){const id=JSON.stringify(['link_evidence',scope.host,check.id]);add(id,'evidence',check.title,{verification:check.status,evidence:check.evidence,checks:[check],task_id:scope.taskId});link(scopeId,id,'link_evidence','Local-link advertisement; no host or transport service is established');if(check.status==='not_assessed')unknown.add(id);}
  }
 }
 const seenAd=new Set();
 for(const report of reports)for(const dc of report.controllers||[]){
  const hosts=new Set([...(aliases.get(dc.address)||[]),...(aliases.get(dc.hostname)||[])]);
  if(!hosts.size||dc.directory_type!=='active_directory'||!dc.domain||(filters.domain&&filters.domain!=='all'&&filters.domain!==dc.domain))continue;
  const domainId='domain:'+dc.domain;add(domainId,'domain',dc.domain);
  for(const hostId of hosts)link(domainId,hostId,'domain_dc','An AD report recorded RootDSE AD DS capability and domain naming context');
  for(const f of (report.findings||[]).filter(f=>f.controller===dc.address)){
   const key=JSON.stringify(['ad_finding',dc.address,f.check_id,f.affected_object]);
   // Choose the newest observation before filtering, so an older risk cannot replace a newer unknown.
   if(seenAd.has(key))continue;seenAd.add(key);if(!visible(f))continue;
   add(key,'finding',f.title,{host:dc.address,severity:f.severity,verification:f.status,evidence:f.evidence,remediation:f.remediation,observed_at:report.created_at});
   for(const hostId of hosts)link(hostId,key,'host_finding','The read-only AD report references this controller');
   if(f.status==='not_assessed')unknown.add(key);else remember(key,{...f,finding_type:f.status,status:'open'});
  }
 }
 const contributions=Array.from(issues,([issue,f])=>({issue,severity:f.severity,factor:factor(f),points:points(f)})).filter(c=>c.points>0);
 const total=contributions.reduce((n,c)=>n+c.points,0);
 return {nodes:Array.from(nodes.values()),edges:Array.from(edges.values()),summary:{assets:Array.from(nodes.values()).filter(n=>n.kind==='host').length,services:endpoints.length,high_findings:Array.from(issues.values()).filter(f=>active(f)&&['critical','high'].includes(f.severity)).length,not_assessed:unknown.size,internet_exposure:'not_measured',score:Math.min(100,total),uncapped_score:total,contributions,score_method:surfaceScoreMethodEn}};
}
function surfaceModel(data){const model=buildSurfaceGraph(data,typeof currentAdReports==='function'?currentAdReports():[],{protocol:surfaceProtocol,verification:surfaceVerification,domain:surfaceDomain,range:surfaceRange,severity:typeof analysisSeverity==='undefined'?'all':analysisSeverity,review:typeof analysisReview==='undefined'?'all':analysisReview,since:typeof analysisDays==='undefined'||analysisDays==='all'?0:Date.now()/1000-Number(analysisDays)*86400,until:Date.now()/1000});const intel=state.vulnerability_intel_status?.mirror;model.intelligence={source:'NVD CVE 2.0',last_success:intel?.last_success||null,catalog_complete:intel?.catalog_complete||false,confidence:'Version matches are candidates and require validation'};return model;}
function surfacePanel(data){
 const graph=surfaceModel(data),protocols=Array.from(new Set(data.endpoints.map(e=>e.fingerprint?.safe_observation?.protocol||e.fingerprint?.service_name||e.name))).filter(Boolean).sort(),domains=Array.from(new Set([...data.endpoints.map(e=>e.fingerprint?.safe_observation?.domain),...(typeof currentAdReports==='function'?currentAdReports():[]).flatMap(r=>(r.controllers||[]).filter(c=>c.directory_type==='active_directory').map(c=>c.domain))])).filter(Boolean).sort();
  // Values are filter keys and stay raw; only the option caption is localized, so a
  // `[value, caption]` pair is accepted alongside a plain string.
  const select=(id,label,values,current)=>`<div class="field"><label for="${id}">${label}</label><select id="${id}"><option value="all">${surfaceText('All','Tümü')}</option>${values.map(entry=>{const [value,caption]=Array.isArray(entry)?entry:[entry,entry];return `<option value="${attr(value)}" ${value===current?'selected':''}>${esc(caption)}</option>`;}).join('')}</select></div>`;
 // Scope and host/link evidence share the outer columns with domain and findings
 // so observations without a transport service stay visible and inspectable.
 const groups=[['domain','scope'],['host'],['address'],['service'],['finding','evidence']];const grouped=groups.map(kinds=>graph.nodes.filter(n=>kinds.includes(n.kind)));const maxRows=18,pages=Math.max(1,...grouped.map(a=>Math.ceil(a.length/maxRows)));surfacePage=Math.min(surfacePage,pages-1);
 const visible=grouped.flatMap((rows,column)=>rows.slice(surfacePage*maxRows,(surfacePage+1)*maxRows).map((n,index)=>({...n,x:20+column*230,y:25+index*62})));const positions=new Map(visible.map(n=>[n.id,n]));
 const height=Math.max(130,...visible.map(n=>n.y+65));
 const selected=graph.nodes.find(n=>n.id===surfaceSelected);
 return `<section class="panel space-top"><div class="panel-header"><div><h2>${surfaceText('Evidence-based attack surface','Kanıta dayalı atak yüzeyi')}</h2><p>${graph.summary.assets} ${surfaceText('assets','varlık')} · ${graph.summary.services} ${surfaceText('services','servis')} · ${graph.summary.high_findings} ${surfaceText('high/critical findings','yüksek/kritik bulgu')} · ${graph.summary.not_assessed} ${surfaceText('unassessed controls','denetlenemeyen kontrol')}</p></div><button class="button" data-surface-action="export">JSON</button></div><div class="panel-body"><div class="field-row">${select('surface-protocol',surfaceText('Protocol','Protokol'),protocols,surfaceProtocol)}${select('surface-verification',surfaceText('Verification','Doğrulama'),[['protocol_verified',surfaceText('Protocol verified','Protokol doğrulandı')],['protocol_indicator',surfaceText('Protocol indicator','Protokol göstergesi')],['possible_service',surfaceText('Possible service','Olası servis')]],surfaceVerification)}${select('surface-domain',surfaceText('Domain','Domain'),domains,surfaceDomain)}<div class="field"><label for="surface-range">${surfaceText('IP/CIDR or address prefix','IP/CIDR veya adres öneki')}</label><input id="surface-range" value="${attr(surfaceRange)}" placeholder="192.0.2.0/24"></div></div><p>NVD: ${date(graph.intelligence?.last_success)} · ${surfaceText('Catalog complete','Katalog tam')}: ${graph.intelligence?.catalog_complete?surfaceText('Yes','Evet'):surfaceText('No','Hayır')}</p><p>${surfaceText('Internet exposure: not measured. Public-looking IPs do not establish internet reachability.','İnternete açıklık ölçülmedi. Genel IP görünümü, internetten erişilebilirliği kanıtlamaz.')}</p><details><summary>${surfaceText('Explainable triage score','Açıklanabilir öncelik puanı')}: ${graph.summary.score}/100</summary><p>${esc(surfaceText(graph.summary.score_method,surfaceScoreMethodTr))}</p>${graph.summary.contributions.slice(0,30).map(c=>`<p>${esc(c.severity)} · ×${c.factor} · ${c.points} ${surfaceText('points','puan')}</p>`).join('')}</details><p>${surfaceText('Domain → host → address/service → finding. Only recorded relationships are drawn. Select a node for evidence. Pages bound rendering; JSON contains the full filtered model.','Domain → varlık → adres/servis → bulgu. Yalnızca kaydedilmiş ilişkiler çizilir. Kanıt için bir düğüm seçin. Sayfalama çizimi sınırlar; JSON filtrelenmiş modelin tamamını içerir.')}</p><div class="surface-map" tabindex="0" aria-label="${surfaceText('Interactive attack surface map','Etkileşimli atak yüzeyi haritası')}"><svg viewBox="0 0 1170 ${height}" role="group">${graph.edges.filter(e=>positions.has(e.from)&&positions.has(e.to)).map(e=>{const a=positions.get(e.from),b=positions.get(e.to);return `<path d="M${a.x+200},${a.y+20} C${a.x+215},${a.y+20} ${b.x-15},${b.y+20} ${b.x},${b.y+20}" class="surface-edge"><title>${esc(e.kind+': '+surfaceEvidence(e.evidence))}</title></path>`;}).join('')}${visible.map(n=>`<g role="button" tabindex="0" data-surface-node="${attr(n.id)}" aria-label="${attr(surfaceKind(n.kind)+': '+n.label)}" class="surface-node ${n.id===surfaceSelected?'selected':''}" transform="translate(${n.x} ${n.y})"><rect width="200" height="42" rx="4"/><text x="8" y="17">${esc(surfaceNodeSummary(n.label))}</text><text x="8" y="33" class="surface-node-kind">${esc(surfaceKind(n.kind))}${n.verification?' · '+esc(surfaceVerificationLabel(n.verification)):''}</text><title>${esc(n.label)}</title></g>`).join('')}</svg></div><div class="actions"><button class="button" data-surface-action="prev" ${surfacePage===0?'disabled':''}>${surfaceText('Previous','Önceki')}</button><span>${surfacePage+1}/${pages}</span><button class="button" data-surface-action="next" ${surfacePage+1>=pages?'disabled':''}>${surfaceText('Next','Sonraki')}</button></div>${selected?`<div class="surface-evidence"><h3>${esc(selected.label)}</h3><dl>${Object.entries(selected).filter(([k])=>!['id','label','checks'].includes(k)).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(surfaceNodeValue(k,String(v)))}</dd>`).join('')}</dl>${(selected.checks||[]).map(c=>`<details><summary>${esc(c.status)} · ${esc(c.title)}</summary><p>${esc(c.evidence)}</p><p>${esc(c.remediation)}</p></details>`).join('')}</div>`:''}</div></section>`;
}
function safeScanForm(){return `<details class="panel space-top"><summary class="panel-header">${surfaceText('Safe discovery: preview scope and queue a scan','Güvenli keşif: kapsamı önizle ve tarama başlat')}</summary><div class="panel-body"><form id="surface-scan-form"><p class="notice">${surfaceText('Mandatory service detection: HTTP, HTTPS, RDP and VNC are always enabled on selected reachable TCP endpoints. Scope, exclusions and network policy still apply.','Zorunlu servis tespiti: Seçili ve erişilebilir TCP uç noktalarında HTTP, HTTPS, RDP ve VNC daima etkindir. Kapsam, hariç tutmalar ve ağ politikası geçerlidir.')}</p><div class="field"><label for="surface-targets">${surfaceText('Authorized IP, hostname or CIDR targets','Yetkili IP, hostname veya CIDR hedefleri')}</label><textarea id="surface-targets" name="targets" required rows="2"></textarea></div><div class="field"><label for="surface-exclusions">${surfaceText('Excluded IPs/networks','Hariç IP/ağlar')}</label><textarea id="surface-exclusions" name="exclusions" rows="2"></textarea></div><div class="field"><label for="surface-ports">${surfaceText('TCP ports · empty uses protocol defaults','TCP portları · boşsa protokol varsayılanları')}</label><input id="surface-ports" name="ports" placeholder="21,22,111,135,389,445,636,1433,2049,3389,5900,5985,5986"></div><div class="field"><label for="surface-hints">${surfaceText('Custom port/protocol hints JSON · optional','Özel port/protokol ipuçları JSON · isteğe bağlı')}</label><input id="surface-hints" name="hints" placeholder='{"2222":"ssh","11433":"mssql"}'></div><label class="checkbox-label"><input name="sql_browser" type="checkbox">${surfaceText('Allow SQL Browser metadata on UDP/1434','UDP/1434 üzerinde SQL Browser metadata sorgusuna izin ver')}</label><label class="checkbox-label"><input name="auto_ad" type="checkbox" checked>${surfaceText('Automatically assess AD candidates for IP/subnet targets','IP/subnet hedeflerinde AD adaylarını otomatik değerlendir')}</label><label class="checkbox-label"><input name="authorized" type="checkbox" required>${surfaceText('I am authorized to scan the entire selected scope.','Seçilen kapsamın tamamını taramaya yetkiliyim.')}</label><div class="actions space-top"><button class="button" type="submit">${surfaceText('Preview scope','Kapsamı önizle')}</button><button class="button primary" data-surface-action="scan" type="button" ${surfacePreview?'':'disabled'}>${surfaceText('Queue safe scan','Güvenli taramayı kuyruğa ekle')}</button></div><div id="surface-preview" role="status">${surfacePreview?`<pre>${esc(JSON.stringify(surfacePreview,null,2))}</pre>`:esc(surfaceError)}</div></form></div></details>`;}
function safeScanInput(){const form=document.getElementById('surface-scan-form');return {authorized:form.elements.authorized.checked,targets:form.elements.targets.value,exclusions:form.elements.exclusions.value,ports:form.elements.ports.value,auto_ad:form.elements.auto_ad.checked,config:{port_hints:JSON.parse(form.elements.hints.value||'{}'),sql_browser:form.elements.sql_browser.checked}};}
document.addEventListener('submit',async event=>{if(event.target.id!=='surface-scan-form')return;event.preventDefault();try{const input=safeScanInput(),workspace=detectionContext();const preview=await api('/api/surface/preview',input);if(workspace!==detectionContext())return;surfacePreview=preview;surfacePreviewInput=JSON.stringify(input);document.getElementById('surface-preview').textContent=JSON.stringify(preview,null,2);event.target.querySelector('[data-surface-action="scan"]').disabled=false;}catch(error){surfaceError=error.message;document.getElementById('surface-preview').textContent=error.message;}});
document.addEventListener('change',event=>{const map={'surface-protocol':'protocol','surface-verification':'verification','surface-domain':'domain'};if(!map[event.target.id]&&event.target.id!=='surface-range')return;if(event.target.id==='surface-protocol')surfaceProtocol=event.target.value;if(event.target.id==='surface-verification')surfaceVerification=event.target.value;if(event.target.id==='surface-domain')surfaceDomain=event.target.value;if(event.target.id==='surface-range')surfaceRange=event.target.value;surfacePage=0;render();});
document.addEventListener('click',async event=>{const node=event.target.closest('[data-surface-node]');if(node?.dataset?.surfaceNode){surfaceSelected=node.dataset.surfaceNode;render();return;}const el=event.target.closest('[data-surface-action]');if(!el?.dataset?.surfaceAction)return;event.preventDefault();const action=el.dataset.surfaceAction;if(action==='export'){download('cumo-attack-surface.json','application/json',JSON.stringify(surfaceModel(analysisModel()),null,2));return;}if(action==='prev')surfacePage=Math.max(0,surfacePage-1);if(action==='next')surfacePage++;if(action==='scan'){try{const input=safeScanInput();if(JSON.stringify(input)!==surfacePreviewInput)throw new Error(surfaceText('Scope changed. Preview it again.','Kapsam değişti. Yeniden önizleyin.'));el.disabled=true;const result=await api('/api/surface/scan',input);surfacePreview=null;surfacePreviewInput='';toast(surfaceText('Safe scan queued: ','Güvenli tarama kuyruğa alındı: ')+result.id);location.hash='tasks';await refresh();}catch(error){document.getElementById('surface-preview').textContent=error.message;el.disabled=false;}return;}render();});
document.addEventListener('keydown',event=>{if((event.key==='Enter'||event.key===' ')&&event.target?.dataset?.surfaceNode){event.preventDefault();surfaceSelected=event.target.dataset.surfaceNode;render();}});

function safeObservationPanel(o){if(!o)return '';return `<section><h3>${surfaceText('Read-only protocol evidence','Salt okunur protokol kanıtı')}</h3><p>${esc(o.protocol)} · ${esc(o.verification)} · TLS ${esc(o.tls)} · ${date(o.observed_at)}</p><p>${esc(o.method)}</p>${o.checks.map(c=>`<details><summary>${esc(c.status)} · ${esc(c.title)}</summary><p>${esc(c.reason)}</p><pre>${esc(c.evidence)}</pre><p>${esc(c.impact)}</p><p>${esc(c.remediation)}</p></details>`).join('')}</section>`;}

function inventoryChecksPanel(checks){if(!checks?.length)return '';return `<section><h3>${surfaceText('Authenticated configuration evidence','Kimlik doğrulamalı yapılandırma kanıtı')}</h3>${checks.map(c=>`<details><summary>${esc(c.id)} · ${esc(c.status)} · ${esc(c.severity)}</summary><pre>${esc(c.evidence)}</pre><p>${esc(c.impact)}</p><p>${esc(c.remediation)}</p></details>`).join('')}</section>`;}
