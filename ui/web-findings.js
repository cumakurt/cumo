// SPDX-License-Identifier: AGPL-3.0-only
// One read-only view of existing finding records; inspection owns review mutations.
const WEB_FINDING_CATEGORIES={policy:'Response policies',web_check:'Web/API checks',exposure:'Web exposure',tls:'TLS & certificates',advisory:'Software candidates',template:'Template matches'};
let webSecurityFilters={source:'all',category:'all',page:0,scope:'',workspace:''};
function resetWebSecurityView(){webSecurityFilters={source:'all',category:'all',page:0,scope:'',workspace:''};}
function webSecurityEntries(tasks){
 return (tasks||[]).flatMap(task=>{
  const assetHosts=new Set((task.assets||[]).map(asset=>asset.host));
  const contexts=new Map((task.web_finding_contexts||[]).map(context=>[JSON.stringify([context.finding_id,context.host,context.port]),context]));
  return (task.findings||[]).flatMap(finding=>{
   const context=contexts.get(JSON.stringify([finding.id,finding.host,finding.port]));
   if(!context||!['cumo','nuclei'].includes(context.source)||!Object.hasOwn(WEB_FINDING_CATEGORIES,context.category))return [];
   return [{...finding,webSource:context.source,webCategory:context.category,taskId:task.id,taskName:task.name,observedAt:task.finished_at||task.created_at||0,hasAsset:assetHosts.has(finding.host)}];
  });
 });
}
function webSecurityScope(){
 return webSecurityEntries(selectedTasks()).filter(finding=>matches(finding.title,finding.host,finding.port,finding.taskName,finding.rule_id,finding.vulnerability_id,finding.evidence,finding.recommendation,finding.webSource)&&
  (severityFilter==='all'||finding.severity===severityFilter)&&(statusFilter==='all'||finding.status===statusFilter)&&(confidenceFilter==='all'||findingConfidenceBucket(finding)===confidenceFilter)&&
  (webSecurityFilters.category==='all'||finding.webCategory===webSecurityFilters.category));
}
function webSecurityRows(scope=webSecurityScope()){
 const ranks={critical:0,high:1,medium:2,low:3,info:4};
 return scope.filter(finding=>webSecurityFilters.source==='all'||finding.webSource===webSecurityFilters.source).sort((left,right)=>
  Number(!['open','reviewed'].includes(left.status))-Number(!['open','reviewed'].includes(right.status))||(ranks[left.severity]??5)-(ranks[right.severity]??5)||right.observedAt-left.observedAt||String(left.id).localeCompare(String(right.id)));
}
function webSecurityConfidence(finding){
 const label=findingConfidenceBucket(finding)==='demoted'?'Demoted candidate':finding.webCategory==='template'?'Template match':finding.webCategory==='advisory'?'Version candidate':finding.webCategory==='policy'?'Response policy indicator':finding.confidence==='verified'?'Verified':'Observed behavior';
 return tr(label);
}
function webSecurityView(){
 return heading('Web security','Cumo and Nuclei web findings, evidence and review decisions in one place.',button('web-security-scan','New web scan','plus',true)+button('web-security-inventory','Web inventory','globe'))+webSecurityBody();
}
// The register without its page heading, so Analysis can embed it as a tab.
function webSecurityBody(embedded){
 if(webSecurityFilters.workspace!==currentWorkspaceId()){resetWebSecurityView();webSecurityFilters.workspace=currentWorkspaceId();}
 const scope=JSON.stringify([currentWorkspaceId(),query,taskFilter,severityFilter,statusFilter,confidenceFilter,webSecurityFilters.source,webSecurityFilters.category]);
 if(webSecurityFilters.scope!==scope){webSecurityFilters.scope=scope;webSecurityFilters.page=0;}
 const sourceRows=webSecurityScope(),rows=webSecurityRows(sourceRows),pages=Math.max(1,Math.ceil(rows.length/50));
 webSecurityFilters.page=Math.min(webSecurityFilters.page,pages-1);
 const visible=rows.slice(webSecurityFilters.page*50,webSecurityFilters.page*50+50);
 // Keep counts across both engines when switching the source filter.
 const open=sourceRows.filter(finding=>finding.status==='open');
 const counters=[['Open web findings',open.length],['High / critical',open.filter(finding=>['high','critical'].includes(finding.severity)).length],['Affected endpoints',new Set(sourceRows.map(finding=>JSON.stringify([finding.host,finding.port]))).size],['Findings in view',rows.length]];
 const sourceLabel=source=>source==='nuclei'?'Nuclei':'Cumo';
 const sources=[['all','All sources'],['cumo','Cumo'],['nuclei','Nuclei']].map(([source,label])=>`<button type="button" class="web-security-source ${webSecurityFilters.source===source?'selected':''}" data-action="web-security-source" data-source="${source}" aria-pressed="${webSecurityFilters.source===source}"><span>${esc(tr(label))}</span><strong class="mono">${sourceRows.filter(finding=>source==='all'||finding.webSource===source).length}</strong></button>`).join('');
 const select=(id,label,options,value)=>`<label class="web-security-filter"><span>${esc(tr(label))}</span><select id="${id}" aria-label="${attr(tr(label))}">${options.map(([key,text])=>`<option value="${key}" ${key===value?'selected':''}>${esc(tr(text))}</option>`).join('')}</select></label>`;
 const filters=select('severity-filter','Severity',[['all','All severities'],...['critical','high','medium','low','info'].map(value=>[value,value.charAt(0).toUpperCase()+value.slice(1)])],severityFilter)+select('status-filter','Review status',[['all','All statuses'],...['open','reviewed','accepted','resolved','not_applicable'].map(value=>[value,value==='not_applicable'?'Not applicable':value.charAt(0).toUpperCase()+value.slice(1)])],statusFilter)+select('web-security-category','Assessment type',[['all','All assessment types'],...Object.entries(WEB_FINDING_CATEGORIES)],webSecurityFilters.category)+select('confidence-filter','Confidence',[['all','All confidence'],['high','High confidence'],['demoted','Demoted candidates']],confidenceFilter);
 const body=visible.map(finding=>`<tr><td><button type="button" class="text-link" data-action="finding-detail" data-task="${attr(finding.taskId)}" data-id="${attr(finding.id)}"><strong>${esc(finding.title)}</strong></button><small class="mono">${esc(finding.rule_id)}</small>${finding.vulnerability_id?`<small>${esc(finding.vulnerability_id)}${finding.cvss_score!=null?' · CVSS '+esc(finding.cvss_score):''}${finding.known_exploited?' · CISA KEV':''}</small>`:''}</td><td>${badge(finding.severity)}</td><td><span class="badge outline web-security-engine ${finding.webSource}">${sourceLabel(finding.webSource)}</span></td><td>${finding.hasAsset?`<button type="button" class="text-link mono" data-action="asset-detail" data-task="${attr(finding.taskId)}" data-host="${attr(finding.host)}">${esc(finding.host)}:${Number(finding.port)}</button>`:`<span class="mono">${esc(finding.host)}:${Number(finding.port)}</span>`}</td><td><span>${esc(tr(WEB_FINDING_CATEGORIES[finding.webCategory]))}</span><small>${esc(webSecurityConfidence(finding))}</small></td><td>${badge(finding.status)}</td><td><span>${esc(finding.taskName)}</span><small class="mono">${date(finding.observedAt)}</small></td><td><button type="button" class="icon-button" data-action="finding-detail" data-task="${attr(finding.taskId)}" data-id="${attr(finding.id)}" aria-label="${attr(tr('Inspect')+' '+finding.title)}">${icon('arrow')}</button></td></tr>`);
 return `${embedded?`<div class="actions space-top">${button('web-security-scan','New web scan','plus',true)}${button('web-security-inventory','Web inventory','globe')}</div>`:''}<section class="web-security-summary" aria-label="${attr(tr('Web finding summary'))}">${counters.map(([label,value])=>`<div><span>${esc(tr(label))}</span><strong class="mono">${value}</strong></div>`).join('')}</section><section class="panel web-security-panel"><div class="panel-header"><div><h2 id="web-security-register-title" tabindex="-1">${tr('Web finding register')}</h2><p>${tr('Template matches, response indicators and software candidates keep their original evidence and confidence.')}</p></div><div class="web-security-sources" role="group" aria-label="${attr(tr('Finding source'))}">${sources}</div></div>${toolbar(`<div class="web-security-filters">${filters}</div>`,button('web-security-reset','Clear filters','refresh')+button('web-security-export','Export filtered findings','download'))}${rows.length?table(['Finding','Severity','Source','Affected endpoint','Assessment type','Triage','Source scan',''],body,'web-security-register'):empty('shield','No web findings in this view','Change the filters or review a scan with recorded web findings.')}<div class="panel-footer web-security-footer"><span>${tr('Findings in view')}: ${rows.length} · ${webSecurityFilters.page+1} / ${pages}</span><div class="actions"><button type="button" class="button small" data-action="web-security-page" data-page="${webSecurityFilters.page-1}" ${webSecurityFilters.page===0?'disabled':''}>${tr('Previous')}</button><button type="button" class="button small" data-action="web-security-page" data-page="${webSecurityFilters.page+1}" ${webSecurityFilters.page===pages-1?'disabled':''}>${tr('Next')}</button></div></div></section>`;
}
function exportWebSecurity(){
 const rows=[['Source','Assessment type','Finding','Host','Port','Severity','Review status','Confidence','Rule ID','CVE','Source scan','Observed at','Evidence','Recommendation']];
 for(const finding of webSecurityRows()){const observed=new Date(Number(finding.observedAt)*1000);rows.push([finding.webSource==='nuclei'?'Nuclei':'Cumo',WEB_FINDING_CATEGORIES[finding.webCategory],finding.title,finding.host,finding.port,finding.severity,finding.status,finding.confidence,finding.rule_id,finding.vulnerability_id||'',finding.taskName,finding.observedAt&&Number.isFinite(observed.getTime())?observed.toISOString():'',finding.evidence,finding.recommendation]);}
 download('cumo-web-findings.csv','text/csv;charset=utf-8','\uFEFF'+rows.map(row=>row.map(csvCell).join(',')).join('\r\n'));
 toast(tr('Web findings exported'));
}
document.addEventListener('change',event=>{if(event.target.id==='web-security-category'){webSecurityFilters.category=event.target.value;render();}});
document.addEventListener('click',event=>{
 const button=event.target.closest('[data-action]');if(!button)return;
 const action=button.dataset.action;if(!action?.startsWith('web-security-'))return;event.preventDefault();
 if(action==='web-security-source'){webSecurityFilters.source=['all','cumo','nuclei'].includes(button.dataset.source)?button.dataset.source:'all';render();}
 else if(action==='web-security-page'){const page=Number(button.dataset.page);if(Number.isInteger(page)&&page>=0){webSecurityFilters.page=page;render();document.getElementById('web-security-register-title')?.focus({preventScroll:true});document.querySelector('.web-security-panel')?.scrollIntoView({block:'start'});}}
 else if(action==='web-security-reset'){resetWebSecurityView();query='';severityFilter='all';statusFilter='all';confidenceFilter='all';document.getElementById('global-search').value='';render();}
 else if(action==='web-security-export')exportWebSecurity();
 else if(action==='web-security-inventory')location.hash='web';
 else if(action==='web-security-scan'){webScanLaunchOpen=true;location.hash='web-scan';}
});
