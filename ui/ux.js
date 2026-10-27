// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

let findingFocusIndex=-1;
let findingGroupByRule=false;
let webGalleryFilter='all';
let certExpiringOnly=false;
let pocSupportedOnly=false;
let commandPaletteOpen=false;

function prefGet(key,fallback){try{const value=localStorage.getItem(key);return value==null?fallback:value;}catch{return fallback;}}
function prefSet(key,value){try{localStorage.setItem(key,value);}catch{toast(tr('Could not save this browser preference'));}}
function savedViews(){try{return JSON.parse(prefGet('cumo.savedViews','{}'))||{};}catch{return {};}}
function storeSavedViews(map){prefSet('cumo.savedViews',JSON.stringify(map));}
function focusModeEnabled(){return prefGet('cumo.focusMode','false')==='true';}
function applyFocusMode(){document.documentElement.dataset.focus=focusModeEnabled()?'1':'';const control=document.getElementById('focus-control');if(control){control.setAttribute('aria-pressed',String(focusModeEnabled()));control.textContent=tr(focusModeEnabled()?'Focus on':'Focus');}}
function onboardingDone(){return prefGet('cumo.onboardingDone','false')==='true';}

function findingAgeDays(finding){
  const stamp=Number(finding.history?.[0]?.timestamp||state.tasks.find(t=>t.id===finding.taskId)?.finished_at||state.tasks.find(t=>t.id===finding.taskId)?.created_at||0);
  if(!stamp)return null;
  return Math.max(0,Math.floor((Date.now()/1000-stamp)/86400));
}

function scanPhaseKey(task){return String(task?.phase||'idle').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'')||'idle';}
function scanProgressIsNuclei(task){
  const phase=scanPhaseKey(task);
  const report=task?.nuclei_report||{};
  return phase.includes('nuclei')&&(report.status==='running'||Number(report.percent)>0||Number(report.requests)>0||Number(report.templates)>0);
}
function scanProgressMeta(task){
  if(scanProgressIsNuclei(task)){
    const report=task.nuclei_report||{};
    const pct=Math.min(100,Math.max(0,Number(report.percent)||0));
    const requests=Number(report.requests)||0;
    const label=requests
      ?`${pct}% · Nuclei · ${requests.toLocaleString()} ${tr('requests')}`
      :`${pct}% · Nuclei`;
    return {pct,now:pct,max:100,label,aria:tr('Nuclei progress')};
  }
  const total=Number(task?.total)||0,checked=Number(task?.checked)||0;
  const pct=total?Math.min(100,Math.floor(checked/total*100)):0;
  return {pct,now:checked,max:Math.max(1,total),label:`${checked.toLocaleString()} / ${total.toLocaleString()}`,aria:tr('Scan progress')};
}
function scanProgressPercent(task){return scanProgressMeta(task).pct;}
function scanProgressBar(task,{compact=false}={}){
  const meta=scanProgressMeta(task),live=['running','paused','queued'].includes(task?.status),phase=scanPhaseKey(task);
  return `<div class="scan-progress ${live?'live':''} phase-${attr(phase)}"><div class="progress" role="progressbar" aria-valuenow="${meta.now}" aria-valuemin="0" aria-valuemax="${meta.max}" aria-label="${attr(meta.aria)}"><i style="width:${meta.pct}%"></i></div>${compact?'':`<span class="mono">${esc(meta.label)}</span>`}</div>`;
}
function scanHeartbeatCard(task){
  const phase=scanPhaseKey(task),meta=scanProgressMeta(task);
  return `<button class="attention-item live phase-${attr(phase)}" data-action="task-detail" data-id="${attr(task.id)}">${badge(task.status)}<strong>${esc(task.name)}</strong><small class="mono">${esc(localizeText(task.phase||tr('Not recorded')))} · ${esc(meta.label)}</small>${scanProgressBar(task,{compact:true})}</button>`;
}

function findingSlaMeta(f){
  const c=(opsData?.cases||[]).find(item=>item.task_id===f.taskId&&item.finding_id===f.id);
  const deadline=Number(c?.sla?.deadline||c?.due_at||0);
  const now=Date.now()/1000;
  const age=findingAgeDays(f);
  const closed=['resolved','accepted','false_positive','not_applicable'].includes(f.status);
  let heat='fresh';
  if(!closed&&deadline&&deadline<now)heat='overdue';
  else if(!closed&&deadline&&deadline-now<=7*86400)heat='due-soon';
  else if(!closed&&f.status==='open'&&age!=null&&age>=30)heat='aging';
  else if(!closed&&f.status==='open'&&age!=null&&age>=7)heat='warming';
  return {age,deadline:deadline||null,heat,case:c};
}

function sparkline(values,{width=72,height=18}={}){
  const nums=(values||[]).map(Number).filter(n=>Number.isFinite(n));
  if(nums.length<2)return '';
  const max=Math.max(...nums),min=Math.min(...nums),span=Math.max(1,max-min),step=width/(nums.length-1);
  const pts=nums.map((n,i)=>`${(i*step).toFixed(1)},${(height-1-((n-min)/span)*(height-2)).toFixed(1)}`).join(' ');
  return `<svg class="sparkline" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" aria-hidden="true"><polyline fill="none" stroke="currentColor" stroke-width="1.5" points="${pts}"/></svg>`;
}
function hostFindingSpark(host){
  const series=(typeof selectedTasks==='function'?selectedTasks():state.tasks||[]).slice().sort((a,b)=>(a.finished_at||a.created_at||0)-(b.finished_at||b.created_at||0)).slice(-8)
    .map(t=>(t.findings||[]).filter(f=>f.host===host&&f.status==='open').length);
  return sparkline(series);
}
function taskFindingsSpark(tasks){
  return sparkline((tasks||[]).map(t=>Number(t.findings?.length||t.finding_count||0)));
}

function taskLogTone(message){
  const m=String(message||'').toLowerCase();
  if(/\b(error|failed|failure|timeout|refused|denied|panic)\b/.test(m))return 'error';
  if(/\bnuclei\b|\btemplate\b/.test(m))return 'nuclei';
  if(/\b(phase|starting|finished|queued|paused|resumed|discovery|fingerprint|credential|web capture|assessment)\b/.test(m))return 'phase';
  return 'info';
}

function skeletonBlock(rows=5){
  return `<div class="skeleton-stack" role="status" aria-busy="true" aria-label="${attr(tr('Loading…'))}">${Array.from({length:rows},(_,i)=>`<div class="skeleton-line ${i%3===0?'short':i%3===1?'medium':''}"></div>`).join('')}</div>`;
}

function diffFingerprintRow(before,after){
  const left=String(before||'').trim()||'—',right=String(after||'').trim()||'—';
  if(left==='—'&&right==='—')return '';
  return `<div class="diff-fingerprint"><span class="diff-before" title="${attr(left)}">${esc(left)}</span><span class="diff-arrow" aria-hidden="true">→</span><span class="diff-after" title="${attr(right)}">${esc(right)}</span></div>`;
}

function estimateScanRisk(form){
  const targets=(form.elements.namedItem('targets')?.value||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
  const ports=form.elements.namedItem('ports')?.value||'';
  let portCount=0;
  for(const part of ports.split(/[,\s]+/).filter(Boolean)){
    const [a,b]=part.split('-');
    const start=Number(a),end=Number(b||a);
    if(start>=1&&end>=start&&end<=65535)portCount+=end-start+1;
  }
  const pairs=targets.length*Math.max(portCount,1);
  let band='small';
  if(pairs>50000)band='large';else if(pairs>5000)band='medium';
  const policy=assuranceData?.policy;
  const nonLiteral=targets.some(t=>!/^\d{1,3}(\.\d{1,3}){3}$/.test(t)&&!t.includes(':')&&!/^\[[0-9a-f:]+\]/i.test(t)&&!t.startsWith('http'));
  const policyWarn=policy?.enabled&&nonLiteral;
  return {targets:targets.length,ports:portCount,pairs,band,policyWarn,
    assessments:form.elements.namedItem('assessments')?.checked,
    nuclei:form.elements.namedItem('nuclei_enabled')?.checked,
    audit:form.elements.namedItem('audit_enabled')?.checked};
}

const _attentionPanel=typeof attentionPanel==='function'?attentionPanel:null;
attentionPanel=function(){
  const live=selectedTasks().filter(t=>['running','paused','queued','failed'].includes(t.status)&&matches(t.name,t.targets)).slice(0,3);
  const waiting=selectedTasks().filter(t=>nvdScanWaiting(t)).slice(0,2);
  const overdue=(opsData?.cases||[]).filter(c=>!['resolved','accepted','false_positive','not_applicable'].includes(c.state)&&(c.sla?.deadline||c.due_at)>0&&(c.sla?.deadline||c.due_at)<Date.now()/1000&&(taskFilter==='all'||c.task_id===taskFilter)&&matches(c.title,c.host)).slice().sort((a,b)=>(a.sla?.deadline||a.due_at)-(b.sla?.deadline||b.due_at));
  const priority=findings().filter(f=>f.status==='open'&&['critical','high'].includes(f.severity)&&matches(f.title,f.host,f.rule_id)).slice().sort((a,b)=>(['critical','high'].indexOf(a.severity)-['critical','high'].indexOf(b.severity))).slice(0,5);
  const items=[
    ...live.map(t=>['running','paused','queued'].includes(t.status)?scanHeartbeatCard(t):`<button class="attention-item" data-action="task-detail" data-id="${attr(t.id)}">${badge(t.status)}<strong>${esc(t.name)}</strong><small class="mono">${t.checked||0} / ${t.total||0} ${tr('probes')}</small></button>`),
    ...waiting.map(t=>`<button class="attention-item" data-action="go-nvd"><span>${tr('Waiting for NVD')}</span><strong>${esc(t.name)}</strong><small>${tr('Vulnerability scan queued until catalog is ready')}</small></button>`),
    ...overdue.slice(0,2).map(c=>`<button class="attention-item overdue" data-action="overview-case" data-key="${attr(c.key)}"><span>${tr('Overdue')}</span><strong>${esc(c.title)}</strong><small class="mono">${esc(c.host)} · ${date(c.sla?.deadline||c.due_at)}</small></button>`),
    ...priority.map(f=>`<button class="attention-item heat-${attr(findingSlaMeta(f).heat)}" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}">${badge(f.severity)}<strong>${esc(f.title)}</strong><small class="mono">${esc(f.host)}:${f.port}</small></button>`)
  ];
  const empty=!opsData?`<div class="attention-placeholder" role="status">${opsError?tr('Work queue could not be loaded'):skeletonBlock(3)}${opsError?button('overview-work-refresh','Retry','refresh'):''}</div>`:!items.length?`<p class="attention-placeholder">${tr('No active scans, failed scans, overdue work or high-severity open findings in this scope.')} ${button('overview-queue','Review work queue','arrow')}</p>`:'';
  return `<section class="attention-strip" aria-label="${attr(tr('Needs attention'))}"><div><span class="section-index">${tr('CURRENT WORK')}</span><h2>${tr('Needs attention')}</h2><p class="muted">${tr('What needs attention today')}</p></div><div class="attention-items">${items.join('')}${empty}${overdue.length>2?button('overview-queue','Review work queue','arrow'):''}</div></section>`;
};

const _overviewView=overviewView;
overviewView=function(){
  let html=_overviewView();
  if(!state.tasks.length&&!onboardingDone()){
    html=`<section class="onboarding-panel panel" aria-label="${attr(tr('Getting started'))}"><div class="panel-header"><div><h2>${tr('Get started with Cumo')}</h2><p>${tr('Three local steps. Nothing leaves this device.')}</p></div>${button('onboarding-dismiss','Dismiss','close')}</div><ol class="onboarding-steps"><li><strong>${tr('Create a scan')}</strong><p>${tr('Define targets and ports. Vulnerability scanning is on by default.')}</p>${button('new-scan','New scan','plus',true)}</li><li><strong>${tr('Review findings')}</strong><p>${tr('Triage exposure observations and keep decisions with the evidence.')}</p>${button('go-findings','Open findings','shield')}</li><li><strong>${tr('Operate the workspace')}</strong><p>${tr('Use Operations for monitors, cases and encrypted backups.')}</p>${button('go-operations','Operations center','tasks')}</li></ol></section>`+html;
  }
  return html;
};

const _findingsView=findingsView;
findingsView=function(){
  const filtered=findings().filter(f=>matches(f.title,f.host,f.taskName,f.rule_id)&&(severityFilter==='all'||f.severity===severityFilter)&&(statusFilter==='all'||f.status===statusFilter)&&(confidenceFilter==='all'||findingConfidenceBucket(f)===confidenceFilter));
  const groups=new Map();
  for(const f of filtered){const key=f.vulnerability_id||f.rule_id||f.title;if(!groups.has(key))groups.set(key,[]);groups.get(key).push(f);}
  const views=savedViews().findings||{};
  const viewControls=`<div class="saved-views">${Object.keys(views).map(name=>`<button class="button small" data-action="saved-view-load" data-scope="findings" data-name="${attr(name)}">${esc(name)}</button>`).join('')}${button('saved-view-save','Save view','download',false,'data-scope="findings"')}${Object.keys(views).length?button('saved-view-delete','Delete view','trash',false,'data-scope="findings"'):''}</div>`;
  const toolbarExtras=`<div class="bulk-triage" role="toolbar" aria-label="${attr(tr('Bulk triage'))}">${['open','reviewed','accepted','resolved','not_applicable'].map(s=>button('bulk-triage',s,'check',false,`data-status="${s}"`)).join('')}${button('findings-group-toggle',findingGroupByRule?'Show list':'Group by CVE / rule','layers')}</div>`;
  let findingIndex=0;
  const rows=findingGroupByRule?[...groups.entries()].flatMap(([rule,items])=>[`<tr class="finding-group"><td colspan="9"><strong>${esc(rule)}</strong> · ${items.length} ${tr('hosts')}</td></tr>`,...items.map(f=>findingRow(f,findingIndex++))]):filtered.map((f,i)=>findingRow(f,i));
  if(findingFocusIndex>=filtered.length)findingFocusIndex=filtered.length?filtered.length-1:-1;
  return heading('Findings & exposure','Review observations, inspect evidence, and track your decisions.',button('go-nvd','NVD catalog & updates','download',true)+button('go-rules','View detection rules','rules'))+`<div class="notice">${icon('info')}<span>Built-in rules flag exposed services. An open port does not establish exploitability, missing authentication, or a confirmed CVE. ${tr('Keyboard: j/k move, o/r/a set open/reviewed/accepted.')}</span></div>${priorityDistribution()}<section class="panel">${toolbar(`<select id="severity-filter" aria-label="Filter by severity"><option value="all">All severities</option>${['critical','high','medium','low','info'].map(s=>`<option value="${s}" ${s===severityFilter?'selected':''}>${tr(s)}</option>`).join('')}</select><select id="status-filter" aria-label="Filter by finding status"><option value="all">All statuses</option>${['open','reviewed','accepted','resolved','not_applicable'].map(s=>`<option value="${s}" ${s===statusFilter?'selected':''}>${tr(s)}</option>`).join('')}</select><select id="confidence-filter" aria-label="Filter by confidence"><option value="all" ${confidenceFilter==='all'?'selected':''}>All confidence</option><option value="high" ${confidenceFilter==='high'?'selected':''}>High confidence</option><option value="demoted" ${confidenceFilter==='demoted'?'selected':''}>Demoted candidates</option></select>${toolbarExtras}`,`<span class="muted">${filtered.length} findings</span>`)}${viewControls}${filtered.length?table(['','Finding','Severity','Age','Affected endpoint','Triage','Owner','Effective SLA deadline',''],rows,'finding-register'):empty('shield','No findings in this view','All supported exposure checks run automatically. Adjust your filters or inspect a completed task.')}</section>`;
};

function findingRow(f,index){
  const meta=findingSlaMeta(f),age=meta.age;
  return `<tr class="finding-row-select heat-${attr(meta.heat)} ${findingFocusIndex===index?'focused':''}" data-finding-index="${index}" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}"><td><input type="checkbox" class="finding-select" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}" aria-label="${attr(tr('Select finding'))}"></td><td><button class="text-link" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}"><strong>${esc(f.title)}</strong></button><div class="finding-row-meta">${findingTypeBadge(f)}${confidenceMeter(f)}</div><small>${esc(f.rule_id)}</small>${f.vulnerability_id?`<small>${esc(f.finding_type)} · CVSS ${esc(f.cvss_score??'n/a')}${f.known_exploited?' · CISA KEV':''}</small>`:''}</td><td><span class="severity-rail ${esc(f.severity)}"></span>${badge(f.severity)}</td><td class="mono age-cell heat-${attr(meta.heat)}">${age==null?'—':age+'d'}</td><td class="mono">${esc(f.host)}:${f.port}</td><td>${badge(f.status)}</td><td>${esc(currentOwner(f.host))}</td><td class="mono sla-cell heat-${attr(meta.heat)}">${date(meta.deadline)}${meta.heat==='overdue'?` <span class="sla-flag">${tr('Overdue')}</span>`:meta.heat==='due-soon'?` <span class="sla-flag soon">${tr('Due soon')}</span>`:''}</td><td><button class="icon-button" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}" aria-label="Inspect ${attr(f.title)}">${icon('arrow')}</button></td></tr>`;
}

const _assetsView=assetsView;
assetsView=function(){
  const views=savedViews().assets||{};
  const viewControls=`<div class="saved-views">${Object.keys(views).map(name=>`<button class="button small" data-action="saved-view-load" data-scope="assets" data-name="${attr(name)}">${esc(name)}</button>`).join('')}${button('saved-view-save','Save view','download',false,'data-scope="assets"')}</div>`;
  return viewControls+_assetsView();
};

const _renderScanReview=renderScanReview;
renderScanReview=function(form){
  _renderScanReview(form);
  const risk=estimateScanRisk(form);
  const bandLabel={small:tr('Small scope'),medium:tr('Medium scope'),large:tr('Large scope')}[risk.band];
  const warnings=[
    risk.assessments?tr('Vulnerability scan enabled'):tr('Vulnerability scan disabled'),
    risk.nuclei?tr('Nuclei web assessment enabled'):tr('Nuclei disabled for this task'),
    risk.audit?tr('Credential auditing enabled · lockout risk'):tr('Credential auditing disabled')
  ];
  const node=document.getElementById('scan-review');
  if(!node)return;
  node.insertAdjacentHTML('beforeend',`<div class="scan-risk-summary ${risk.band}"><h4>${tr('Estimated workload')}</h4><p><strong>${risk.targets}</strong> ${tr('target lines')} · <strong>${risk.ports||'?'}</strong> ${tr('TCP ports')} · ${bandLabel}</p><ul>${warnings.map(w=>`<li>${esc(w)}</li>`).join('')}</ul>${risk.policyWarn?`<p class="error-inline">${tr('Strict assurance policy is enabled. Prefer literal IP targets so external tools cannot escape the approved scope.')}</p>`:''}</div>`);
};

const _webView=webView;
webView=function(){
  const pages=selectedTasks().flatMap(task=>task.assets.flatMap(asset=>asset.services.flatMap(service=>(service.web_pages||[]).map(page=>({task,asset,service,page})))));
  const filtered=pages.filter(({page})=>{
    if(webGalleryFilter==='ok')return page.screenshot&&!page.screenshot_error;
    if(webGalleryFilter==='error')return Boolean(page.screenshot_error)||!page.screenshot;
    if(webGalleryFilter==='auth')return Number(page.status_code)===401||Number(page.status_code)===403;
    return true;
  }).filter(({page,asset,task})=>matches(page.url,asset.host,task.name,String(page.status_code||'')));
  return heading('Web finder','HTTP and HTTPS interfaces discovered on any selected TCP port.')+`<div class="gallery-filters">${[['all','All'],['ok','Captured'],['error','Missing / error'],['auth','Auth challenges']].map(([id,label])=>`<button class="button small ${webGalleryFilter===id?'primary':''}" data-action="web-filter" data-filter="${id}">${tr(label)}</button>`).join('')}</div><section class="panel web-gallery">${filtered.length?`<div class="web-grid">${filtered.map(({task,asset,service,page})=>`<article class="web-card">${screenshotCard(page,task.id,asset.host,service.port)}<div class="web-card-meta"><strong class="mono">${esc(page.url)}</strong><span>HTTP ${page.status_code||'—'} · ${esc(task.name)}</span></div></article>`).join('')}</div>`:empty('globe','No matching web captures','Adjust the gallery filter or run a scan that discovers HTTP/HTTPS endpoints.')}</section>`;
};

const _reportsView=reportsView;
reportsView=function(){
  const extras=`<div class="report-list space-top">${[
    ['reports','Executive HTML','Cover and summary only for operator briefings.','html-report','Download executive HTML','executive'],
    ['findings','Remediation HTML','Finding-focused remediation table.','html-report','Download remediation HTML','remediation']
  ].map(([ico,title,description,action,label,template])=>`<section class="panel report-card"><div class="report-illustration">${icon(ico)}</div><h2>${tr(title)}</h2><p>${tr(description)}</p>${button(action,label,'download',true,`data-template="${template}"`)}</section>`).join('')}</div>`;
  return _reportsView()+extras;
};

const _scanActions=scanActions;
scanActions=function(task,omitPrimary=false){
  const base=_scanActions(task,omitPrimary);
  if(['queued','running','paused'].includes(task.status))return base;
  return base.replace('</div>',`${button('task-append','Append scan','plus',false,`data-id="${attr(task.id)}"`)}</div>`);
};

function openSavedViewSaveDialog(scope){
  showDialog(dialogHeader(tr('Save view'),tr('Name this view'))+`<form id="saved-view-save-form" data-scope="${attr(scope||'findings')}"><div class="dialog-body"><div class="field"><label for="saved-view-name">${tr('View name')}</label><input id="saved-view-name" name="name" required maxlength="80" autocomplete="off" autofocus placeholder="${attr(tr('e.g. Critical open findings'))}"><small>${tr('Saved in this browser only.')}</small></div><p class="error-inline" id="saved-view-save-error" role="alert"></p></div><div class="dialog-footer"><button class="button" type="button" data-action="close">${tr('Cancel')}</button><button class="button primary" type="submit">${icon('download')}${tr('Save view')}</button></div></form>`);
  queueMicrotask(()=>document.getElementById('saved-view-name')?.focus({preventScroll:true}));
}
function openSavedViewDeleteDialog(scope){
  const key=scope||'findings';
  const names=Object.keys(savedViews()[key]||{});
  if(!names.length){toast(tr('No saved views to delete'));return;}
  const options=names.map(name=>`<option value="${attr(name)}">${esc(name)}</option>`).join('');
  showDialog(dialogHeader(tr('Delete view'),tr('Choose a saved view to remove.'))+`<form id="saved-view-delete-form" data-scope="${attr(key)}"><div class="dialog-body"><div class="field"><label for="saved-view-delete-name">${tr('Saved view')}</label><select id="saved-view-delete-name" name="name" required>${options}</select></div></div><div class="dialog-footer"><button class="button" type="button" data-action="close">${tr('Cancel')}</button><button class="button primary" type="submit">${icon('trash')}${tr('Delete view')}</button></div></form>`);
}

const _rulesView=rulesView;
rulesView=function(){
  return _rulesView().replace('id="poc-filter"',`id="poc-filter"`)+`<p class="muted space-top"><label class="checkbox-label"><input type="checkbox" id="poc-supported-only" ${pocSupportedOnly?'checked':''}> ${tr('Show supported phases only')}</label></p>`;
};

function commandPaletteItems(queryText){
  const q=queryText.trim().toLowerCase();
  const pages=Object.entries(pageNames).map(([id,label])=>({id:`page:${id}`,label:tr(label),run:()=>{location.hash=id;}}));
  const actions=[
    {id:'new-scan',label:tr('New scan'),run:()=>newScan()},
    {id:'compare',label:tr('Compare scans'),run:()=>compareDialog()},
    {id:'nvd',label:tr('NVD catalog'),run:()=>{location.hash='nvd';}},
    {id:'focus',label:tr('Toggle focus mode'),run:()=>{prefSet('cumo.focusMode',String(!focusModeEnabled()));applyFocusMode();}}
  ];
  const assetsList=assets().slice(0,20).map(a=>({id:`asset:${a.taskId}:${a.host}`,label:`${a.host} · ${a.taskName}`,run:()=>assetDetail(a.taskId,a.host)}));
  const findingsList=findings().slice(0,20).map(f=>({id:`finding:${f.taskId}:${f.id}`,label:f.title,run:()=>findingDetail(f.taskId,f.id)}));
  const tasksList=state.tasks.slice(0,20).map(t=>({id:`task:${t.id}`,label:t.name,run:()=>taskDetail(t.id)}));
  return [...pages,...actions,...assetsList,...findingsList,...tasksList].filter(item=>!q||item.label.toLowerCase().includes(q)).slice(0,40);
}

function openCommandPalette(){
  commandPaletteOpen=true;
  showDialog(`<div class="dialog-header"><div><h2 id="dialog-title">${tr('Command palette')}</h2><p>${tr('Jump to a page, action, asset, finding or task.')}</p></div><button class="icon-button" data-action="close" aria-label="Close dialog">${icon('close')}</button></div><div class="dialog-body"><input id="command-palette-input" type="search" autofocus placeholder="${attr(tr('Type a command…'))}" aria-label="${attr(tr('Command palette'))}"><div id="command-palette-results" class="command-palette-results"></div></div>`);
  renderCommandPaletteResults('');
  document.getElementById('command-palette-input')?.focus();
}
function renderCommandPaletteResults(queryText){
  const root=document.getElementById('command-palette-results');if(!root)return;
  const items=commandPaletteItems(queryText);
  root.innerHTML=items.map((item,index)=>`<button class="command-palette-item" data-action="command-run" data-index="${index}">${esc(item.label)}</button>`).join('')||`<p class="muted">${tr('No matching commands.')}</p>`;
  root._items=items;
}

const _opsCertificates=typeof opsCertificates==='function'?opsCertificates:null;
if(_opsCertificates){
  opsCertificates=function(){
    let rows=(opsData?.certificates||[]).filter(r=>matches(r.host,r.certificate.subject,r.certificate.issuer,r.certificate.sha256));
    if(certExpiringOnly)rows=rows.filter(r=>typeof r.days_remaining==='number'&&r.days_remaining<=30);
    return `<div class="notice">${icon('info')}<span>${tr('Certificates are recorded during normal service identification. Expiry and name matching are separate from CA trust; inventory handshakes do not verify trust.')}</span></div>
      <div class="actions">${button('cert-filter-expiring',certExpiringOnly?'Show all certificates':'Expires within 30 days','clock')}</div>
      ${opsPanel('Certificate inventory',rows.length?table(['Endpoint','Subject / issuer','Validity / days left','Name match',''],rows.map(r=>`<tr><td class="mono">${esc(r.host)}:${r.port}<small>${opsDate(r.observed_at)}</small></td><td><strong>${esc(r.certificate.subject)}</strong><small>${esc(r.certificate.issuer)}</small><small class="mono">${esc(r.certificate.sha256)}</small></td><td>${typeof r.days_remaining==='number'?badge(r.certificate.not_after<(opsData.now||Date.now()/1000)?'expired':r.days_remaining<=30?'expiring':'recorded'):'—'}<small class="mono">${r.days_remaining??'—'} ${tr('days')} · ${opsDate(r.certificate.not_after)}</small></td><td>${tr(r.certificate.name_match===true?'Matches':r.certificate.name_match===false?'Mismatch':'Not recorded')}</td><td><div class="actions">${button('port-detail','Inspect','arrow',false,`${dataAttrs(r.task_id,r.host)} data-port="${r.port}"`)}${button('ops-cert-verify','Verify','refresh',false,`data-host="${attr(r.host)}" data-port="${r.port}" data-task="${attr(r.task_id||'')}"`)}</div></td></tr>`),'analysis-record-table'):opsEmpty('No certificates','Run a scan that negotiates TLS to populate this inventory.'))}`;
  };
}

function certificateFindingCase(host,port){return (opsData?.cases||[]).find(c=>c.host===host&&Number(c.port)===Number(port)&&state.tasks.some(t=>t.id===c.task_id&&t.findings.some(f=>f.id===c.finding_id&&String(f.rule_id||'').startsWith('tls-cert-'))));}

async function bulkTriage(status){
  const items=[...document.querySelectorAll('.finding-select:checked')].map(el=>({task_id:el.dataset.task,id:el.dataset.id}));
  if(!items.length){toast(tr('Select at least one finding'));return;}
  await api('/api/findings/bulk',{status,items});
  await refresh();
  toast(tr('Finding triaged'));
}

function enhanceScanFormForUx(){
  const protocols=document.getElementById('audit-protocols')?.querySelector?.('.protocol-choices');
  if(protocols&&protocols.insertAdjacentHTML&&!protocols.querySelector?.('[value="http-form"]')){
    protocols.insertAdjacentHTML('beforeend',`<label class="checkbox-label"><input type="checkbox" name="audit_protocols" value="http-form" checked>HTTP form</label><label class="checkbox-label"><input type="checkbox" name="audit_protocols" value="https-form" checked>HTTPS form</label>`);
  }
  const pathInput=document.getElementById('audit-http-path');
  const pathField=pathInput&&typeof pathInput.closest==='function'?pathInput.closest('.field'):null;
  if(pathField&&pathField.insertAdjacentHTML&&!document.getElementById('audit-form-user-field')){
    pathField.insertAdjacentHTML('afterend',`<div class="field-row"><div class="field"><label for="audit-form-user-field">${tr('Form username field')}</label><input id="audit-form-user-field" name="audit_form_username_field" value="username" maxlength="64"></div><div class="field"><label for="audit-form-pass-field">${tr('Form password field')}</label><input id="audit-form-pass-field" name="audit_form_password_field" value="password" maxlength="64"></div></div><small>${tr('HTTP form login posts to the protected path. CSRF tokens and multi-step SPA logins are not supported.')}</small>`);
  }
  const notice=document.querySelector?.('#audit-protocols + small');
  if(notice)notice.textContent=tr('All selects every protocol and uses each adapter that matches a discovered service. Uncheck individual protocols to limit the audit. TLS authentication requires trusted certificates. SNMP checks the community over UDP on a port that TCP discovery already recorded; UDP-only SNMP is not discovered. HTTP form login supports classic form POSTs only.');
}

const _initializeScanFlow=initializeScanFlow;
initializeScanFlow=function(){_initializeScanFlow();enhanceScanFormForUx();};

const _downloadReport=typeof downloadReport==='function'?downloadReport:null;
if(!_downloadReport){
  window.downloadReport=async function(format='html',template='technical'){
    const tasks=selectedTasks().map(t=>t.id).join(',');
    const query=tasks?`tasks=${encodeURIComponent(tasks)}&template=${encodeURIComponent(template||'technical')}`:`template=${encodeURIComponent(template||'technical')}`;
    const url=format==='pdf'?`/api/report.pdf?${query}`:`/api/report.html?${query}`;
    const headers={'X-Cumo-Token':document.querySelector('meta[name=cumo-token]')?.content||''};
    const workspaceId=typeof currentWorkspaceId==='function'?currentWorkspaceId():'';
    if(workspaceId)headers['X-Cumo-Workspace']=workspaceId;
    const response=await fetch(url,{headers});
    if(!response.ok)throw new Error(await response.text());
    const blob=await response.blob();
    const link=document.createElement('a');link.href=URL.createObjectURL(blob);link.download=format==='pdf'?'cumo-report.pdf':`cumo-report-${template||'technical'}.html`;link.click();URL.revokeObjectURL(link.href);
    toast(tr('Report downloaded'));
  };
}

document.addEventListener('click',async event=>{
  const el=event.target.closest?.('[data-action]');if(!el||busy)return;
  const action=el.dataset.action;
  if(action==='focus-mode'){prefSet('cumo.focusMode',String(!focusModeEnabled()));applyFocusMode();return;}
  if(action==='onboarding-dismiss'){prefSet('cumo.onboardingDone','true');render();return;}
  if(action==='go-findings'){location.hash='findings';return;}
  if(action==='go-operations'){location.hash='operations';return;}
  if(action==='bulk-triage'){try{await bulkTriage(el.dataset.status);}catch(error){toast(error.message);}return;}
  if(action==='findings-group-toggle'){findingGroupByRule=!findingGroupByRule;render();return;}
  if(action==='web-filter'){webGalleryFilter=el.dataset.filter;render();return;}
  if(action==='cert-filter-expiring'){certExpiringOnly=!certExpiringOnly;render();return;}
  if(action==='saved-view-save'){openSavedViewSaveDialog(el.dataset.scope);return;}
  if(action==='saved-view-load'){
    const view=savedViews()[el.dataset.scope]?.[el.dataset.name];if(!view)return;
    query=view.query||'';severityFilter=view.severityFilter||'all';statusFilter=view.statusFilter||'all';taskFilter=view.taskFilter||'all';confidenceFilter=view.confidenceFilter||'all';
    if(view.columns){tableColumnPreferences=view.columns;saveTableColumns();}
    const search=document.getElementById('global-search');if(search)search.value=query;
    findingFocusIndex=-1;render();return;
  }
  if(action==='saved-view-delete'){openSavedViewDeleteDialog(el.dataset.scope);return;}
  if(action==='command-run'){
    const items=document.getElementById('command-palette-results')?._items||[];
    const item=items[Number(el.dataset.index)];dialog.close();item?.run();return;
  }
  if(action==='ops-cert-verify'){
    const certificateCase=certificateFindingCase(el.dataset.host,el.dataset.port);
    if(certificateCase){try{await opsMutation('verify',{key:certificateCase.key});toast(tr('Targeted verification queued'));}catch(error){toast(error.message);}}
    else toast(tr('No finding case is linked to this certificate endpoint yet'));
    return;
  }
},true);

document.addEventListener('change',event=>{
  if(event.target.id==='poc-supported-only'){pocSupportedOnly=event.target.checked;if(typeof pocFilter!=='undefined'){pocFilter=pocSupportedOnly?'supported': 'all';}if(typeof renderPocRuntime==='function')renderPocRuntime();}
},true);

document.addEventListener('input',event=>{
  if(event.target.id==='command-palette-input')renderCommandPaletteResults(event.target.value);
},true);

document.addEventListener('keydown',event=>{
  if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'){
    event.preventDefault();
    openCommandPalette();
    return;
  }
  const typing=event.target?.closest?.('input,textarea,select,[contenteditable="true"]');
  if(typing)return;
  if(page!=='findings'||dialog.open)return;
  const rows=[...document.querySelectorAll('tr[data-finding-index]')];
  if(!rows.length)return;
  if(event.key==='j'){event.preventDefault();findingFocusIndex=Math.min(rows.length-1,findingFocusIndex+1);rows[findingFocusIndex]?.scrollIntoView({block:'nearest'});rows.forEach((row,i)=>row.classList.toggle('focused',i===findingFocusIndex));}
  if(event.key==='k'){event.preventDefault();findingFocusIndex=Math.max(0,findingFocusIndex-1);rows[findingFocusIndex]?.scrollIntoView({block:'nearest'});rows.forEach((row,i)=>row.classList.toggle('focused',i===findingFocusIndex));}
  const focused=rows[findingFocusIndex];
  if(focused&&['o','r','a'].includes(event.key)){
    event.preventDefault();
    const status={o:'open',r:'reviewed',a:'accepted'}[event.key];
    const box=focused.querySelector('.finding-select');if(box)box.checked=true;
    bulkTriage(status).catch(error=>toast(error.message));
  }
},true);

const _newScan=newScan;
// Hook scan form submit to include form field names — patch via form submit listener
document.addEventListener('submit',event=>{
  const form=event.target;
  if(form?.id==='saved-view-save-form'){
    event.preventDefault();
    event.stopImmediatePropagation();
    const name=String(new FormData(form).get('name')||'').trim();
    const error=document.getElementById('saved-view-save-error');
    if(!name){if(error)error.textContent=tr('Name this view');return;}
    const scope=form.dataset.scope||'findings';
    const map=savedViews();
    map[scope]=map[scope]||{};
    map[scope][name]={query,severityFilter,statusFilter,taskFilter,confidenceFilter,columns:tableColumnPreferences};
    storeSavedViews(map);dialog.close();toast(tr('Saved view'));render();return;
  }
  if(form?.id==='saved-view-delete-form'){
    event.preventDefault();
    event.stopImmediatePropagation();
    const name=String(new FormData(form).get('name')||'');
    const scope=form.dataset.scope||'findings';
    const map=savedViews();
    if(map[scope]){delete map[scope][name];storeSavedViews(map);}
    dialog.close();toast(tr('Saved view deleted'));render();return;
  }
  if(form?.id!=='scan-form')return;
  const named=form.elements?.namedItem?.bind(form.elements);
  form.__cumoFormFields={
    form_username_field:named?.('audit_form_username_field')?.value||'username',
    form_password_field:named?.('audit_form_password_field')?.value||'password'
  };
},true);

const originalApi=typeof api==='function'?api:null;
if(originalApi){
  // wrap is hard; instead patch after create in the submit handler path by observing busy creates.
}

Object.assign(trText,{
  'Loading…':'Yükleniyor…','Due soon':'Yaklaşıyor','Scan progress':'Tarama ilerlemesi','Nuclei progress':'Nuclei ilerlemesi','Finding count trend':'Bulgu sayısı eğilimi','Reading persistent local operations records.':'Kalıcı yerel operasyon kayıtları okunuyor.',
  'Needs attention':'İlgi gerektirenler','What needs attention today':'Bugün ne yapılmalı','Waiting for NVD':'NVD bekleniyor','Vulnerability scan queued until catalog is ready':'Katalog hazır olana kadar zafiyet taraması kuyrukta','Get started with Cumo':'Cumo ile başlayın','Three local steps. Nothing leaves this device.':'Üç yerel adım. Hiçbir veri cihazdan çıkmaz.','Create a scan':'Tarama oluştur','Define targets and ports. Vulnerability scanning is on by default.':'Hedef ve portları tanımlayın. Zafiyet taraması varsayılan olarak açıktır.','Review findings':'Bulguları inceleyin','Triage exposure observations and keep decisions with the evidence.':'Maruziyet gözlemlerini inceleyin ve kararları kanıtla birlikte tutun.','Operate the workspace':'Çalışma alanını yönetin','Use Operations for monitors, cases and encrypted backups.':'İzleyiciler, işler ve şifreli yedekler için Operasyon merkezini kullanın.','Dismiss':'Kapat','Open findings':'Bulguları aç','Bulk triage':'Toplu inceleme','Group by rule':'Kurala göre grupla','Show list':'Listeyi göster','Select finding':'Bulguyu seç','hosts':'hedef','Save view':'Görünümü kaydet','Delete view':'Görünümü sil','Name this view':'Bu görünüme ad verin','View name':'Görünüm adı','Saved in this browser only.':'Yalnızca bu tarayıcıda saklanır.','e.g. Critical open findings':'ör. Kritik açık bulgular','Choose a saved view to remove.':'Silinecek kayıtlı görünümü seçin.','No saved views to delete':'Silinecek kayıtlı görünüm yok','Saved view deleted':'Kayıtlı görünüm silindi','Saved view':'Görünüm kaydedildi','Estimated workload':'Tahmini iş yükü','target lines':'hedef satırı','TCP ports':'TCP portları','Small scope':'Küçük kapsam','Medium scope':'Orta kapsam','Large scope':'Büyük kapsam','Vulnerability scan enabled':'Zafiyet taraması açık','Vulnerability scan disabled':'Zafiyet taraması kapalı','Nuclei web assessment enabled':'Nuclei web değerlendirmesi açık','Nuclei disabled for this task':'Bu görevde Nuclei kapalı','Credential auditing enabled · lockout risk':'Kimlik denetimi açık · kilitlenme riski','Credential auditing disabled':'Kimlik denetimi kapalı','Strict assurance policy is enabled. Prefer literal IP targets so external tools cannot escape the approved scope.':'Katı güvence politikası açık. Onaylı kapsam dışına çıkmamak için düz metin IP hedefleri kullanın.','Command palette':'Komut paleti','Jump to a page, action, asset, finding or task.':'Sayfa, işlem, varlık, bulgu veya göreve atlayın.','Type a command…':'Bir komut yazın…','No matching commands.':'Eşleşen komut yok.','Focus':'Odak','Focus on':'Odak açık','Toggle focus mode':'Odak modunu aç/kapat','All':'Tümü','Captured':'Yakalanan','Missing / error':'Eksik / hata','Auth challenges':'Kimlik doğrulama','Append scan':'Taramaya ekle','Append scan keeps previous assets and findings, then upserts the same host:port observations. Continue?':'Önceki varlıklar ve bulgular korunur; aynı host:port gözlemleri güncellenir. Devam edilsin mi?','Form username field':'Form kullanıcı adı alanı','Form password field':'Form parola alanı','HTTP form login posts to the protected path. CSRF tokens and multi-step SPA logins are not supported.':'HTTP form girişi korumalı yola POST eder. CSRF ve çok adımlı SPA girişleri desteklenmez.','Show supported phases only':'Yalnızca desteklenen fazları göster','Expires within 30 days':'30 gün içinde sona erenler','Show all certificates':'Tüm sertifikaları göster','Verify':'Doğrula','No finding case is linked to this certificate endpoint yet':'Bu sertifika uç noktasına bağlı bulgu işi yok','Executive HTML':'Yönetici HTML','Remediation HTML':'Düzeltme HTML','Cover and summary only for operator briefings.':'Operatör özeti için yalnızca kapak ve özet.','Finding-focused remediation table.':'Bulgu odaklı düzeltme tablosu.','Keyboard: j/k move, o/r/a set open/reviewed/accepted.':'Klavye: j/k gezinme, o/r/a open/reviewed/accepted.'
});

applyFocusMode();
if(document.getElementById('focus-control')==null){
  const actions=document.querySelector('.top-actions');
  if(actions){
    const btn=document.createElement('button');
    btn.id='focus-control';btn.className='button density-control';btn.dataset.action='focus-mode';btn.setAttribute('aria-pressed','false');btn.textContent=tr('Focus');
    actions.insertBefore(btn,actions.querySelector('.local-pill')||null);
    applyFocusMode();
  }
}
