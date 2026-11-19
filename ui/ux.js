// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

let findingFocusIndex=-1;
let findingGroupByRule=false;
let certExpiringOnly=false;
let commandPaletteOpen=false;
// Findings are re-rendered from scratch every refresh. Keep the operator's
// selection outside the DOM so a two-second refresh cannot silently drop it.
const selectedFindingKeys=new Set();
function findingKey(taskId,id){return `${taskId}\u0000${id}`;}

function prefGet(key,fallback){try{const value=localStorage.getItem(key);return value==null?fallback:value;}catch{return fallback;}}
function prefSet(key,value){try{localStorage.setItem(key,value);}catch{toast(tr('Could not save this browser preference'));}}
function savedViews(){try{return JSON.parse(prefGet('cumo.savedViews','{}'))||{};}catch{return {};}}
function storeSavedViews(map){prefSet('cumo.savedViews',JSON.stringify(map));}
function focusModeEnabled(){return prefGet('cumo.focusMode','false')==='true';}
function applyFocusMode(){
  document.documentElement.dataset.focus=focusModeEnabled()?'1':'';
  const control=document.getElementById('focus-control');
  if(!control)return;
  control.setAttribute('aria-pressed',String(focusModeEnabled()));
  // The density control collapses to an icon-only button below 1180px; the focus
  // control keeps the same shape, so both render an icon plus a label span.
  control.innerHTML=`${icon('focus')}<span>${tr(focusModeEnabled()?'Focus on':'Focus')}</span>`;
}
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
  const c=findingCaseFor(f.taskId,f.id);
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
  // Hidden rows must not stay selected: a bulk triage would change findings the
  // operator can no longer see after tightening a filter.
  const visibleKeys=new Set(filtered.map(f=>findingKey(f.taskId,f.id)));
  for(const key of selectedFindingKeys)if(!visibleKeys.has(key))selectedFindingKeys.delete(key);
  const groups=new Map();
  for(const f of filtered){const key=f.vulnerability_id||f.rule_id||f.title;if(!groups.has(key))groups.set(key,[]);groups.get(key).push(f);}
  const views=savedViews().findings||{};
  const viewControls=`<div class="saved-views" aria-label="${attr(tr('Saved views'))}">${Object.keys(views).map(name=>`<button class="button small" data-action="saved-view-load" data-scope="findings" data-name="${attr(name)}">${esc(name)}</button>`).join('')}${button('saved-view-save','Save view','download',false,'data-scope="findings"')}${Object.keys(views).length?button('saved-view-delete','Delete view','trash',false,'data-scope="findings"'):''}</div>`;
  const triageLabel={open:'Mark open',reviewed:'Mark reviewed',accepted:'Mark accepted',resolved:'Mark resolved',not_applicable:'Mark not applicable'};
  // Bulk actions only make sense when the current view actually lists findings;
  // showing dead triage buttons above an empty register is noise.
  const toolbarExtras=filtered.length?`<div class="bulk-triage" role="toolbar" aria-label="${attr(tr('Bulk triage'))}"><span class="bulk-triage-label">${tr('Selected')}</span>${['open','reviewed','accepted','resolved','not_applicable'].map(s=>button('bulk-triage',tr(triageLabel[s]),'check',false,`data-status="${s}"`)).join('')}${button('findings-group-toggle',findingGroupByRule?'Show list':'Group by rule','layers')}</div>`:'';
  let findingIndex=0;
  const rows=findingGroupByRule?[...groups.entries()].flatMap(([rule,items])=>[`<tr class="finding-group"><td colspan="9"><strong>${esc(rule)}</strong> · ${items.length} ${tr('hosts')}</td></tr>`,...items.map(f=>findingRow(f,findingIndex++))]):filtered.map((f,i)=>findingRow(f,i));
  if(findingFocusIndex>=filtered.length)findingFocusIndex=filtered.length?filtered.length-1:-1;
  return heading('Findings & exposure','Review observations, inspect evidence, and track your decisions.',button('go-nvd','NVD catalog & updates','download',true)+button('go-rules','View detection rules','rules'))+`<div class="notice">${icon('info')}<span>${tr('Built-in rules flag exposed services. An open port does not establish exploitability, missing authentication, or a confirmed CVE.')} ${tr('Keyboard: j/k move, o/r/a set open/reviewed/accepted.')}</span></div>${priorityDistribution()}<section class="panel">${toolbar(`<select id="severity-filter" aria-label="Filter by severity"><option value="all">All severities</option>${['critical','high','medium','low','info'].map(s=>`<option value="${s}" ${s===severityFilter?'selected':''}>${tr(s)}</option>`).join('')}</select><select id="status-filter" aria-label="Filter by finding status"><option value="all">All statuses</option>${['open','reviewed','accepted','resolved','not_applicable'].map(s=>`<option value="${s}" ${s===statusFilter?'selected':''}>${tr(TRIAGE_LABELS[s])}</option>`).join('')}</select><select id="confidence-filter" aria-label="Filter by confidence"><option value="all" ${confidenceFilter==='all'?'selected':''}>All confidence</option><option value="high" ${confidenceFilter==='high'?'selected':''}>High confidence</option><option value="demoted" ${confidenceFilter==='demoted'?'selected':''}>Demoted candidates</option></select>${toolbarExtras}`,`<div class="toolbar-tail">${viewControls}<span class="muted">${countLabel(filtered.length,'finding')}</span></div>`)}${filtered.length?table(['','Finding','Severity','Age','Affected endpoint','Triage','Owner','Effective SLA deadline',''],rows,'finding-register'):empty('shield','No findings in this view','All supported exposure checks run automatically. Adjust your filters or inspect a completed task.')}</section>`;
};

function findingRow(f,index){
  const meta=findingSlaMeta(f),age=meta.age;
  return `<tr class="finding-row-select heat-${attr(meta.heat)} ${findingFocusIndex===index?'focused':''}" data-finding-index="${index}" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}"><td><input type="checkbox" class="finding-select" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}" ${selectedFindingKeys.has(findingKey(f.taskId,f.id))?'checked':''} aria-label="${attr(tr('Select finding'))}"></td><td><button class="text-link" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}"><strong>${esc(f.title)}</strong></button><div class="finding-row-meta">${findingTypeBadge(f)}${confidenceMeter(f)}</div><small>${esc(f.rule_id)}</small>${f.vulnerability_id?`<small>${esc(f.finding_type)} · CVSS ${esc(f.cvss_score??'n/a')}${f.known_exploited?' · CISA KEV':''}</small>`:''}</td><td><span class="severity-rail ${esc(f.severity)}"></span>${badge(f.severity)}</td><td class="mono age-cell heat-${attr(meta.heat)}">${age==null?'—':age+'d'}</td><td class="mono">${esc(f.host)}:${f.port}</td><td>${badge(f.status)}</td><td>${esc(currentOwner(f.host))}</td><td class="mono sla-cell heat-${attr(meta.heat)}">${date(meta.deadline)}${meta.heat==='overdue'?` <span class="sla-flag">${tr('Overdue')}</span>`:meta.heat==='due-soon'?` <span class="sla-flag soon">${tr('Due soon')}</span>`:''}</td><td><button class="icon-button" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}" aria-label="Inspect ${attr(f.title)}">${icon('arrow')}</button></td></tr>`;
}

const _assetsView=assetsView;
assetsView=function(){
  const views=savedViews().assets||{};
  const viewControls=`<div class="saved-views" aria-label="${attr(tr('Saved views'))}">${Object.keys(views).map(name=>`<button class="button small" data-action="saved-view-load" data-scope="assets" data-name="${attr(name)}">${esc(name)}</button>`).join('')}${button('saved-view-save','Save view','download',false,'data-scope="assets"')}</div>`;
  let html=_assetsView();
  // Saved views belong with the register they filter. Prepending them put a lone
  // button above the page title; the inventory toolbar's action group is the
  // first muted-span group after the heading, so they move in beside the count.
  const marker='<div class="actions"><span class="muted">';
  const at=html.indexOf(marker);
  if(at>=0)html=html.slice(0,at)+'<div class="actions">'+viewControls+html.slice(at+marker.length);
  return html;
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

async function applyTriage(status,items){
  if(!items.length){toast(tr('Select at least one finding'));return;}
  await api('/api/findings/bulk',{status,items});
  await refresh();
  toast(tr('Finding triaged'));
}

async function bulkTriage(status){
  const items=[...document.querySelectorAll('.finding-select:checked')].map(el=>({task_id:el.dataset.task,id:el.dataset.id}));
  for(const item of items)selectedFindingKeys.delete(findingKey(item.task_id,item.id));
  await applyTriage(status,items);
}

document.addEventListener('change',event=>{
  const el=event.target;
  if(!el?.classList?.contains?.('finding-select'))return;
  const key=findingKey(el.dataset.task,el.dataset.id);
  if(el.checked)selectedFindingKeys.add(key);else selectedFindingKeys.delete(key);
},true);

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

document.addEventListener('input',event=>{
  if(event.target.id==='command-palette-input')renderCommandPaletteResults(event.target.value);
},true);

document.addEventListener('keydown',event=>{
  if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'){
    event.preventDefault();
    // The palette replaces the whole dialog body. Opening it over an in-progress
    // scan wizard or form would silently discard the operator's draft.
    if(dialog.open)return;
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
    // The keyboard sets the focused finding only; previously checked rows stay
    // untouched so a single-key shortcut cannot become an accidental bulk action.
    const status={o:'open',r:'reviewed',a:'accepted'}[event.key];
    selectedFindingKeys.delete(findingKey(focused.dataset.task,focused.dataset.id));
    applyTriage(status,[{task_id:focused.dataset.task,id:focused.dataset.id}])
      .catch(error=>toast(error.message));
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

// Web landscape tabs declare roving tabindex like the other tablists, so they
// must also answer the arrow keys; otherwise keyboard users cannot leave the
// selected tab.
document.addEventListener('keydown',event=>{
  if(!event.target.matches?.('.web-landscape-tabs [role=tab]')||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
  const tabs=Array.from(document.querySelectorAll('.web-landscape-tabs [role=tab]'));
  if(!tabs.length)return;
  let index=tabs.indexOf(event.target);
  index=event.key==='Home'?0:event.key==='End'?tabs.length-1:(index+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;
  event.preventDefault();
  tabs[index].click();
});

// Strings owned by this module. They are registered last, which is why
// `translationPattern` rebuilds itself when the dictionary size changes.
Object.assign(trText,{
  'View detection rules':'Tespit kurallarını görüntüle',
  'Built-in rules flag exposed services. An open port does not establish exploitability, missing authentication, or a confirmed CVE.':'Yerleşik kurallar açık servisleri işaretler. Açık bir port; sömürülebilirlik, kimlik doğrulama eksikliği veya doğrulanmış bir CVE anlamına gelmez.',
  'Selected':'Seçili',
  'Mark open':'Açık olarak işaretle','Mark reviewed':'İncelendi olarak işaretle',
  'Mark accepted':'Kabul edildi olarak işaretle','Mark resolved':'Çözüldü olarak işaretle',
  'Mark not applicable':'Uygulanamaz olarak işaretle',
  'Finding':'Bulgu','Severity':'Önem','Age':'Yaş','Triage':'İnceleme',
  'Affected endpoint':'Etkilenen uç nokta','Effective SLA deadline':'Geçerli SLA son tarihi',
  'Source task':'Kaynak görev','Services':'Servisler','Server / address':'Sunucu / adres',
  'Tags':'Etiketler','All severities':'Tüm önem düzeyleri','All statuses':'Tüm durumlar',
  // Reference and settings copy. These sentences used to be word-substituted
  // one word at a time, which produced half-English output; they are translated
  // as whole strings so the reference pages read consistently.
  'AGPL-3.0-only · Local workspace.':'AGPL-3.0-only · Yerel çalışma alanı.',
  'The full NVD catalog updates automatically. Supported product/version records run with vulnerability scanning; import CISA KEV and FIRST EPSS for triage priority. Observed package versions can also query OSV during scans.':'Tam NVD kataloğu otomatik olarak güncellenir. Desteklenen ürün/sürüm kayıtları zafiyet taramasıyla birlikte çalışır; önceliklendirme için CISA KEV ve FIRST EPSS içe aktarın. Gözlenen paket sürümleri tarama sırasında OSV de sorgulayabilir.',
  'All CVEs are retained in the full source mirror. Automatic detectors use supported application CPE conditions; compound or unsupported platform conditions are skipped. Product/version matches remain candidates. EPSS and KEV are triage signals, not exploit proof. OSV runs only when a package ecosystem, name and version are observed. Manual imports have a 16 MiB file limit and 20,000 range limit; these do not limit the full mirror. EPSS CSV imports allow up to 48 MiB.':'Tüm CVE kayıtları tam kaynak aynasında saklanır. Otomatik dedektörler yalnızca desteklenen uygulama CPE koşullarını kullanır; bileşik veya desteklenmeyen platform koşulları atlanır. Ürün/sürüm eşleşmeleri aday olarak kalır. EPSS ve KEV önceliklendirme sinyalidir, sömürü kanıtı değildir. OSV yalnızca bir paket ekosistemi, adı ve sürümü gözlendiğinde çalışır. Elle içe aktarmalarda 16 MiB dosya ve 20.000 aralık sınırı vardır; bu sınırlar tam aynayı etkilemez. EPSS CSV içe aktarmaları 48 MiB’ye kadar kabul edilir.',
  'Enable an authorized credential audit on a scan to review results here.':'Sonuçları burada görmek için bir taramada yetkili kimlik denetimini etkinleştirin.',
  'Rust vulnerability checks · all when enabled':'Rust zafiyet kontrolleri · etkinleştirildiğinde tümü',
  'Workspace passive rules · run when enabled':'Çalışma alanı pasif kuralları · etkinleştirildiğinde çalışır',
  'Inspect compiled rule support and debug explicit local fixtures.':'Derlenmiş kural desteğini inceleyin ve açıkça belirtilen yerel fikstürlerde hata ayıklayın.',
  'Edit, replace or restore any profile for this workspace. Credential auditing still has to be enabled on a scan. Reports do not include these rows.':'Bu çalışma alanındaki her profili düzenleyin, değiştirin veya geri yükleyin. Kimlik denetiminin yine de taramada etkinleştirilmesi gerekir. Raporlar bu satırları içermez.',
  'A paged A4 report with a cover, executive summary, scope, every recorded service, evidence, findings, credential outcomes without passwords, web screenshots and the activity log.':'Kapak, yönetici özeti, kapsam, kayıtlı tüm servisler, kanıtlar, bulgular, parolasız kimlik sonuçları, web ekran görüntüleri ve etkinlik günlüğü içeren sayfalanmış A4 raporu.',
  'The same assessment document as a self-contained HTML file, including embedded screenshots.':'Ekran görüntüleri gömülü olarak aynı değerlendirme belgesinin tek dosyalık HTML sürümü.',
  'A versioned JSON export of the selected tasks. Import it into another Cumo workspace to revisit the same inventory and findings.':'Seçilen görevlerin sürümlenmiş JSON dışa aktarımı. Aynı envanter ve bulgulara dönmek için başka bir Cumo çalışma alanına aktarın.',
  'Exports contain assessment data and omit passwords. JSON imports accept Cumo format version 1 (including bare task arrays). Proprietary third-party binaries and DOCX Word templates are not compatible; HTML/PDF covers can be branded in Settings.':'Dışa aktarımlar değerlendirme verisini içerir ve parolaları dışarıda bırakır. JSON içe aktarmaları Cumo biçim sürüm 1’i (yalnızca görev dizileri dahil) kabul eder. Üçüncü taraf tescilli ikili dosyalar ve DOCX Word şablonları uyumlu değildir; HTML/PDF kapakları Ayarlar’dan markalanabilir.',
  'IPv4/IPv6, domains, CIDR and dotted netmasks, wildcard/octet ranges, exclusions (up to 65,536 targets after exclusions), custom TCP ports and focused TCP profiles including all 65,535 TCP ports. Host liveness races correlated ICMP and completed TCP handshakes before the full port scan by default. Pcap mode sends rate-limited SYN probes; socket mode uses a high in-flight connection pool. Without raw-socket permission, Pcap continues in socket mode. Service analysis stays on a bounded worker pool.':'IPv4/IPv6, alan adları, CIDR ve noktalı ağ maskeleri, joker/oktet aralıkları, hariç tutmalar (hariç tutmalardan sonra en fazla 65.536 hedef), özel TCP portları ve 65.535 TCP portunun tamamını içeren odaklı TCP profilleri. Hedef canlılığı varsayılan olarak tam port taramasından önce ilişkili ICMP ve tamamlanmış TCP el sıkışmalarını yarıştırır. Pcap modu hız sınırlı SYN yoklamaları gönderir; socket modu yüksek sayıda eşzamanlı bağlantı havuzu kullanır. Ham soket izni yoksa Pcap socket modunda devam eder. Servis analizi sınırlı bir işçi havuzunda kalır.',
  'Queue, one-time scheduling, live progress, pause, resume, stop, rerun, delete, task import/export and restart recovery. Multiple local workspaces keep separate tasks and evidence; NVD and Nuclei templates are shared. Up to eight discovery scans can run at once per workspace, and workspaces can scan in parallel; Nuclei template execution remains one-at-a-time process-wide.':'Kuyruk, tek seferlik zamanlama, canlı ilerleme, duraklatma, sürdürme, durdurma, yeniden çalıştırma, silme, görev içe/dışa aktarma ve yeniden başlatma sonrası kurtarma. Birden fazla yerel çalışma alanı görevleri ve kanıtları ayrı tutar; NVD ve Nuclei şablonları paylaşılır. Çalışma alanı başına aynı anda sekiz keşif taraması çalışabilir ve çalışma alanları paralel tarayabilir; Nuclei şablon yürütmesi süreç genelinde tek seferde kalır.',
  'Assets & evidence':'Varlıklar ve kanıtlar',
  'Interactive port workspace, HTTP/HTTPS discovery on every open selected port, screenshots taken as soon as a web application is detected, SSH/banner evidence, re-analysis, tags, notes and search.':'Etkileşimli port çalışma alanı, açık seçili her portta HTTP/HTTPS keşfi, web uygulaması algılanır algılanmaz alınan ekran görüntüleri, SSH/banner kanıtı, yeniden analiz, etiketler, notlar ve arama.',
  'The default-on scan option runs all 62 supported built-in evidence checks and validated workspace rules, including bounded unauthenticated management and repository-metadata probes. Optional credential auditing uses bundled protocol dictionaries when custom lists are absent, stays within the configured attempt and delay limits, and reports accepted accounts separately. Supported adapters include HTTP(S) Basic and HTTP(S) form login (no CSRF/SPA). Passwords are cleared after the task and omitted from reports. Built-in exposure checks are separate from the optional Nuclei template engine.':'Varsayılan olarak açık tarama seçeneği, sınırlı kimlik doğrulamasız yönetim ve depo üst verisi yoklamaları dahil desteklenen 62 yerleşik kanıt kontrolünün tamamını ve doğrulanmış çalışma alanı kurallarını çalıştırır. İsteğe bağlı kimlik denetimi, özel liste yoksa paketlenmiş protokol sözlüklerini kullanır, yapılandırılmış deneme ve gecikme sınırlarında kalır ve kabul edilen hesapları ayrı raporlar. Desteklenen bağdaştırıcılar HTTP(S) Basic ve HTTP(S) form girişidir (CSRF/SPA yok). Parolalar görev sonunda silinir ve raporlardan çıkarılır. Yerleşik maruziyet kontrolleri isteğe bağlı Nuclei şablon motorundan ayrıdır.',
  'Paged PDF and self-contained HTML assessments with technical, executive and remediation templates, CSV inventory and versioned Cumo JSON task export/import.':'Teknik, yönetici ve düzeltme şablonlarıyla sayfalanmış PDF ve tek dosyalık HTML değerlendirmeleri, CSV envanteri ve sürümlenmiş Cumo JSON görev dışa/içe aktarımı.',
  'IPv6 socket discovery and explicit HTTP(S) URL scope; opt-in UDP/ICMP and directed mDNS/UPnP. Evidence-based OS banner hints, per-endpoint Cumo FID v1 grouping and CDN/WAF header signatures. Silence remains unknown; no multicast scope expansion or verified OS/CVE claim.':'IPv6 socket keşfi ve açık HTTP(S) URL kapsamı; isteğe bağlı UDP/ICMP ve yönlendirilmiş mDNS/UPnP. Kanıta dayalı işletim sistemi banner ipuçları, uç nokta başına Cumo FID v1 gruplaması ve CDN/WAF başlık imzaları. Sessizlik bilinmeyen olarak kalır; çoklu yayın kapsam genişletmesi veya doğrulanmış işletim sistemi/CVE iddiası yoktur.',
  'FOFA search and domain-based subdomain enrichment are available as an optional user-initiated integration. Credentials are never persisted, results are previewed before use, and no scan starts automatically. Remote Cumo servers, licensing/accounts, marketplace and AI provider/task-center APIs require their service contracts and credentials and are not connected.':'FOFA araması ve alan adına dayalı alt alan adı zenginleştirmesi, kullanıcının başlattığı isteğe bağlı entegrasyon olarak kullanılabilir. Kimlik bilgileri hiçbir zaman saklanmaz, sonuçlar kullanılmadan önce önizlenir ve hiçbir tarama otomatik başlamaz. Uzak Cumo sunucuları, lisans/hesap, pazar yeri ve yapay zekâ sağlayıcı/görev merkezi API’leri kendi servis sözleşmelerini ve kimlik bilgilerini gerektirir; bağlı değildir.',
  'Recurring scan monitors with change alerts, a persistent finding work queue with targeted verification, stable asset profiles, explained priorities, TLS certificate inventory, authenticated encrypted backup/restore, opt-in HTTPS event delivery, central scan policy, coverage freshness, investigations, remediation SLAs, expected-state drift and CSV inventory reconciliation. Schedules and subscriptions are opt-in; the process must remain running for monitors and one-time starts.':'Değişiklik uyarılarıyla yinelenen tarama izleyicileri, hedefli doğrulamalı kalıcı bulgu iş kuyruğu, kararlı varlık profilleri, açıklanmış öncelikler, TLS sertifika envanteri, kimlik doğrulamalı şifreli yedekleme/geri yükleme, isteğe bağlı HTTPS olay iletimi, merkezi tarama politikası, kapsam tazeliği, incelemeler, düzeltme SLA’ları, beklenen durum sapması ve CSV envanteri mutabakatı. Zamanlamalar ve abonelikler isteğe bağlıdır; izleyiciler ve tek seferlik başlatmalar için süreç çalışır durumda kalmalıdır.',
  'Network interface selection (Linux bind), printer exclusion, HTTP(S) proxy for web probes and Nuclei, tolerant Cumo JSON import, and branded HTML/PDF covers (organization, title, blurb, optional PNG logo). Proprietary third-party task binaries and DOCX Word templates remain unsupported. Append scan merge is available from task details.':'Ağ arayüzü seçimi (Linux bind), yazıcı hariç tutma, web yoklamaları ve Nuclei için HTTP(S) vekil sunucu, esnek Cumo JSON içe aktarma ve markalı HTML/PDF kapakları (kuruluş, başlık, kısa açıklama, isteğe bağlı PNG logo). Üçüncü taraf tescilli görev ikili dosyaları ve DOCX Word şablonları desteklenmez. Görev ayrıntılarından taramaya ekleme birleştirmesi kullanılabilir.',
  'Responsive light/dark/system themes remain available, and the interface now offers selectable English and Turkish. Other interface languages and original theme packages are not included.':'Duyarlı açık/koyu/sistem temaları kullanılabilir ve arayüz artık seçilebilir İngilizce ve Türkçe sunar. Diğer arayüz dilleri ve özgün tema paketleri dahil değildir.',
  'Bounded pool for banner, fingerprint, exposure and credential work after open ports are found. Up to eight scans can run at once in this workspace; other workspaces can scan in parallel too.':'Açık portlar bulunduktan sonra banner, parmak izi, maruziyet ve kimlik çalışmaları için sınırlı havuz. Bu çalışma alanında aynı anda sekiz tarama çalışabilir; diğer çalışma alanları da paralel tarayabilir.',
  'TCP discovery, evidence and atomic JSON storage.':'TCP keşfi, kanıt ve atomik JSON depolama.',
  'The application must stay running until the start time.':'Uygulama başlangıç saatine kadar çalışır durumda kalmalıdır.',
  'Max host errors before skip':'Atlamadan önceki en fazla hedef hatası'
});

// Reference pages, report cards, activity footer, rule workbench and the
// settings "about this workspace" panel. These are rendered without a tr()
// wrapper, so they reach localizeText directly through localizeDom; without a
// whole-string key the word-level fallback produced mixed output such as
// "Raporlar & portability".
Object.assign(trText,{
  'Connected services':'Bağlı servisler',
  'View feature coverage':'Özellik kapsamını görüntüle',
  'A transparent view of what this independent edition can do.':'Bu bağımsız sürümün neler yapabildiğine şeffaf bir bakış.',
  'This is a working independent replacement for core discovery and review flows. It does not provide complete feature parity with Cumo 2.9.32.':'Bu, temel keşif ve inceleme akışları için çalışan bağımsız bir alternatiftir. Cumo 2.9.32 ile tam özellik eşliği sağlamaz.',
  'Vulnerability & credential analysis':'Zafiyet ve kimlik bilgisi analizi',
  'Reports & portability':'Raporlar ve taşınabilirlik',
  'Advanced PoC & exploit ecosystem':'Gelişmiş PoC ve sömürü ekosistemi',
  'Connected Cumo services':'Bağlı Cumo servisleri',
  'Operations center & assurance':'Operasyon merkezi ve güvence',
  'Legacy workflows & formats':'Eski iş akışları ve biçimler',
  'Original visual customization':'Özgün görsel özelleştirme',
  'FOFA results are third-party observations, not proof of authorization.':'FOFA sonuçları üçüncü taraf gözlemleridir; yetkilendirme kanıtı değildir.',
  'FOFA query':'FOFA sorgusu',
  'Interactsh server address':'Interactsh sunucu adresi',
  'Pcap is the default. It sends SYN probes at the selected speed and needs permission to open a raw TCP socket. Socket uses concurrent TCP connections.':'Pcap varsayılandır. Seçilen hızda SYN yoklamaları gönderir ve ham TCP soketi açma izni gerektirir. Socket eşzamanlı TCP bağlantıları kullanır.',
  'About this workspace':'Bu çalışma alanı hakkında',
  'Local by design':'Tasarımı gereği yerel',
  'Bound to 127.0.0.1. No cloud account required.':'127.0.0.1 adresine bağlıdır. Bulut hesabı gerekmez.',
  'Independent Rust backend':'Bağımsız Rust arka ucu',
  'Scheduled tasks':'Zamanlanmış görevler',
  'Independent implementation':'Bağımsız uygulama',
  'Independent checks run locally. Original rule definitions are retained as inert reference data.':'Bağımsız kontroller yerel olarak çalışır. Özgün kural tanımları etkisiz referans verisi olarak saklanır.',
  'Developer':'Geliştirici',
  'Developer and maintainer of Cumo.':'Cumo geliştiricisi ve bakımcısı.',
  'License':'Lisans',
  'Read license':'Lisansı okuyun',
  'Recent events':'Son olaylar',
  'events':'olay',
  'Create a task or update your settings to see workspace activity here.':'Çalışma alanı etkinliğini burada görmek için bir görev oluşturun veya ayarlarınızı güncelleyin.',
  'The latest 300 events are retained':'En son 300 olay saklanır',
  'Stored locally':'Yerel olarak saklanır',
  'Exports use the selected task scope':'Dışa aktarımlar seçili görev kapsamını kullanır',
  'Exports contain assessment data and omit passwords.':'Dışa aktarımlar değerlendirme verisini içerir ve parolaları dışarıda bırakır.',
  'PDF assessment':'PDF değerlendirmesi',
  'HTML assessment':'HTML değerlendirmesi',
  'Download PDF':'PDF indir',
  'Download HTML':'HTML indir',
  'Download CSV':'CSV indir',
  'Download JSON':'JSON indir',
  'Download remediation CSV':'Düzeltme CSV dosyasını indir',
  'Download executive pack':'Yönetici paketini indir',
  'Download developer pack':'Geliştirici paketini indir',
  'Download compliance pack':'Uyumluluk paketini indir',
  'Download executive HTML':'Yönetici HTML indir',
  'Download remediation HTML':'Düzeltme HTML indir',
  'Prepare KML':'KML hazırla',
  'Executive report pack':'Yönetici rapor paketi',
  'Developer report pack':'Geliştirici rapor paketi',
  'Compliance mapping pack':'Uyumluluk eşleme paketi',
  'A spreadsheet-friendly CSV with one row per open service, including host, TCP port, identification basis, tags and source task.':'Açık servis başına bir satır, sunucu, TCP portu, tanımlama dayanağı, etiketler ve kaynak görevi içeren elektronik tablo dostu CSV.',
  'Create a portable KML map from explicitly supplied IP coordinates. No geolocation lookup, network query or scan.':'Açıkça verilen IP koordinatlarından taşınabilir bir KML haritası oluşturun. Coğrafi konum sorgusu, ağ sorgusu veya tarama yapılmaz.',
  'Risk summary by severity and task with verified versus unconfirmed counts, coverage limitations and an optional baseline trend. No per-finding payloads.':'Doğrulanmış ve doğrulanmamış sayılar, kapsam sınırlamaları ve isteğe bağlı bir başlangıç eğilimi ile önem ve göreve göre risk özeti. Bulgu başına veri yükü içermez.',
  'Per-finding technical detail: location, evidence hashes, verification state, remediation, CWE references and recheck history. Bodies and secrets are omitted.':'Bulgu başına teknik ayrıntı: konum, kanıt özetleri, doğrulama durumu, düzeltme, CWE referansları ve yeniden kontrol geçmişi. Gövde ve gizli değerler dışarıda bırakılır.',
  'OWASP Top 10 and WSTG family mapping derived from existing CWE references. Mapping aid only — not a certification or audit result. PCI/ISO controls are listed as unmapped.':'Mevcut CWE referanslarından türetilen OWASP Top 10 ve WSTG aile eşlemesi. Yalnızca eşleme yardımıdır — sertifika veya denetim sonucu değildir. PCI/ISO kontrolleri eşlenmemiş olarak listelenir.',
  'Rule workbench':'Kural tezgâhı',
  'Unified rule catalog':'Birleşik kural kataloğu',
  'Load catalog':'Kataloğu yükle',
  'Catalog not loaded':'Katalog yüklenmedi',
  'Unified catalog not loaded':'Birleşik katalog yüklenmedi',
  'Load 1,584 catalog entries':'1.584 katalog kaydını yükle',
  'Rust DSL workbench':'Rust DSL tezgâhı',
  'Load Rust capabilities':'Rust yeteneklerini yükle',
  'Reload capabilities':'Yetenekleri yeniden yükle',
  'Load the capability catalog to see which scan and exploit phases the Rust interpreter supports. No target requests are sent.':'Rust yorumlayıcısının hangi tarama ve sömürü aşamalarını desteklediğini görmek için yetenek kataloğunu yükleyin. Hedefe istek gönderilmez.',
  'Bundled credential dictionaries':'Paketlenmiş kimlik bilgisi sözlükleri',
  'files':'dosya',
  'Profile':'Profil',
  'Entries':'Kayıtlar',
  'Adapter':'Bağdaştırıcı',
  'Workspace copy':'Çalışma alanı kopyası',
  'Bundled':'Paketlenmiş',
  'Local fixture PoC interpreter · explicit loopback only':'Yerel fikstür PoC yorumlayıcısı · yalnızca açık loopback',
  'Rule / source record':'Kural / kaynak kaydı',
  'Class':'Sınıf',
  'Execution status':'Yürütme durumu',
  'Dependencies':'Bağımlılıklar',
  'Recovered source records':'Kurtarılan kaynak kayıtları',
  'accepted':'kabul edildi',
  'resolved':'çözüldü',
  'reviewed':'incelendi',
  'info':'bilgi',
  // Web-scan wizard. "Run scan"/"Review results" are deliberately distinct from
  // the bare "Run"/"Review" words that also appear inside longer English
  // sentences; a bare key would rewrite those sentences word by word.
  'Configure':'Yapılandır',
  'Run scan':'Taramayı çalıştır',
  'Review results':'Sonuçları incele',
  'Targets, profile and reachable scope':'Hedefler, profil ve erişilebilir kapsam',
  'Phases, requests and live progress':'Aşamalar, istekler ve canlı ilerleme',
  'Findings, pages and exports':'Bulgular, sayfalar ve dışa aktarımlar',
  'Advanced options':'Gelişmiş seçenekler',
  // countLabel() renders "1 task" / "3 tasks"; both forms need a key.
  'task':'görev',
  'file':'dosya','event':'olay','host record':'varlık kaydı','recorded observation':'kayıtlı gözlem',
  'NVD vendor/product search':'NVD üretici/ürün araması',
  'Search NVD (up to 2,000 results)':'NVD’de ara (en fazla 2.000 sonuç)',
  'Discovered web endpoints are assessed with applicable HTTP and TLS templates at every severity. Findings retain template matches, not raw responses or extracted secrets. Cumo skips Nuclei httpx re-probing because targets were already captured as HTTP(S).':'Keşfedilen web uç noktaları, her önem düzeyinde uygun HTTP ve TLS şablonlarıyla değerlendirilir. Bulgular ham yanıtları veya çıkarılan gizli değerleri değil, şablon eşleşmelerini saklar. Hedefler zaten HTTP(S) olarak yakalandığı için Cumo, Nuclei httpx yeniden yoklamasını atlar.',
  // Overview counters and attention strip. "Findings to review" and
  // "Exposure observations" are separate English labels; translating them
  // word by word produced "Bulgular to review".
  'Targets with a TCP/UDP/ICMP response':'TCP/UDP/ICMP yanıtı veren hedefler',
  'Observed open TCP endpoints':'Gözlenen açık TCP uç noktaları',
  'Findings to review':'İncelenecek bulgular',
  'Exposure observations':'Maruziyet gözlemleri',
  'No active scans, failed scans, overdue work or high-severity open findings in this scope.':'Bu kapsamda etkin tarama, başarısız tarama, gecikmiş iş veya yüksek önemde açık bulgu yok.'
});
