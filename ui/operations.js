// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
let opsData=null,opsLoading=false,opsError='',opsLastLoad=0,opsTab='monitoring',opsCasePage=0,opsCaseState='active';
let opsPendingForce=false;
let opsRemediationSelection='',opsRemediationPage=0;
async function refreshOperations(force=false){
 if(opsLoading){if(force)opsPendingForce=true;return;}
 if(!force&&Date.now()-opsLastLoad<4000)return;
 const generation=typeof refreshGeneration==='number'?refreshGeneration:0;
 const workspaceId=typeof currentWorkspaceId==='function'?currentWorkspaceId():'';
 opsLoading=true;opsPendingForce=false;
 try{
  const next=await api('/api/operations',undefined,30000);
  if(typeof refreshGeneration==='number'&&generation!==refreshGeneration)return;
  if(workspaceId&&typeof currentWorkspaceId==='function'&&workspaceId!==currentWorkspaceId())return;
  const changed=JSON.stringify({...next,now:0})!==JSON.stringify({...opsData,now:0});
  const recovering=!!opsError;opsData=next;opsError='';opsLastLoad=Date.now();
  updateAssetIdentity();updateEvidenceTimeline();
  if(['operations','overview','assets','findings'].includes(page)&&(force||changed||recovering))render();
 }catch(error){
  if(typeof refreshGeneration==='number'&&generation!==refreshGeneration)return;
  if(workspaceId&&typeof currentWorkspaceId==='function'&&workspaceId!==currentWorkspaceId())return;
  opsError=error.message;updateAssetIdentity();updateEvidenceTimeline();
  if(['operations','overview','assets','findings'].includes(page))render();
 }finally{
  opsLoading=false;
  if(opsPendingForce)refreshOperations(true);
 }
}
const opsOperations=()=>opsData?.operations||{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}};
function opsEmpty(title,message){return empty('layers',tr(title),tr(message));}
function opsPanel(title,body,actions=''){return `<section class="panel ops-panel"><div class="panel-header"><h2>${tr(title)}</h2><div class="actions">${actions}</div></div>${body}</section>`;}
function opsLabel(value){return tr(({false_positive:'False positive',not_applicable:'Not applicable',not_matched:'Not observed',matched:'Matched',fixed:'Fix verified',inconclusive:'Inconclusive',active:'Active',all:'All',open:'Open',reviewed:'Reviewed',accepted:'Accepted',resolved:'Resolved'})[value]||value.replaceAll('_',' '));}
function opsBadge(value){return badge(value).replace(/>[^<>]*<\/span>$/, '>'+esc(opsLabel(value))+'</span>');}
// Priority factors arrive from the engine as full sentences; translating them
// word by word leaves "Kaydedildi severity" fragments in the case dialog.
function opsPriorityFactor(text){
 const severity=/^Recorded severity (\w+): (\+)(\d+)$/.exec(text);
 if(severity)return `${tr('Recorded severity')}: ${tr(severity[1])} (${severity[2]}${severity[3]})`;
 const epss=/^FIRST EPSS percentile ([\d.]+): (\+)(\d+) \(.*\)$/.exec(text);
 if(epss)return `${tr('FIRST EPSS percentile')}: ${epss[1]} (${epss[2]}${epss[3]}) · ${tr('Triage signal, not exploit proof')}`;
 const evidence=/^Evidence class: (.+); confidence: (.+)$/.exec(text);
 if(evidence)return `${tr('Evidence class')}: ${tr(evidence[1])} · ${tr('Confidence')}: ${tr(evidence[2])}`;
 return tr(text);
}
function opsDate(value){return value?date(value):tr('Not recorded');}
function opsMonitorScope(m){
 if(m.source==='smb'){
  const baseline=m.smb_baseline_id?`<small class="mono">${tr('Baseline')}: ${esc(m.smb_baseline_id)}</small>`:'';
  const summary=m.smb_last_summary?`<small>${esc(m.smb_last_summary)}</small>`:'';
  return `${esc(tr('SMB scan'))} · <span class="mono">${esc(m.smb_scan_id||'')}</span>${baseline}${summary}`;
 }
 return `<small>${esc(state.tasks.find(t=>t.id===m.source_task)?.targets||tr('Source scan removed'))}</small>`;
}
function opsMonitoring(){
 const o=opsOperations();
 return `<div class="notice">${icon('clock')}<span>${tr('Recurring scans use the saved scope and configured checks, never saved passwords. UTC maintenance windows are enforced while Cumo is running. Missed runs are coalesced.')}</span></div>`+
 opsPanel('Recurring monitors',o.monitors.length?table(['Monitor / scope','Cadence / UTC window','Next run','Status',''],o.monitors.map(m=>`<tr><td><strong>${esc(m.name)}</strong>${opsMonitorScope(m)}</td><td><span class="mono">${Math.round(m.interval_seconds/60)} ${tr('minutes')}</span><small class="mono">${m.window_start}:00–${m.window_end}:00 UTC</small></td><td class="mono">${opsDate(m.next_run)}<small>${tr('Last run')}: ${opsDate(m.last_run)}</small></td><td>${opsBadge(m.enabled?'enabled':'disabled')}${m.error?`<small class="error-inline">${esc(m.error)}</small>`:''}</td><td><div class="actions">${button('ops-monitor-edit','Edit','settings',false,`data-id="${attr(m.id)}"`)}${button('ops-monitor-toggle',m.enabled?'Disable':'Enable',m.enabled?'pause':'play',false,`data-id="${attr(m.id)}"`)}</div></td></tr>`),'analysis-record-table'):opsEmpty('No recurring monitors','Create a monitor from an existing scan to retain comparable recurring observations.'),button('ops-monitor-edit','New monitor','plus',true))+
 opsPanel('Change alerts',o.alerts.length?table(['Time / event','Observed change','Severity',''],o.alerts.slice(0,100).map(a=>`<tr><td class="mono">${opsDate(a.timestamp)}<small>${esc(tr(a.kind))}</small></td><td>${esc(a.summary)}<small>${esc(a.host)}</small></td><td>${opsBadge(a.severity)}</td><td>${a.acknowledged?tr('Acknowledged'):button('ops-ack','Acknowledge','check',false,`data-id="${attr(a.id)}"`)}${a.task_id?button('task-detail','Source scan','tasks',false,`data-id="${attr(a.task_id)}"`):''}</td></tr>`),'analysis-record-table'):opsEmpty('No change alerts','New services, high-priority findings and certificate changes appear after subsequent scans.'));
}
function opsCases(){
 const cases=(opsData?.cases||[]).filter(c=>(opsCaseState==='all'||(opsCaseState==='active'?!['resolved','accepted','false_positive','not_applicable'].includes(c.state):c.state===opsCaseState))&&matches(c.host,c.title,c.assignee,c.state,c.ticket,c.evidence_class));const pages=Math.max(1,Math.ceil(cases.length/25));opsCasePage=Math.min(opsCasePage,pages-1);const rows=cases.slice(opsCasePage*25,(opsCasePage+1)*25);
 const register=rows.length?table(['Finding / target','Work priority','Owner / due','Decision',''],rows.map(c=>`<tr><td><strong>${esc(c.title)}</strong><small class="mono">${esc(c.host)}:${c.port}</small><small>${c.source==='smb'?esc(c.smb_source_removed?tr('SMB source removed'):tr('SMB scan finding')):esc(tr('Scan finding'))}${c.source==='smb'&&c.smb_scan_id?` · <span class="mono">${esc(c.smb_scan_id)}</span>`:''}</small><small>${esc(tr(c.evidence_class))}</small></td><td><strong class="mono">${c.priority?.score??0}</strong><small>${tr('Work ordering, not exploit probability')}</small></td><td>${esc(c.assignee||tr('Unassigned'))}<small class="${(c.sla?.deadline||c.due_at)&&(c.sla?.deadline||c.due_at)<Date.now()/1000&&!['resolved','accepted','false_positive','not_applicable'].includes(c.state)?'error-inline':'mono'}">${opsDate(c.sla?.deadline||c.due_at)}${c.sla?.overdue?` · ${tr('Overdue')}`:''}</small></td><td>${opsBadge(c.state)}${c.expires_at?`<small>${tr('Expires')}: ${opsDate(c.expires_at)}</small>`:''}</td><td>${button('ops-case-edit','Manage case','tasks',false,`data-key="${attr(c.key)}"`)}</td></tr>`),'analysis-record-table'):opsEmpty('No matching work items','Findings from recorded scans become persistent work items.');
 return opsPanel('Finding work queue',`<div class="toolbar"><label for="ops-case-filter">${tr('Review scope')}</label><select id="ops-case-filter">${['active','all','open','reviewed','accepted','resolved','false_positive','not_applicable'].map(v=>`<option value="${v}" ${opsCaseState===v?'selected':''}>${opsLabel(v)}</option>`).join('')}</select></div>`+register+`<div class="panel-footer"><span>${cases.length} ${tr('work items')} · ${opsCasePage+1}/${pages}</span><div class="actions">${button('ops-case-prev','Previous','arrow',false,opsCasePage===0?'disabled':'')}${button('ops-case-next','Next','arrow',false,opsCasePage>=pages-1?'disabled':'')}</div></div>`)+
 opsPanel('Targeted verification history',opsOperations().verifications.length?opsOperations().verifications.slice(0,50).map(v=>`<details class="ops-detail"><summary><span class="mono">${esc(v.host)}:${v.port}</span> · ${esc(opsLabel(v.status))} · ${opsDate(v.requested_at)}</summary><div class="ops-evidence"><section><h3>${tr('Previous evidence')}</h3><pre>${esc(v.previous_evidence)}</pre></section><section><h3>${tr('Verification evidence')}</h3><pre>${esc(v.current_evidence||v.error||tr('Waiting for the worker'))}</pre></section></div><p>${tr('Targeted verification leaves the case decision unchanged. Review recorded evidence to verify a fix.')}</p></details>`).join(''):opsEmpty('No verification requests','Open a work item to request a one-endpoint, one-rule verification.'));
}
function opsIdentitySightings(suggestion){
 const profiles=new Map(opsOperations().assets.map(profile=>[profile.id,profile.name]));
 return `<ul>${(suggestion.sightings||[]).map(sighting=>`<li><span class="mono">${esc(sighting.alias)}</span> · ${opsDate(sighting.observed_at)} · ${esc(state.tasks.find(t=>t.id===sighting.task_id)?.name||tr('Recorded scan'))} · ${esc(profiles.get(sighting.profile_id)||tr('Unlinked address'))}</li>`).join('')}</ul>`;
}
function opsIdentitySuggestion(suggestion){
 const links=suggestion.links||[];
 const hasOwner=suggestion.sightings?.some(sighting=>sighting.profile_id);
 const warning=suggestion.conflicting?'Conflicting identity evidence. Review profile ownership before linking.':suggestion.signal==='certificate'?'A shared certificate may represent unrelated assets.':'Review the evidence before linking an address.';
 const actions=links.map(link=>button('ops-asset-link-review','Review address link','assets',false,`data-review="${attr(link.review_id)}"`));
 if(!hasOwner&&!suggestion.conflicting&&suggestion.signal!=='certificate'){
  actions.push(button('ops-asset-suggest','Review aliases','assets',false,`data-aliases="${attr(JSON.stringify(suggestion.aliases))}"`));
 }
 return `<details class="ops-detail"><summary><span class="mono">${suggestion.aliases.map(esc).join(' · ')}</span></summary><p>${esc(suggestion.basis)}</p>${opsIdentitySightings(suggestion)}<p>${tr(warning)}</p><div class="actions">${actions.join('')}</div></details>`;
}
function opsAssets(){
 const o=opsOperations();
 const suggestions=opsData?.identity_suggestions||[];
 return opsPanel('Stable asset profiles',o.assets.length?table(['Profile / aliases','Business context','Owner',''],o.assets.map(a=>`<tr><td><strong>${esc(a.name)}</strong><small class="mono">${a.aliases.map(esc).join(' · ')}</small></td><td>${esc(tr(a.environment))} · ${esc(tr(a.criticality))}<small>${tr('Declared exposure')}: ${esc(tr(a.exposure))}</small></td><td>${esc(a.owner||tr('Unassigned'))}</td><td>${button('ops-asset-edit','Edit / timeline','assets',false,`data-id="${attr(a.id)}"`)}</td></tr>`),'analysis-record-table'):opsEmpty('No asset profiles','Create stable profiles and explicitly associate observed addresses or DNS names.'),button('ops-asset-edit','New profile','plus',true)+button('ops-asset-merge','Merge profiles','layers',false,o.assets.length<2?'disabled':''))+
 opsPanel('Identity suggestions',suggestions.length?suggestions.map(opsIdentitySuggestion).join(''):opsEmpty('No identity suggestions','Suggestions appear when recorded SSH keys, MAC addresses or certificates relate multiple hosts.'));
}
function opsCertificates(){
 const rows=(opsData?.certificates||[]).filter(r=>matches(r.host,r.certificate.subject,r.certificate.issuer,r.certificate.sha256));
 return `<div class="notice">${icon('info')}<span>${tr('Certificates are recorded during normal service identification. Expiry and name matching are separate from CA trust; inventory handshakes do not verify trust.')}</span></div>`+opsPanel('Certificate inventory',rows.length?table(['Endpoint','Subject / issuer','Validity / days left','Name match',''],rows.map(r=>`<tr><td class="mono">${esc(r.host)}:${r.port}<small>${opsDate(r.observed_at)}</small></td><td><strong>${esc(r.certificate.subject)}</strong><small>${esc(r.certificate.issuer)}</small><small class="mono">${esc(r.certificate.sha256)}</small></td><td>${typeof r.days_remaining==='number'?badge(r.certificate.not_after<(opsData.now||Date.now()/1000)?'expired':r.days_remaining<=30?'expiring':'recorded'):'—'}<small class="mono">${r.days_remaining??'—'} ${tr('days')} · ${opsDate(r.certificate.not_after)}</small></td><td>${tr(r.certificate.name_match===true?'Matches':r.certificate.name_match===false?'Mismatch':'Not recorded')}</td><td>${button('port-detail','Inspect','arrow',false,`${dataAttrs(r.task_id,r.host)} data-port="${r.port}"`)}</td></tr>`),'analysis-record-table'):opsEmpty('No structured certificates','Run a new authorized scan to collect certificate validity and name-match metadata. Historical hash-only evidence remains in port details.'));
}
// Records set aside at load time stay visible here: a silent drop would make the
// operator believe evidence exists that was actually quarantined (AUD-0021).
// They live in the recovery view rather than the overview so the overview keeps
// describing current exposure only.
function opsQuarantinePanel(){
 const rows=state.quarantine||[];
 if(!rows.length)return '';
 const byKind={};for(const row of rows)byKind[row.kind]=(byKind[row.kind]||0)+1;
 const summary=Object.entries(byKind).map(([kind,count])=>`${count} × ${esc(kind)}`).join(' · ');
 const visible=rows.slice(0,8);
 return `<section class="panel ops-panel quarantine-panel"><div class="panel-header"><div><h2>${tr('Records set aside at load time')}</h2><p>${tr('The workspace opened, but the affected evidence is incomplete. Nothing was deleted; rejected records stay in the quarantine list for recovery.')}</p></div><span class="badge outline">${rows.length}</span></div><div class="panel-body"><ul class="quarantine-list">${visible.map(row=>`<li><span class="mono">${esc(row.location||row.task_id||tr('Not recorded'))}</span><small>${esc(row.kind)} · ${esc(row.reason)}</small></li>`).join('')}</ul>${rows.length>8?`<p class="muted">${tr('Showing the first 8 of')} ${rows.length}.</p>`:''}<p class="muted">${summary}</p></div></section>`;
}
function opsRecovery(){
 const b=opsOperations().backup;
 return opsQuarantinePanel()+`<div class="notice">${icon('shield')}<span>${tr('Backups include workspace records and referenced screenshots, encrypted with AES-256-GCM and a passphrase-derived key. The regenerable NVD cache is excluded. Maximum snapshot: 64 MiB.')}</span></div>`+
 opsPanel('Encrypted recovery',`<div class="panel-body ops-recovery-actions"><div><strong>${tr('Last scheduled backup')}: ${opsDate(b.last_success)}</strong>${b.error?`<p class="error-inline">${esc(b.error)}</p>`:''}<p>${tr('A restore requires a verified preview and explicit confirmation. An encrypted recovery checkpoint is created first; restored automatic operations are disabled.')}</p></div><div class="actions">${button('ops-backup-create','Create encrypted backup','plus',true)}${button('ops-backup-upload','Upload encrypted backup','upload')}${button('ops-backup-policy','Backup schedule','clock')}</div><input id="ops-backup-file" type="file" accept=".enc" hidden></div>`)+
 opsPanel('Available backups',(opsData?.backups||[]).length?table(['Backup','Size','Actions'],opsData.backups.map(b=>{const workspaceId=typeof currentWorkspaceId==='function'?currentWorkspaceId():'';const href=`/backups/${encodeURIComponent(b.id)}${workspaceId?`?workspace=${encodeURIComponent(workspaceId)}`:''}`;return `<tr><td class="mono">${esc(b.id)}</td><td class="mono">${(b.bytes/1048576).toFixed(2)} MiB</td><td><div class="actions"><a class="button" href="${attr(href)}" download>${icon('download')}${tr('Download')}</a>${button('ops-backup-preview','Verify / restore','shield',false,`data-id="${attr(b.id)}"`)}</div></td></tr>`;}),'analysis-record-table'):opsEmpty('No encrypted backups','Create a backup or upload a previously encrypted Cumo backup.'));
}
function opsIntegrations(){
 const o=opsOperations();
 return `<div class="notice">${icon('info')}<span>${tr('Opt-in HTTPS webhooks deliver filtered change events for ticket automation. Event IDs support deduplication. Payloads exclude credentials and raw evidence. Delivery retries are bounded and visible.')}</span></div>`+
 opsPanel('Event subscriptions',o.webhooks.length?table(['Subscription','Filter','Status',''],o.webhooks.map(h=>`<tr><td><strong>${esc(h.name)}</strong><small>${tr('Destination URL is hidden after saving')}</small></td><td>${esc(h.kinds.map(tr).join(' · ')||tr('All event types'))}<small>${tr('Minimum severity')}: ${esc(tr(h.minimum_severity))}</small></td><td>${opsBadge(h.enabled?'enabled':'disabled')}</td><td>${button('ops-hook-edit','Edit','settings',false,`data-id="${attr(h.id)}"`)}</td></tr>`),'analysis-record-table'):opsEmpty('No event subscriptions','Configure a destination before enabling delivery; Cumo sends nothing by default.'),button('ops-hook-edit','New subscription','plus',true))+
 opsPanel('Delivery outbox',o.deliveries.length?table(['Subscription / event','Delivery','Attempts','Next attempt / error',''],o.deliveries.slice().reverse().slice(0,100).map(d=>`<tr><td>${esc(o.webhooks.find(h=>h.id===d.hook_id)?.name||tr('Removed subscription'))}<small class="mono">${esc(d.event_id)}</small></td><td>${opsBadge(d.status)}${d.http_status?`<small>HTTP ${d.http_status}</small>`:''}</td><td class="mono">${d.attempts} / 5</td><td class="mono">${opsDate(d.next_attempt)}${d.last_error?`<small class="error-inline">${esc(d.last_error)}</small>`:''}</td><td>${d.status==='failed'?button('ops-delivery-retry','Retry','refresh',false,`data-id="${attr(d.id)}"`):''}</td></tr>`),'analysis-record-table'):opsEmpty('No deliveries','Events are queued only for enabled matching subscriptions.'));
}
function opsRemediationView(){
 const groups=opsData.remediation_groups||[];
 const selected=groups.find(group=>group.change===opsRemediationSelection);
 const cases=new Map((opsData.cases||[]).map(row=>[row.key,row]));
 const rows=selected?selected.case_keys.map(key=>cases.get(key)).filter(Boolean):
  groups.filter(group=>matches(group.change));
 const pages=Math.max(1,Math.ceil(rows.length/25));
 opsRemediationPage=Math.min(opsRemediationPage,pages-1);
 const visible=rows.slice(opsRemediationPage*25,(opsRemediationPage+1)*25);
 const pager=pages>1?`<div class="panel-footer"><span>${opsRemediationPage+1} / ${pages}</span><div class="actions">${button('ops-remediation-prev','Previous','arrow',false,opsRemediationPage===0?'disabled':'')}${button('ops-remediation-next','Next','arrow',false,opsRemediationPage===pages-1?'disabled':'')}</div></div>`:'';
 if(selected){
  const members=table(['Finding / target','Owner / due','Work priority',''],visible.map(c=>`<tr>
   <td><strong>${esc(c.title)}</strong><small class="mono" data-no-translate>${esc(c.host)}:${c.port}</small></td>
   <td><span data-no-translate>${esc(c.assignee||tr('Unassigned'))}</span><small>${opsDate(c.sla?.deadline||c.due_at)}</small></td>
   <td><details><summary>${tr('Work priority')} · ${c.priority?.score??0}</summary><ul aria-label="${attr(tr('Priority factors'))}">${(c.priority?.factors||[]).map(f=>`<li>${esc(opsPriorityFactor(f))}</li>`).join('')}</ul></details></td>
   <td>${button('ops-case-edit','Manage case','tasks',false,`data-key="${attr(c.key)}"`)}</td></tr>`),'analysis-record-table');
  return opsPanel('Cases in this change',`<p class="panel-body" data-no-translate>${esc(selected.change)}</p>`+members+pager,button('ops-remediation-back','Back to changes','arrow'));
 }
 const register=visible.length?table(['Shared change','Affected assets','Highest work priority','Overdue cases','Earliest deadline',''],visible.map(group=>`<tr>
  <td><strong data-no-translate>${esc(group.change)}</strong><small>${group.case_keys.length} ${tr('cases')}</small></td>
  <td class="mono">${group.asset_count}</td><td class="mono">${group.priority}</td>
  <td class="mono">${group.overdue_count}</td><td>${opsDate(group.earliest_deadline)}</td>
  <td>${button('ops-remediation-group','Review change','arrow',false,`data-change="${attr(group.change)}"`)}</td></tr>`),'analysis-record-table')+pager:
  opsEmpty('No shared remediation changes','In the work queue, enter the same shared change label on cases addressed by one documented change.');
 return opsPanel('Remediation changes',register);
}
function operationsView(){
 const tabs=[['monitoring','Monitoring'],['cases','Work queue'],['assets','Asset profiles'],['certificates','Certificates'],['recovery','Recovery'],['integrations','Event integrations'],['remediation','Remediation']];
 const start=heading('Operations center','Monitor change, manage remediation and protect your workspace.',button('ops-load','Refresh','refresh')+button('new-scan','New scan','plus',true));
 if(!opsData)return start+(opsError?`<div class="error-box" role="alert">${esc(opsError)}</div>`:`<section class="panel ops-panel"><div class="panel-header"><h2>${tr('Loading operations')}</h2></div><div class="panel-body">${skeletonBlock(6)}<p class="muted">${tr('Reading persistent local operations records.')}</p></div></section>`);
 return start+(opsError||opsOperations().error||opsData.backup_list_error?`<div class="error-box" role="alert">${esc(opsError||opsOperations().error||opsData.backup_list_error)}</div>`:'')+`<div class="ops-tabs" role="tablist" aria-label="${attr(tr('Operations views'))}">${tabs.map(([key,label])=>`<button role="tab" id="ops-tab-${key}" aria-selected="${opsTab===key}" aria-controls="ops-results" tabindex="${opsTab===key?'0':'-1'}" data-action="ops-tab" data-tab="${key}">${tr(label)}</button>`).join('')}</div><div id="ops-results" role="tabpanel" aria-labelledby="ops-tab-${opsTab}" tabindex="0">${({monitoring:opsMonitoring,cases:opsCases,assets:opsAssets,certificates:opsCertificates,recovery:opsRecovery,integrations:opsIntegrations,remediation:opsRemediationView}[opsTab]||opsMonitoring)()}</div>`;
}
const opsInput=(name,label,value='',type='text',extra='')=>`<div class="field"><label for="ops-${name}">${tr(label)}</label><input id="ops-${name}" name="${name}" type="${type}" value="${attr(value)}" ${extra}></div>`;
const opsSelect=(name,label,values,current)=>`<div class="field"><label for="ops-${name}">${tr(label)}</label><select id="ops-${name}" name="${name}">${values.map(([id,text])=>`<option value="${attr(id)}" ${String(id)===String(current)?'selected':''}>${esc(tr(text))}</option>`).join('')}</select></div>`;
function opsForm(kind,title,body,data=''){const submitLabel=kind==='backup-restore'?'Restore workspace':kind==='backup-preview'?'Verify backup':kind==='backup-create'?'Create backup':kind==='asset-merge'?'Merge profiles':kind==='verify-recorded'?'Verify recorded evidence':'Save';showDialog(dialogHeader(tr(title),'Cumo · '+tr('Operations center'))+`<form id="ops-form" data-kind="${kind}" ${data}><div class="dialog-body">${body}<p id="ops-form-error" class="error-inline" role="alert"></p></div><div class="dialog-footer">${button('close','Cancel','close')}<button class="button ${kind==='backup-restore'?'danger':'primary'}" type="submit">${icon('check')}${tr(submitLabel)}</button></div></form>`);}
function opsMonitorDialog(id){const m=opsOperations().monitors.find(m=>m.id===id)||{enabled:false,interval_seconds:86400,window_start:0,window_end:0,source:'task'};const smb=m.source==='smb';const source=smb?`<div class="field"><label>${tr('SMB source scan')}</label><input value="${attr(m.smb_scan_id||'')}" disabled><input type="hidden" name="source" value="smb"><input type="hidden" name="smb_scan_id" value="${attr(m.smb_scan_id||'')}"><input type="hidden" name="smb_compare_to" value="${attr(m.smb_compare_to||'previous')}"></div><p class="muted">${tr('Each run starts a fresh scan from this template, compares it with the previous completed run, and opens cases only for new file or share-access findings. Removed and resolved access findings stay informational.')}</p>`:opsSelect('source_task','Source scan',state.tasks.filter(t=>!(t.status==='imported'&&t.phase===desktopReportPhase)).map(t=>[t.id,t.name]),m.source_task)+`<input type="hidden" name="source" value="task">`;opsForm('monitor','Recurring monitor',opsInput('name','Name',m.name||'','text','required maxlength="120"')+source+opsInput('interval_minutes','Interval (minutes)',Math.round(m.interval_seconds/60),'number','min="15" max="525600" required')+`<div class="field-row">${opsInput('window_start','UTC window start hour',m.window_start,'number','min="0" max="23" required')}${opsInput('window_end','UTC window end hour',m.window_end,'number','min="0" max="23" required')}</div><p class="muted">${tr('Equal hours allow all day. Overnight windows are supported. Scheduled scans never retain credential-audit passwords.')+(smb?' '+tr('Only guest and Kerberos SMB scans can be scheduled because password and NT hash secrets are never stored.'):'')}</p><label class="checkbox-label"><input type="checkbox" name="enabled" ${m.enabled?'checked':''}>${tr('Enable recurring scans')}</label>`, `data-id="${attr(m.id||'')}"`);}
function opsCaseDialog(key){const c=opsData.cases.find(c=>c.key===key);if(!c)return;const smb=c.source==='smb';const source=state.tasks.find(t=>t.id===c.task_id)?.findings.find(f=>f.id===c.finding_id);const dateValue=stamp=>{if(!stamp)return '';const instant=new Date(stamp*1000);return new Date(instant.getTime()-instant.getTimezoneOffset()*60000).toISOString().slice(0,16);};
 opsForm('case','Finding work item',`<h3>${esc(c.title)}</h3><p class="mono">${esc(c.host)}:${c.port}</p>${smb?`<p class="muted">${tr('SMB scan finding')}: <span class="mono" data-no-translate>${esc(c.smb_scan_id||tr('SMB source removed'))}</span>${c.smb_source_removed?` · ${tr('Source scan removed')}`:''}</p>`:''}<div class="ops-priority"><strong>${tr('Work priority')}: ${c.priority?.score??0}</strong><ul>${(c.priority?.factors||[]).map(f=>`<li>${esc(opsPriorityFactor(f))}</li>`).join('')}</ul></div>${c.sla?.deadline?`<p>${tr('Effective SLA deadline')}: <span class="mono">${opsDate(c.sla.deadline)}</span> · ${tr(c.sla.source==='manual'?'Manual deadline':'Severity deadline')}${c.sla.level?` · ${tr('Escalation level')}: ${c.sla.level}`:''}</p>`:''}${opsInput('assignee','Assignee / team',c.assignee,'text','maxlength="200"')}${opsInput('due_at','Due date',dateValue(c.due_at),'datetime-local')}${opsSelect('state','Decision',['open','reviewed','accepted','resolved','false_positive','not_applicable'].map(v=>[v,opsLabel(v)]),c.state)}${opsInput('expires_at','Decision expiry',dateValue(c.expires_at),'datetime-local')}<div class="field"><label for="ops-rationale">${tr('Decision rationale')}</label><textarea id="ops-rationale" name="rationale" maxlength="4000">${esc(c.rationale)}</textarea><small>${tr('Risk acceptance and false-positive decisions require a rationale and a future expiry.')}</small></div>${opsInput('ticket','External ticket reference',c.ticket,'text','maxlength="1000"')}${opsInput('remediation_change','Shared change label',c.remediation_change||'','text','maxlength="200" aria-describedby="ops-remediation-help"')}<p id="ops-remediation-help" class="muted">${tr('Use the same patch, configuration change or change ticket label on related cases.')}</p><div class="field"><label for="ops-note">${tr('Add work note')}</label><textarea id="ops-note" name="note" maxlength="4000"></textarea></div><div class="actions">${!smb&&source?button('finding-detail','Inspect evidence','shield',false,`data-task="${attr(c.task_id)}" data-id="${attr(c.finding_id)}"`):''}${smb?'':button('ops-verify','Request targeted verification','refresh',false,`data-key="${attr(c.key)}"`)}</div>${opsRemediationEvidence(c,source)}<h3>${tr('Work history')}</h3>${c.history.slice().reverse().map(e=>`<div class="log-row"><time class="mono">${opsDate(e.timestamp)}</time><span>${esc(tr(e.action))}<small>${esc(e.note)}</small></span></div>`).join('')}`,`data-key="${attr(c.key)}"`);
}
function opsProfileCases(profile){
 if(!profile.id)return '';
 const aliases=new Set(profile.aliases);
 const cases=(opsData?.cases||[]).filter(item=>aliases.has(item.host));
 return `<h3>${tr('Findings across linked addresses')} · ${cases.length}</h3>`+(cases.length?cases.slice(0,30).map(item=>`<div class="log-row"><span class="mono">${esc(item.host)}:${item.port}</span><span>${esc(item.title)} · ${esc(opsLabel(item.state))}</span>${button('ops-case-edit','Manage case','tasks',false,`data-key="${attr(item.key)}"`)}</div>`).join(''):`<p>${tr('No work items for these addresses yet.')}</p>`);
}
function opsIdentityLinkDialog(reviewId){
 const suggestion=(opsData?.identity_suggestions||[]).find(value=>value.links?.some(link=>link.review_id===reviewId));
 const link=suggestion?.links.find(value=>value.review_id===reviewId);
 if(!link){toast(tr('Identity evidence changed. Refresh the suggestions.'));return;}
 opsForm('asset-link','Link observed address',`<p><strong>${esc(link.profile_name)}</strong> · <span class="mono">${esc(link.alias)}</span></p><p>${esc(suggestion.basis)}</p>${opsIdentitySightings(suggestion)}<p>${tr('This address will use the existing profile owner and appear in its history. Recorded evidence keeps its original address.')}</p>`,`data-review="${attr(reviewId)}"`);
}
function opsIdentityUnlinkDialog(id,alias){
 const profile=opsOperations().assets.find(value=>value.id===id);
 if(!profile?.aliases.includes(alias))return;
 opsForm('asset-unlink','Unlink observed address',`<p><strong>${esc(profile.name)}</strong> · <span class="mono">${esc(alias)}</span></p><p>${tr('This address will leave the profile. Its observations and work items are preserved.')}</p>`,`data-id="${attr(id)}" data-alias="${attr(alias)}"`);
}
function opsAssetDialog(id,aliases=[]){const a=opsOperations().assets.find(a=>a.id===id)||{aliases,environment:'unknown',criticality:'normal',exposure:'unknown',history:[]};const timeline=state.tasks.flatMap(t=>t.assets.filter(v=>a.aliases.includes(v.host)).map(v=>({task:t,asset:v}))).sort((a,b)=>(b.task.finished_at||b.task.created_at)-(a.task.finished_at||a.task.created_at));
 opsForm('asset','Asset identity and context',opsInput('name','Display name',a.name||'','text','required maxlength="200"')+`<div class="field"><label for="ops-aliases">${tr('Recorded aliases (one per line)')}</label><textarea id="ops-aliases" name="aliases" required>${a.aliases.map(esc).join('\n')}</textarea></div>`+opsInput('owner','Owner / team',a.owner||'','text','maxlength="200"')+opsSelect('environment','Environment',['unknown','development','test','production'].map(x=>[x,x]),a.environment)+opsSelect('criticality','Asset importance',['normal','important','critical'].map(x=>[x,x]),a.criticality)+opsSelect('exposure','Operator-declared exposure',['unknown','internal','internet'].map(x=>[x,x]),a.exposure)+`<div class="field"><label for="ops-notes">${tr('Context notes')}</label><textarea name="notes" id="ops-notes" maxlength="8000">${esc(a.notes||'')}</textarea></div>${a.id&&a.aliases.length>1?`<h3>${tr('Split an alias')}</h3><div class="actions">${a.aliases.map(alias=>button('ops-asset-split',esc(alias),'layers',false,`data-id="${attr(a.id)}" data-alias="${attr(alias)}" aria-label="${attr(tr('Split an alias')+' · '+alias)}"`)).join('')}</div><h3>${tr('Unlink an address')}</h3><div class="actions">${a.aliases.map(alias=>button('ops-asset-unlink-review',esc(alias),'close',false,`data-id="${attr(a.id)}" data-alias="${attr(alias)}" aria-label="${attr(tr('Unlink an address')+' · '+alias)}"`)).join('')}</div>`:''}${opsProfileCases(a)}<h3>${tr('Observation timeline')}</h3>${timeline.length?timeline.slice(0,30).map(v=>`<div class="log-row"><time class="mono">${opsDate(v.task.finished_at||v.task.created_at)}</time><span>${esc(v.asset.host)} · ${v.asset.services.length} ${tr('services')}<small>${esc(v.task.name)}</small></span></div>`).join(''):`<p>${tr('No observations for these aliases yet.')}</p>`}<h3>${tr('Identity decisions')}</h3>${a.history.map(e=>`<p><time class="mono">${opsDate(e.timestamp)}</time> · ${esc(e.note)}</p>`).join('')}`,`data-id="${attr(a.id||'')}"`);
}
function opsHookDialog(id){const h=opsOperations().webhooks.find(h=>h.id===id)||{enabled:false,minimum_severity:'high',kinds:[]};const kinds=['service_added','service_changed','service_missing','finding_added','certificate_changed','certificate_expiring','scan_failed','decision_expired','case_updated','verification_finished','sla_breached','sla_escalated','baseline_drift'];opsForm('webhook','Event subscription',opsInput('name','Name',h.name||'','text','required maxlength="120"')+opsInput('url','HTTPS destination (leave blank to keep)', '', 'url',h.id?'':'required')+opsSelect('minimum_severity','Minimum severity',['info','low','medium','high','critical'].map(x=>[x,x]),h.minimum_severity)+`<h3>${tr('Event types (none selected means all)')}</h3><div class="ops-kind-grid">${kinds.map(k=>`<label class="checkbox-label"><input type="checkbox" name="kinds" value="${k}" ${h.kinds.includes(k)?'checked':''}>${tr(k)}</label>`).join('')}</div>`+opsInput('signing_key_file','Optional signing key file (0600)',h.signing_key_file||'')+`<label class="checkbox-label"><input type="checkbox" name="enabled" ${h.enabled?'checked':''}>${tr('Enable event delivery')}</label>`, `data-id="${attr(h.id||'')}"`);}
function opsBackupDialog(kind,id=''){opsForm(kind,kind==='backup-create'?'Create encrypted backup':'Verify encrypted backup',`<p>${tr('Use a passphrase of at least 12 bytes. It is sent only to the local engine and is not saved.')}</p>`+opsInput('passphrase','Backup passphrase','','password','required minlength="12" maxlength="1024" autocomplete="new-password"'),`data-id="${attr(id)}"`);}
async function opsMutation(action,value){
 const result=await api('/api/operations/'+action,value,120000);
 await refreshOperations(true);await refresh();
 return result;
}
function opsRecordedVerificationTasks(c){
 return state.tasks.filter(task=>task.id!==c.task_id&&task.status==='completed'&&task.created_at>=c.last_seen&&task.finished_at>c.last_seen)
  .sort((a,b)=>b.finished_at-a.finished_at);
}
function opsRecordedVerificationResult(status){
 return tr(({fixed:'Fix verified',matched:'Issue still observed',inconclusive:'Verification inconclusive'})[status]||status);
}
function opsRemediationEvidence(c,source){
 const history=(opsOperations().verifications||[]).filter(v=>v.case_key===c.key&&v.evidence_task_id);
 const matcher=(state.exposure_rules||[]).find(rule=>rule.id===source?.rule_id)?.matcher?.kind;
 const eligible=source?.finding_type==='exposure_observation'&&['port','tls_certificate_expired'].includes(matcher)&&['open','reviewed'].includes(c.state);
 if(!history.length&&!eligible)return '';
 return `<section class="space-top"><h3>${tr('Remediation evidence')}</h3>${eligible?button('ops-verify-recorded','Review recorded fix','check',false,`data-key="${attr(c.key)}"`):''}
 ${history.slice(0,10).map(v=>`<details class="ops-detail"><summary>${esc(opsRecordedVerificationResult(v.status))} · ${opsDate(v.finished_at)}</summary>
 <p data-no-translate>${esc(v.change_note)}</p><p><strong>${tr('Verification scan')}</strong> · <span data-no-translate>${esc(state.tasks.find(task=>task.id===v.evidence_task_id)?.name||v.evidence_task_id)}</span></p>
 <div class="ops-evidence"><section><h4>${tr('Previous evidence')}</h4><pre>${esc(v.previous_evidence)}</pre></section><section><h4>${tr('Current evidence')}</h4><pre>${esc(v.current_evidence)}</pre></section></div></details>`).join('')}</section>`;
}
function opsRecordedVerificationDialog(key){
 const c=opsData?.cases.find(c=>c.key===key);
 if(!c)return;
 const tasks=opsRecordedVerificationTasks(c);
 if(!tasks.length){toast(tr('No newer completed scan is available for this case.'));return;}
 opsForm('verify-recorded','Review recorded fix',
  `<p>${tr('Choose a newer scan for the same endpoint. The case closes only when the selected evidence verifies the fix.')}</p>`+
  opsSelect('task_id','Verification scan',tasks.map(t=>[t.id,t.name]),tasks[0].id)+
  opsInput('note','Applied change','','text','required maxlength="2000"'),
  `data-key="${attr(key)}"`);
}
async function handleOperationsAction(element){
 const action=element.dataset.action;if(!action.startsWith('ops-'))return false;
 if(action==='ops-load'){await refreshOperations(true);return true;}
 if(action==='ops-tab'){opsTab=element.dataset.tab;render();return true;}
 if(action==='ops-case-prev'){opsCasePage=Math.max(0,opsCasePage-1);render();return true;}if(action==='ops-case-next'){opsCasePage++;render();return true;}
 if(action==='ops-remediation-group'||action==='ops-remediation-back'){
  opsRemediationSelection=action==='ops-remediation-group'?element.dataset.change:'';
  opsRemediationPage=0;
  render();
  document.getElementById('ops-results')?.focus();
  return true;
 }
 if(action==='ops-remediation-prev'||action==='ops-remediation-next'){
  opsRemediationPage=Math.max(0,opsRemediationPage+(action==='ops-remediation-next'?1:-1));
  render();
  document.getElementById('ops-results')?.focus();
  return true;
 }
 if(action==='ops-monitor-edit')opsMonitorDialog(element.dataset.id);
 if(action==='ops-monitor-toggle'){const m=opsOperations().monitors.find(m=>m.id===element.dataset.id);await opsMutation('monitor',{...m,enabled:!m.enabled});}
 if(action==='ops-case-edit')opsCaseDialog(element.dataset.key);
 if(action==='ops-verify'){await opsMutation('verify',{key:element.dataset.key});dialog.close();toast('Targeted verification queued');}
 if(action==='ops-verify-recorded')opsRecordedVerificationDialog(element.dataset.key);
 if(action==='ops-asset-edit')opsAssetDialog(element.dataset.id);
 if(action==='ops-asset-suggest')opsAssetDialog('',JSON.parse(element.dataset.aliases));
 if(action==='ops-asset-link-review')opsIdentityLinkDialog(element.dataset.review);
 if(action==='ops-asset-unlink-review')opsIdentityUnlinkDialog(element.dataset.id,element.dataset.alias);
 if(action==='ops-asset-split'){await opsMutation('asset-split',{id:element.dataset.id,alias:element.dataset.alias});dialog.close();}
 if(action==='ops-asset-merge')opsForm('asset-merge','Merge reviewed profiles',opsSelect('target','Keep this profile',opsOperations().assets.map(a=>[a.id,a.name]),'')+opsSelect('source','Merge aliases from',opsOperations().assets.map(a=>[a.id,a.name]),'')+`<p>${tr('Merging is an explicit identity decision. Recorded scans and finding evidence are not rewritten.')}</p>`);
 if(action==='ops-ack')await opsMutation('acknowledge',{id:element.dataset.id});
 if(action==='ops-hook-edit')opsHookDialog(element.dataset.id);
 if(action==='ops-delivery-retry')await opsMutation('delivery-retry',{id:element.dataset.id});
 if(action==='ops-backup-create')opsBackupDialog('backup-create');
 if(action==='ops-backup-preview')opsBackupDialog('backup-preview',element.dataset.id);
 if(action==='ops-backup-upload')document.getElementById('ops-backup-file').click();
 if(action==='ops-backup-policy'){const b=opsOperations().backup;opsForm('backup-policy','Scheduled encrypted backups',opsInput('interval_minutes','Interval (minutes)',Math.round((b.interval_seconds||86400)/60),'number','min="15" max="525600" required')+opsInput('keep','Backups to retain',b.keep||7,'number','min="1" max="90" required')+opsInput('key_file','Local backup key file (0600)',b.key_file||'')+`<p>${tr('Create the key file yourself outside the workspace with private permissions. The application reads it only when making a scheduled backup.')}</p><label class="checkbox-label"><input type="checkbox" name="enabled" ${b.enabled?'checked':''}>${tr('Enable scheduled backups')}</label>`);}
 return true;
}
document.addEventListener('submit',async event=>{
 if(event.target.id!=='ops-form')return;event.preventDefault();const form=event.target,fields=new FormData(form),kind=form.dataset.kind;const submit=form.querySelector('[type=submit]');submit.disabled=true;
 try{
  const stamp=name=>fields.get(name)?Math.floor(new Date(fields.get(name)).getTime()/1000):0;
  let value=Object.fromEntries(fields);let route=kind;
  if(kind==='monitor'){value={id:form.dataset.id,name:value.name,source:value.source||'task',source_task:value.source_task||'',enabled:fields.has('enabled'),interval_seconds:Number(value.interval_minutes)*60,window_start:Number(value.window_start),window_end:Number(value.window_end),next_run:0};if(value.source==='smb'){value.smb_compare_to=value.smb_compare_to||'previous';}}
  if(kind==='case')value={...value,key:form.dataset.key,due_at:stamp('due_at'),expires_at:stamp('expires_at')};
  if(kind==='verify-recorded')value={...value,key:form.dataset.key};
  if(kind==='asset')value={...value,id:form.dataset.id,aliases:value.aliases.split(/\r?\n/).map(v=>v.trim()).filter(Boolean)};
  if(kind==='asset-link')value={review_id:form.dataset.review};
  if(kind==='asset-unlink')value={id:form.dataset.id,alias:form.dataset.alias};
  if(kind==='webhook')value={...value,id:form.dataset.id,kinds:fields.getAll('kinds'),enabled:fields.has('enabled')};
  if(kind==='backup-policy')value={enabled:fields.has('enabled'),key_file:value.key_file,keep:Number(value.keep),interval_seconds:Number(value.interval_minutes)*60};
  if(kind==='backup-create')route='backups/create';
  if(kind==='backup-preview'){
   const passphrase=value.passphrase;const preview=await api('/api/operations/backups/preview',{id:form.dataset.id,passphrase},120000);
   opsForm('backup-restore','Restore authenticated backup',`<p>${tr('Integrity verified. Review the replacement before continuing.')}</p><dl class="analysis-signals"><div><dt>${tr('Scans in backup / current')}</dt><dd>${preview.tasks} / ${preview.current_tasks}</dd></div><div><dt>${tr('Screenshots')}</dt><dd>${preview.screenshots}</dd></div><div><dt>${tr('Work items / asset profiles')}</dt><dd>${preview.cases} / ${preview.profiles}</dd></div></dl><p>${tr('An encrypted recovery checkpoint is created first. Restored recurring scans, webhooks and scheduled backups are disabled.')}</p><p>${tr('The current central scan policy is preserved. Restored SLA escalation and expected-state alerts are disabled.')}</p>${opsInput('confirmation','Type RESTORE to replace this workspace','','text','required pattern="RESTORE" autocomplete="off"')}`,`data-id="${attr(preview.id)}" data-sha256="${attr(preview.sha256)}"`);
   const restoreForm=document.getElementById('ops-form');restoreForm.__passphrase=passphrase;return;
  }
  if(kind==='backup-restore'){
   value={id:form.dataset.id,sha256:form.dataset.sha256,passphrase:form.__passphrase||'',confirmation:value.confirmation};
   // Keep the reviewed secret only on this form while a refused request is retryable.
   // Once the restore commits, close it before refreshing the replaced workspace.
   const restored=await api('/api/operations/backups/restore',value,120000);form.__passphrase='';dialog.close();
   await refreshOperations(true);await refresh();toast(restored.warning||'Workspace restored');return;
  }
  const result=await opsMutation(route,value);
  if(kind==='verify-recorded'){
   toast(opsRecordedVerificationResult(result.status));
   opsCaseDialog(form.dataset.key);
   return;
  }
  const password=form.querySelector('[name=passphrase]');if(password)password.value='';
  dialog.close();toast('Operations saved');
 }catch(error){const output=document.getElementById('ops-form-error');if(output&&dialog.open)output.textContent=error.message;else toast(error.message);}finally{if(submit.isConnected)submit.disabled=false;}
});
document.addEventListener('change',async event=>{if(event.target.id==='ops-case-filter'){opsCaseState=event.target.value;opsCasePage=0;render();return;}if(event.target.id!=='ops-backup-file')return;const file=event.target.files?.[0];if(!file)return;try{if(file.size>64*1024*1024+52)throw new Error(tr('Encrypted backup exceeds 64 MiB'));const bytes=new Uint8Array(await file.arrayBuffer());const chunks=[];for(let i=0;i<bytes.length;i+=32768)chunks.push(String.fromCharCode(...bytes.subarray(i,i+32768)));await opsMutation('backups/upload',{data:btoa(chunks.join(''))});toast('Encrypted backup uploaded');}catch(error){toast(error.message);}finally{event.target.value='';}});
document.addEventListener('keydown',event=>{if(!event.target.matches?.('.ops-tabs [role=tab]')||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;const tabs=Array.from(document.querySelectorAll('.ops-tabs [role=tab]'));let index=tabs.indexOf(event.target);index=event.key==='Home'?0:event.key==='End'?tabs.length-1:(index+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;event.preventDefault();opsTab=tabs[index].dataset.tab;render();document.getElementById('ops-tab-'+opsTab)?.focus();});
const operationsText={
 'Unlinked address':'Bağlanmamış adres',
 'Conflicting identity evidence. Review profile ownership before linking.':'Kimlik kanıtları çelişiyor. Adresi bağlamadan önce profil sahipliğini inceleyin.',
 'A shared certificate may represent unrelated assets.':'Ortak bir sertifika, birbiriyle ilgisiz varlıkları temsil edebilir.',
 'Review the evidence before linking an address.':'Adresi bağlamadan önce kanıtları inceleyin.',
 'Review address link':'Adres bağlantısını incele',
 'Suggestions appear when recorded SSH keys, MAC addresses or certificates relate multiple hosts.':'Kayıtlı SSH anahtarları, MAC adresleri veya sertifikalar birden fazla cihazı ilişkilendirdiğinde öneriler gösterilir.',
 'Findings across linked addresses':'Bağlı adreslerdeki bulgular',
 'No work items for these addresses yet.':'Bu adresler için henüz iş kaydı bulunmuyor.',
 'Identity evidence changed. Refresh the suggestions.':'Kimlik kanıtları değişti. Önerileri yenileyin.',
 'Link observed address':'Gözlenen adresi bağla',
 'This address will use the existing profile owner and appear in its history. Recorded evidence keeps its original address.':'Bu adres mevcut profilin sahibini kullanacak ve profil geçmişinde görünecek. Kayıtlı kanıtlar özgün adresini koruyacak.',
 'Unlink observed address':'Gözlenen adresin bağlantısını kaldır',
 'This address will leave the profile. Its observations and work items are preserved.':'Adres profilden ayrılacak. Gözlemleri ve iş kayıtları korunacak.',
 'Unlink an address':'Adres bağlantısını kaldır',
 'Verify recorded evidence':'Kayıtlı kanıtı doğrula','Remediation evidence':'Düzeltme kanıtı','Review recorded fix':'Kayıtlı düzeltmeyi incele','Verification scan':'Doğrulama taraması','Applied change':'Uygulanan değişiklik',
 'Fix verified':'Düzeltme doğrulandı','Issue still observed':'Sorun hâlâ gözlemleniyor','Verification inconclusive':'Doğrulama sonuçsuz',
 'No newer completed scan is available for this case.':'Bu vaka için daha yeni tamamlanmış bir tarama yok.',
 'Choose a newer scan for the same endpoint. The case closes only when the selected evidence verifies the fix.':'Aynı uç nokta için daha yeni bir tarama seçin. Vaka yalnızca seçilen kanıt düzeltmeyi doğruladığında kapanır.',
 'Remediation':'Düzeltme','Remediation changes':'Düzeltme değişiklikleri','Cases in this change':'Bu değişikliğin vakaları','Back to changes':'Değişikliklere dön',
 'No shared remediation changes':'Ortak düzeltme değişikliği yok','In the work queue, enter the same shared change label on cases addressed by one documented change.':'İş kuyruğunda, aynı belgelenmiş değişiklikle ele alınan vakalara aynı ortak değişiklik etiketini girin.',
 'Shared change':'Ortak değişiklik','Shared change label':'Ortak değişiklik etiketi','Use the same patch, configuration change or change ticket label on related cases.':'İlgili vakalarda aynı yama, yapılandırma değişikliği veya değişiklik kaydı etiketini kullanın.',
 'Groups use the highest member priority, followed by overdue case count, affected asset count, and earliest deadline.':'Gruplar en yüksek vaka önceliğine, ardından süresi aşılmış vaka sayısına, etkilenen varlık sayısına ve en erken son tarihe göre sıralanır.',
 'Affected assets':'Etkilenen varlıklar','Overdue cases':'Süresi aşılmış vaka','Highest work priority':'En yüksek iş önceliği','Earliest deadline':'En erken son tarih','Review change':'Değişikliği incele','Priority factors':'Öncelik etkenleri',
 'remediation_change_assigned':'Ortak değişiklik atandı','remediation_change_removed':'Ortak değişiklik kaldırıldı',
 'Effective SLA deadline':'Geçerli SLA son tarihi','Manual deadline':'Elle atanan süre','Severity deadline':'Önem düzeyine göre süre','Escalation level':'Eskalasyon seviyesi',
 'The current central scan policy is preserved. Restored SLA escalation and expected-state alerts are disabled.':'Mevcut merkezi tarama politikası korunur. Geri yüklenen SLA eskalasyonları ve beklenen durum uyarıları kapatılır.',
 'Equal hours allow all day. Overnight windows are supported. Scheduled scans never retain credential-audit passwords.':'Saatler eşitse tüm gün açıktır. Gece yarısını aşan aralıklar desteklenir. Zamanlanmış taramalar kimlik denetimi parolalarını saklamaz.',
 'SMB scan':'SMB taraması','SMB source scan':'SMB kaynak taraması','Baseline':'Temel',
 'Only guest and Kerberos SMB scans can be scheduled because password and NT hash secrets are never stored.':'Yalnızca guest ve Kerberos SMB taramaları zamanlanabilir; parola ve NT hash sırları hiçbir zaman saklanmaz.',
 'Each run starts a fresh scan from this template, compares it with the previous completed run, and opens cases only for new file or share-access findings. Removed and resolved access findings stay informational.':'Her çalışma bu şablondan yeni bir tarama başlatır, önceki tamamlanmış taramayla karşılaştırır ve yalnızca yeni dosya veya paylaşım erişimi bulguları için vaka açar. Kaldırılan ve çözülen erişim bulguları yalnızca bilgi olarak kalır.',
 'Recurring scans use the saved scope and configured checks, never saved passwords. UTC maintenance windows are enforced while Cumo is running. Missed runs are coalesced.':'Tekrarlanan taramalar kayıtlı kapsamı ve pasif kontrolleri kullanır; parola kullanmaz. Cumo çalışırken UTC bakım aralıkları uygulanır. Kaçırılan çalışmalar tek bir çalışmada birleştirilir.',
 'New services, high-priority findings and certificate changes appear after subsequent scans.':'Sonraki taramalarda gözlemlenen yeni servisler, öncelikli bulgular ve sertifika değişiklikleri burada görünür.',
 'Findings from recorded scans become persistent work items.':'Kayıtlı taramalardaki bulgular kalıcı iş kayıtlarına dönüşür.',
 'Targeted verification leaves the case decision unchanged. Review recorded evidence to verify a fix.':'Hedefli doğrulama vaka kararını değiştirmez. Düzeltmeyi doğrulamak için kayıtlı kanıtı inceleyin.',
 'Open a work item to request a one-endpoint, one-rule verification.':'Tek bir uç noktada tek kuralı doğrulamak için iş kaydını açın.',
 'Risk acceptance and false-positive decisions require a rationale and a future expiry.':'Risk kabulü ve yanlış pozitif kararları için gerekçe ve gelecekte bir bitiş tarihi gerekir.',
 'Create stable profiles and explicitly associate observed addresses or DNS names.':'Kalıcı profiller oluşturun; gözlemlenen adresleri veya DNS adlarını açıkça ilişkilendirin.',
 'Suggestion only. A shared certificate or MAC does not automatically merge assets.':'Yalnızca öneridir. Ortak sertifika veya MAC adresi varlıkları otomatik birleştirmez.',
 'Suggestions appear only when observed MAC or certificate evidence relates multiple hosts.':'Öneriler yalnızca gözlemlenen MAC veya sertifika kanıtı birden fazla adresi ilişkilendirdiğinde görünür.',
 'No observations for these aliases yet.':'Bu adresler için henüz gözlem yok.',
 'Merging is an explicit identity decision. Recorded scans and finding evidence are not rewritten.':'Birleştirme açık bir kimlik kararıdır. Kayıtlı taramalar ve bulgu kanıtları değiştirilmez.',
 'Certificates are recorded during normal service identification. Expiry and name matching are separate from CA trust; inventory handshakes do not verify trust.':'Sertifikalar normal servis tanımlaması sırasında kaydedilir. Geçerlilik ve ad eşleşmesi, sertifika otoritesi güveninden ayrıdır; envanter bağlantısı güven zincirini doğrulamaz.',
 'Run a new authorized scan to collect certificate validity and name-match metadata. Historical hash-only evidence remains in port details.':'Sertifika geçerliliği ve ad eşleşmesini toplamak için izinli yeni bir tarama çalıştırın. Geçmiş özet kanıtları port ayrıntılarında korunur.',
 'Backups include workspace records and referenced screenshots, encrypted with AES-256-GCM and a passphrase-derived key. The regenerable NVD cache is excluded. Maximum snapshot: 64 MiB.':'Yedekler çalışma alanı kayıtlarını ve ilgili ekran görüntülerini içerir; AES-256-GCM ve paroladan türetilen anahtarla şifrelenir. Yeniden oluşturulabilen NVD önbelleği hariçtir. En büyük anlık görüntü: 64 MiB.',
 'A restore requires a verified preview and explicit confirmation. An encrypted recovery checkpoint is created first; restored automatic operations are disabled.':'Geri yükleme için doğrulanmış önizleme ve açık onay gerekir. Önce şifreli kurtarma noktası oluşturulur; geri yüklenen otomatik işlemler kapalı gelir.',
 'Create a backup or upload a previously encrypted Cumo backup.':'Bir yedek oluşturun veya daha önce şifrelenmiş bir Cumo yedeği yükleyin.',
 'Records set aside at load time':'Yüklenirken ayrılan kayıtlar',
 'The workspace opened, but the affected evidence is incomplete. Nothing was deleted; rejected records stay in the quarantine list for recovery.':'Çalışma alanı açıldı ancak ilgili kanıt eksik. Hiçbir şey silinmedi; reddedilen kayıtlar kurtarma için karantina listesinde tutulur.',
 'Showing the first 8 of':'İlk 8 kayıt gösteriliyor; toplam',
 'Use a passphrase of at least 12 bytes. It is sent only to the local engine and is not saved.':'En az 12 baytlık bir parola kullanın. Parola yalnızca yerel motora gönderilir ve kaydedilmez.',
 'Create the key file yourself outside the workspace with private permissions. The application reads it only when making a scheduled backup.':'Anahtar dosyasını çalışma alanı dışında, yalnızca size açık izinlerle oluşturun. Uygulama bu dosyayı yalnızca zamanlanmış yedekleme için okur.',
 'Integrity verified. Review the replacement before continuing.':'Bütünlük doğrulandı. Devam etmeden önce değiştirilecek kayıtları inceleyin.',
 'An encrypted recovery checkpoint is created first. Restored recurring scans, webhooks and scheduled backups are disabled.':'Önce şifreli kurtarma noktası oluşturulur. Geri yüklenen tekrarlanan taramalar, web bildirimleri ve zamanlanmış yedekleme kapalı gelir.',
 'Opt-in HTTPS webhooks deliver filtered change events for ticket automation. Event IDs support deduplication. Payloads exclude credentials and raw evidence. Delivery retries are bounded and visible.':'İsteğe bağlı HTTPS bildirimleri, iş kaydı otomasyonu için filtrelenmiş değişiklik olaylarını gönderir. Olay kimlikleri tekrarı önler. Kimlik bilgileri ve ham kanıtlar gönderilmez. Yeniden denemeler sınırlıdır ve izlenebilir.',
 'Configure a destination before enabling delivery; Cumo sends nothing by default.':'Gönderimi etkinleştirmeden önce hedefi yapılandırın; Cumo varsayılan olarak bildirim göndermez.',
 'Events are queued only for enabled matching subscriptions.':'Olaylar yalnızca etkin ve eşleşen abonelikler için kuyruğa alınır.',
 'Recorded severity':'Kayıtlı önem düzeyi','FIRST EPSS percentile':'FIRST EPSS yüzdelik','Triage signal, not exploit proof':'İnceleme sinyali; sömürü kanıtı değildir', 'Operator-declared critical asset: +20':'Kullanıcının beyan ettiği kritik varlık: +20','Operator-declared important asset: +10':'Kullanıcının beyan ettiği önemli varlık: +10','Operator-declared production: +10':'Kullanıcının beyan ettiği üretim ortamı: +10','Operator-declared internet exposure: +10':'Kullanıcının beyan ettiği internet erişimi: +10','Version-only candidate; installed build/backports require verification':'Yalnızca sürüm adayı; kurulu derleme ve geri taşınmış yamalar doğrulanmalıdır','CISA KEV reference: +20 (not proof of exploitation)':'CISA KEV referansı: +20 (sömürü kanıtı değildir)',
 'Backup passphrase must contain 12–1024 bytes':'Yedek parolası 12–1024 bayt içermelidir','Wrong passphrase or backup integrity check failed':'Parola yanlış veya yedek bütünlüğü doğrulanamadı','Key file permissions must be 0600 or stricter':'Anahtar dosyası izinleri 0600 veya daha sıkı olmalıdır','Risk acceptance and false-positive decisions need a rationale and future expiry':'Risk kabulü ve yanlış pozitif kararları için gerekçe ve gelecekte bitiş tarihi gerekir',
 'active':'aktif','all':'tümü','Enabled':'Etkin','Disabled':'Kapalı','False_positive':'Yanlış pozitif','Not_matched':'Eşleşmedi',
 'Restore workspace':'Çalışma alanını geri yükle','Workspace restored':'Çalışma alanı geri yüklendi','Verify backup':'Yedeği doğrula','Create backup':'Yedek oluştur',
 'Operations center':'Operasyon merkezi','Monitor change, manage remediation and protect your workspace.':'Değişiklikleri izleyin, düzeltmeleri yönetin ve çalışma alanını koruyun.',
 'Monitoring':'İzleme','Work queue':'İş kuyruğu','Asset profiles':'Varlık profilleri','Certificates':'Sertifikalar','Recovery':'Kurtarma','Event integrations':'Olay entegrasyonları','Operations views':'Operasyon görünümleri',
 'Recurring monitors':'Tekrarlanan izlemeler','Change alerts':'Değişiklik uyarıları','New monitor':'Yeni izleme','Edit':'Düzenle','Enable':'Etkinleştir','Disable':'Devre dışı bırak','enabled':'etkin','disabled':'kapalı','Last run':'Son çalışma','Next run':'Sonraki çalışma','Monitor / scope':'İzleme / kapsam','Cadence / UTC window':'Sıklık / UTC zaman aralığı','Recurring monitor':'Tekrarlanan izleme','Name':'Ad','Source scan':'Kaynak tarama','Interval (minutes)':'Aralık (dakika)','UTC window start hour':'UTC başlangıç saati','UTC window end hour':'UTC bitiş saati','Enable recurring scans':'Tekrarlanan taramaları etkinleştir',
 'No recurring monitors':'Tekrarlanan izleme yok','Create a monitor from an existing scan to retain comparable recurring observations.':'Karşılaştırılabilir geçmişi korumak için mevcut taramadan bir izleme oluşturun.','No change alerts':'Değişiklik uyarısı yok','Acknowledge':'Görüldü olarak işaretle','Acknowledged':'Görüldü','Time / event':'Zaman / olay','Observed change':'Gözlemlenen değişiklik',
 'Finding work queue':'Bulgu iş kuyruğu','Finding / target':'Bulgu / hedef','Work priority':'İş önceliği','Owner / due':'Sorumlu / son tarih','Decision':'Karar','Manage case':'İş kaydını yönet','Unassigned':'Atanmamış','Expires':'Geçerlilik sonu','work items':'iş kaydı','Finding work item':'Bulgu iş kaydı','Assignee / team':'Sorumlu / ekip','Due date':'Son tarih','Decision expiry':'Kararın geçerlilik sonu','Decision rationale':'Karar gerekçesi','External ticket reference':'Dış iş kaydı referansı','Add work note':'Çalışma notu ekle','Request targeted verification':'Hedefli doğrulama iste','Targeted verification queued':'Hedefli doğrulama kuyruğa alındı','Work history':'İş geçmişi','Targeted verification history':'Hedefli doğrulama geçmişi','Previous evidence':'Önceki kanıt','Verification evidence':'Doğrulama kanıtı','Waiting for the worker':'İşlem sırası bekleniyor','matched':'eşleşti','not_matched':'eşleşmedi','inconclusive':'belirsiz','false_positive':'yanlış pozitif','not_applicable':'uygulanamaz','Not applicable':'Uygulanamaz','not_applicable':'uygulanamaz','Not applicable':'Uygulanamaz',
 'Stable asset profiles':'Kalıcı varlık profilleri','New profile':'Yeni profil','Merge profiles':'Profilleri birleştir','Profile / aliases':'Profil / takma adresler','Business context':'İş bağlamı','Declared exposure':'Beyan edilen erişim','Edit / timeline':'Düzenle / zaman çizelgesi','Identity suggestions':'Kimlik önerileri','Review aliases':'Adresleri incele','Asset identity and context':'Varlık kimliği ve bağlamı','Display name':'Görünen ad','Recorded aliases (one per line)':'Kayıtlı adresler (satır başına bir tane)','Owner / team':'Sorumlu / ekip','Environment':'Ortam','Asset importance':'Varlık önemi','Operator-declared exposure':'Kullanıcının beyan ettiği erişim','Context notes':'Bağlam notları','Split an alias':'Bir adresi ayır','Observation timeline':'Gözlem zaman çizelgesi','Identity decisions':'Kimlik kararları','Merge reviewed profiles':'İncelenen profilleri birleştir','Keep this profile':'Korunacak profil','Merge aliases from':'Adresleri aktarılacak profil',
 'False positive':'Yanlış pozitif','Not observed':'Gözlenmedi','Matched':'Eşleşti','Inconclusive':'Sonuçsuz','Active':'Etkin','All':'Tümü',
 'Certificate inventory':'Sertifika envanteri','Subject / issuer':'Konu / sağlayıcı','Validity / days left':'Geçerlilik / kalan gün','Name match':'Ad eşleşmesi','Matches':'Eşleşiyor','Mismatch':'Eşleşmiyor','expired':'süresi dolmuş','expiring':'süresi yaklaşıyor','recorded':'kayıtlı','days':'gün','No structured certificates':'Yapılandırılmış sertifika kaydı yok',
 'Encrypted recovery':'Şifreli kurtarma','Last scheduled backup':'Son zamanlanmış yedek','Create encrypted backup':'Şifreli yedek oluştur','Upload encrypted backup':'Şifreli yedek yükle','Backup schedule':'Yedekleme zamanlaması','Available backups':'Kullanılabilir yedekler','Backup':'Yedek','Size':'Boyut','Actions':'İşlemler','Verify / restore':'Doğrula / geri yükle','No encrypted backups':'Şifreli yedek yok','Verify encrypted backup':'Şifreli yedeği doğrula','Backup passphrase':'Yedek parolası','Scheduled encrypted backups':'Zamanlanmış şifreli yedekler','Backups to retain':'Saklanacak yedek sayısı','Local backup key file (0600)':'Yerel yedek anahtar dosyası (0600)','Enable scheduled backups':'Zamanlanmış yedeklemeyi etkinleştir','Restore authenticated backup':'Doğrulanmış yedeği geri yükle','Scans in backup / current':'Yedekteki / mevcut taramalar','Work items / asset profiles':'İş kayıtları / varlık profilleri','Type RESTORE to replace this workspace':'Çalışma alanını değiştirmek için RESTORE yazın','Encrypted backup exceeds 64 MiB':'Şifreli yedek 64 MiB sınırını aşıyor','Encrypted backup uploaded':'Şifreli yedek yüklendi',
 'Event subscriptions':'Olay abonelikleri','New subscription':'Yeni abonelik','Subscription':'Abonelik','Filter':'Filtre','Destination URL is hidden after saving':'Hedef URL kaydedildikten sonra gizlenir','All event types':'Tüm olay türleri','Minimum severity':'En düşük önem düzeyi','Delivery outbox':'Gönderim kuyruğu','Subscription / event':'Abonelik / olay','Delivery':'Gönderim','Attempts':'Deneme','Next attempt / error':'Sonraki deneme / hata','Removed subscription':'Silinen abonelik','Retry':'Yeniden dene','Event subscription':'Olay aboneliği','HTTPS destination (leave blank to keep)':'HTTPS hedefi (korumak için boş bırakın)','Event types (none selected means all)':'Olay türleri (seçilmezse tümü)','Optional signing key file (0600)':'İsteğe bağlı imza anahtar dosyası (0600)','Enable event delivery':'Olay gönderimini etkinleştir','Operations saved':'Operasyon kaydedildi','Save':'Kaydet',
 'service_added':'servis eklendi','service_changed':'servis değişti','service_missing':'servis artık gözlemlenmiyor','finding_added':'bulgu eklendi','certificate_changed':'sertifika değişti','certificate_expiring':'sertifika süresi yaklaşıyor','scan_failed':'tarama başarısız','decision_expired':'kararın süresi doldu','case_updated':'iş kaydı güncellendi','verification_finished':'doğrulama tamamlandı',
 'unknown':'bilinmiyor','development':'geliştirme','test':'test','production':'üretim','normal':'normal','important':'önemli','internal':'iç ağ','internet':'internet','Not recorded':'Kaydedilmemiş','Work ordering, not exploit probability':'İş sıralaması; sömürü olasılığı değildir',
 'Loading operations':'Operasyonlar yükleniyor','Reading persistent local operations records.':'Kalıcı yerel operasyon kayıtları okunuyor.','No matching work items':'Eşleşen iş kaydı yok','No asset profiles':'Varlık profili yok','No identity suggestions':'Kimlik önerisi yok','No deliveries':'Gönderim yok','No event subscriptions':'Olay aboneliği yok','No verification requests':'Doğrulama isteği yok',
 'SMB scan finding':'SMB tarama bulgusu','SMB source removed':'SMB kaynağı silindi','Scan finding':'Tarama bulgusu','Source scan removed':'Kaynak tarama silindi','source_removed':'kaynak silindi'
};
