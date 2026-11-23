// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
let analysisTab='summary';
let analysisFiltersOpen=false;
let analysisDays='all';
let analysisPort='all';
let analysisReview='all';
let analysisSeverity='all';
let analysisPage=0;
let analysisEndpointPage=0;
let analysisSavedCache={key:'',report:null,loading:false,error:''};
let analysisSavedTicket=0;
const analysisSeverities=['critical','high','medium','low','info'];
const analysisSeverityRank=value=>{const rank=analysisSeverities.indexOf(value);return rank<0?5:rank;};
const analysisKey=(...parts)=>JSON.stringify(parts);
const analysisTime=task=>Number(task.finished_at||task.created_at)||0;
const analysisCount=values=>{
  const counts=new Map();for(const value of values)counts.set(value,(counts.get(value)||0)+1);
  return Array.from(counts,([label,count])=>({label,count})).sort((a,b)=>b.count-a.count||a.label.localeCompare(b.label));
};

// Historical union: retain the newest recorded observation for each endpoint or rule.
// A missing record in a later scan never implies removal or remediation.
function buildAnalysis(tasks,{days='all',port='all',review='all',severity='all',search='',now=Date.now()/1000}={}){
  const scoped=tasks.filter(task=>days==='all'||(analysisTime(task)>=now-Number(days)*86400&&analysisTime(task)<=now));
  const hosts=new Map(),endpoints=new Map(),observations=new Map(),udpStates=new Map();
  let udpUnanswered=0,icmpResponses=0;
  const linkScopes=[];
  for(const task of scoped.slice().sort((a,b)=>analysisTime(a)-analysisTime(b))){
    const timestamp=analysisTime(task);
    for(const asset of task.assets||[]){
      if(asset.host.startsWith('local-link:')){linkScopes.push({host:asset.host,taskId:task.id,checks:[...(asset.discovery?.host_checks||[]),...(asset.services||[]).filter(s=>Number(s.port)===0).flatMap(s=>s.fingerprint?.protocol_checks||[])]});continue;}

      let host=hosts.get(asset.host);
      if(!host){host={hasAsset:true,host:asset.host,taskId:task.id,taskName:task.name,first:timestamp,last:timestamp,responded:false,tasks:new Set(),search:[],endpoints:[],findings:[]};hosts.set(asset.host,host);}
      host.hostChecks=[...(asset.discovery?.host_checks||[]),...(asset.services||[]).filter(s=>Number(s.port)===0).flatMap(s=>s.fingerprint?.protocol_checks||[])];
      host.hasAsset=true;host.first=Math.min(host.first,timestamp);host.last=timestamp;host.taskId=task.id;host.taskName=task.name;host.tasks.add(task.id);host.osFingerprint=asset.discovery?.os_fingerprint||null;
      host.responded ||= Boolean(asset.services?.some(s=>Number(s.port)>0)||asset.discovery?.host_checks?.some(c=>c.status==='observed')||asset.discovery?.ping?.status==='responded'||asset.discovery?.udp?.some(p=>p.status==='responded'));
      host.search.push(task.name,asset.tags,asset.notes,...(asset.discovery?.identity_evidence||[]).flatMap(i=>[i.hostname,i.mac_address,i.source]));
      if(asset.discovery?.ping?.status==='responded')icmpResponses++;
      const record=(service,transport)=>{
        const key=analysisKey(asset.host,transport,service.port),previous=endpoints.get(key);
        endpoints.set(key,{...service,host:asset.host,transport,taskId:task.id,taskName:task.name,first:previous?.first??timestamp,last:timestamp,observations:(previous?.observations||0)+1});
        const f=service.fingerprint||{};
        host.search.push(service.port,service.name,f.vendor,f.product,f.version,f.operating_system,...(f.technologies||[]).map(t=>t.name));
      };
      for(const service of asset.services||[])if(Number(service.port)>0)record(service,String(service.protocol||'TCP').toUpperCase());
      for(const probe of asset.discovery?.udp||[]){
        host.search.push(probe.port,probe.protocol,probe.status);
        udpStates.set(analysisKey(asset.host,'UDP',probe.port),{...probe,host:asset.host,port:Number(probe.port),transport:'UDP',taskId:task.id,last:timestamp});
        if(probe.status==='responded')record({...probe,name:probe.protocol},'UDP');else udpUnanswered++;
      }
    }
    for(const finding of task.findings||[]){
      const key=analysisKey(finding.host,finding.port,finding.id||finding.rule_id,finding.finding_type||'exposure_observation',finding.vulnerability_id||'');
      const previous=observations.get(key);
      observations.set(key,{...finding,taskId:task.id,taskName:task.name,first:previous?.first??timestamp,last:timestamp,observations:(previous?.observations||0)+1});
      // Imported findings can reference hosts absent from the asset inventory.
      if(!hosts.has(finding.host))hosts.set(finding.host,{host:finding.host,taskId:task.id,taskName:task.name,first:timestamp,last:timestamp,responded:false,tasks:new Set([task.id]),search:[],endpoints:[],findings:[]});
      const host=hosts.get(finding.host);host.referenceFinding={taskId:task.id,id:finding.id};host.last=Math.max(host.last,timestamp);host.search.push(finding.title,finding.rule_id,finding.vulnerability_id,task.name);host.tasks.add(task.id);
    }
  }
  const needle=search.trim().toLowerCase();
  const included=new Set(Array.from(hosts.values()).filter(h=>!needle||[h.host,...h.search].join(' ').toLowerCase().includes(needle)).map(h=>h.host));
  const visibleEndpoints=Array.from(endpoints.values()).filter(e=>included.has(e.host)&&(port==='all'||String(e.port)===String(port)));
  const visibleFindings=Array.from(observations.values()).filter(f=>included.has(f.host)&&(port==='all'||String(f.port)===String(port))&&(review==='all'||f.status===review)&&(severity==='all'||f.severity===severity));
  const activeHosts=port==='all'?included:new Set([...visibleEndpoints,...visibleFindings,...[...udpStates.values()].filter(record=>included.has(record.host)&&String(record.port)===String(port))].map(r=>r.host));
  const visibleHosts=Array.from(hosts.values()).filter(h=>activeHosts.has(h.host));
  for(const e of visibleEndpoints)hosts.get(e.host).endpoints.push(e);
  for(const f of visibleFindings)hosts.get(f.host).findings.push(f);
  const open=visibleFindings.filter(f=>f.status==='open');
  const priority=(a,b)=>{
    for(const severity of ['critical','high']){const diff=b.findings.filter(f=>f.status==='open'&&f.severity===severity).length-a.findings.filter(f=>f.status==='open'&&f.severity===severity).length;if(diff)return diff;}
    return b.findings.filter(f=>f.status==='open').length-a.findings.filter(f=>f.status==='open').length||b.endpoints.length-a.endpoints.length||a.host.localeCompare(b.host);
  };
  visibleHosts.sort(priority);visibleFindings.sort((a,b)=>analysisSeverityRank(a.severity)-analysisSeverityRank(b.severity)||b.last-a.last||a.host.localeCompare(b.host));
  const tcp=visibleEndpoints.filter(e=>e.transport==='TCP');
  const operatingSystemsByHost=new Map();
  for(const host of visibleHosts)if(host.osFingerprint)operatingSystemsByHost.set(host.host,`${host.osFingerprint.family} (${host.osFingerprint.confidence} network-stack estimate)`);
  for(const endpoint of tcp)if(!operatingSystemsByHost.has(endpoint.host)&&endpoint.fingerprint?.operating_system)operatingSystemsByHost.set(endpoint.host,endpoint.fingerprint.operating_system);
  const products=analysisCount(tcp.map(e=>e.fingerprint?.product).filter(Boolean));
  const technologies=analysisCount(tcp.flatMap(e=>Array.from(new Set((e.fingerprint?.technologies||[]).map(t=>t.name)))));
  const openBySeverity=Object.fromEntries(analysisSeverities.map(label=>[label,open.filter(f=>f.severity===label).length]));
  const epssHot=visibleFindings.filter(f=>Number.isFinite(f.epss_percentile)&&f.epss_percentile>=0.9).length;
  const highCvss=visibleFindings.filter(f=>Number.isFinite(f.cvss_score)&&f.cvss_score>=7).length;
  const demoted=visibleFindings.filter(f=>['product_version_platform_conflict','version_match_distro_ambiguous','product_and_version_vendor_unverified'].includes(f.confidence)).length;
  const triageBacklog=visibleFindings.filter(f=>f.status==='open'||f.status==='reviewed').length;
  const visibleStateHosts=new Set(visibleHosts.map(host=>host.host));
  const savedStateSources=[...udpStates.values()].filter(record=>record.status!=='responded'&&visibleStateHosts.has(record.host)&&(port==='all'||Number(port)===record.port));
  return {tasks:scoped,linkScopes:linkScopes.filter(s=>!needle||[s.host,...s.checks.map(c=>c.title)].join(' ').toLowerCase().includes(needle)),hosts:visibleHosts,endpoints:visibleEndpoints,savedStateSources,findings:visibleFindings,open,tcp,products,technologies,udpUnanswered,icmpResponses,
    ports:Array.from(new Set([...endpoints.values(),...observations.values(),...udpStates.values()].map(e=>e.port))).sort((a,b)=>a-b),
    vendors:analysisCount(tcp.map(e=>e.fingerprint?.vendor||e.fingerprint?.hardware_vendor).filter(Boolean)),
    operatingSystems:analysisCount(Array.from(operatingSystemsByHost.values())),
    services:analysisCount(visibleEndpoints.map(e=>`${e.name||'Unknown'} / ${e.transport}`)),
    portCounts:analysisCount(visibleEndpoints.map(e=>`${e.port} / ${e.transport}`)),
    types:analysisCount(visibleFindings.map(f=>f.finding_type||'exposure_observation')),
    statuses:analysisCount(visibleFindings.map(f=>f.status||'open')),
    cves:new Set(visibleFindings.map(f=>f.vulnerability_id).filter(Boolean)).size,
    kev:visibleFindings.filter(f=>f.known_exploited).length,
    openBySeverity,epssHot,highCvss,demoted,triageBacklog,
    identified:tcp.filter(e=>e.fingerprint?.product||e.fingerprint?.service_name).length,
    versioned:tcp.filter(e=>e.fingerprint?.version).length,
    web:tcp.filter(e=>e.web_pages?.length),
    captures:tcp.flatMap(e=>e.web_pages||[]).filter(w=>w.screenshot).length,
    captureErrors:tcp.flatMap(e=>e.web_pages||[]).filter(w=>w.screenshot_error).length,
    accepted:tcp.reduce((n,e)=>n+(e.audit?.matches?.length||0),0),
    rawFindings:scoped.reduce((n,t)=>n+(t.findings?.length||0),0)};
}
function analysisModel(){return buildAnalysis(selectedTasks(),{days:analysisDays,port:analysisPort,review:analysisReview,severity:analysisSeverity,search:query});}
function analysisPanel(index,title,caption,body,extra=''){
  return `<section class="panel analysis-panel"><div class="panel-header"><div><div class="section-index">${esc(index)}</div><h2>${esc(tr(title))}</h2></div>${extra}</div><p class="analysis-caption">${esc(tr(caption))}</p>${body}</section>`;
}
function analysisBars(rows,{action='',limit=8,severity=false}={}){
  const max=Math.max(1,...rows.map(r=>r.count));
  if(!rows.some(r=>r.count))return `<p class="analysis-no-data">${tr('No observations in this scope.')}</p>`;
  return `<div class="analysis-bars">${rows.slice(0,limit).map(row=>{
    const tag=action?'button':'div';
    return `<${tag} class="analysis-bar ${severity?attr(row.label):''}" ${action?`data-action="${attr(action)}" data-value="${attr(row.value??row.label)}"`:''}><span class="analysis-bar-label" ${severity?'':'data-no-translate'}>${esc(severity?tr(row.label.charAt(0).toUpperCase()+row.label.slice(1)):tr(row.label))}</span><span class="analysis-bar-track" aria-hidden="true"><i style="width:${row.count/max*100}%"></i></span><strong class="mono">${row.count.toLocaleString()}</strong></${tag}>`;
  }).join('')}</div>${rows.length>limit?`<p class="analysis-chart-note">${tr('Showing the most frequent')} ${limit} / ${rows.length}</p>`:''}`;
}
function analysisSeveritySplit(data){
  return `<div class="analysis-metric-split" aria-hidden="true">${analysisSeverities.map(label=>{
    const count=data.openBySeverity[label]||0;
    return `<i class="${attr(label)}" style="flex:${Math.max(count,0)}" title="${attr(tr(label)+': '+count)}"></i>`;
  }).join('')}${data.open.length?'':`<i class="empty" style="flex:1"></i>`}</div><div class="analysis-metric-split-legend">${analysisSeverities.filter(label=>(data.openBySeverity[label]||0)>0).map(label=>`<span class="${attr(label)}">${tr(label.charAt(0).toUpperCase()+label.slice(1))} <b class="mono">${data.openBySeverity[label]}</b></span>`).join('')||`<span class="muted">${tr('No open findings')}</span>`}</div>`;
}
function analysisMetrics(data){
  const urgent=(data.openBySeverity.critical||0)+(data.openBySeverity.high||0);
  const udp=data.endpoints.length-data.tcp.length;
  const metrics=[
    {tone:'targets',tab:'surface',label:'Unique targets',count:data.hosts.length,caption:`${data.hosts.filter(h=>h.responded).length} ${tr('with recorded responses')}`,extra:`<div class="analysis-metric-foot"><span>${tr('In scope')}</span><b class="mono">${data.tasks.length} ${tr('scans')}</b></div>`},
    {tone:'endpoints',tab:'surface',label:'Observed endpoints',count:data.endpoints.length,caption:`${data.tcp.length} TCP · ${udp} UDP`,extra:`<div class="analysis-metric-foot"><span>TCP</span><b class="mono">${data.tcp.length}</b><span>UDP</span><b class="mono">${udp}</b></div>`},
    {tone:urgent?'findings-hot':'findings',tab:'exposure',label:'Open finding records',count:data.open.length,caption:`${urgent} ${tr('critical / high')}`,extra:analysisSeveritySplit(data)},
    {tone:data.kev?'intel-hot':'intel',tab:'exposure',label:'CVE identifiers',count:data.cves,caption:`${data.kev} ${tr('KEV-referenced observations')}`,extra:`<div class="analysis-metric-foot"><span>KEV</span><b class="mono">${data.kev}</b><span>EPSS ≥90%</span><b class="mono">${data.epssHot}</b></div>`}
  ];
  return `<div class="analysis-metrics" role="group" aria-label="${attr(tr('Analysis metrics'))}">${metrics.map(m=>`<div role="button" class="analysis-metric-card tone-${attr(m.tone)}" data-action="analysis-tab" data-tab="${attr(m.tab)}" tabindex="0"><span class="analysis-metric-label">${tr(m.label)}</span><strong class="mono analysis-metric-value">${m.count.toLocaleString()}</strong><small class="analysis-metric-caption">${esc(m.caption)}</small>${m.extra||''}</div>`).join('')}</div>`;
}
function analysisSeverityRing(data){
  const total=data.open.length;
  if(!total)return `<div class="analysis-ring empty"><div><strong class="mono">0</strong><small>${tr('Open')}</small></div></div>`;
  let cursor=0;
  const stops=analysisSeverities.map(label=>{
    const share=(data.openBySeverity[label]||0)/total*100;
    const start=cursor;cursor+=share;
    const colors={critical:'#b23f45',high:'#a34b22',medium:'#966619',low:'#748575',info:'#8a9690'};
    return share?`${colors[label]} ${start}% ${cursor}%`:null;
  }).filter(Boolean);
  return `<div class="analysis-ring" style="--ring:conic-gradient(${stops.join(',')})" aria-label="${attr(tr('Open findings by severity'))}"><div><strong class="mono">${total}</strong><small>${tr('Open')}</small></div></div>`;
}
function analysisIntelFocus(data){
  const rows=[
    ['CISA KEV observations',data.kev,'',''],
    ['CVSS ≥ 7.0 observations',data.highCvss,'',''],
    ['EPSS percentile ≥ 90%',data.epssHot,'',''],
    ['Demoted confidence candidates',data.demoted,'',''],
    ['Triage backlog (open + reviewed)',data.triageBacklog,'analysis-review','open']
  ];
  return `<ul class="analysis-intel-list">${rows.map(([label,count,action,value])=>{
    const tag=action?'button':'div';
    return `<li><${tag} class="analysis-intel-row" ${action?`data-action="${attr(action)}" data-value="${attr(value)}"`:''}><span>${tr(label)}</span><strong class="mono">${count.toLocaleString()}</strong></${tag}></li>`;
  }).join('')}</ul><p class="analysis-chart-note">${tr('Intel counts are triage signals from recorded findings, not proof of exploitation.')}</p>`;
}
function analysisPriorityQueue(data){
  const rows=data.open.filter(f=>['critical','high','medium'].includes(f.severity)).slice(0,8);
  if(!rows.length)return `<p class="analysis-no-data">${tr('No open medium-or-higher findings in this scope.')}</p>`;
  return `<div class="analysis-priority-queue">${rows.map(f=>`<button type="button" class="analysis-priority-item" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}">${badge(f.severity)}<span class="analysis-priority-copy"><strong>${esc(f.title)}</strong><small class="mono">${esc(f.host)}:${f.port}${f.vulnerability_id?` · ${esc(f.vulnerability_id)}`:''}${f.known_exploited?' · KEV':''}${Number.isFinite(f.epss_percentile)?` · EPSS ${Math.round(f.epss_percentile*100)}%`:''}</small></span>${icon('arrow')}</button>`).join('')}</div>`;
}
function analysisHostTable(data){
  if(!data.hosts.length)return empty('assets','No matching assets','Change the search or analysis filters.');
  return table(['Host / address','Observed endpoints','Open finding records','Critical / high','Trend','Last observed',''],data.hosts.slice(0,15).map(h=>{
    const open=h.findings.filter(f=>f.status==='open'),urgent=open.filter(f=>['critical','high'].includes(f.severity));
    const action=h.hasAsset?'asset-detail':'finding-detail',attributes=h.hasAsset?dataAttrs(h.taskId,h.host):`data-task="${attr(h.referenceFinding?.taskId||h.taskId)}" data-id="${attr(h.referenceFinding?.id||'')}"`;
    return `<tr><td><button class="text-link mono" data-action="${action}" ${attributes}>${esc(h.host)}</button><small>${h.tasks.size} ${tr('scan records')}</small></td><td class="mono">${h.endpoints.length}</td><td class="mono">${open.length}</td><td>${urgent.length?`<span class="badge ${urgent.some(f=>f.severity==='critical')?'critical':'high'}">${urgent.length}</span>`:'<span class="mono">0</span>'}</td><td class="spark-cell">${hostFindingSpark(h.host)||'<span class="muted">—</span>'}</td><td class="mono">${date(h.last)}</td><td>${button(action,'Inspect','arrow',false,attributes)}</td></tr>`;
  }),'analysis-record-table');
}
function analysisMatrix(data){
  const hosts=data.hosts.slice(0,12),ports=data.portCounts.slice(0,10).map(p=>p.label);
  if(!hosts.length||!ports.length)return `<p class="analysis-no-data">${tr('No observed endpoints in this scope.')}</p>`;
  const lookup=new Map(data.endpoints.map(e=>[analysisKey(e.host,`${e.port} / ${e.transport}`),e]));
  return `<div class="table-wrap"><table class="analysis-matrix"><thead><tr><th>${tr('Host / address')}</th>${ports.map(p=>`<th class="mono">${esc(p)}</th>`).join('')}</tr></thead><tbody>${hosts.map(host=>`<tr><th class="mono">${esc(host.host)}</th>${ports.map(p=>{
    const e=lookup.get(analysisKey(host.host,p));
    return `<td>${e?`<button data-action="${e.transport==='TCP'?'port-detail':'asset-detail'}" ${dataAttrs(e.taskId,e.host)} data-port="${e.port}" class="analysis-matrix-hit" aria-label="${attr(`${e.host} ${p} ${e.name}`)}"><span aria-hidden="true">●</span><span class="sr-only">${tr('Observed')}</span></button>`:'<span class="analysis-matrix-absent" aria-label="'+attr(tr('Not observed; not proof of absence'))+'">—</span>'}</td>`;
  }).join('')}</tr>`).join('')}</tbody></table></div><p class="analysis-chart-note">${tr('Up to 12 targets × 10 most frequent ports. A dash means not observed, not closed.')}</p>`;
}
function analysisTimeline(data){
  const tasks=data.tasks.slice().sort((a,b)=>analysisTime(b)-analysisTime(a)).slice(0,12);
  const chronological=tasks.slice().reverse();
  const max=Math.max(1,...tasks.map(t=>t.assets?.reduce((n,a)=>n+(a.services?.length||0),0)||0));
  const spark=taskFindingsSpark(chronological);
  return `${spark?`<div class="analysis-spark-legend" aria-hidden="true"><span>${tr('Finding count trend')}</span>${spark}</div>`:''}<div class="analysis-timeline">${tasks.map(t=>{
    const count=(t.assets||[]).reduce((n,a)=>n+(a.services?.length||0),0);
    return `<button class="analysis-scan-row" data-action="task-detail" data-id="${attr(t.id)}"><span><strong>${esc(t.name)}</strong><small class="mono">${date(analysisTime(t))}</small></span>${badge(t.status)}<span class="analysis-bar-track" aria-hidden="true"><i style="width:${count/max*100}%"></i></span><span class="mono">${count} TCP</span><span class="mono">${t.findings?.length||0} ${tr('findings')}</span></button>`;
  }).join('')}</div>`;
}
function analysisSummary(data){
  const coverage=`<div class="analysis-coverage-board">${analysisRatio('Identified service / product',data.identified,data.tcp.length)}${analysisRatio('Recorded product version',data.versioned,data.tcp.length)}${analysisRatio('Web endpoints',data.web.length,data.tcp.length)}${analysisRatio('Saved screenshots',data.captures,Math.max(1,data.web.reduce((n,e)=>n+(e.web_pages?.length||0),0)))}</div>`;
  return `<div class="analysis-hero-grid">${analysisPanel('01 / '+tr('EXPOSURE'),'Open findings by severity','Unique latest rule observations; open review status only.',`<div class="analysis-exposure-hero">${analysisSeverityRing(data)}<div class="analysis-exposure-bars">${analysisBars(analysisSeverities.map(label=>({label,count:data.openBySeverity[label]||0})),{severity:true,action:'analysis-severity'})}</div></div>`)}${analysisPanel('02 / '+tr('INTEL'),'Intelligence focus','KEV, CVSS, EPSS and demoted confidence from the current finding set.',analysisIntelFocus(data))}</div>`+
    `<div class="analysis-grid">${analysisPanel('03 / '+tr('SURFACE'),'Service distribution','Unique host / transport / port endpoints. Select a bar to search.',analysisBars(data.services,{action:'analysis-service'}))}${analysisPanel('04 / '+tr('COVERAGE'),'Collection coverage','Latest TCP endpoints only. Recorded identity is not a verified vulnerability.',coverage)}</div>`+
    analysisPanel('05 / '+tr('QUEUE'),'Priority investigation queue','Open critical, high and medium findings first. Inspect evidence before triage.',analysisPriorityQueue(data))+
    analysisPanel('06 / '+tr('PRIORITY'),'Targets requiring attention','Sorted by open critical, high, then total open observations. Up to 15 targets.',analysisHostTable(data))+
    analysisPanel('07 / '+tr('HISTORY'),'Scan observation history','Up to 12 latest tasks: TCP and finding counts per scan. Different scopes are not a growth trend.',analysisTimeline(data));
}
function analysisSurface(data){
  return (typeof surfacePanel==='function'?surfacePanel(data):'')+`<div class="analysis-grid">${analysisPanel('01 / TCP + UDP','Observed ports','Unique responding endpoints per transport and port. Select a bar to filter.',analysisBars(data.portCounts.map(row=>({...row,value:row.label.split(' / ')[0]})),{action:'analysis-port'}))}${analysisPanel('02 / '+tr('IDENTITY'),'Recorded products','Product identities from structured fingerprints; unknown identities are excluded.',analysisBars(data.products))}</div>`+
    analysisPanel('03 / '+tr('MATRIX'),'Host × port matrix','Inspect an observed TCP cell to open its port evidence. UDP cells open the asset.',analysisMatrix(data))+
    analysisPanel('04 / '+tr('TECHNOLOGY'),'Recorded technologies','Each technology counts once per latest TCP endpoint; technologies can overlap.',analysisBars(data.technologies,{limit:12}))+`<div class="analysis-grid">${analysisPanel('05 / '+tr('VENDOR'),'Recorded vendors','Structured software vendor, falling back to hardware vendor; one identity per endpoint.',analysisBars(data.vendors))}${analysisPanel('06 / OS','Operating system records','Recorded operating system hints per endpoint; hints are not verified host identities.',analysisBars(data.operatingSystems))}</div>`+analysisPanel('07 / '+tr('ENDPOINTS'),'Endpoint register','All observed endpoints in the current scope. TCP records open port evidence; UDP records open asset details.',analysisEndpointTable(data));
}
function analysisEndpointTable(data){
  const size=25,pages=Math.max(1,Math.ceil(data.endpoints.length/size));analysisEndpointPage=Math.min(analysisEndpointPage,pages-1);
  if(!data.endpoints.length)return `<p class="analysis-no-data">${tr('No observed endpoints in this scope.')}</p>`;
  const rows=data.endpoints.slice().sort((a,b)=>a.host.localeCompare(b.host)||a.port-b.port||a.transport.localeCompare(b.transport)).slice(analysisEndpointPage*size,(analysisEndpointPage+1)*size);
  return table(['Host / address','Endpoint','Service / product','Version','Last observed',''],rows.map(e=>`<tr><td class="mono">${esc(e.host)}</td><td class="mono">${e.port} / ${e.transport}</td><td>${esc(e.name||'Unknown')}<small>${esc([e.fingerprint?.vendor,e.fingerprint?.product].filter(Boolean).join(' · '))}</small></td><td class="mono">${esc(e.fingerprint?.version||'—')}</td><td class="mono">${date(e.last)}</td><td>${button(e.transport==='TCP'?'port-detail':'asset-detail','Inspect','arrow',false,`${dataAttrs(e.taskId,e.host)} data-port="${e.port}"`)}</td></tr>`),'analysis-record-table')+`<div class="panel-footer"><span>${analysisEndpointPage+1} / ${pages} · ${data.endpoints.length} ${tr('endpoints')}</span><div class="actions">${button('analysis-endpoint-prev','Previous','arrow',false,analysisEndpointPage===0?'disabled':'')}${button('analysis-endpoint-next','Next','arrow',false,analysisEndpointPage>=pages-1?'disabled':'')}</div></div>`;
}
function analysisFindingTable(data){
  const size=25,pages=Math.max(1,Math.ceil(data.findings.length/size));analysisPage=Math.min(analysisPage,pages-1);
  if(!data.findings.length)return empty('shield','No findings in this view','Change the search or analysis filters.');
  const rows=data.findings.slice(analysisPage*size,(analysisPage+1)*size);
  return table(['Finding','Severity','Affected endpoint','Evidence class','Triage',''],rows.map(f=>`<tr><td><strong>${esc(f.title)}</strong><small class="mono">${esc(f.vulnerability_id||f.rule_id)}</small>${Number.isFinite(f.cvss_score)?`<small>CVSS ${f.cvss_score}</small>`:''}${f.known_exploited?'<small>CISA KEV</small>':''}</td><td>${badge(f.severity)}</td><td class="mono">${esc(f.host)}:${f.port}</td><td>${esc(tr(f.finding_type||'exposure_observation'))}<small>${esc(tr(f.confidence||'observed'))}</small></td><td>${badge(f.status)}</td><td>${button('finding-detail','Inspect evidence','arrow',false,`data-task="${attr(f.taskId)}" data-id="${attr(f.id)}"`)}</td></tr>`),'analysis-record-table')+
    `<div class="panel-footer"><span>${analysisPage+1} / ${pages} · ${data.findings.length} ${tr('findings')}</span><div class="actions">${button('analysis-prev','Previous','arrow',false,analysisPage===0?'disabled':'')}${button('analysis-next','Next','arrow',false,analysisPage>=pages-1?'disabled':'')}</div></div>`;
}
function analysisExposure(data){
  return `<div class="analysis-grid">${analysisPanel('01 / '+tr('EVIDENCE'),'Finding evidence classes','Version matches are candidates; a template match alone does not confirm exploitability.',analysisBars(data.types))}${analysisPanel('02 / '+tr('TRIAGE'),'Review decisions','Latest recorded review state per finding identity.',analysisBars(data.statuses,{action:'analysis-review'}))}</div>`+
    analysisPanel('03 / '+tr('INVESTIGATION'),'Finding register','Severity ordered, deduplicated records. Inspect original evidence before making decisions.',analysisFindingTable(data));
}
function analysisRatio(label,count,total){
  const percent=total?Math.round(count/total*100):0;
  return `<div class="analysis-ratio"><span>${tr(label)}</span><strong class="mono">${count} / ${total}</strong><div class="analysis-bar-track"><i style="width:${percent}%"></i></div><small>${total?`${percent}%` :tr('No eligible records')}</small></div>`;
}
function analysisSavedScope(data){
  const endpoints=[],state_endpoints=[],sources=[];let bytes=40;
  const known=data.endpoints||[],unknown=data.savedStateSources||[];
  for(const [records,destination] of [[known,endpoints],[unknown,state_endpoints]])for(const source of records){
    if(sources.length===10000)break;
    const selected={task_id:source.taskId,host:source.host,port:Number(source.port),transport:source.transport},json=JSON.stringify(selected);
    let length=1;for(const character of json){const point=character.codePointAt(0);length+=point<128?1:point<2048?2:point<65536?3:4;}
    if(bytes+length>1900000)break;bytes+=length;destination.push(selected);sources.push(source);
  }
  const workspace=typeof currentWorkspaceId==='function'?currentWorkspaceId():'';
  const body=state_endpoints.length?{endpoints,state_endpoints}:{endpoints};
  return {body,sources,omitted:known.length+unknown.length-sources.length,key:JSON.stringify([workspace,body,sources.map(e=>e.last),known.length,unknown.length])};
}

async function calculateSavedAnalysis(){
  const scope=analysisSavedScope(analysisModel()),ticket=++analysisSavedTicket;
  analysisSavedCache={key:scope.key,report:null,loading:true,error:''};render();
  try{
    const report=await api('/api/native/saved-analysis',scope.body,30000);
    if(ticket!==analysisSavedTicket)return;
    if(analysisSavedScope(analysisModel()).key!==scope.key){analysisSavedCache={key:'',report:null,loading:false,error:''};render();return;}
    if(report?.schema!=='cumo-saved-analysis-v1')throw new Error('Unsupported saved-analysis response');
    analysisSavedCache={key:scope.key,report,loading:false,error:''};
  }catch(error){
    if(ticket!==analysisSavedTicket)return;
    analysisSavedCache={key:scope.key,report:null,loading:false,error:error.message||'Saved analysis failed'};
  }
  render();
}
function analysisSavedPanel(data){
  const scope=analysisSavedScope(data),cache=analysisSavedCache.key===scope.key?analysisSavedCache:null,report=cache?.report;
  const action=`<button id="analysis-saved-run" class="button small" data-action="analysis-saved-run" ${cache?.loading||!scope.sources.length?'disabled':''}>${tr(cache?.loading?'Calculating saved results…':report?'Refresh saved analysis':'Calculate from saved results')}</button>`;
  const refs=entries=>(Array.isArray(entries)?entries:[]).slice(0,8).map(entry=>{
    const source=Number.isInteger(entry.selection)&&entry.selection>=0?scope.sources[entry.selection]:null;
    const label=`${entry.host} · ${entry.transport}/${entry.port}`;
    return source&&Number(source.port)===entry.port&&source.transport===entry.transport?`<button class="text-link mono" data-action="asset-detail" ${dataAttrs(source.taskId,source.host)}>${esc(label)}</button>`:`<span class="mono">${esc(label)}</span>`;
  }).join('');
  const section=(title,count,headers,rows)=>`<details class="analysis-correlation-section"><summary><span>${esc(tr(title))}</span><span class="badge">${Number(count)||0}</span></summary>${rows.length?table(headers.map(label=>esc(tr(label))),rows,'saved-correlation-table'):`<p class="muted">${tr('No supported recorded correlations in this scope.')}</p>`}</details>`;
  let body=`<div class="analysis-saved-actions">${action}${report?`<button class="button small" data-action="analysis-saved-export">${tr('Export saved analysis')}</button>`:''}<span class="muted" role="status">${cache?.loading?tr('Calculating saved results…'):report?`${tr('Snapshot calculated')} ${date(report.calculated_at)}`:tr('Uses the current target, task, date and port scope. No target requests.')}</span></div>`;
  if(scope.omitted)body+=`<p class="analysis-saved-note">${scope.omitted} ${tr('visible endpoints exceed the calculation scope limit; narrow filters for full coverage.')}</p>`;
  if(cache?.error)body+=`<p class="error-inline analysis-saved-note" role="alert">${esc(tr(cache.error))}</p>`;
  if(report){
    const ports=Array.isArray(report.reverse_index?.groups)?report.reverse_index.groups:[],duplicates=Array.isArray(report.duplicates?.groups)?report.duplicates.groups:[],unusual=Array.isArray(report.nondefault_ports?.records)?report.nondefault_ports.records:[],credentials=Array.isArray(report.credential_summary?.protocols)?report.credential_summary.protocols:[];
    body+=`<p class="analysis-saved-note">${Number(report.scope?.selected_latest)||0} ${tr('selected saved endpoints')} · ${Number(report.scope?.unmatched)||0} ${tr('unmatched selectors')} · ${Number(report.scope?.historical_records_omitted)||0} ${tr('duplicate historical records omitted')} · ${Number(report.scope?.ambiguous_timestamp_endpoints)||0} ${tr('same-time source choices')}. ${tr('First 20 groups and 8 source links per row; JSON export retains the bounded report.')}</p>`;
    body+=section('Port-to-target index',report.reverse_index?.total_groups,['Port / transport','Recorded target labels','Source records'],ports.slice(0,20).map(group=>`<tr><td class="mono">${Number(group.port)} / ${esc(group.transport)}</td><td>${Number(group.host_count)||0}</td><td><div class="analysis-source-links">${refs(group.endpoints)}</div></td></tr>`));
    body+=section('Repeated public fingerprints',report.duplicates?.total_groups,['Recorded fingerprint','Endpoint / target counts','Source records'],duplicates.slice(0,20).map(group=>`<tr><td>${esc(group.kind)}<code class="analysis-correlation-hash">${esc(group.fingerprint)}</code></td><td>${Number(group.endpoint_count)||0} / ${Number(group.host_count)||0}</td><td><div class="analysis-source-links">${refs(group.endpoints)}</div></td></tr>`));
    body+=section('Protocols on nondefault ports',report.nondefault_ports?.total_records,['Recorded profile','Profile ports','Source record'],unusual.slice(0,20).map(record=>`<tr><td>${esc(record.profile)}</td><td class="mono">${(Array.isArray(record.profile_ports)?record.profile_ports:[]).map(Number).join(', ')}</td><td><div class="analysis-source-links">${refs([record.endpoint])}</div></td></tr>`));
    body+=section('Accepted access records',report.credential_summary?.accepted_records,['Recorded audit protocol','Accepted attempt records','Source records'],credentials.slice(0,20).map(record=>`<tr><td>${esc(record.protocol)}</td><td>${Number(record.accepted_records)||0}</td><td><div class="analysis-source-links">${refs(record.endpoints)}</div></td></tr>`));
    const recordedStates=Array.isArray(report.recorded_states?.groups)?report.recorded_states.groups:[],clockOffsets=Array.isArray(report.clock_offsets?.records)?report.clock_offsets.records:[];
    body+=section('Recorded port states',report.recorded_states?.selected_latest,['Transport / records','Recorded state','Source records'],recordedStates.slice(0,20).map(group=>`<tr><td class="mono">${esc(group.transport)} · ${Number(group.record_count)||0}</td><td>${esc(tr(group.recorded_state))}</td><td><div class="analysis-source-links">${refs(group.endpoints)}</div></td></tr>`));
    body+=`<p class="analysis-saved-note">${tr('Recorded states are historical observations; unknown and errors do not establish closed or open ports.')} ${Number(report.recorded_states?.unmatched)||0} ${tr('unmatched state selectors')}.</p>`;
    body+=section('Recorded clock-offset advertisements',report.clock_offsets?.total_records,['Advertised offset seconds','Source record'],clockOffsets.slice(0,20).map(record=>`<tr><td class="mono">${esc(record.reported_offset_seconds)}</td><td><div class="analysis-source-links">${refs([record.endpoint])}</div></td></tr>`));
    if(report.clock_offsets?.total_records)body+=`<p class="analysis-saved-note">${tr('Median advertised offset seconds')}: ${esc(report.clock_offsets.median_advertised_seconds??'—')}. ${tr('Offsets include request timing and caching; they do not prove trusted clock drift or synchronization.')}</p>`;
    body+=`<p class="analysis-saved-note">${tr('Equal fingerprints do not prove device identity or cloning. Nondefault ports are inventory hints. Access counts do not reveal passwords or prove current access.')} ${Number(report.credential_summary?.attempt_records)||0} ${tr('recorded attempts')} · ${Number(report.credential_summary?.error_records)||0} ${tr('recorded audit errors')}.</p>`;
  }
  return analysisPanel('01 / '+tr('CORRELATION'),'Saved observation correlations','Offline analysis of saved records; no probes, credential replay or workspace changes.',body);
}
function analysisEvidence(data){
  const stats=[['Recorded web pages',data.web.reduce((n,e)=>n+e.web_pages.length,0)],['Saved screenshots',data.captures],['Screenshot errors',data.captureErrors],['Web probe errors',data.tcp.filter(e=>e.web_probe_error).length],['Identification errors',data.tcp.reduce((n,e)=>n+(e.fingerprint?.errors?.length||0),0)],['Credential check errors',data.tcp.reduce((n,e)=>n+(e.audit?.errors?.length||0),0)],['Accepted credential observations',data.accepted],['Unanswered / error UDP probes',data.udpUnanswered],['ICMP response records',data.icmpResponses],['Nuclei engine errors',data.tasks.reduce((n,t)=>n+(t.nuclei_report?.errors||0),0)],['Tasks with errors',data.tasks.filter(t=>t.error||t.status==='failed'||t.nuclei_report?.error||t.nuclei_report?.errors>0).length],['Assessment-disabled tasks',data.tasks.filter(t=>t.assessments===false).length]];
  return analysisSavedPanel(data)+`<div class="analysis-grid">${analysisPanel('02 / '+tr('IDENTIFICATION'),'Identification completeness','Latest TCP endpoints only. A recorded identity or version is not a verified vulnerability.',`<div class="analysis-ratios">${analysisRatio('Identified service / product',data.identified,data.tcp.length)}${analysisRatio('Recorded product version',data.versioned,data.tcp.length)}${analysisRatio('Web endpoints',data.web.length,data.tcp.length)}</div>`)}${analysisPanel('03 / '+tr('QUALITY'),'Collection signals','Page, screenshot and credential counts use latest endpoints. UDP/ICMP and task signals use the selected task window.',`<dl class="analysis-signals">${stats.map(([label,count])=>`<div><dt>${tr(label)}</dt><dd class="mono">${count}</dd></div>`).join('')}</dl>`)}</div>`+
    analysisPanel('04 / '+tr('METHOD'),'How to read this analysis','Analysis never sends probes or starts scans.',`<div class="analysis-method"><p>${tr('Targets are keyed by recorded host text. DNS names and IP addresses are not assumed equivalent.')}</p><p>${tr('Endpoint totals use a historical union, keeping the newest record per host, transport and port. Missing observations do not imply removal.')}</p><p>${tr('Findings use the newest record per host, port, stable finding ID, evidence class and CVE. Distinct Nuclei paths and matchers remain separate. Latest review decisions replace older observations; prior tasks remain available in history.')}</p><p>${tr('Search selects target context using recorded names, ports, products, tags and finding titles. Date filters use task completion time, falling back to creation time.')}</p><p>${tr('CVE and KEV references identify relevant intelligence, not proof of exploitation. No composite risk score or inferred topology is generated.')}</p></div>`);
}
function analysisView(){
  // Web security and Web landscape live here as tabs beside Active Directory;
  // their former top-level pages stay reachable through the same hashes.
  const tabs=[['summary','General analysis'],['surface','Attack surface'],['exposure','Findings analysis'],['evidence','Evidence quality'],['ad','Active Directory'],['web-security','Web security'],['web','Web landscape']];
  const tabsHtml=`<div class="analysis-tabs" role="tablist" aria-label="${attr(tr('Analysis views'))}">${tabs.map(([id,label])=>`<button id="analysis-tab-${id}" role="tab" aria-controls="analysis-results" aria-selected="${analysisTab===id}" tabindex="${analysisTab===id?'0':'-1'}" data-action="analysis-tab" data-tab="${id}">${tr(label)}</button>`).join('')}</div>`;
  // One heading for every tab. The action set stays identical so the tab bar
  // never shifts between views; the export button follows the active tab.
  // One fixed action pair for every tab, so the tab bar keeps one position.
  const headingHtml=heading('Analysis','Explore recorded attack surface, prioritize observations and inspect the evidence.',button('analysis-export',analysisTab==='web-security'?'Export web findings':'Export analysis CSV','download')+button('new-scan','New scan','plus',true));
  if(analysisTab==='ad')return headingHtml+tabsHtml+`<div id="analysis-results" role="tabpanel" aria-labelledby="analysis-tab-ad" tabindex="0">${adAnalysisView()}</div>`;
  if(analysisTab==='web-security')return headingHtml+tabsHtml+`<div id="analysis-results" role="tabpanel" aria-labelledby="analysis-tab-web-security" tabindex="0">${webSecurityBody(true)}</div>`;
  if(analysisTab==='web')return headingHtml+tabsHtml+`<div id="analysis-results" role="tabpanel" aria-labelledby="analysis-tab-web" tabindex="0">${webLandscapeBody(true)}</div>`;
  const data=analysisModel(),lastObserved=data.tasks.reduce((latest,task)=>Math.max(latest,analysisTime(task)),0);
  const allPorts=Array.from(new Set([...data.ports,...(analysisPort==='all'?[]:[Number(analysisPort)])])).sort((a,b)=>a-b);
  const select=(id,label,values,current)=>`<label class="analysis-filter"><span>${tr(label)}</span><select id="${id}" aria-label="${attr(tr(label))}">${values.map(([value,text])=>`<option value="${attr(value)}" ${String(value)===String(current)?'selected':''}>${esc(tr(text))}</option>`).join('')}</select></label>`;
  const cap=value=>value.charAt(0).toUpperCase()+value.slice(1);
  const filterChips=[['task',taskFilter,taskFilter==='all'?'':state.tasks.find(t=>t.id===taskFilter)?.name],['days',analysisDays,analysisDays==='all'?'':tr('Observation window')+': '+analysisDays+' '+tr('days')],['port',analysisPort,analysisPort==='all'?'':tr('Port')+': '+analysisPort],['review',analysisReview,analysisReview==='all'?'':tr('Review scope')+': '+tr(cap(analysisReview))],['severity',analysisSeverity,analysisSeverity==='all'?'':tr('Severity scope')+': '+tr(cap(analysisSeverity))],['search',query,query?tr('Search')+': '+query:'']].filter(([,value,label])=>label&&value!=='all');
  // The tab bar stays directly under the heading on every tab, so its position
  // never moves between views. Only the result panel changes.
  return headingHtml+tabsHtml+
    `<section class="analysis-controls"><label class="analysis-filter"><span>${tr('Scan scope')}</span>${taskSelect()}</label>${select('analysis-days','Observation window',[['all','All recorded time'],['7','Last 7 days'],['30','Last 30 days'],['90','Last 90 days']],analysisDays)}<details class="analysis-extra-filters" ${analysisFiltersOpen?'open':''}><summary>${icon('search')}${tr('More filters')}${[analysisPort,analysisReview,analysisSeverity].filter(v=>v!=='all').length?` · ${[analysisPort,analysisReview,analysisSeverity].filter(v=>v!=='all').length}`:''}</summary><div>${select('analysis-port','Port scope',[['all','All ports'],...allPorts.map(p=>[p,String(p)])],analysisPort)}${select('analysis-review','Review scope',[['all','All review states'],['open','Open'],['reviewed','Reviewed'],['accepted','Accepted'],['resolved','Resolved']],analysisReview)}${select('analysis-severity','Severity scope',[['all','All severities'],...analysisSeverities.map(s=>[s,s.charAt(0).toUpperCase()+s.slice(1)])],analysisSeverity)}</div></details>${button('analysis-reset','Reset filters','refresh')}</section><div class="filter-chips" aria-label="${attr(tr('Active filters'))}">${filterChips.map(([key,,label])=>`<button data-action="analysis-clear" data-key="${key}" aria-label="${attr(tr('Remove filter')+': '+label)}">${esc(label)}${icon('close')}</button>`).join('')}</div>`+
    analysisMetrics(data)+`<details class="analysis-method-note"><summary>${data.tasks.length} ${tr('scan records')} · ${tr('Historical observations, not live availability.')}${lastObserved?` · ${tr('Last observed')}: <time class="mono">${date(lastObserved)}</time>`:''}</summary><p>${tr('Search narrows target context.')} ${tr('Port filters apply to endpoints and findings; review and severity filters affect findings only. History uses selected tasks.')}</p></details>`+
    `<div id="analysis-results" role="tabpanel" aria-labelledby="analysis-tab-${attr(analysisTab)}" tabindex="0">${!data.tasks.length?empty('tasks','No scans in this window','Choose a wider time window or create a scan.',button('new-scan','New scan','plus',true)):!data.hosts.length&&analysisTab!=='evidence'?empty('assets','No matching assets','Change the search or analysis filters.'):(analysisTab==='surface'?analysisSurface:analysisTab==='exposure'?analysisExposure:analysisTab==='evidence'?analysisEvidence:analysisSummary)(data)}</div>`;
}
function exportAnalysis(){
  const data=analysisModel();
  const rows=[['Record','Host','Transport','Port','Service / finding','Severity','Review','Evidence class','CVE','Last observed','Source task']];
  for(const e of data.endpoints)rows.push(['endpoint',e.host,e.transport,e.port,e.name,'','','','',e.last,e.taskName]);
  for(const f of data.findings)rows.push(['finding',f.host,'',f.port,f.title,f.severity,f.status,f.finding_type||'exposure_observation',f.vulnerability_id||'',f.last,f.taskName]);
  download('cumo-analysis.csv','text/csv;charset=utf-8','\uFEFF'+rows.map(row=>row.map(csvCell).join(',')).join('\r\n'));
}
function handleAnalysisAction(element){
  const action=element.dataset.action;if(!action.startsWith('analysis-'))return false;
  if(action==='analysis-clear'){const key=element.dataset.key;if(key==='task')taskFilter='all';if(key==='days')analysisDays='all';if(key==='port')analysisPort='all';if(key==='review')analysisReview='all';if(key==='severity')analysisSeverity='all';if(key==='search'){query='';document.getElementById('global-search').value='';}analysisPage=0;analysisEndpointPage=0;}
  if(action==='analysis-export'){
    if(analysisTab==='ad')exportAdAnalysis('csv');
    else if(analysisTab==='web-security'&&typeof exportWebSecurity==='function')exportWebSecurity();
    else exportAnalysis();
    return true;
  }
  if(action==='analysis-saved-run'){void calculateSavedAnalysis();return true;}
  if(action==='analysis-saved-export'){const scope=analysisSavedScope(analysisModel());if(analysisSavedCache.key===scope.key&&analysisSavedCache.report)download('cumo-saved-analysis.json','application/json',JSON.stringify(analysisSavedCache.report,null,2));return true;}
  if(action==='analysis-tab'){analysisTab=element.dataset.tab;analysisPage=0;}
  if(action==='analysis-port'){analysisPort=element.dataset.value;analysisTab='surface';analysisPage=0;}
  if(action==='analysis-review'){analysisReview=element.dataset.value;analysisTab='exposure';analysisPage=0;}
  if(action==='analysis-service'){query=element.dataset.value.split(' / ')[0];document.getElementById('global-search').value=query;analysisTab='surface';analysisPage=0;}
  if(action==='analysis-severity'){analysisTab='exposure';analysisSeverity=element.dataset.value;analysisReview='open';analysisPage=0;}
  if(action==='analysis-reset'){analysisDays='all';analysisPort='all';analysisReview='all';analysisSeverity='all';taskFilter='all';query='';analysisPage=0;analysisEndpointPage=0;document.getElementById('global-search').value='';}
  if(action==='analysis-endpoint-prev')analysisEndpointPage=Math.max(0,analysisEndpointPage-1);
  if(action==='analysis-endpoint-next')analysisEndpointPage++;
  if(action==='analysis-prev')analysisPage=Math.max(0,analysisPage-1);
  if(action==='analysis-next')analysisPage++;
  render();return true;
}
function handleAnalysisChange(element){
  const key=element.id;if(!['analysis-days','analysis-port','analysis-review','analysis-severity'].includes(key))return false;
  if(key==='analysis-days'){analysisDays=element.value;analysisPort='all';}if(key==='analysis-severity')analysisSeverity=element.value;if(key==='analysis-port')analysisPort=element.value;if(key==='analysis-review')analysisReview=element.value;
  // A narrower filter changes both lists; leaving the endpoint register on the
  // old page can show an empty page although matches exist.
  analysisPage=0;analysisEndpointPage=0;render();return true;
}
document.addEventListener('toggle',event=>{if(event.target.matches?.('.analysis-extra-filters'))analysisFiltersOpen=event.target.open;},true);
// Roving tab focus follows the standard horizontal tablist keyboard pattern.
document.addEventListener('keydown',event=>{
  if(event.target?.matches?.('.analysis-metric-card')&&(event.key==='Enter'||event.key===' ')){
    event.preventDefault();event.target.click();return;
  }
  if(!event.target?.matches?.('.analysis-tabs [role=tab]')||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
  const tabs=Array.from(document.querySelectorAll('.analysis-tabs [role=tab]'));let index=tabs.indexOf(event.target);
  index=event.key==='Home'?0:event.key==='End'?tabs.length-1:(index+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;
  event.preventDefault();analysisTab=tabs[index].dataset.tab;analysisPage=0;render();document.getElementById(`analysis-tab-${analysisTab}`)?.focus();
});

const analysisText={
  'Transport / records':'Taşıma / kayıt','Recorded port states':'Kayıtlı port durumları','Recorded state':'Kayıtlı durum','Recorded clock-offset advertisements':'Kayıtlı saat farkı ilanları','Advertised offset seconds':'İlan edilen fark (saniye)','Median advertised offset seconds':'Ortanca ilan edilen fark (saniye)','unmatched state selectors':'eşleşmeyen durum seçicisi','observed_service':'gözlemlenen servis','responded':'yanıt verdi','unknown':'bilinmiyor','closed':'kayıtlı kapalı yanıtı','error':'hata','unsupported_recorded_state':'desteklenmeyen kayıtlı durum','Recorded states are historical observations; unknown and errors do not establish closed or open ports.':'Durumlar geçmiş gözlemlerdir; bilinmeyen durum ve hatalar portun açık ya da kapalı olduğunu kanıtlamaz.','Offsets include request timing and caching; they do not prove trusted clock drift or synchronization.':'Farklar istek zamanlamasını ve önbellek etkisini içerir; güvenilir saat sapmasını veya eşitlemeyi kanıtlamaz.',
  'CORRELATION':'İLİŞKİLER','Saved observation correlations':'Kayıtlı gözlem ilişkileri',
  'Offline analysis of saved records; no probes, credential replay or workspace changes.':'Kayıtlı verilerin çevrimdışı analizi; tarama, kimlik bilgisi tekrarı veya çalışma alanı değişikliği yapılmaz.',
  'Calculate from saved results':'Kayıtlı sonuçları analiz et','Calculating saved results…':'Kayıtlı sonuçlar analiz ediliyor…','Refresh saved analysis':'Kayıtlı analizi yenile','Export saved analysis':'Kayıtlı analizi dışa aktar','Snapshot calculated':'Anlık görüntü hesaplandı',
  'Uses the current target, task, date and port scope. No target requests.':'Geçerli hedef, görev, tarih ve port kapsamını kullanır. Hedeflere istek gönderilmez.',
  'visible endpoints exceed the calculation scope limit; narrow filters for full coverage.':'görünür uç nokta hesaplama kapsamı sınırını aşıyor; tümünü kapsamak için filtreleri daraltın.',
  'selected saved endpoints':'seçili kayıtlı uç nokta','unmatched selectors':'eşleşmeyen seçim','duplicate historical records omitted':'dışarıda bırakılan tekrarlı geçmiş kayıt','same-time source choices':'eşit zamanlı kaynak seçimi',
  'First 20 groups and 8 source links per row; JSON export retains the bounded report.':'İlk 20 grup ve satır başına 8 kaynak bağlantısı gösterilir; JSON dışa aktarımı sınırlı raporu korur.',
  'Port-to-target index':'Porttan hedeflere indeks','Recorded target labels':'Kayıtlı hedef etiketleri','Source records':'Kaynak kayıtları','Repeated public fingerprints':'Tekrarlanan açık parmak izleri','Recorded fingerprint':'Kayıtlı parmak izi','Endpoint / target counts':'Uç nokta / hedef sayısı','Protocols on nondefault ports':'Varsayılan dışı portlardaki protokoller','Recorded profile':'Kayıtlı profil','Profile ports':'Profil portları','Source record':'Kaynak kaydı','Accepted access records':'Kabul edilen erişim kayıtları','Recorded audit protocol':'Kayıtlı denetim protokolü','Accepted attempt records':'Kabul edilen deneme kayıtları',
  'No supported recorded correlations in this scope.':'Bu kapsamda desteklenen kayıtlı ilişki yok.',
  'Equal fingerprints do not prove device identity or cloning. Nondefault ports are inventory hints. Access counts do not reveal passwords or prove current access.':'Aynı parmak izleri cihaz kimliğini veya klonlamayı kanıtlamaz. Varsayılan dışı portlar envanter ipuçlarıdır. Erişim sayıları parola göstermez veya güncel erişimi kanıtlamaz.',
  'recorded attempts':'kayıtlı deneme','recorded audit errors':'kayıtlı denetim hatası','Unsupported saved-analysis response':'Desteklenmeyen kayıtlı analiz yanıtı','Saved analysis failed':'Kayıtlı analiz başarısız oldu',
  'VENDOR':'ÜRETİCİ','Recorded vendors':'Kayıtlı üreticiler','Structured software vendor, falling back to hardware vendor; one identity per endpoint.':'Yapılandırılmış yazılım üreticisi, yoksa donanım üreticisi; uç nokta başına bir kimlik.',
  'Operating system records':'İşletim sistemi kayıtları','Recorded operating system hints per endpoint; hints are not verified host identities.':'Uç nokta başına kayıtlı işletim sistemi ipuçları; doğrulanmış sunucu kimliği değildir.','Nuclei engine errors':'Nuclei motor hataları',
  'Severity scope':'Önem düzeyi',
  'ENDPOINTS':'UÇ NOKTALAR','endpoints':'uç nokta','Endpoint':'Uç nokta','Service / product':'Servis / ürün','Version':'Sürüm','Endpoint register':'Uç nokta kayıtları','All observed endpoints in the current scope. TCP records open port evidence; UDP records open asset details.':'Geçerli kapsamdaki tüm gözlemlenen uç noktalar. TCP kayıtları port kanıtlarını, UDP kayıtları varlık ayrıntılarını açar.',
  'Web probe errors':'Web sorgusu hataları','Identification errors':'Tanımlama hataları','Credential check errors':'Kimlik denetimi hataları',
  'Analysis':'Analiz','Explore recorded attack surface, prioritize observations and inspect the evidence.':'Kayıtlı saldırı yüzeyini analiz edin, bulguları önceliklendirin ve kanıtları inceleyin.',
  'General analysis':'Genel analiz','Attack surface':'Saldırı yüzeyi','Findings analysis':'Bulgu analizi','Evidence quality':'Kanıt kalitesi','Analysis views':'Analiz görünümleri',
  'Scan scope':'Tarama kapsamı','Observation window':'Gözlem dönemi','Port scope':'Port kapsamı','Review scope':'İnceleme kapsamı','All recorded time':'Tüm kayıt dönemi','Last 7 days':'Son 7 gün','Last 30 days':'Son 30 gün','Last 90 days':'Son 90 gün','All ports':'Tüm portlar','All review states':'Tüm inceleme durumları','Reset filters':'Filtreleri sıfırla','Export analysis CSV':'Analizi CSV olarak indir',
  'Unique targets':'Benzersiz hedefler','with recorded responses':'kayıtlı yanıtı olan','Observed endpoints':'Gözlemlenen uç noktalar','Open findings':'Açık bulgular','critical / high':'kritik / yüksek','CVE identifiers':'CVE kimlikleri','KEV-referenced observations':'KEV referanslı gözlem','scan records':'tarama kaydı','Historical observations, not live availability.':'Geçmiş gözlemlerdir; anlık erişilebilirliği göstermez.','Search narrows target context.':'Arama, hedef bağlamını daraltır.',
  'Port filters apply to endpoints and findings; review and severity filters affect findings only. History uses selected tasks.':'Port filtresi uç noktalara ve bulgulara; inceleme ve önem filtreleri yalnızca bulgulara uygulanır. Geçmiş görünümü seçili görevleri gösterir.',
  'EXPOSURE':'MARUZİYET','SURFACE':'YÜZEY','PRIORITY':'ÖNCELİK','HISTORY':'GEÇMİŞ','IDENTITY':'KİMLİK','MATRIX':'MATRİS','TECHNOLOGY':'TEKNOLOJİ','EVIDENCE':'KANIT','TRIAGE':'İNCELEME','INVESTIGATION':'ARAŞTIRMA','IDENTIFICATION':'TANIMLAMA','QUALITY':'KALİTE','METHOD':'YÖNTEM',
  'Open findings by severity':'Önem düzeyine göre açık bulgular','Unique latest rule observations; open review status only.':'Benzersiz kuralların son gözlemleri; yalnızca açık bulgular.',
  'Service distribution':'Servis dağılımı','Unique host / transport / port endpoints. Select a bar to search.':'Benzersiz sunucu / taşıma / port uç noktaları. Aramak için çubuğu seçin.',
  'Targets requiring attention':'İncelenmesi gereken hedefler','Sorted by open critical, high, then total open observations. Up to 15 targets.':'Önce açık kritik, sonra yüksek, ardından toplam açık bulgu sayısına göre sıralanır. En fazla 15 hedef.',
  'Scan observation history':'Tarama gözlem geçmişi','Up to 12 latest tasks: TCP and finding counts per scan. Different scopes are not a growth trend.':'Görev başına TCP ve bulgu sayıları. Farklı tarama kapsamları büyüme eğilimi olarak yorumlanmaz.',
  'Observed ports':'Gözlemlenen portlar','Unique responding endpoints per transport and port. Select a bar to filter.':'Taşıma ve port başına yanıt veren benzersiz uç noktalar. Filtrelemek için çubuğu seçin.',
  'Recorded products':'Kayıtlı ürünler','Product identities from structured fingerprints; unknown identities are excluded.':'Yapılandırılmış parmak izlerindeki ürün kimlikleri; bilinmeyenler hariç tutulur.',
  'Host × port matrix':'Hedef × port matrisi','Inspect an observed TCP cell to open its port evidence. UDP cells open the asset.':'TCP hücresi port kanıtını, UDP hücresi varlık ayrıntılarını açar.',
  'Recorded technologies':'Kayıtlı teknolojiler','Each technology counts once per latest TCP endpoint; technologies can overlap.':'Her teknoloji son TCP uç noktası başına bir kez sayılır; teknolojiler birlikte bulunabilir.',
  'Finding evidence classes':'Bulgu kanıt sınıfları','Version matches are candidates; a template match alone does not confirm exploitability.':'Sürüm eşleşmeleri adaydır; şablon eşleşmesi tek başına sömürülebilirliği doğrulamaz.',
  'Review decisions':'İnceleme kararları','Latest recorded review state per finding identity.':'Bulgu kimliği başına son kayıtlı inceleme durumu.',
  'Finding register':'Bulgu kayıtları','Severity ordered, deduplicated records. Inspect original evidence before making decisions.':'Önem düzeyine göre sıralanmış benzersiz kayıtlar. Karar vermeden önce asıl kanıtı inceleyin.',
  'Identification completeness':'Tanımlama kapsamı','Latest TCP endpoints only. A recorded identity or version is not a verified vulnerability.':'Yalnızca son TCP uç noktaları. Kayıtlı kimlik veya sürüm, doğrulanmış zafiyet değildir.',
  'Identified service / product':'Tanımlanmış servis / ürün','Recorded product version':'Kayıtlı ürün sürümü','Web endpoints':'Web uç noktaları','No eligible records':'Uygun kayıt yok',
  'Collection signals':'Veri toplama göstergeleri','Page, screenshot and credential counts use latest endpoints. UDP/ICMP and task signals use the selected task window.':'Sayfa, görüntü ve kimlik denetimi sayıları son uç noktalara aittir. UDP/ICMP ve görev göstergeleri seçili tarama dönemine aittir.',
  'Recorded web pages':'Kayıtlı web sayfaları','Saved screenshots':'Kaydedilen ekran görüntüleri','Screenshot errors':'Ekran görüntüsü hataları','Accepted credential observations':'Kabul edilen kimlik denetimi kayıtları','Unanswered / error UDP probes':'Yanıtsız / hatalı UDP sorguları','ICMP response records':'ICMP yanıt kayıtları','Tasks with errors':'Hatalı görevler','Assessment-disabled tasks':'Zafiyet analizi kapalı görevler',
  'How to read this analysis':'Bu analiz nasıl okunmalı?','Analysis never sends probes or starts scans.':'Analiz ekranı sorgu göndermez ve tarama başlatmaz.',
  'Targets are keyed by recorded host text. DNS names and IP addresses are not assumed equivalent.':'Hedefler kayıtlı adres metnine göre eşleştirilir. DNS adları ve IP adresleri eşdeğer varsayılmaz.',
  'Endpoint totals use a historical union, keeping the newest record per host, transport and port. Missing observations do not imply removal.':'Uç nokta toplamı tarihsel birleşimdir; sunucu, taşıma ve port başına en yeni kayıt tutulur. Eksik gözlemler kaldırılma anlamına gelmez.',
  'Findings use the newest record per host, port, stable finding ID, evidence class and CVE. Distinct Nuclei paths and matchers remain separate. Latest review decisions replace older observations; prior tasks remain available in history.':'Bulgularda sunucu, port, sabit bulgu kimliği, kanıt sınıfı ve CVE başına en yeni kayıt kullanılır. Farklı Nuclei yolları ve eşleştiricileri ayrı tutulur. Son inceleme kararı eski gözlemin yerini alır; önceki görevler geçmişte kalır.',
  'Search selects target context using recorded names, ports, products, tags and finding titles. Date filters use task completion time, falling back to creation time.':'Arama; kayıtlı adlar, portlar, ürünler, etiketler ve bulgu başlıklarıyla hedef bağlamını seçer. Dönem filtresi görev tamamlanma zamanını, yoksa oluşturulma zamanını kullanır.',
  'CVE and KEV references identify relevant intelligence, not proof of exploitation. No composite risk score or inferred topology is generated.':'CVE ve KEV referansları ilgili istihbaratı gösterir; sömürü kanıtı değildir. Birleşik risk puanı veya varsayımsal topoloji üretilmez.',
  'No observations in this scope.':'Bu kapsamda gözlem yok.','No observed endpoints in this scope.':'Bu kapsamda gözlemlenen uç nokta yok.','Showing the most frequent':'En sık gözlemlenenler','No scans in this window':'Bu dönemde tarama yok','Choose a wider time window or create a scan.':'Daha geniş bir dönem seçin veya tarama oluşturun.','Change the search or analysis filters.':'Aramayı veya analiz filtrelerini değiştirin.',
  'Evidence class':'Kanıt sınıfı','Last observed':'Son gözlem','Critical / high':'Kritik / yüksek','Inspect':'İncele','findings':'bulgu','Unknown':'Bilinmeyen',
  'Not observed; not proof of absence':'Gözlemlenmedi; yokluk kanıtı değildir','Up to 12 targets × 10 most frequent ports. A dash means not observed, not closed.':'En fazla 12 hedef × en sık gözlemlenen 10 port. Çizgi, kapalı değil gözlemlenmemiş anlamına gelir.',
  'exposure_observation':'Maruziyet gözlemi','version_match_candidate':'Sürüm eşleşmesi adayı','nuclei_template_match':'Nuclei şablon eşleşmesi',
  'Analysis metrics':'Analiz metrikleri','In scope':'Kapsamda','scans':'tarama','No open findings':'Açık bulgu yok','Open':'Açık',
  'INTEL':'İSTİHBARAT','Intelligence focus':'İstihbarat odağı','KEV, CVSS, EPSS and demoted confidence from the current finding set.':'Geçerli bulgu kümesinden KEV, CVSS, EPSS ve düşürülmüş güven.',
  'CISA KEV observations':'CISA KEV gözlemleri','CVSS ≥ 7.0 observations':'CVSS ≥ 7.0 gözlemleri','EPSS percentile ≥ 90%':'EPSS yüzdelik ≥ %90','Demoted confidence candidates':'Düşürülmüş güven adayları','Triage backlog (open + reviewed)':'İnceleme birikimi (açık + incelenen)',
  'Intel counts are triage signals from recorded findings, not proof of exploitation.':'İstihbarat sayıları kayıtlı bulgulardan gelen inceleme sinyalleridir; sömürü kanıtı değildir.',
  'COVERAGE':'KAPSAM','Collection coverage':'Toplama kapsamı','QUEUE':'KUYRUK','Priority investigation queue':'Öncelikli inceleme kuyruğu',
  'Open critical, high and medium findings first. Inspect evidence before triage.':'Önce açık kritik, yüksek ve orta bulgular. İncelemeden önce kanıtı kontrol edin.',
  'No open medium-or-higher findings in this scope.':'Bu kapsamda açık orta veya üzeri bulgu yok.','Saved screenshots':'Kaydedilen ekran görüntüleri',
  'Host / address':'Sunucu / adres','Trend':'Eğilim','Port / transport':'Port / taşıma','Open finding records':'Açık bulgu kayıtları',
  'Latest TCP endpoints only. Recorded identity is not a verified vulnerability.':'Yalnızca son TCP uç noktaları. Kayıtlı kimlik, doğrulanmış bir zafiyet değildir.'
};
