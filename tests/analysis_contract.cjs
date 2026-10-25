// SPDX-License-Identifier: AGPL-3.0-only
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const context={document:{addEventListener(){}},console};vm.createContext(context);
vm.runInContext(fs.readFileSync(path.join(__dirname,'../ui/analysis.js'),'utf8'),context);
const service=(port,name,extra={})=>({port,name,protocol:'TCP',...extra});
const finding=(id,status='open',extra={})=>({id,rule_id:id,host:'192.0.2.1',port:443,severity:'high',status,title:'Fixture '+id,...extra});
const asset={host:'192.0.2.1',services:[service(443,'HTTPS',{fingerprint:{product:'Fixture',version:'1',technologies:[{name:'TLS'},{name:'TLS'}]},web_pages:[{screenshot:'fixture.png'}],audit:{matches:[{username:'fixture'}]}})],discovery:{udp:[{port:53,protocol:'DNS',status:'responded'},{port:161,protocol:'SNMP',status:'timeout'}],ping:{status:'responded'}}};
context.fixture=[
 {id:'old',name:'Earlier',created_at:100,finished_at:110,status:'completed',assets:[asset],findings:[finding('same-rule','open',{vulnerability_id:'CVE-2026-0001',finding_type:'version_match_candidate',known_exploited:true})]},
 {id:'new',name:'Later',created_at:200,finished_at:220,status:'completed',assets:[{host:asset.host,services:[service(443,'HTTPS',{fingerprint:{product:'Fixture 2'},web_pages:[{screenshot_error:'Fixture error'}]})]}],findings:[finding('same-rule','resolved',{vulnerability_id:'CVE-2026-0001',finding_type:'version_match_candidate',known_exploited:true}),finding('new-rule')]}
];
const run=code=>vm.runInContext(code,context);
run('globalThis.data=buildAnalysis(fixture)');
assert.equal(run('data.hosts.length'),1);
assert.equal(run('data.endpoints.length'),2); // One TCP endpoint and one responding UDP endpoint.
assert.equal(run('data.tcp[0].observations'),2);
assert.equal(run('data.tcp[0].taskId'),'new');
assert.equal(run('data.tcp[0].first'),110);
assert.equal(run('data.tcp[0].last'),220);
assert.equal(run('data.findings.length'),2);
assert.equal(run('data.rawFindings'),3);
assert.equal(run('data.open.length'),1);
assert.equal(run('data.cves'),1);
assert.equal(run('data.kev'),1);
assert.equal(run('data.openBySeverity.high'),1);
assert.equal(run('data.triageBacklog'),1);
assert.equal(run('data.captures'),0); // Replaced by the newest observed endpoint, not accumulated.
assert.equal(run('data.captureErrors'),1);
assert.equal(run('data.versioned'),0);
assert.equal(run('data.accepted'),0);
assert.equal(run('data.udpUnanswered'),1);
assert.equal(run('data.icmpResponses'),1);
assert.equal(run('buildAnalysis(fixture,{port:"53"}).endpoints.length'),1);
assert.equal(run('buildAnalysis(fixture,{port:"53"}).findings.length'),0);
assert.equal(run('buildAnalysis(fixture,{review:"resolved"}).findings.length'),1);
assert.equal(run('buildAnalysis(fixture,{review:"resolved"}).endpoints.length'),2);
assert.equal(run('buildAnalysis(fixture,{severity:"critical"}).findings.length'),0);
assert.equal(run('buildAnalysis(fixture,{search:"CVE-2026-0001"}).hosts.length'),1);
assert.equal(run('buildAnalysis(fixture,{search:"does-not-exist"}).endpoints.length'),0);
assert.equal(run('buildAnalysis(fixture,{days:"7",now:1000000}).tasks.length'),0);
assert.equal(run('buildAnalysis(fixture,{days:"7",now:250}).tasks.length'),2);
assert.equal(run('buildAnalysis([fixture[0]]).technologies[0].count'),1);
assert.equal(run('buildAnalysis([]).hosts.length'),0);
const before=JSON.stringify(context.fixture);run('buildAnalysis(fixture)');assert.equal(JSON.stringify(context.fixture),before,'analysis must not mutate workspace');
run('fixture.push({id:"finding-only",name:"Orphan reference",created_at:300,status:"imported",assets:[],findings:[{...fixture[0].findings[0],host:"192.0.2.99"}]})');
assert.equal(run('buildAnalysis(fixture).hosts.length'),2);
assert.equal(run('buildAnalysis(fixture).hosts.find(h=>h.host==="192.0.2.99").responded'),false);
run('globalThis.matcherTask={id:"matchers",created_at:100,assets:[],findings:[{...fixture[0].findings[0],id:"nuclei-path-a",rule_id:"nuclei-shared"},{...fixture[0].findings[0],id:"nuclei-path-b",rule_id:"nuclei-shared"}]}');
assert.equal(run('buildAnalysis([matcherTask]).findings.length'),2,'distinct Nuclei matcher/path identities must survive');
console.log('Analysis contracts passed: endpoint/rule deduplication, latest triage, TCP/UDP distinction, unknown probes, CVE search, scope/time filters, evidence counts and immutable inputs.');
run('globalThis.osOnlyTask={id:"os-only",name:"OS fixture",created_at:400,status:"completed",assets:[{host:"192.0.2.77",services:[],discovery:{os_fingerprint:{family:"Linux-like TCP/IP stack",confidence:"low",observations:1,evidence:["TTL fixture"]}}}],findings:[]}');
assert.equal(run('buildAnalysis([osOnlyTask]).operatingSystems[0].label'),'Linux-like TCP/IP stack (low network-stack estimate)');

context.savedWorkspace='first';context.currentWorkspaceId=()=>context.savedWorkspace;
context.scopeInput={endpoints:Array.from({length:12000},(_,index)=>({taskId:'fixture',host:'192.0.2.'+(index%254+1),port:index%65535+1,transport:'TCP',last:100}))};
let scoped=run('analysisSavedScope(scopeInput)');assert.equal(scoped.body.endpoints.length,10000);assert.equal(scoped.omitted,2000);
context.scopeInput={endpoints:Array.from({length:4000},(_,index)=>({taskId:'fixture',host:'ş'.repeat(500)+index,port:443,transport:'TCP',last:100}))};
scoped=run('analysisSavedScope(scopeInput)');assert(scoped.omitted>0);assert(Buffer.byteLength(JSON.stringify(scoped.body),'utf8')<=1900000);
context.scopeInput={endpoints:[{taskId:'fixture',host:'selected.invalid',port:443,transport:'TCP',last:100}]};
const unknownView=run("buildAnalysis(fixture,{port:161})");assert(unknownView.hosts.some(host=>host.host==='192.0.2.1'));assert.equal(unknownView.endpoints.length,0);assert.equal(unknownView.savedStateSources.length,1);assert(unknownView.ports.includes(161));
const unknownSearch=run("buildAnalysis(fixture,{search:'161'})");assert(unknownSearch.savedStateSources.some(record=>record.port===161));
context.stateScopeInput={endpoints:[{taskId:'new',host:'192.0.2.1',port:80,transport:'TCP',last:100}],savedStateSources:[{taskId:'new',host:'192.0.2.1',port:161,transport:'UDP',status:'unknown',last:100}]};
let stateScope=run('analysisSavedScope(stateScopeInput)');assert.equal(stateScope.body.state_endpoints.length,1);assert.equal(stateScope.sources.length,2);assert.equal(stateScope.sources[1].port,161);assert.equal(stateScope.body.endpoints.length,1);
const oldScope=run('analysisSavedScope(scopeInput).key');context.savedWorkspace='second';assert.notEqual(run('analysisSavedScope(scopeInput).key'),oldScope);context.savedWorkspace='first';context.scopeInput.endpoints[0].last=101;assert.notEqual(run('analysisSavedScope(scopeInput).key'),oldScope);
context.query='';context.savedTasks=[context.fixture[0]];context.selectedTasks=()=>context.savedTasks;context.render=()=>{};
(async()=>{
  const replies=[];context.api=(url,body)=>{assert.equal(url,'/api/native/saved-analysis');assert(Array.isArray(body.endpoints));return new Promise(resolve=>replies.push(resolve));};
  const first=run('calculateSavedAnalysis()');context.savedWorkspace='second';const second=run('calculateSavedAnalysis()');
  replies[0]({schema:'cumo-saved-analysis-v1',marker:'old'});await first;assert.equal(run('analysisSavedCache.report'),null);assert.equal(run('analysisSavedCache.loading'),true);
  replies[1]({schema:'cumo-saved-analysis-v1',marker:'current'});await second;assert.equal(run('analysisSavedCache.report.marker'),'current');
  const pending=run('calculateSavedAnalysis()');context.query='no-matching-target';replies[2]({schema:'cumo-saved-analysis-v1',marker:'stale-filter'});await pending;assert.equal(run('analysisSavedCache.report'),null);
  context.query='';context.api=async()=>{throw new Error('Fixture unavailable');};await run('calculateSavedAnalysis()');assert.equal(run('analysisSavedCache.error'),'Fixture unavailable');assert.equal(run('analysisSavedCache.loading'),false);
  console.log('Saved-analysis contracts passed: endpoint/UTF-8 scope caps, workspace/time isolation, overlapping request and stale-filter rejection, error recovery and read-only API routing.');
})().catch(error=>{console.error(error);process.exitCode=1;});
