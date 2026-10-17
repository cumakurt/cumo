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
