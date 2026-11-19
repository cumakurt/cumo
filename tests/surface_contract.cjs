// SPDX-License-Identifier: AGPL-3.0-only
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const context={document:{addEventListener(){}},state:{settings:{language:'en'}},console};vm.createContext(context);vm.runInContext(fs.readFileSync('ui/surface.js','utf8'),context);
const run=source=>vm.runInContext(source,context);
run(`globalThis.fixture={endpoints:[{host:'host.example.test',transport:'TCP',port:22,name:'SSH',last:10,taskId:'a',fingerprint:{resolved_address:'192.0.2.10',safe_observation:{protocol:'SSH',verification:'protocol_verified',domain:'example.test',checks:[{status:'not_assessed'}]}}},{host:'host.example.test',transport:'TCP',port:2222,name:'SSH',last:10,taskId:'a',fingerprint:{safe_observation:{protocol:'SSH',verification:'possible_service',checks:[]}}},{host:'8.8.8.8',transport:'TCP',port:443,name:'HTTP',last:10,taskId:'a',fingerprint:{}}],findings:[{host:'host.example.test',port:22,rule_id:'safe-ssh_legacy',title:'Weak SSH',severity:'medium',status:'open',finding_type:'risk_indicator'},{host:'host.example.test',port:2222,rule_id:'safe-ssh_legacy',title:'Weak SSH duplicate',severity:'medium',status:'open',finding_type:'risk_indicator'}]};`);
assert.equal(run('buildSurfaceGraph(fixture).summary.score'),20);
assert.equal(run('buildSurfaceGraph(fixture).summary.internet_exposure'),'not_measured');
assert.equal(run('buildSurfaceGraph(fixture).summary.not_assessed'),1);
assert.equal(run('buildSurfaceGraph({...fixture,findings:[]}).summary.score'),0);
assert.equal(run("buildSurfaceGraph(fixture,[],{range:'192.0.2.0/24'}).summary.services"),1);
assert.equal(run("buildSurfaceGraph(fixture,[],{verification:'protocol_verified'}).summary.services"),1);
assert.equal(run("buildSurfaceGraph(fixture,[],{protocol:'SSH'}).summary.services"),2);
assert.equal(run("buildSurfaceGraph(fixture).edges.filter(e=>e.kind==='dns_resolution').length"),1);
assert.equal(run("buildSurfaceGraph(fixture).edges.filter(e=>e.kind==='domain_dc').length"),0);
run('fixture.endpoints[0].fingerprint.safe_observation.ad_controller=true');
assert.equal(run("buildSurfaceGraph(fixture).edges.filter(e=>e.kind==='domain_dc').length"),1);
assert.equal(run('buildSurfaceGraph(fixture).summary.contributions.length'),1);
assert.equal(run('JSON.stringify(fixture).includes("uncapped_score")'),false);
assert.equal(run("surfaceInRange('2001:db8::1','2001:db8::/32')"),true);
assert.equal(run("surfaceInRange('2001:db9::1','2001:db8::/32')"),false);
console.log('Surface contracts passed: deduplication, evidence relationships, no port/public-IP risk inference, scope filters, unknown controls and immutable inputs.');

run("fixture.endpoints[0].fingerprint.inventory_checks=[{id:'passwordauthentication',status:'risk_indicator',severity:'medium',evidence:'Fixed authorized read'},{id:'rdp_nla',status:'not_assessed',severity:'info'}]");
assert.equal(run('buildSurfaceGraph(fixture).summary.score'),40);
assert.equal(run('buildSurfaceGraph(fixture).summary.not_assessed'),2);
assert.equal(run("buildSurfaceGraph(fixture).nodes.filter(n=>n.evidence==='Fixed authorized read').length"),1);

assert.equal(run("buildSurfaceGraph({...fixture,findings:[]},[],{severity:'high'}).summary.score"),0);
// An active affected service must keep contributing when a sibling service is resolved.
assert.equal(run("buildSurfaceGraph({...fixture,findings:fixture.findings.map((f,n)=>({...f,status:n?'resolved':'open'}))}).summary.score"),40);
run(`globalThis.adFixture={endpoints:[{host:'192.0.2.10',port:389,name:'LDAP',transport:'TCP',last:100,fingerprint:{}}],findings:[]};
 globalThis.controller={address:'192.0.2.10',hostname:'dc.example.test',domain:'example.test',directory_type:'active_directory'};
 globalThis.oldAd={created_at:100,controllers:[controller],findings:[{controller:'192.0.2.10',check_id:'signing',affected_object:'controller',status:'risk_indicator',severity:'high',title:'Old risk',evidence:'old'}]};
 globalThis.newAd={created_at:200,controllers:[controller],findings:[{controller:'192.0.2.10',check_id:'signing',affected_object:'controller',status:'not_assessed',severity:'info',title:'Current unknown',evidence:'new'}]};`);
assert.equal(run("buildSurfaceGraph(adFixture,[oldAd,newAd],{domain:'example.test'}).summary.services"),1);
assert.equal(run('buildSurfaceGraph(adFixture,[oldAd,newAd]).summary.score'),0);
assert.equal(run('buildSurfaceGraph(adFixture,[oldAd,newAd]).summary.not_assessed'),1);
assert.equal(run("buildSurfaceGraph(adFixture,[oldAd,newAd]).nodes.filter(n=>n.evidence==='old').length"),0);
assert.equal(run('buildSurfaceGraph(adFixture,[oldAd],{since:150}).nodes.filter(n=>n.kind==="domain").length'),0);
assert.equal(run('buildSurfaceGraph(fixture,[],{severity:"high"}).summary.not_assessed'),0);
run(`globalThis.udpFixture={endpoints:[{host:'192.0.2.10',port:53,name:'DNS',transport:'UDP',fingerprint:{}}],findings:[{id:'tcp-dns-fixture',host:'192.0.2.10',port:53,severity:'high',status:'open'}]};`);
assert.equal(run('buildSurfaceGraph(udpFixture).summary.score'),0);
// The review scope must behave the same here as in the Analysis views: a status is
// only "open" when it is actually open. Previously every AD finding counted as open
// and choosing "Reviewed" emptied the AD evidence entirely.
run(`globalThis.reviewAd={created_at:100,controllers:[controller],findings:[
 {controller:'192.0.2.10',check_id:'signing',affected_object:'controller',status:'risk_indicator',severity:'high',title:'Risk',evidence:'risk'},
 {controller:'192.0.2.10',check_id:'ldap',affected_object:'controller',status:'not_assessed',severity:'info',title:'Unknown',evidence:'unknown'}]};`);
assert.equal(run("buildSurfaceGraph(adFixture,[reviewAd],{review:'all'}).nodes.filter(n=>n.kind==='finding').length"),2);
assert.equal(run("buildSurfaceGraph(adFixture,[reviewAd],{review:'open'}).nodes.filter(n=>n.kind==='finding').length"),0);
assert.equal(run("buildSurfaceGraph(adFixture,[reviewAd],{review:'reviewed'}).nodes.filter(n=>n.kind==='finding').length"),0);

// Every graph evidence node must be reachable in the map, including observations
// which establish no transport service (for example local-link advertisements).
Object.assign(context,{esc:value=>String(value??''),attr:value=>String(value??''),date:()=> 'fixture date'});
run(`globalThis.evidenceFixture={endpoints:[],findings:[],hosts:[{host:'192.0.2.50',taskId:'fixture',hostChecks:[{id:'host-check',title:'Host evidence fixture',status:'not_assessed',evidence:'Host evidence body'}]}],linkScopes:[{host:'local-link:fixture',taskId:'fixture',checks:[{id:'link-check',title:'Link evidence fixture',status:'observed',evidence:'Link evidence body'}]}]};`);
const evidencePanel=run('surfacePanel(evidenceFixture)');
assert.match(evidencePanel,/aria-label="evidence: Host evidence fixture"/);
assert.match(evidencePanel,/aria-label="scope: local-link:fixture"/);
assert.match(evidencePanel,/aria-label="evidence: Link evidence fixture"/);
assert.equal((evidencePanel.match(/class="surface-node /g)||[]).length,4);
