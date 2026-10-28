// SPDX-License-Identifier: AGPL-3.0-only
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const context={document:{addEventListener(){}},console};vm.createContext(context);
for(const file of ['analysis.js','surface.js'])vm.runInContext(fs.readFileSync(path.join(__dirname,'../ui',file),'utf8'),context);
const row={id:'host-meta',title:'Host metadata',status:'observed',severity:'info',evidence:'Correlated host observation',details:{}};
context.fixture=[{id:'fixture',created_at:100,status:'completed',findings:[],assets:[
 {host:'192.0.2.7',services:[{port:0,protocol:'ip',fingerprint:{protocol_checks:[row]}}],discovery:{host_checks:[row]}},
 {host:'local-link:fixture0',services:[{port:0,protocol:'udp',fingerprint:{protocol_checks:[row]}}],discovery:{}},
 {host:'192.0.2.8',services:[{port:9000,protocol:'udp',name:'UDP fixture'}],discovery:{}}
]}];
const run=code=>vm.runInContext(code,context);const before=JSON.stringify(context.fixture);
context.data=run('buildAnalysis(fixture)');
assert.equal(context.data.hosts.length,2);assert.equal(context.data.linkScopes.length,1);
assert.equal(context.data.endpoints.length,1);assert.equal(context.data.endpoints[0].transport,'UDP');assert.equal(context.data.tcp.length,0);assert(!context.data.ports.includes(0));
const graph=run('buildSurfaceGraph(data)');
assert.equal(graph.summary.assets,2);assert.equal(graph.summary.services,1);assert.equal(graph.summary.score,0);
assert(graph.nodes.some(n=>n.kind==='scope'));assert(graph.nodes.some(n=>n.kind==='evidence'));assert(!graph.nodes.some(n=>n.kind==='service'&&n.port===0));
assert.equal(JSON.stringify(context.fixture),before);
console.log('Additional discovery contracts passed: host/link separation, legacy port zero, UDP transport, evidence graph, immutable inputs and zero inferred risk.');
