// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic rendering-model benchmark. No network, UI server or pass/fail latency threshold.
const fs=require('node:fs'),vm=require('node:vm');const c={document:{addEventListener(){}},state:{settings:{language:'en'}}};vm.createContext(c);vm.runInContext(fs.readFileSync('ui/surface.js','utf8'),c);
vm.runInContext(`globalThis.data={endpoints:[],findings:[]};for(let n=0;n<5000;n++){data.endpoints.push({host:'host-'+n,port:22,transport:'TCP',name:'SSH',last:100,fingerprint:{}});data.findings.push({host:'host-'+n,port:22,id:'f-'+n,rule_id:'r',title:'Fixture',severity:'medium',status:'open',finding_type:'risk_indicator'});}`,c);
const samples=[];for(let n=0;n<6;n++){const start=process.hrtime.bigint();vm.runInContext('buildSurfaceGraph(data)',c);samples.push(Number(process.hrtime.bigint()-start)/1e6);}samples.shift();samples.sort((a,b)=>a-b);console.log(JSON.stringify({endpoints:5000,findings:5000,runs:5,median_ms:samples[2],samples_ms:samples}));
