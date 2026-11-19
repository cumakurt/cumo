// SPDX-License-Identifier: AGPL-3.0-only
// Operation edit forms must round-trip stored instants in the timestamp's timezone.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const originalTimezone=process.env.TZ;
try{
 process.env.TZ='Europe/Berlin';
 class FixedDate extends Date{constructor(...args){super(...(args.length?args:['2026-01-15T12:00:00Z']));}}
 const context={Date:FixedDate,document:{addEventListener(){}},state:{tasks:[]},tr:value=>String(value??''),esc:value=>String(value??''),attr:value=>String(value??''),button:()=>'',icon:()=>'',dialogHeader:()=>''};
 context.showDialog=html=>{context.html=html;};vm.createContext(context);
 vm.runInContext(fs.readFileSync('ui/operations.js','utf8'),context);
 vm.runInContext(`opsData={cases:[{key:'fixture',host:'192.0.2.1',port:443,title:'Fixture',state:'open',history:[],due_at:Date.parse('2026-07-15T10:00:00Z')/1000,expires_at:Date.parse('2026-01-15T10:00:00Z')/1000}]};opsCaseDialog('fixture');`,context);
 assert.match(context.html,/id="ops-due_at"[^>]*value="2026-07-15T12:00"/);
 assert.match(context.html,/id="ops-expires_at"[^>]*value="2026-01-15T11:00"/);
 assert.equal(vm.runInContext(`Date.parse('2026-07-15T12:00')/1000===opsData.cases[0].due_at`,context),true);
 assert.equal(vm.runInContext(`Date.parse('2026-01-15T11:00')/1000===opsData.cases[0].expires_at`,context),true);
 vm.runInContext(`opsData.cases[0].due_at=0;opsData.cases[0].expires_at=0;opsCaseDialog('fixture');`,context);
 assert.match(context.html,/id="ops-due_at"[^>]*value=""/);
 assert.match(context.html,/id="ops-expires_at"[^>]*value=""/);
 console.log('Operations contracts passed: due/expiry edits round-trip winter and summer timestamps, absent deadlines stay empty.');
}finally{if(originalTimezone===undefined)delete process.env.TZ;else process.env.TZ=originalTimezone;}

// The server's clock advances even when work records do not. Polling should only
// replace the view for substantive changes, forced loads or recovery from errors.
(async()=>{
 let renders=0,next={now:100,cases:[{key:'fixture',sla:{overdue:false}}],operations:{monitors:[]}};
 const context={document:{addEventListener(){}},page:'operations',api:async()=>JSON.parse(JSON.stringify(next)),updateAssetIdentity(){},updateEvidenceTimeline(){},render(){renders++;}};
 vm.createContext(context);vm.runInContext(fs.readFileSync('ui/operations.js','utf8'),context);
 const poll=()=>vm.runInContext('(async()=>{opsLastLoad=0;await refreshOperations();})()',context);
 await poll();assert.equal(renders,1,'Initial snapshot renders');
 next.now=101;await poll();assert.equal(renders,1,'Server clock alone must not rebuild the view');
 assert.equal(vm.runInContext('opsData.now',context),101,'Latest clock is retained without rendering');
 next.cases[0].sla.overdue=true;await poll();assert.equal(renders,2,'Changed SLA state must render');
 assert.equal(vm.runInContext('opsData.cases[0].sla.overdue',context),true);
 const success=context.api;context.api=async()=>{throw Error('Fixture request failed');};
 await poll();assert.equal(renders,3,'Request failure displays the error');
 assert.equal(vm.runInContext('opsError',context),'Fixture request failed');
 context.api=success;await poll();assert.equal(renders,4,'Identical successful data must clear the displayed error');
 assert.equal(vm.runInContext('opsError',context),'');
 await poll();assert.equal(renders,4,'Recovered unchanged records stay idle');
 console.log('Operations polling contracts passed: clock-only responses avoid renders, SLA changes and error recovery render.');
})().catch(error=>{console.error(error);process.exitCode=1;});
