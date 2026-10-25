// SPDX-License-Identifier: AGPL-3.0-only
// Compare the former per-cell formatter with the reusable workspace formatter.
const fs=require('node:fs'),vm=require('node:vm');
const source=fs.readFileSync('ui/app.js','utf8'),start=source.indexOf('const dateFormatters='),end=source.indexOf('\nfunction badge',start);
const c={state:{settings:{language:'en'}},Intl,Date};vm.createContext(c);vm.runInContext(source.slice(start,end),c);
const before=t=>new Date(t*1000).toLocaleString('en-US',{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
const after=vm.runInContext('date',c),samples={before:[],after:[]};
for(let run=0;run<6;run++)for(const [name,format] of [['before',before],['after',after]]){const start=performance.now();for(let i=0;i<1000;i++)format(1760000000+i*60);if(run)samples[name].push(performance.now()-start);}
for(const values of Object.values(samples))values.sort((a,b)=>a-b);
console.log(JSON.stringify({records:1000,runs:5,before_median_ms:samples.before[2],after_median_ms:samples.after[2]}));
