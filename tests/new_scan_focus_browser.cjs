// SPDX-License-Identifier: AGPL-3.0-only
// Recorded exchanges are fixtures: no scans, network probes, or mutations.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
const output=process.env.AUDIT_OUTPUT||fs.mkdtempSync(path.join(require('node:os').tmpdir(),'cumo-scan-focus-'));fs.mkdirSync(output,{recursive:true});
const state={tasks:JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json')).tasks,events:[],settings:{language:'en',theme:'light'}};
const task=state.tasks[0],asset=task.assets[0],service=asset.services.find(service=>service.port===80);
const finding={...task.findings[0],id:'wire-fixture',host:asset.host,port:80,evidence:'http://fixture.test/app: response indicator',title:'Fixture web observation',finding_type:'web_policy_indicator'};task.findings.push(finding);
const exchange={path:'/app',status:200,request:'GET /app HTTP/1.1\r\nHost: fixture.test\r\n\r\n',response_headers:'HTTP/1.1 200 OK\r\nContent-Type: text/html',response_body:'<script>window.evidenceExecuted=true</script><h1>Retained response</h1>',request_sha256:'a'.repeat(64),response_sha256:'b'.repeat(64),body_note:'Fixture recorded body',truncated:false};
service.fingerprint={...(service.fingerprint||{}),web_scans:[{origin:'http://fixture.test',exchanges:[exchange,{...exchange,path:'/unrelated',response_body:'Unrelated response must not be linked'}],assessed_at:1792051210}]};
(async()=>{const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});try{const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],writes=[];page.on('pageerror',error=>errors.push(error.message));
await page.route('**/*',route=>{const request=route.request(),p=new URL(request.url()).pathname;if(new URL(request.url()).hostname!=='127.0.0.1')return route.abort('blockedbyclient');if(request.method()!=='GET')writes.push(p);if(p==='/api/state')return route.fulfill({json:state});if(p==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json')+';',contentType:'application/javascript'});const file=root+'/ui/'+(p==='/'?'index.html':p.slice(1));if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});});


const samples=[];
await page.goto('http://127.0.0.1:8362/#findings');const positive=page.getByRole('button',{name:'Fixture web observation',exact:true});await positive.focus();await page.keyboard.press('Enter');
await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
assert(await page.evaluate(()=>document.querySelector('dialog').contains(document.activeElement)),'positive control: finding dialog receives focus');await page.keyboard.press('Escape');
for(const [width,activation] of [[1440,'keyboard'],[1440,'mouse'],[390,'keyboard']]){
 await page.setViewportSize({width,height:900});await page.goto('http://127.0.0.1:8362/#overview');const opener=page.getByRole('button',{name:'New scan',exact:true}).first();
 if(activation==='keyboard'){await opener.focus();await page.keyboard.press('Enter');}else await opener.click();
 await page.locator('dialog[open] #scan-name').waitFor({state:'visible'});await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>setTimeout(r,100)))));
 const sample=await page.evaluate(()=>({open:document.querySelector('dialog').open,visibleInput:document.querySelector('#scan-name').getClientRects().length>0,inside:document.querySelector('dialog').contains(document.activeElement),activeTag:document.activeElement.tagName,activeId:document.activeElement.id}));
 samples.push({width,activation,...sample});await page.keyboard.press('Escape');assert.equal(await page.locator('dialog[open]').count(),0,'positive control: Escape closes visible scan dialog');
}
fs.writeFileSync(path.join(output,'new-scan-focus-observations.json'),JSON.stringify({positiveFindingFocus:true,samples,errors,writes},null,2)+'\n');console.log(JSON.stringify(samples));assert.deepEqual(errors,[]);assert.deepEqual(writes,[]);
assert(samples.every(s=>s.open&&s.visibleInput&&s.inside),'opening scan dialog must place focus inside the visible dialog');
}finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1;});
