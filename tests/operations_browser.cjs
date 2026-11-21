// SPDX-License-Identifier: AGPL-3.0-only
// Browser → real stdio API → isolated workspace. No network workers are started.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
async function chooseTab(page,name){
 const tab=page.getByRole('tab',{name,exact:true});
 if(await tab.isVisible())return tab.click();
 const picker=page.locator('#content .mobile-section-picker select').first();
 await picker.selectOption({label:name});
}
const root=path.resolve(__dirname,'..'),directory=fs.mkdtempSync(path.join(os.tmpdir(),'cumo-operations-ui-'));
const binary=process.env.CUMO_TEST_BINARY||path.join(root,'target/debug/cumo');
const workspace=path.join(directory,'workspace'),output=path.join(directory,'screenshots');fs.mkdirSync(output);
const processCli=spawn(binary,['--stdio','--data-dir',workspace],{stdio:['pipe','pipe','pipe']});
let buffer='',stderr='',queue=[],chain=Promise.resolve();
processCli.stderr.on('data',v=>stderr+=v);
processCli.stdout.on('data',chunk=>{buffer+=chunk;let end;while((end=buffer.indexOf('\n'))>=0){const line=buffer.slice(0,end);buffer=buffer.slice(end+1);const waiter=queue.shift();if(waiter){try{waiter.resolve(JSON.parse(line));}catch(error){waiter.reject(error);}}}});
processCli.on('exit',code=>{for(const waiter of queue)waiter.reject(new Error(`CLI exited ${code}: ${stderr}`));queue=[];});
const call=(method,route,body=null)=>{
 const next=chain.then(()=>new Promise((resolve,reject)=>{queue.push({resolve,reject});processCli.stdin.write(JSON.stringify({method,path:route,body})+'\n');}));chain=next.catch(()=>{});return next;
};
const api=async(method,route,body)=>{const reply=await call(method,route,body);if(!reply.ok)throw new Error(reply.error);return reply.result;};
(async()=>{
let browser,downloadServer;
try{
 const fixture=JSON.parse(fs.readFileSync(path.join(root,'examples/sample-tasks.json'),'utf8'));
 fixture.tasks[0].assets[0].services[0].fingerprint={certificate:{sha256:'a'.repeat(64),subject:'/CN=fixture.example',issuer:'/CN=Fixture CA',not_before:Math.floor(Date.now()/1000)-86400,not_after:Math.floor(Date.now()/1000)+864000,name_match:false}};
 await api('POST','/api/import',fixture);
 browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 const page=await browser.newPage({viewport:{width:1440,height:1050}}),errors=[];let rejectRestoreOnce=true;page.on('pageerror',error=>errors.push(error.message));
 await page.route('**/*',async route=>{
  const target=new URL(route.request().url());
  if(target.pathname==='/api/operations/backups/restore'&&rejectRestoreOnce){
   rejectRestoreOnce=false;const body=JSON.parse(route.request().postData()||'{}');assert.equal(body.passphrase,'fixture-backup-passphrase');
   return route.fulfill({status:400,json:{error:'Fixture worker is still stopping; retry the reviewed restore'}});
  }
  if(target.pathname.startsWith('/api/')){
   const request=route.request();const reply=await call(request.method(),target.pathname+target.search,request.method()==='POST'?JSON.parse(request.postData()||'{}'):null);
   return route.fulfill({status:reply.ok?200:400,json:reply.ok?reply.result:{error:reply.error}});
  }
  if(target.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(path.join(root,'ui/catalog/brands.json'),'utf8')+';',contentType:'application/javascript'});
  if(target.pathname.startsWith('/backups/'))return route.continue();
  const file=path.join(root,'ui',target.pathname==='/'?'index.html':target.pathname.slice(1));
  if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});
  return route.fulfill({status:404,body:'Not found'});
 });
 const catalog=await api('GET','/api/workspaces');const active=catalog.workspaces.find(w=>w.id===catalog.active_id);const activeDirectory=path.join(workspace,'workspaces',active.slug);
 downloadServer=require('node:http').createServer((request,response)=>{
  const name=decodeURIComponent(new URL(request.url,'http://localhost').pathname).replace('/backups/','');
  if(!/^backup-[a-zA-Z0-9._-]+$/.test(name)){response.writeHead(404);response.end();return;}
  const file=path.join(activeDirectory,'backups',name);
  if(!fs.existsSync(file)){response.writeHead(404);response.end();return;}
  const bytes=fs.readFileSync(file);response.writeHead(200,{'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="fixture.cumo.enc"','Content-Length':bytes.length});response.end(bytes);
 });
 await new Promise(resolve=>downloadServer.listen(0,'127.0.0.1',resolve));
 await page.goto(`http://127.0.0.1:${downloadServer.address().port}/#operations`);
 await page.getByRole('tab',{name:'Monitoring',exact:true}).waitFor();
 await page.getByRole('tab',{name:'Monitoring',exact:true}).focus();await page.keyboard.press('ArrowRight');assert.equal(await page.getByRole('tab',{name:'Work queue',exact:true}).getAttribute('aria-selected'),'true');await page.keyboard.press('Home');assert.equal(await page.getByRole('tab',{name:'Monitoring',exact:true}).getAttribute('aria-selected'),'true');
 await page.getByRole('button',{name:'New monitor',exact:true}).click();
 await page.locator('#ops-name').fill('Fixture recurring monitor');
 await page.locator('#ops-interval_minutes').fill('60');
 await page.locator('#ops-form [name=enabled]').check();
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 let data=await api('GET','/api/operations');assert.equal(data.operations.monitors.length,1);assert.equal(data.operations.monitors[0].enabled,true);
 await chooseTab(page,'Work queue');
 await page.getByRole('button',{name:'Manage case',exact:true}).click();
 await page.locator('#ops-assignee').fill('Fixture SOC');
 await page.getByLabel('Shared change label').fill('CHANGE-7 · Restrict legacy access');
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');
 assert.deepEqual(data.remediation_groups[0].case_keys,[data.cases[0].key]);
 await chooseTab(page,'Remediation');
 await page.getByRole('row').filter({hasText:'CHANGE-7 · Restrict legacy access'}).getByRole('button',{name:'Review change'}).click();
 await page.getByRole('heading',{name:'Cases in this change',exact:true}).waitFor();
 await page.getByText('Fixture SOC',{exact:true}).waitFor();
 await page.locator('#ops-results details summary').filter({hasText:'Work priority'}).click();
 await page.locator('#ops-results').getByText(/Recorded severity/).waitFor();
 await page.getByRole('button',{name:'Manage case',exact:true}).click();
 assert.equal(await page.getByLabel('Shared change label').inputValue(),'CHANGE-7 · Restrict legacy access');
 await page.locator('#ops-state').selectOption('false_positive');
 await page.locator('#ops-form [type=submit]').click();await page.locator('#ops-form-error').filter({hasText:/rationale/}).waitFor();
 await page.locator('#ops-rationale').fill('Fixture-only reviewed negative evidence');
 const tomorrow=new Date(Date.now()+86400000);const local=new Date(tomorrow.getTime()-tomorrow.getTimezoneOffset()*60000).toISOString().slice(0,16);
 await page.locator('#ops-expires_at').fill(local);
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');assert.equal(data.cases[0].state,'false_positive');assert.equal(data.cases[0].assignee,'Fixture SOC');
 assert.deepEqual(data.remediation_groups,[]);
 await chooseTab(page,'Work queue');
 await page.locator('#ops-case-filter').selectOption('all');
 await page.getByRole('button',{name:'Manage case',exact:true}).click();
 await page.getByRole('button',{name:'Request targeted verification',exact:true}).click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');assert.equal(data.operations.verifications[0].status,'queued');assert.equal(data.cases[0].state,'false_positive');
 await chooseTab(page,'Asset profiles');
 await page.getByRole('button',{name:'New profile',exact:true}).click();
 await page.locator('#ops-name').fill('Fixture asset');await page.locator('#ops-aliases').fill('192.0.2.10\nfixture.example');
 await page.locator('#ops-owner').fill('Fixture platform team');await page.locator('#ops-environment').selectOption('production');await page.locator('#ops-criticality').selectOption('critical');await page.locator('#ops-exposure').selectOption('internet');
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 await page.getByRole('button',{name:'Edit / timeline',exact:true}).click();await page.getByRole('button',{name:'Split an alias · fixture.example',exact:true}).click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');assert.equal(data.operations.assets.length,2);
 await page.getByRole('button',{name:'Merge profiles',exact:true}).click();
 await page.locator('#ops-target').selectOption({label:'Fixture asset'});await page.locator('#ops-source').selectOption({label:'fixture.example'});
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');assert.equal(data.operations.assets.length,1);assert.equal(data.operations.assets[0].aliases.length,2);
 await page.getByRole('button',{name:'Edit / timeline',exact:true}).click();
 await page.getByRole('button',{name:'Unlink an address · fixture.example',exact:true}).click();
 await page.getByRole('heading',{name:'Unlink observed address',exact:true}).waitFor();
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');
 assert.deepEqual(data.operations.assets[0].aliases,['192.0.2.10']);
 assert.equal(data.operations.assets[0].history.at(-1).action,'alias_unlinked');

 await chooseTab(page,'Certificates');await page.getByText('/CN=Fixture CA',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Inspect',exact:true}).click();assert(await page.locator('dialog').isVisible());await page.keyboard.press('Escape');
 await chooseTab(page,'Event integrations');await page.getByRole('button',{name:'New subscription',exact:true}).click();
 await page.locator('#ops-name').fill('Fixture ticket automation');await page.locator('#ops-url').fill('https://example.invalid/events');await page.locator('#ops-form [name=kinds][value=finding_added]').check();
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');assert.equal(data.operations.webhooks[0].url,'');assert.equal(data.operations.webhooks[0].enabled,false);assert.equal(data.operations.deliveries.length,0);
 await chooseTab(page,'Recovery');await page.getByRole('button',{name:'Backup schedule',exact:true}).click();
 const key=path.join(directory,'scheduled-backup.key');fs.writeFileSync(key,'fixture-backup-passphrase',{mode:0o600});
 await page.locator('#ops-key_file').fill(key);await page.locator('#ops-form [name=enabled]').check();await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 await page.getByRole('button',{name:'Create encrypted backup',exact:true}).click();await page.locator('#ops-passphrase').fill('fixture-backup-passphrase');await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 data=await api('GET','/api/operations');assert.equal(data.backups.length,1);
 const downloadPromise=page.waitForEvent('download');await page.getByRole('link',{name:'Download',exact:true}).click();const downloaded=await downloadPromise;const file=await downloaded.path();assert(fs.readFileSync(file).subarray(0,8).equals(Buffer.from('CUMOBK01')));
 await page.getByRole('button',{name:'Upload encrypted backup',exact:true}).click();await page.locator('#ops-backup-file').setInputFiles({name:'fixture.cumo.enc',mimeType:'application/octet-stream',buffer:fs.readFileSync(file)});
 await page.getByText('Encrypted backup uploaded',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Verify / restore',exact:true}).first().click();await page.locator('#ops-passphrase').fill('incorrect-fixture-passphrase');await page.locator('#ops-form [type=submit]').click();await page.locator('#ops-form-error').filter({hasText:/integrity/}).waitFor();
 await page.locator('#ops-passphrase').fill('fixture-backup-passphrase');await page.locator('#ops-form [type=submit]').click();await page.getByRole('button',{name:'Restore workspace',exact:true}).waitFor();
 await page.locator('#ops-confirmation').fill('RESTORE');await page.locator('#ops-form [type=submit]').click();
 await page.locator('#ops-form-error').filter({hasText:'Fixture worker is still stopping'}).waitFor();
 assert.equal(await page.locator('#ops-form').evaluate(form=>form.__passphrase),'fixture-backup-passphrase');
 assert.equal(await page.locator('#ops-form [name=passphrase]').count(),0);
 await page.locator('#ops-form [type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
 assert.equal(await page.locator('#ops-form').evaluate(form=>form.__passphrase),'');
 await page.getByText('Workspace restored',{exact:true}).waitFor();
 data=await api('GET','/api/operations');assert(data.operations.monitors.every(m=>!m.enabled));assert.equal(data.operations.backup.enabled,false);assert(data.operations.verifications.every(v=>v.status!=='queued'));assert(data.backups.length>=3);
 const names=['Monitoring','Work queue','Asset profiles','Certificates','Recovery','Event integrations','Remediation'];
 for(const width of [1440,700,390]){await page.setViewportSize({width,height:1050});for(const name of names){await chooseTab(page,name);assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${name} overflows at ${width}`);if(width===1440)await page.screenshot({path:path.join(output,'operations-'+name.toLowerCase().replaceAll(' ','-')+'.png'),fullPage:true});}await chooseTab(page,'Monitoring');await page.screenshot({path:path.join(output,`operations-${width}.png`),fullPage:true});}
 const currentState=await api('GET','/api/state');
 await api('POST','/api/settings',{...currentState.settings,language:'tr',theme:'dark'});
 await page.reload();await page.getByRole('heading',{name:'Operasyon merkezi',exact:true}).waitFor();
 for(const name of ['İzleme','İş kuyruğu','Varlık profilleri','Sertifikalar','Kurtarma','Olay entegrasyonları','Düzeltme']){
  await chooseTab(page,name);assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Turkish ${name} overflows`);
 }
 await page.screenshot({path:path.join(output,'operations-dark-tr.png'),fullPage:true});
 assert.deepEqual(errors,[]);
 console.log('Operations browser passed: real local API monitor/case/identity/merge/split/certificate/webhook configuration, encrypted create/upload/preview/wrong-password/restore, safe restored defaults, responsive tabs, keyboard navigation and Turkish/dark appearance. No scans or deliveries started.');
 console.log('Screenshots: '+output);
}finally{if(browser)await browser.close();if(downloadServer)await new Promise(resolve=>downloadServer.close(resolve));processCli.stdin.end();processCli.kill('SIGTERM');}
})().catch(error=>{console.error(error);process.exitCode=1;});
