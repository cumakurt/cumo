// SPDX-License-Identifier: AGPL-3.0-only
// Browser contracts with all origins mocked; no target probes are sent.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const task=fixture.tasks[0],asset=task.assets[0],port=asset.services[0].port;
const row={id:'host-fixture',title:'Host-scoped fixture',status:'observed',severity:'info',evidence:'<img src=x onerror=alert(1)>',details:{'Observed values':['fixture advertisement']},recommendation:'Review fixture'};
asset.discovery={...(asset.discovery||{}),host_checks:[row]};
task.advanced={...(task.advanced||{}),extended_checks:true,discovery_profile:'etcd',execution_checks:true,execution_command:'not-forwarded'};
asset.services[0].fingerprint={...(asset.services[0].fingerprint||{}),identity_evidence:[{source:'fixture-api',product:'etcd',protocol:'etcd HTTP API',version:'3.5.17',hostname:'<img src=x onerror=alert(1)>'}]};
task.assets.push({host:'local-link:fixture0',services:[{port:0,protocol:'udp',basis:'local_broadcast_discovery',fingerprint:{protocol_checks:[{...row,title:'Legacy link fixture'}]}}],discovery:{},tags:'',notes:''});
const state={tasks:fixture.tasks,events:[],settings:{theme:'light',language:'en'},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}};
(async()=>{
const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}}),posts=[],errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());
  if(request.method()==='POST'){
   posts.push({path:url.pathname,body:request.postDataJSON()});
   if(url.pathname==='/api/native/prepare-sap-ports')return route.fulfill({json:{ports:[3200,3300,50013,50014],port_expression:'3200,3300,50013,50014',network_requests:0,task_created:false}});
   if(url.pathname==='/api/tasks')return route.fulfill({json:{id:task.id}});
   assert.equal(url.pathname,'/api/scan/preview');return route.fulfill({json:{targets:1,preflight:{effective_mode:'socket',warnings:[]}}});
  }
  if(url.pathname==='/api/state')return route.fulfill({json:state});
  if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
  if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
  if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
  const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
  if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});
  return route.fulfill({json:{}});
 });
 await page.goto('http://127.0.0.1:8362/#tasks');
 await page.getByRole('button',{name:'New scan',exact:true}).first().click();
 await page.locator('#scan-name').fill('Additional profile fixture');await page.locator('#scan-targets').fill('127.0.0.1');
 await page.locator('[data-action="scan-step-next"]').click();await page.locator('.advanced-options summary').click();
 // extended_checks defaults to on in both the Rust defaults and this form, so the dependent
 // profile field starts enabled. Establish the negative baseline explicitly instead of
 // asserting a state that contradicts the shipped default.
 await page.locator('[name=advanced_extended_checks]').uncheck();
 assert(await page.locator('[name=advanced_discovery_profile]').isDisabled());
 await page.locator('[name=advanced_extended_checks]').check();
 await page.locator('[name=advanced_discovery_profile]').selectOption('sapcontrol');
 await page.locator('[name=advanced_sap_control]').check();await page.locator('[name=advanced_arp_discovery]').check();
 await page.locator('[name=advanced_dns_zone]').fill('example.test');await page.locator('[name=advanced_dns_record_types]').fill('MX,TXT,CNAME');
 await page.locator('.sap-port-planner summary').click();const before=await page.locator('#scan-ports').inputValue();
 await page.locator('[data-sap=instances]').fill('00-01');await page.locator('[data-sap=preview]').click();
 await page.waitForFunction(()=>document.querySelector('[data-sap=output]').value.includes('50013'));
 assert.equal(await page.locator('#scan-ports').inputValue(),before,'preview must not apply ports');
 await page.locator('[data-sap=apply]').click();assert.equal(await page.locator('#scan-ports').inputValue(),'3200,3300,50013,50014');
 await page.getByRole('button',{name:'Preview scan capabilities',exact:true}).click();
 await page.waitForFunction(()=>document.querySelector('.native-preflight-result').textContent.includes('SOCKET'));
 const request=posts.find(p=>p.path==='/api/scan/preview').body;
 assert.equal(request.advanced.discovery_profile,'sapcontrol');assert.equal(request.advanced.sap_control,true);assert.equal(request.advanced.arp_discovery,true);
 assert.deepEqual(request.advanced.dns_record_types,['MX','TXT','CNAME']);assert.equal(request.advanced.dns_zone,'example.test');
 await page.getByRole('button',{name:'Cancel',exact:true}).click();
 await page.evaluate(()=>{location.hash='#assets';});await page.getByRole('heading',{name:'Local-link observations',exact:true}).waitFor();
 assert((await page.locator('.panel').last().textContent()).includes('Legacy link fixture'));
 assert((await page.locator('.panel').last().textContent()).includes('Local-link observations'));
 const csv=await page.evaluate(()=>{let result='';const original=download;try{download=(_name,_type,content)=>{result=content;};exportCsv();}finally{download=original;}return result;});
 assert(csv.includes('Legacy link fixture'));assert(csv.includes('LINK'));assert(!csv.includes('local-link:fixture0,TCP,0'));
 const matchesIdentity=await page.evaluate(()=>{const previous=query;query='etcd';const result=assets().filter(a=>matches(...assetSearchValues(a))).length;query=previous;return result;});assert(matchesIdentity>0);

 for(const width of [1440,390]){
  await page.setViewportSize({width,height:1000});
  await page.evaluate(({id,host,port})=>assetDetail(id,host,port,'discovery'),{id:task.id,host:asset.host,port});
  assert((await page.locator('#dialog-content').textContent()).includes('Host-scoped fixture'));
  assert.equal(await page.locator('#dialog-content .native-check img').count(),0);await page.getByRole('button',{name:'Close',exact:true}).last().click();
  await page.evaluate(({id,host,port})=>assetDetail(id,host,port,'fingerprint'),{id:task.id,host:asset.host,port});
  assert((await page.locator('#dialog-content').textContent()).includes('fixture-api'));
  assert.equal(await page.locator('#dialog-content h3:has-text("Identity evidence sources")').count(),1);
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await page.getByRole('button',{name:'Close',exact:true}).last().click();
 }
 assert(posts.every(p=>['/api/scan/preview','/api/native/prepare-sap-ports'].includes(p.path)));
 await page.evaluate(({id,host,port})=>assetDetail(id,host,port,'fingerprint'),{id:task.id,host:asset.host,port});
 await page.getByRole('button',{name:'Analyze port again',exact:true}).click();
 await page.waitForFunction(()=>document.querySelector('#dialog-content').textContent.includes('Discovery task details'));
 const reanalysis=posts.find(p=>p.path==='/api/tasks');assert(reanalysis);assert.equal(reanalysis.body.advanced.discovery_profile,'etcd');assert.equal(reanalysis.body.advanced.extended_checks,true);assert.equal(reanalysis.body.advanced.execution_checks,undefined);assert.equal(reanalysis.body.advanced.execution_command,undefined);
 await page.evaluate(()=>dialog.close());
 await page.evaluate(()=>{state.settings.language='tr';render();});
 assert((await page.locator('main').textContent()).includes('Yerel ağ gözlemleri'));
 assert.deepEqual(errors,[]);assert.equal(posts.filter(p=>p.path==='/api/tasks').length,1);
 console.log('Additional discovery browser passed: profile serialization, disabled controls, SAP preview/apply, host/link separation, sourced identity, escaping, TR localization and 1440/390 layouts. All network mocked.');
}finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
