// SPDX-License-Identifier: AGPL-3.0-only
// Exercise the actual scan form; API requests are mocked and no workers start.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
(async()=>{const browser=await chromium.launch({headless:true,chromiumSandbox:true,executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium'});try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],tasks=[];
 page.on('pageerror',error=>errors.push(error.message));
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());assert.equal(url.origin,'http://127.0.0.1:8362');
  if(request.method()==='POST'){
   assert.equal(url.pathname,'/api/tasks');const body=request.postDataJSON();tasks.push(body);
   return route.fulfill({json:{id:'inventory-fixture-'+tasks.length}});
  }
  if(url.pathname==='/api/state')return route.fulfill({json:{tasks:[],events:[],settings:{theme:'light',language:'en'},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}}});
  if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
  if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
  if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
  const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
  if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});
 });
 await page.goto('http://127.0.0.1:8362/#tasks');
 for(const flag of ['smb_service_inventory','omp_target_inventory','metasploit_info_inventory','ordinary']){
  await page.getByRole('button',{name:'New scan',exact:true}).first().click();
  await page.locator('#scan-name').fill('Inventory form fixture');await page.locator('#scan-targets').fill('192.0.2.10');
  await page.locator('[data-action=scan-step][data-step="2"]').click();
  await page.locator('#scan-audit-enabled').check();await page.locator('#audit-dictionary-source').selectOption('custom');
  await page.locator('#audit-users').fill('fixture-user');await page.locator('#audit-password').fill('fixture-only');
  assert(await page.locator('#audit-factory-defaults').isChecked());
  if(flag!=='ordinary')await page.locator('#audit-factory-defaults').uncheck();
  await page.locator('[data-action=scan-step][data-step="1"]').click();await page.locator('#scan-ports').fill('445,9390');
  if(flag!=='ordinary'){
   await page.locator('.advanced-options > summary').click();
   await page.locator('[name=advanced_extended_checks]').check();await page.locator('[name=advanced_'+flag+']').check();
   if(flag==='smb_service_inventory'){
    await page.locator('[name=advanced_http_readonly_vulnerability_checks]').check();
    await page.locator('[name=advanced_http_put_probe]').check();
    await page.locator('#advanced-http-put-path').fill('/cumo_put_probe.txt');
    await page.locator('[name=advanced_http_mutation_checks]').check();
    await page.locator('[name=advanced_udp]').check();await page.locator('[name=advanced_udp_ports]').fill('123,5060,34964');
    await page.locator('[name=advanced_profinet_cm_lookup]').check();
    await page.locator('#advanced-pjl-ready-message').fill('probe');
    await page.locator('[name=advanced_ntp_monitor_inventory]').check();
    await page.locator('#advanced-sip-users').fill('operator\nsupport');
    await page.locator('#advanced-kerberos-realm').fill('LAB.EXAMPLE');
    await page.locator('#advanced-kerberos-users').fill('operator');
    await page.locator('#advanced-oracle-sid').fill('ORCL');
    await page.locator('#advanced-oracle-users').fill('scott');
    await page.locator('#advanced-domino-users').fill('Patrik Karlsson');
   }
  }
  await page.locator('[data-action=scan-step][data-step="3"]').click();
  if(flag!=='ordinary'){
   // Tamper with the locked field to exercise the original defensive submit guard.
   await page.locator('#audit-factory-defaults').evaluate(input=>{input.checked=true;});
   const before=tasks.length;await page.locator('#scan-form [type=submit]').click();
   await page.waitForFunction(()=>document.getElementById('scan-error').textContent.includes('Turn off factory-default'));
   assert.equal(tasks.length,before);await page.locator('[data-action=scan-step][data-step="2"]').click();
   await page.locator('#audit-factory-defaults').evaluate(input=>{input.checked=false;input.dispatchEvent(new Event('change',{bubbles:true}));});await page.locator('[data-action=scan-step][data-step="3"]').click();
  }
  const count=tasks.length;await page.locator('#scan-form [type=submit]').click();
  await page.waitForFunction(()=>!document.querySelector('dialog[open] #scan-form'),undefined,{timeout:10000});
  assert.equal(tasks.length,count+1);const body=tasks.at(-1);
  assert.equal(body.audit.enabled,true,'inventory fixture must retain its audit prerequisite');
  assert.equal(body.audit.factory_defaults,flag==='ordinary');assert.deepEqual(body.audit.usernames,['fixture-user']);assert.deepEqual(body.audit.passwords,['fixture-only']);
  if(flag!=='ordinary')assert.equal(body.advanced[flag],true);
  if(flag==='ordinary'){assert.equal(body.advanced.ntp_monitor_inventory,false);assert.equal(body.advanced.http_put_probe,false);assert.equal(body.advanced.http_put_path,'');assert.equal(body.advanced.http_mutation_checks,false);assert.equal(body.advanced.pjl_ready_message,'');assert.deepEqual(body.advanced.sip_user_candidates,[]);assert.deepEqual(body.advanced.kerberos_user_candidates,[]);assert.equal(body.advanced.kerberos_realm,'');assert.equal(body.advanced.oracle_sid,'');assert.deepEqual(body.advanced.oracle_user_candidates,[]);assert.deepEqual(body.advanced.domino_user_candidates,[]);}
  if(flag==='smb_service_inventory'){
   assert.equal(body.advanced.http_readonly_vulnerability_checks,true);assert.equal(body.advanced.http_put_probe,true);assert.equal(body.advanced.http_put_path,'/cumo_put_probe.txt');assert.equal(body.advanced.http_mutation_checks,true);assert.equal(body.advanced.pjl_ready_message,'probe');assert.equal(body.advanced.profinet_cm_lookup,true);assert.equal(body.advanced.udp_ports,'123,5060,34964');
   assert.equal(body.advanced.ntp_monitor_inventory,true);assert.deepEqual(body.advanced.sip_user_candidates,['operator','support']);
   assert.equal(body.advanced.kerberos_realm,'LAB.EXAMPLE');assert.deepEqual(body.advanced.kerberos_user_candidates,['operator']);
   assert.equal(body.advanced.oracle_sid,'ORCL');assert.deepEqual(body.advanced.oracle_user_candidates,['scott']);
   assert.deepEqual(body.advanced.domino_user_candidates,['Patrik Karlsson']);
  }
 }
 assert.deepEqual(errors,[]);console.log('Inventory form passed: explicit factory-default control, reachable SCMR/manager tasks, ordinary defaults and Advanced option serialization.');
 }finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1;});
