// SPDX-License-Identifier: AGPL-3.0-only
// Exercise the actual scan wizard with mocked API/network at desktop and mobile sizes.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage(),posts=[],errors=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',async route=>{
   const request=route.request(),url=new URL(request.url());
   if(request.method()==='POST'){
    posts.push({path:url.pathname,body:request.postDataJSON()});
    if(url.pathname==='/api/tasks')return route.fulfill({json:{id:'selection-fixture'}});
    assert.equal(url.pathname,'/api/scan/preview');return route.fulfill({json:{targets:1,retry_limit:1,preflight:{effective_mode:'socket',warnings:[]}}});
   }
   if(url.pathname==='/api/state')return route.fulfill({json:{tasks:[],events:[],settings:{theme:'light',language:'en',scan_mode:'socket'},custom_rules:[]}});
   if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
   if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
   if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});
   return route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#tasks');
  const input=name=>page.locator('#scan-form [name="'+name+'"]');
  for(const language of ['en','tr'])for(const width of [1440,390]){
   await page.setViewportSize({width,height:1000});
   await page.evaluate(language=>{state.settings.language=language;newScan();},language);
   await input('name').fill('Default fixture');await input('targets').fill('192.0.2.1');
   await page.locator('[data-action=scan-step-next]').click();
   assert.equal(await page.locator('.preset.active').getAttribute('data-preset'),'Default');
   await page.locator('.advanced-options summary').click();
   for(const name of ['advanced_tcp']){assert(await input(name).isChecked());assert(await input(name).isDisabled());}
   // UDP discovery is an explicit opt-in; the Default TCP profile must not enable it.
   assert(!(await input('advanced_udp').isChecked()));assert(await input('advanced_udp').isEnabled());
   for(const protocol of ['HTTP','HTTPS','RDP','VNC']){
    const locked=page.locator('[data-mandatory-detection="'+protocol+'"]');assert(await locked.isChecked());assert(await locked.isDisabled());
   }
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Expanded discovery settings overflow');
   await page.screenshot({path:`/tmp/cumo-scan-selection-${language}-${width}.png`,fullPage:true});
   const defaults=await page.evaluate(()=>({tcp:[...scanPortNumbers(presets.Default)],udp:[...scanPortNumbers(document.querySelector('[name=advanced_udp_ports]').value)]}));
   assert.equal(defaults.tcp.length,1000);assert.deepEqual([...defaults.udp].sort((a,b)=>a-b),[53,123,161]);
   for(const port of [80,443,3389,5900,8080,8443])assert(defaults.tcp.includes(port));
   await page.locator('.native-preflight-refresh').click();
   await page.waitForFunction(()=>document.querySelector('.native-preflight-result').textContent.includes('SOCKET'));
   const preview=posts.at(-1).body;assert(preview.advanced.tcp);assert(!preview.advanced.udp);
   assert.equal(preview.ports,await input('ports').inputValue());assert.equal(preview.advanced.udp_ports,await input('advanced_udp_ports').inputValue());
   assert(!preview.advanced.extended_checks);assert(!preview.advanced.execution_checks);assert(!preview.audit.enabled);
   const udpBefore=await input('advanced_udp_ports').inputValue();
   await page.locator('[data-preset=Minimal]').click();
   assert.equal(await input('advanced_udp_ports').inputValue(),udpBefore);assert(!(await input('advanced_udp').isChecked()));
   await input('advanced_udp').check();
   await input('advanced_tcp').uncheck();assert(await input('advanced_udp').isDisabled());assert(await input('advanced_afp_guest_inventory').isDisabled());
   await input('advanced_tcp').check();await input('advanced_extended_checks').check();
   await input('advanced_afp_guest_inventory').check();assert(await input('advanced_tcp').isDisabled());assert(await input('advanced_extended_checks').isDisabled());
   await input('advanced_afp_guest_inventory').uncheck();assert(await input('advanced_tcp').isEnabled());assert(await input('advanced_extended_checks').isEnabled());
   await input('advanced_dns_zone').fill('example.test');await input('advanced_dns_record_types').fill('MX,TXT');assert(await input('advanced_dns_zone').isDisabled());
   const fields=await page.evaluate(()=>nativeScanOptions(scanFormData(document.getElementById('scan-form'))));
   assert.equal(fields.dns_zone,'example.test');assert.deepEqual(fields.dns_record_types,['MX','TXT']);assert(fields.extended_checks);
   await input('advanced_dns_record_types').fill('');await input('advanced_dns_zone').fill('');
   await input('advanced_discovery_profile').selectOption('sapcontrol');assert(await input('advanced_sap_control').isChecked());assert(await input('advanced_sap_control').isDisabled());
   const sap=await page.evaluate(()=>nativeScanOptions(scanFormData(document.getElementById('scan-form'))));assert(sap.sap_control);assert.equal(sap.discovery_profile,'sapcontrol');
   await input('advanced_discovery_profile').selectOption('');await input('advanced_sap_control').uncheck();
   await input('advanced_udp_ports').fill('60000-60127');assert(await page.locator('[data-preset=Default]').isEnabled());assert.equal(await input('advanced_udp_ports').inputValue(),'60000-60127');
   await input('advanced_udp_ports').fill('53,123');assert(await page.locator('[data-preset=Default]').isEnabled());await page.locator('[data-preset=Default]').click();
   // Switching back to the Default TCP profile keeps the explicit UDP opt-in intact;
   // clear it here so the remaining steps start from the default scan shape.
   assert(await input('advanced_udp').isChecked());await input('advanced_udp').uncheck();
   await input('advanced_host_liveness').check();await page.locator('[data-action=scan-step-next]').click();assert(await input('ad_discovery').isDisabled());
   await page.locator('[data-action=scan-step-back]').click();await input('advanced_host_liveness').uncheck();await page.locator('[data-action=scan-step-next]').click();
   await input('ad_discovery').check();
   await page.locator('[data-action=scan-step-back]').click();assert(await input('advanced_host_liveness').isDisabled());assert(!(await input('advanced_host_liveness').isChecked()));
   const ad=await page.evaluate(()=>({advanced:nativeScanOptions(scanFormData(document.getElementById('scan-form'))),ad:scanFormData(document.getElementById('scan-form')).has('ad_discovery')}));assert(ad.ad);assert(ad.advanced.tcp);assert(!ad.advanced.udp);assert(!ad.advanced.host_liveness);
   await page.locator('[data-action=scan-step-next]').click();await input('ad_discovery').uncheck();
   await input('audit_enabled').check();await input('audit_factory_defaults').uncheck();
   await page.locator('[data-action=scan-step-back]').click();await input('advanced_smb_service_inventory').check();
   await page.locator('[data-action=scan-step-next]').click();assert(await input('audit_enabled').isDisabled());assert(await input('audit_factory_defaults').isDisabled());assert(!(await input('audit_factory_defaults').isChecked()));
   await page.locator('[data-action=scan-step-back]').click();await input('advanced_smb_service_inventory').uncheck();
   await page.locator('[data-action=scan-step-next]').click();await input('audit_enabled').uncheck();await page.locator('[data-action=scan-step-next]').click();
   assert((await page.locator('#scan-review').textContent()).includes('HTTP · HTTPS · RDP · VNC'));
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   await page.locator('#scan-form [type=submit]').click();await page.waitForFunction(()=>!dialog.open);
   const submission=posts.at(-1);assert.equal(submission.path,'/api/tasks');assert(submission.body.advanced.tcp);assert(!submission.body.advanced.udp);assert.equal(submission.body.advanced.udp_ports,'53,123,161');
  }
  // The user-facing New scan action, rather than just newScan(), also selects Default.
  await page.evaluate(()=>{state.settings.language='en';render();});
  await page.locator('[data-action=new-scan]').first().click();assert.equal(await page.locator('.preset.active').getAttribute('data-preset'),'Default');
  assert.deepEqual(errors,[]);
  console.log('Scan selection browser passed: Default TCP/UDP, dependency locks, conflicts, retained FormData, mandatory detection, preview/enqueue parity, EN/TR and 1440/390 layouts.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
