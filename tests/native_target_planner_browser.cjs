// SPDX-License-Identifier: AGPL-3.0-only
// All origins are mocked. Only offline preparation POSTs are allowed.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
(async()=>{const browser=await chromium.launch({headless:true,chromiumSandbox:true,executablePath:process.env.CUMO_CHROMIUM||undefined});try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],posts=[];let failure=false,delay=false,release;
 page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',async route=>{
  const req=route.request(),url=new URL(req.url());
  if(req.method()==='POST'){
   assert.equal(url.pathname,'/api/native/prepare-targets');const body=req.postDataJSON();posts.push(body);
   if(delay)await new Promise(resolve=>{release=resolve;});
   if(failure)return route.fulfill({status:400,json:{error:'<img src=x onerror="window.plannerXss=true"> Invalid XML'}});
   return route.fulfill({json:{targets:['2001:db8::2'],excluded:1,duplicates:1,network_requests:0,task_created:false,limitations:['Fixture candidates only']}});
  }
  if(url.pathname==='/api/state')return route.fulfill({json:{tasks:[],events:[],settings:{theme:'light',language:'en'},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}}});
  if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
  if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
  if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
  const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
  if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});
 });
 await page.goto('http://127.0.0.1:8362/#tasks');await page.getByRole('button',{name:'New scan',exact:true}).first().click();
 const panel=page.locator('.native-target-planner');await panel.locator('summary').click();
 const preview=panel.locator('[data-plan=preview]'),apply=panel.locator('[data-plan=apply]'),output=panel.locator('[data-plan=output]'),status=panel.locator('[data-plan=status]');
 await page.locator('#scan-targets').fill('192.0.2.1');
 for(const [mode,prefix,values] of [['xml','','<scan/>'],['observed_path','','{"status":"partial","target":"192.0.2.1","port":33434,"hops":[]}'],['ipv6_eui64','2001:db8::/64','00:11:22:33:44:55'],['ipv4_in_ipv6','2001:db8::/96','192.0.2.1'],['ipv6_suffixes','2001:db8::/64','dead:beef']]){
  await panel.locator('[data-plan=mode]').selectOption(mode);if(prefix)await panel.locator('[data-plan=prefix]').fill(prefix);
  await panel.locator('[data-plan=values]').fill(values);assert(await apply.isDisabled());await preview.click();
  await page.waitForFunction(()=>document.querySelector('[data-plan=output]').value==='2001:db8::2');
  assert.equal(posts.at(-1).mode,mode);assert.equal(posts.at(-1).prefix,prefix);assert.equal(posts.at(-1).values,values);
  assert(await status.innerText().then(s=>s.includes('1 excluded')));
 }
 await apply.click();assert.equal(await page.locator('#scan-targets').inputValue(),'192.0.2.1\n2001:db8::2');assert(await apply.isDisabled());
 // A changed input invalidates an in-flight preview and cannot re-enable Apply.
 delay=true;await preview.click();await page.waitForFunction(()=>document.querySelector('[data-plan=preview]').disabled);
 while(!release)await new Promise(resolve=>setTimeout(resolve,10));
 await panel.locator('[data-plan=values]').fill('3');release();delay=false;
 await page.waitForFunction(()=>!document.querySelector('[data-plan=preview]').disabled);
 assert.equal(await output.inputValue(),'');assert(await apply.isDisabled());
 failure=true;await preview.click();await page.waitForFunction(()=>document.querySelector('[data-plan=status]').textContent.includes('Invalid XML'));
 assert.equal(await panel.locator('img').count(),0);assert.equal(await page.evaluate(()=>window.plannerXss),undefined);
 assert.equal(await page.locator('#scan-targets').inputValue(),'192.0.2.1\n2001:db8::2');
 for(const width of [1440,390]){await page.setViewportSize({width,height:1000});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));}
 assert.deepEqual(errors,[]);console.log('Offline target planner browser contract passed: five modes, explicit apply, stale response, escaped errors and responsive scope.');
 }finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1;});
