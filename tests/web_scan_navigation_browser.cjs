// SPDX-License-Identifier: AGPL-3.0-only
// Task workspace navigation and evidence presentation; no scan traffic is sent.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),output=fs.mkdtempSync(path.join(os.tmpdir(),'cumo-web-workspace-tabs-'));
const task=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8')).tasks[0];
const pages=Array.from({length:120},(_,index)=>({path:index?'/products/item-'+index:'/',identity_hash:'page-'+index,status:200,media_type:'text/html',kind:'page'}));
pages.push(...['masked-a','masked-b'].map(identity_hash=>({path:'/orders/{id}',identity_hash,status:403,media_type:'text/html',kind:'page'})));
const suggestions=[{origin:'https://app.fixture.test',kind:'subdomain',source:'link',source_path:'/',observations:2}];
Object.assign(task,{id:'workspace-fixture',name:'Cumo website assessment',targets:'https://fixture.test/',web_scan:true,status:'running',phase:'Web crawl',assets:[{host:'fixture.test',services:[{port:443,name:'https',web_pages:[{url:'https://fixture.test/'}],fingerprint:{web_scans:[{origin:'https://fixture.test',status:'limited',requests:134,pages,suggestions,coverage:{pending:0,failures:0,admitted:122},limitations:['Fixture coverage only']}]}}]}],findings:[{id:'fixture-finding',host:'fixture.test',port:443,title:'Fixture missing policy',severity:'medium',status:'open',finding_type:'web_policy_indicator',rule_id:'fixture-policy',evidence:'Fixture observation'}],live_scan:{tuning:{operations_per_second:20,concurrency:4},operations_per_second:3.2,in_flight:2,history:[1,3,2,4],web:[]},speed_limits:{operations_per_second:500,concurrency:50}});
const state={tasks:[task],events:[{message:'Task workspace-fixture: fixture discovery observation',timestamp:1793648828},{message:'Task other-task: unrelated event',timestamp:1793648827}],settings:{theme:'light',language:'en',scan_rate:100,socket_concurrency:16}};
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],posts=[];page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',route=>{
   const request=route.request(),pathname=new URL(request.url()).pathname;
   if(request.method()==='POST'){posts.push(pathname);return route.fulfill({json:{}});}
   if(pathname==='/api/tasks/workspace-fixture/workspace')return route.fulfill({json:{task:state.tasks[0],events:state.events.filter(event=>event.message.includes('workspace-fixture'))}});
   if(pathname==='/api/state')return route.fulfill({json:state});
   if(pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(pathname==='/'?'index.html':pathname.slice(1));
   return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#web-scan');await page.locator('.web-scan-workspace-head').waitFor();
  assert.equal(await page.locator('[role=tab]').count(),5);
  assert.equal(await page.evaluate(()=>webScanPhaseIndex({...state.tasks[0],status:'interrupted',phase:'screenshots'})),1);
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Scan in progress/);
  assert.equal(await page.locator('.web-discovery-paths li').count(),8);
  assert.match(await page.locator('.web-discovery-paths').textContent(),/403/);
  await page.evaluate(()=>{webScanUpdatedAt=Date.now()-20000;updateWebScanStatus();});
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Live updates delayed/);
  await page.evaluate(()=>{webScanUpdatedAt=Date.now();state.tasks[0].status='paused';render();});
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Scan paused/);
  await page.evaluate(()=>{state.tasks[0].status='completed';webScanUpdatedAt=Date.now()-20000;render();});
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Scan completed/);
  await page.evaluate(()=>{state.tasks[0].status='queued';state.tasks[0].waiting_reason='Loading vulnerability catalog';webScanUpdatedAt=Date.now();render();});
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Loading vulnerability catalog/);

  await page.evaluate(()=>refreshWebScanTask());
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Scan in progress/);

  await page.evaluate(()=>{state.tasks[0].status='running';render();});

  assert.equal(await page.locator('.web-scan-new-draft').getAttribute('open'),null);
  assert.equal(await page.evaluate(()=>webScanPageCount(state.tasks[0])),122,'Masked paths keep distinct observation identities');
  assert.equal(await page.locator('#web-scan-panel-overview').isVisible(),true);
  assert.equal(await page.locator('#web-scan-panel-findings').isVisible(),false);
  await page.locator('#web-scan-tab-overview').focus();await page.keyboard.press('ArrowRight');
  assert.equal(await page.locator('#web-scan-tab-findings').getAttribute('aria-selected'),'true');
  assert(await page.locator('#web-scan-panel-findings').isVisible());
  await page.locator('#web-scan-tab-structure').click();
  assert.equal(await page.locator('.web-scan-site-table tbody tr').count(),50);
  await page.locator('#web-scan-site-search').fill('/orders/');
  assert.equal(await page.locator('.web-scan-site-table tbody tr').count(),2);
  await page.locator('.web-scan-site-table [data-action=web-scan-page]').first().click();
  assert(await page.locator('#dialog').isVisible());assert.match(await page.locator('#dialog-content').textContent(),/403/);
  await page.keyboard.press('Escape');
  await page.evaluate(()=>refresh());
  assert(await page.locator('#web-scan-panel-structure').isVisible());assert.equal(await page.locator('#web-scan-site-search').inputValue(),'/orders/');
  await page.locator('#web-scan-tab-events').click();
  const events=await page.locator('#web-scan-panel-events').textContent();assert.match(events,/fixture discovery observation/);assert(!events.includes('unrelated event'));
  for(const width of [1440,1024,768,390]){
   await page.setViewportSize({width,height:1000});
   for(const tab of ['overview','findings','structure','statistics','events']){
    await page.locator('#web-scan-tab-'+tab).click();
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Overflow at ${width} in ${tab}`);
   }
   await page.locator('#web-scan-tab-overview').click();await page.screenshot({path:path.join(output,`overview-${width}.png`),fullPage:true});
  }
  await page.locator('[data-action=web-scan-suggestion]').click();
  assert(await page.locator('.web-scan-new-draft').getAttribute('open')!==null);
  assert.equal(await page.locator('#web-scan-targets').inputValue(),'https://app.fixture.test/');
  assert.deepEqual(posts,[],'Tabs, inspection and target suggestions never start scans');
  assert.deepEqual(errors,[]);
  console.log('Web scan workspace passed: five accessible tabs, retained filters, 122 distinct observations, page details, task-scoped events, passive suggestions, four widths. Screenshots: '+output);
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
