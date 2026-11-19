// SPDX-License-Identifier: AGPL-3.0-only
// Every origin is mocked; saved analysis is the only permitted POST.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const state={tasks:fixture.tasks,events:[],settings:{theme:'light',language:'en'},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}};
(async()=>{const browser=await chromium.launch({headless:true,chromiumSandbox:true,executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium'});try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],posts=[];let fail=false;
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',async route=>{
    const request=route.request(),url=new URL(request.url());
    if(request.method()==='POST'){
      assert.equal(url.pathname,'/api/native/saved-analysis');const body=request.postDataJSON();posts.push(body);assert(body.endpoints.length>0);assert(body.endpoints.every(e=>Object.keys(e).sort().join(',')==='host,port,task_id,transport'));
      if(fail)return route.fulfill({status:503,json:{error:'<img src=x onerror="globalThis.savedAnalysisXss=true"> Fixture unavailable'}});
      const first=body.endpoints[0],ref={selection:0,host:'<img src=x onerror="globalThis.savedAnalysisXss=true">',port:first.port,transport:first.transport};
      return route.fulfill({json:{schema:'cumo-saved-analysis-v1',calculated_at:100,scope:{selected_latest:body.endpoints.length,unmatched:1,historical_records_omitted:2},reverse_index:{total_groups:1,groups:[{port:first.port,transport:first.transport,host_count:1,endpoints:[ref]}]},duplicates:{total_groups:1,groups:[{kind:'Recorded public fingerprint',fingerprint:'a'.repeat(64),endpoint_count:2,host_count:2,endpoints:[ref]}]},nondefault_ports:{total_records:1,records:[{profile:'SSH',profile_ports:[22],endpoint:ref}]},recorded_states:{selected_latest:1,unmatched:1,groups:[{transport:first.transport,recorded_state:first.transport==='TCP'?'observed_service':'unknown',record_count:1,endpoints:[ref]}]},clock_offsets:{total_records:1,median_advertised_seconds:'-1',records:[{reported_offset_seconds:-1,endpoint:ref}]},credential_summary:{accepted_records:1,attempt_records:3,error_records:1,protocols:[{protocol:'ssh',accepted_records:1,endpoints:[ref]}]}}});
    }
    if(url.pathname==='/api/state')return route.fulfill({json:state});
    if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
    if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
    if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
    const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
    if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#analysis');
  await page.getByRole('tab',{name:'Evidence quality',exact:true}).click();
  assert.equal(await page.locator('.analysis-correlation-section').count(),0);
  await page.locator('[data-action="analysis-saved-run"]').click();await page.waitForSelector('.analysis-correlation-section');
  assert.equal(posts.length,1);assert.equal(await page.locator('.analysis-correlation-section').count(),6);
  assert.equal(await page.locator('[data-action="analysis-saved-export"]').count(),1);
  for(const theme of ['light','dark'])for(const width of [1440,390]){
    await page.setViewportSize({width,height:1000});await page.evaluate(theme=>{state.settings.theme=theme;applyTheme();render();},theme);
    await page.locator('.analysis-correlation-section').evaluateAll(nodes=>nodes.forEach(node=>node.open=true));
    assert.equal(await page.locator('.analysis-correlation-section img').count(),0);assert.equal(await page.evaluate(()=>globalThis.savedAnalysisXss===true),false);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${theme} overflow ${width}`);
    await page.evaluate(()=>{document.activeElement?.blur();window.scrollTo(0,0);});
    await page.screenshot({path:`/tmp/cumo-saved-analysis-${theme}-${width}.png`,fullPage:true});
  }
  await page.locator('.analysis-correlation-section').first().locator('summary').focus();await page.keyboard.press('Enter');assert.equal(await page.locator('.analysis-correlation-section').first().evaluate(node=>node.open),false);
  await page.evaluate(()=>{query='no-matching-target';render();});assert.equal(await page.locator('.analysis-correlation-section').count(),0);assert(await page.locator('[data-action="analysis-saved-run"]').isDisabled());
  await page.evaluate(()=>{query='';render();});fail=true;await page.locator('[data-action="analysis-saved-run"]').click();await page.waitForSelector('.analysis-saved-note[role="alert"]');
  assert.equal(await page.locator('.analysis-saved-note[role="alert"] img').count(),0);assert((await page.locator('.analysis-saved-note[role="alert"]').textContent()).includes('Fixture unavailable'));assert.equal(await page.locator('.analysis-correlation-section').count(),0);
  assert.deepEqual(errors,[]);assert.equal(posts.length,2);
  console.log('Saved analysis browser passed: read-only scoped API, six correlation groups, XSS escaping, stale-scope hiding, errors, keyboard details, JSON export control and light/dark 1440/390 layouts. All network mocked.');
}finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1;});
