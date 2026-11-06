// SPDX-License-Identifier: AGPL-3.0-only
// UI origins and review writes are mocked; no target is contacted.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),sample=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const first=structuredClone(sample.tasks[0]),second=structuredClone(first),host=first.assets[0].host;
const finding=(id,title,severity,status,extra={})=>({id,host,port:443,title,severity,status,rule_id:id,evidence:'Response-scoped fixture evidence',recommendation:'Review the evidence',finding_type:'risk_indicator',confidence:'observed',history:[],...extra});
first.id='web-current';first.name='Storefront assessment';first.status='completed';first.finished_at=1700000200;
first.findings=[finding('native-policy','Content security policy indicator','high','open',{finding_type:'web_policy_indicator',confidence:'observed_response_policy'}),finding('nuclei-xss','Nuclei · Reflected input match','critical','open',{finding_type:'nuclei_template_match',confidence:'template_match'}),finding('version-candidate','Web library version candidate','medium','resolved',{finding_type:'version_match_candidate',vulnerability_id:'CVE-2026-1234',confidence:'product_and_version_match'}),finding('native-ssh-example','Unrelated SSH behavior on port 443','high','open')];
const context=(finding,source,category)=>({finding_id:finding.id,host:finding.host,port:finding.port,source,category});
first.web_finding_contexts=[context(first.findings[0],'cumo','policy'),context(first.findings[1],'nuclei','template'),context(first.findings[2],'cumo','advisory')];
second.id='web-earlier';second.name='Earlier TLS assessment';second.status='completed';second.finished_at=1700000100;second.findings=[finding('tls-cert-expired','Certificate validity observation','medium','reviewed')];second.web_finding_contexts=[context(second.findings[0],'cumo','tls')];
const state={tasks:[first,second],events:[],settings:{theme:'light',language:'en',nuclei:{enabled:false}},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}};
const baselineTasks=structuredClone(state.tasks);
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1080}}),errors=[],posts=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',async route=>{
   const request=route.request(),url=new URL(request.url());
   if(request.method()==='POST'){
    const body=request.postDataJSON();posts.push({path:url.pathname,body});assert.equal(url.pathname,'/api/finding');
    state.tasks.find(task=>task.id===body.task_id).findings.find(finding=>finding.id===body.id).status=body.status;
    return route.fulfill({json:{ok:true}});
   }
   if(url.pathname==='/api/state')return route.fulfill({json:state});
   if(url.pathname==='/api/rules')return route.fulfill({json:[]});
   if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
   if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
   if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
   return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#web-security');
  for(const language of ['en','tr'])for(const width of [1440,390])for(const theme of ['light','dark']){
   state.settings.language=language;state.settings.theme=theme;state.tasks=structuredClone(baselineTasks);
   await page.setViewportSize({width,height:1080});
   await page.evaluate(async()=>{await refresh();page='web-security';query='';taskFilter='all';severityFilter='all';statusFilter='all';confidenceFilter='all';resetWebSecurityView();applyTheme();render();});
   await page.getByRole('heading',{name:language==='tr'?'Web güvenliği':'Web security',exact:true}).waitFor();
   assert.equal(await page.locator('.web-security-register tbody tr').count(),4);
   assert(!(await page.locator('#content').textContent()).includes('Unrelated SSH behavior'));
   assert.equal(await page.locator('.web-security-summary strong').first().textContent(),'2');
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Web view overflow');
   if(theme==='light')await page.screenshot({path:`/tmp/cumo-web-security-${language}-${width}.png`,fullPage:true});
   await page.locator('[data-action=web-security-source][data-source=nuclei]').click();assert.equal(await page.locator('.web-security-register tbody tr').count(),1);
   await page.evaluate(()=>refresh());
   assert((await page.locator('.web-security-register').textContent()).includes(language==='tr'?'Şablon eşleşmesi':'Template match'),JSON.stringify({language,width,theme,current:await page.evaluate(()=>state.settings.language),text:await page.locator('.web-security-register').textContent()}));
   await page.locator('[data-action=web-security-source][data-source=cumo]').click();await page.locator('#web-security-category').selectOption('policy');assert.equal(await page.locator('.web-security-register tbody tr').count(),1);
   await page.locator('#severity-filter').selectOption('low');assert.equal(await page.locator('.web-security-register tbody tr').count(),0);
   await page.locator('[data-action=web-security-reset]').click();await page.locator('#task-filter').selectOption('web-current');assert.equal(await page.locator('.web-security-register tbody tr').count(),3);
   await page.locator('#status-filter').selectOption('open');assert.equal(await page.locator('.web-security-register tbody tr').count(),2);
   await page.locator('#global-search:visible, #view-search:visible').fill('Content security');assert.equal(await page.locator('.web-security-register tbody tr').count(),1);
   await page.locator('[data-action=web-security-reset]').click();
   state.tasks[0].findings[0].title='<img src=x onerror="window.webUiXss=true">';await page.evaluate(()=>refresh());
   assert.equal(await page.locator('.web-security-panel img,.web-security-panel script').count(),0);assert(!await page.evaluate(()=>window.webUiXss));
   assert.equal(posts.length,0,'Read-only web filters must not send writes');
  }
  await page.locator('[data-action=web-security-scan]').click();await page.locator('#web-scan-targets').waitFor();assert.equal(await page.evaluate(()=>location.hash),'#web-scan');assert.equal(posts.length,0);await page.goto('http://127.0.0.1:8362/#web-security');await page.locator('.web-security-register').waitFor();
  for(let index=0;index<60;index++){const finding={...state.tasks[1].findings[0],id:'bulk-'+index,rule_id:'bulk-'+index,title:'Native web finding '+index,status:'open'};state.tasks[1].findings.push(finding);state.tasks[1].web_finding_contexts.push({finding_id:finding.id,host:finding.host,port:finding.port,source:'cumo',category:'web_check'});}
  await page.evaluate(async()=>{await refresh();query='';taskFilter='all';resetWebSecurityView();render();});
  assert.equal(await page.locator('.web-security-register tbody tr').count(),50);await page.locator('[data-action=web-security-page][data-page="1"]').click();assert.equal(await page.locator('.web-security-register tbody tr').count(),14);assert.equal(await page.evaluate(()=>document.activeElement?.id),'web-security-register-title');const firstRow=await page.locator('.web-security-register tbody tr').first().boundingBox();assert(firstRow.y>=0&&firstRow.y<1080,'Pagination should show the beginning of the new records');const allRowsDownload=page.waitForEvent('download');await page.locator('[data-action=web-security-export]').click();const allRowsFile=await allRowsDownload;assert.equal(fs.readFileSync(await allRowsFile.path(),'utf8').split('\r\n').length,65,'Export must include all filtered pages');await page.locator('[data-action=web-security-source][data-source=nuclei]').click();assert.equal(await page.locator('.web-security-register tbody tr').count(),1);
  state.tasks[0].findings[1].title='=1+1';state.tasks[0].findings[1].evidence='@SUM(1,2)';await page.evaluate(async()=>{await refresh();query='';taskFilter='all';resetWebSecurityView();render();});
  await page.locator('[data-action=web-security-source][data-source=nuclei]').click();
  const downloaded=page.waitForEvent('download');await page.locator('[data-action=web-security-export]').click();const download=await downloaded;
  const csv=fs.readFileSync(await download.path(),'utf8');assert.equal(download.suggestedFilename(),'cumo-web-findings.csv');assert(csv.includes("'=1+1")&&csv.includes("'@SUM"));assert(!csv.includes('Unrelated SSH behavior'));assert(!csv.includes('native-policy'));
  await page.locator('.web-security-register [data-action=finding-detail]').first().click();await page.locator('#finding-status').selectOption('reviewed');await page.locator('#finding-form [type=submit]').click();await page.waitForFunction(()=>!dialog.open);
  assert.deepEqual(posts,[{path:'/api/finding',body:{task_id:'web-current',id:'nuclei-xss',status:'reviewed'}}]);
  assert.equal(await page.locator('[data-action=web-security-source][data-source=nuclei]').getAttribute('aria-pressed'),'true');
  assert.deepEqual(errors,[]);
  console.log('Web findings browser passed: dedicated navigation, Cumo/Nuclei grouping, exact provenance, EN/TR, light/dark 1440/390 layouts, task/source/category/severity/status/search filters, escaped rows, filtered formula-safe CSV and original-record triage across authoritative API refreshes; no target I/O.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
