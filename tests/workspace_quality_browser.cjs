// SPDX-License-Identifier: AGPL-3.0-only
// Local fixtures only: exercise refresh races, volatile drafts and accessible evidence.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),os=require('node:os');
const root=path.resolve(__dirname,'..'),output=fs.mkdtempSync(path.join(os.tmpdir(),'cumo-quality-'));
const state={tasks:JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json')).tasks,events:[],settings:{theme:'light',language:'en'}};
const reports=[{id:'quality-ad',created_at:100,scope:'192.0.2.10',domains:['example.test'],controllers:[{address:'192.0.2.10',hostname:'dc.example.test',domain:'example.test',forest:'example.test',directory_type:'active_directory',services:{ldaps_error:'Fixture handshake unavailable'},checks:{Policy:'not_assessed'},coverage:{},root_dse:{defaultnamingcontext:['DC=example,DC=test']}}],findings:[{check_id:'policy',controller:'192.0.2.10',domain:'example.test',title:'Password policy observation',status:'risk_indicator',severity:'medium',description:'A recorded baseline requires review.',evidence:'Synthetic directory evidence',severity_reason:'A baseline indicator, not effective per-user policy.',readonly_check:'Read domain policy',impact:'Review authentication policy.',remediation:'Confirm the effective policy and approved baseline.',affected_object:'masked-object'}]}];
(async()=>{const browser=await chromium.launch({executablePath:'/usr/bin/chromium',headless:true,chromiumSandbox:true});try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}});page.setDefaultTimeout(15000);const errors=[],mutations=[];page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',async route=>{const u=new URL(route.request().url());if(route.request().method()!=='GET')mutations.push(u.pathname);
 if(u.pathname==='/api/state')return route.fulfill({json:state});if(u.pathname==='/api/ad')return route.fulfill({json:{reports,discoveries:[]}});
 if(u.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
 const file=root+'/ui/'+(u.pathname==='/'?'index.html':u.pathname.slice(1));if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});
 });
 await page.goto('http://127.0.0.1:8362/#tasks');await page.locator('#ad-scan-section>summary').click();await page.locator('#ad-form').locator('..').locator('..').locator('summary').first().click();
 await page.locator('#ad-controllers').fill('192.0.2.10 dc.example.test');await page.locator('#ad-scope').fill('192.0.2.10');await page.getByText('Optional authorized LDAP credentials',{exact:true}).click();
 await page.locator('#ad-user').fill('synthetic-reader');await page.locator('#ad-password').fill('temporary-fixture-value');await page.getByRole('heading',{name:'Scan tasks',exact:true}).click();
 await page.evaluate(()=>render());assert.equal(await page.locator('#ad-controllers').inputValue(),'192.0.2.10 dc.example.test');assert.equal(await page.locator('#ad-password').inputValue(),'temporary-fixture-value');assert(await page.locator('#ad-password').isVisible());
 assert(!await page.evaluate(()=>JSON.stringify(localStorage).includes('temporary-fixture-value')));
 await page.evaluate(async()=>{const original=api,pending=[];api=path=>path.startsWith('/api/state')?new Promise(resolve=>pending.push(resolve)):original(path);try{// refresh() first probes /api/state/revision to avoid full snapshots; this test
// orders two FULL snapshot responses, so force the refresh to skip the probe.
const older=refresh(false,true),newer=refresh(false,true);const next=JSON.parse(JSON.stringify(state));next.events=[{message:'newest-refresh'}];pending[1](next);await newer;pending[0]({...next,events:[{message:'stale-refresh'}]});await older;if(state.events[0].message!=='newest-refresh')throw Error('Stale response replaced current state');if(refreshInFlight!==0)throw Error('Refresh counter leaked');}finally{api=original;}});
 const revisionPolling=await page.evaluate(async()=>{
  const original={api,state,page,render,refreshOperations,refreshAssurance,refreshAd};
  const calls={snapshots:0,operations:0,assurance:0,ad:0};
  try{
   state={...state,revision:17,vulnerability_intel_status:{mirror:{running:false,phase:'ready'}},nuclei_status:{update:{running:false,phase:'ready',error:null,log:[],last_success:100}}};
   const runtime={nvd:state.vulnerability_intel_status.mirror,nuclei:{...state.nuclei_status.update,last_success:null}};
   api=async path=>{
    if(path==='/api/state/revision')return {revision:17,runtime};
    calls.snapshots++;return {...state,vulnerability_intel_status:{mirror:runtime.nvd},nuclei_status:{update:runtime.nuclei}};
   };
   render=()=>{};refreshOperations=()=>calls.operations++;refreshAssurance=()=>calls.assurance++;refreshAd=()=>calls.ad++;
   page='overview';await refresh();page='assurance';await refresh();page='tasks';await refresh();
   const idleSnapshots=calls.snapshots;
   runtime.nvd={running:true,phase:'downloading'};await refresh();
   const nvdObserved=state.vulnerability_intel_status.mirror.phase;
   runtime.nuclei={...runtime.nuclei,running:true,phase:'Updating templates'};await refresh();
   const nucleiObserved=state.nuclei_status.update.running;
   await refresh();
   return {idleSnapshots,snapshots:calls.snapshots,operations:calls.operations,assurance:calls.assurance,ad:calls.ad,nvdObserved,nucleiObserved};
  }finally{({api,state,page,render,refreshOperations,refreshAssurance,refreshAd}=original);}
 });
 assert.deepEqual(revisionPolling,{idleSnapshots:0,snapshots:2,operations:1,assurance:1,ad:4,nvdObserved:'downloading',nucleiObserved:true});
 await page.getByRole('button',{name:'Analyze AD findings',exact:true}).click();await page.getByRole('heading',{name:'AD findings analysis',exact:true}).waitFor();
 await page.locator('.ad-finding>summary').click();await page.evaluate(()=>render());assert.equal(await page.locator('.ad-finding').getAttribute('open'),'');
 await page.getByLabel('AD control status',{exact:true}).focus();await page.getByLabel('AD control status',{exact:true}).selectOption('risk_indicator');assert.equal(await page.evaluate(()=>document.activeElement.dataset.adAnalysisFilter),'status');
 const counts=await page.evaluate(()=>{const original=buildAnalysis;let calls=0;buildAnalysis=(...args)=>{calls++;return original(...args);};try{analysisTab='ad';analysisView();const ad=calls;calls=0;analysisTab='summary';analysisView();return {ad,network:calls};}finally{buildAnalysis=original;analysisTab='ad';render();}});assert.deepEqual(counts,{ad:0,network:1});
 for(const theme of ['light','dark'])for(const width of [1440,390]){await page.setViewportSize({width,height:1000});await page.evaluate(theme=>{state.settings.theme=theme;applyTheme();render();},theme);assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${theme} overflow ${width}`);assert(await page.locator('.skip').evaluate(el=>el.getBoundingClientRect().bottom<=0),'Skip link must stay hidden until focused');await page.screenshot({path:path.join(output,`ad-${theme}-${width}.png`),fullPage:true});}
 await page.getByRole('link',{name:'DC discovery and assessment',exact:true}).click();assert.equal(await page.locator('#ad-password').inputValue(),'');assert.equal(await page.locator('#ad-controllers').inputValue(),'');
 await page.setViewportSize({width:1440,height:1000});
 const sample=state.tasks[0];state.tasks=Array.from({length:120},(_,i)=>({...sample,id:'task-'+i,name:'Synthetic task '+i,status:i===119?'failed':'completed'}));await page.evaluate(()=>refresh());
 assert.equal(await page.locator('.task-table tbody tr').count(),50);
 await page.locator('[data-action="task-page"][data-delta="1"]').click();assert((await page.locator('.task-table tbody tr').first().textContent()).includes('Synthetic task 50'));
 await page.getByLabel('Task status',{exact:true}).selectOption('failed');assert.equal(await page.locator('.task-table tbody tr').count(),1);
 state.tasks=state.tasks.map(t=>({...t,status:'completed'}));await page.evaluate(()=>refresh());assert.equal(await page.getByLabel('Task status',{exact:true}).inputValue(),'failed');assert((await page.locator('#content').textContent()).includes('Change the search or task status filter.'));
 assert.equal(await page.evaluate(()=>date(1e99)),'—');assert((await page.evaluate(()=>date(100))).includes('1970'));
 await page.emulateMedia({reducedMotion:'reduce'});assert.equal(await page.evaluate(()=>getComputedStyle(document.documentElement).scrollBehavior),'auto');
 assert.deepEqual(errors,[]);assert.deepEqual(mutations,[]);console.log('Workspace quality passed: stale-response rejection, volatile drafts, navigation clearing, expanded evidence, keyboard focus, analysis computation counts, light/dark mobile layouts and reduced motion. No mutations.');console.log('Screenshots: '+output);
}finally{await browser.close();}})().catch(e=>{console.error(e);process.exitCode=1;});
