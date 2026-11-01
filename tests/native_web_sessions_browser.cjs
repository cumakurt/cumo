// SPDX-License-Identifier: AGPL-3.0-only
// Every origin is mocked. Session values below are synthetic privacy markers.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const task=fixture.tasks[0],asset=task.assets[0];task.status='imported';asset.services[0].port=8443;
const state={workspace:{id:'workspace-a'},tasks:[task],events:[],settings:{theme:'light',language:'en',nuclei:{enabled:false}},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}};
const base={id:'session-admin',task_id:task.id,host:asset.host,role:'admin',origin:'https://'+asset.host+':8443',root:'/app',created_at:1793240000,expires_at:1793241800,asserted_at:1793240010,generation:1,can_refresh:true,browser_journey_steps:2,state:'ready',reason:'Explicit success assertion observed',requests:3,bytes:123};
const data={reports:[],inventory:[],web_reports:[],web_sessions:[]},posts=[];
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1100}}),errors=[];let dialogs=0,delayCreate=false,releaseCreate;
  page.on('pageerror',error=>errors.push(error.message));page.on('dialog',async dialog=>{dialogs++;await dialog.dismiss();});
  await page.route('**/*',async route=>{
   const request=route.request(),url=new URL(request.url());
   if(request.method()==='POST'){
    const body=request.postDataJSON();posts.push({path:url.pathname,body});
    if(url.pathname==='/api/native/web-sessions/create'){
     if(delayCreate)await new Promise(resolve=>{releaseCreate=resolve;});
     const session={...base,id:'session-editor',role:body.role.name,can_refresh:false,browser_login_steps:body.browser_login?.steps.length||0,browser_journey_steps:body.browser_journey?.steps.length||0};data.web_sessions.push(session);return route.fulfill({json:{session,network_requests:3,bytes:123,unknown_bytes:0}});
    }
    if(url.pathname==='/api/native/web-sessions/refresh'){
     const session=data.web_sessions.find(session=>session.id===body.id);session.generation++;return route.fulfill({json:{session,network_requests:2,bytes:123,unknown_bytes:0}});
    }
    if(url.pathname==='/api/native/web-sessions/revoke'){
     const session=data.web_sessions.find(session=>session.id===body.id);session.state='revoked';return route.fulfill({json:{session}});
    }
    if(url.pathname==='/api/detection/web/assess')return route.fulfill({json:{checks:[],requests:4,bytes:123,unknown_bytes:0,transport:'native-pinned-verified-v1'}});
    throw new Error('Unexpected POST '+url.pathname);
   }
   if(url.pathname==='/api/state')return route.fulfill({json:state});
   if(url.pathname==='/api/detection')return route.fulfill({json:request.headers()['x-cumo-workspace']==='workspace-b'?{reports:[],inventory:[],web_reports:[],web_sessions:[]}:data});
   if(url.pathname==='/api/native/web-sessions')return route.fulfill({json:{sessions:request.headers()['x-cumo-workspace']==='workspace-b'?[]:data.web_sessions}});
   if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
   if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
   if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
   return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#tasks');
  for(const language of ['en','tr'])for(const width of [1440,390]){
   state.settings.language=language;data.web_sessions=[{...base},{...base,id:'session-expired',state:'expired',can_refresh:false},{...base,id:'session-escaped',state:'failed',role:'<img src=x onerror=alert(1)>',reason:'<script>alert(1)</script>'}];
   await page.setViewportSize({width,height:1100});
   await page.evaluate(({language,data})=>{state.settings.language=language;page='nvd';detectionData=data;detectionWorkspace=detectionContext();detectionLoading=false;render();},{language,data});
   await page.locator('#detection-scheme').evaluate(element=>element.closest('details').open=true);
   if(!await page.locator('.web-session-panel').evaluate(element=>element.open))await page.locator('.web-session-panel > summary').click();
   assert(await page.locator('[data-session="session-expired"][data-detection-action="session-use"]').isDisabled());
   assert(await page.locator('[data-session="session-expired"][data-detection-action="session-refresh"]').isDisabled());
   assert.equal(await page.locator('.web-session-panel img,.web-session-panel script').count(),0);assert((await page.locator('.web-session-panel').textContent()).includes(language==='tr'?'Tarayıcı akış adımları':'Browser journey steps'));
   await page.locator('#detection-roles').fill('[{"name":"viewer","cookie":"EXISTING_SAMPLE"}]');
   await page.locator('[data-session="session-admin"][data-detection-action="session-use"]').click();
   await page.waitForFunction(()=>!detectionRunning);
   let roles=JSON.parse(await page.locator('#detection-roles').inputValue());assert.deepEqual(roles,[{name:'viewer',cookie:'EXISTING_SAMPLE'},{name:'admin',session_id:'session-admin'}]);
   await page.locator('#detection-session-role').fill('editor');await page.locator('#detection-session-root').fill('/app');await page.locator('#detection-session-ttl').fill('90');
   await page.locator('#detection-session-authorization').fill('Bearer UI_PRIVATE_SAMPLE');await page.locator('#detection-session-cookie').fill('session=UI_COOKIE_SAMPLE');await page.locator('#detection-session-assert-path').fill('/app/me');await page.locator('#detection-session-marker').fill('identity:editor');
   await page.locator('#detection-session-program').evaluate(element=>element.closest('details').open=true);
   await page.locator('#detection-session-program').fill(JSON.stringify({login:[{path:'/app/login',method:'POST',encoding:'json',fields:{password:{source:'literal',value:'UI_PASSWORD_SAMPLE'}},status:200}],refresh:[],browser_login:{start:'/app/login',steps:[{type:'fill',element:{selector:'#identity'},value:{source:'literal',value:'UI_BROWSER_LOGIN_PRIVATE'}},{type:'submit',element:{selector:'#login'},permit:{path:'/app/login',encoding:'form',fields:{identity:null}}}]},browser_storage:[{area:'local',key:'access_token',value:{source:'literal',value:'UI_STORAGE_SAMPLE'}}],browser_journey:{initial:{path:'/app/',element:{selector:'#ready'}},steps:[{action:{type:'fill',element:{selector:'#search'},value:{source:'literal',value:'UI_JOURNEY_PRIVATE'}},expect:{path:'/app/',element:{selector:'#ready'}}}]},absent:['signed-out']}));
   await page.locator('[data-detection-action="session-create"]').click();await page.waitForFunction(()=>!detectionRunning);
   const creation=posts.filter(post=>post.path.endsWith('/create')).at(-1).body;assert.equal(creation.role.name,'editor');assert.equal(creation.browser_login.steps[0].value.value,'UI_BROWSER_LOGIN_PRIVATE');assert.deepEqual(creation.browser_login.steps[1].permit.fields,{identity:null});assert.equal(creation.browser_journey.steps[0].action.value.value,'UI_JOURNEY_PRIVATE');assert.equal(creation.role.authorization,'Bearer UI_PRIVATE_SAMPLE');assert.equal(creation.assertion.path,'/app/me');assert.deepEqual(creation.assertion.absent,['signed-out']);assert.equal(creation.login[0].fields.password.value,'UI_PASSWORD_SAMPLE');assert.equal(creation.browser_storage[0].value.value,'UI_STORAGE_SAMPLE');assert.equal(creation.ttl_seconds,90);assert.equal(creation.root,'/app');
   for(const id of ['authorization','cookie','marker','program'])assert.equal(await page.locator('#detection-session-'+id).inputValue(),'');
   assert(!await page.evaluate(()=>JSON.stringify(state).includes('UI_PRIVATE_SAMPLE')||JSON.stringify(state).includes('UI_COOKIE_SAMPLE')||JSON.stringify(state).includes('UI_PASSWORD_SAMPLE')||JSON.stringify(state).includes('UI_BROWSER_LOGIN_PRIVATE')));
   assert(await page.locator('[data-session="session-editor"][data-detection-action="session-refresh"]').isDisabled());assert((await page.locator('.web-session-metadata').filter({has:page.locator('[data-session="session-editor"]')}).textContent()).includes(language==='tr'?'Tarayıcı giriş adımları: 2':'Browser login steps: 2'));
   await page.locator('[data-session="session-editor"][data-detection-action="session-use"]').click();await page.waitForFunction(()=>!detectionRunning);
   roles=JSON.parse(await page.locator('#detection-roles').inputValue());assert.equal(roles.length,3);assert.equal(roles[2].session_id,'session-editor');
   await page.locator('[data-session="session-admin"][data-detection-action="session-refresh"]').click();await page.waitForFunction(()=>!detectionRunning);assert.deepEqual(posts.filter(post=>post.path.endsWith('/refresh')).at(-1).body,{id:'session-admin'});
   const preparedCount=posts.length;
   await page.locator('[data-session="session-admin"][data-detection-action="session-scan"]').click();
   assert.equal(posts.length,preparedCount);
   assert.equal(await page.locator('#scan-targets').inputValue(),base.origin+'/app');
   assert.equal(await page.locator('#scan-ports').inputValue(),'8443');
   let native=await page.evaluate(()=>nativeWebScanOptions(scanFormData(document.getElementById('scan-form'))));
   assert.deepEqual(native.sessions,[{id:'session-admin',role:'admin'}]);assert.equal(native.browser.enabled,false);
   assert(await page.locator('[name=advanced_udp]').isDisabled());assert(!await page.locator('[name=advanced_udp]').isChecked());assert(!await page.locator('[name=native_web_browser_enabled]').isDisabled());assert(await page.locator('[name=native_web_enabled]').isDisabled());
   await page.locator('[data-action=scan-step-next]').click();await page.locator('[data-action=scan-step-next]').click();
   await page.locator('.native-session-load').click();await page.waitForFunction(()=>document.querySelectorAll('[data-native-session]').length>=3);
   assert(await page.locator('[data-native-session="session-expired"]').isDisabled());
   await page.locator('[data-native-session="session-editor"]').check();
   native=await page.evaluate(()=>nativeWebScanOptions(scanFormData(document.getElementById('scan-form'))));assert.equal(native.sessions.length,2);assert.equal(native.max_pages,8);assert.equal(native.max_requests,12);
   await page.locator('.native-browser-options > summary').click();await page.locator('[name=native_web_browser_enabled]').check();native=await page.evaluate(()=>nativeWebScanOptions(scanFormData(document.getElementById('scan-form'))));assert.equal(native.browser.enabled,true);assert.equal(native.sessions.length,2);assert.equal(await page.locator('[name=native_web_browser_states]').getAttribute('min'),'3');assert.equal(await page.locator('[name=native_web_browser_events]').getAttribute('min'),'48');assert.equal(await page.locator('[name=native_web_browser_cpu_seconds]').getAttribute('min'),'3');assert.equal(await page.locator('[name=native_web_requests]').inputValue(),'12');
   await page.locator('[data-action=scan-step-next]').click();assert((await page.locator('.native-web-review').textContent()).includes('session-admin'));assert((await page.locator('.native-web-review').textContent()).includes('session-editor'));
   await page.keyboard.press('Escape');
   // Revocation stays usable while another detection operation owns the normal busy UI.
   await page.evaluate(()=>{detectionRunning=true;});await page.locator('[data-session="session-admin"][data-detection-action="session-revoke"]').click();
   await page.waitForFunction(()=>document.querySelector('[data-session="session-admin"][data-detection-action="session-use"]').disabled);
   await page.evaluate(()=>{detectionRunning=false;});assert.deepEqual(posts.filter(post=>post.path.endsWith('/revoke')).at(-1).body,{id:'session-admin'});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Session panel overflows');
  }
  // A focused old form cannot be re-labeled with a newly selected workspace.
  assert(await page.evaluate(()=>{try{privateDetectionJson('{"value":"PRIVATE_PARSE_SAMPLE"','Invalid private JSON');return false;}catch(error){return error.message==='Invalid private JSON'&&!error.message.includes('PRIVATE_PARSE_SAMPLE');}}));
  await page.locator('#detection-session-authorization').fill('Bearer OLD_WORKSPACE_SAMPLE');
  await page.evaluate(()=>{adoptWorkspace('workspace-b');});
  assert(await page.evaluate(()=>captureDetectionDraft()===null));
  const count=posts.length;
  assert(await page.evaluate(()=>{try{createWebSession();return false;}catch{return true;}}));assert.equal(posts.length,count);
  await page.evaluate(()=>{render();});
  assert.equal(await page.locator('#detection-session-authorization').inputValue(),'');assert.equal(await page.locator('#detection-roles').inputValue(),'');
  // A creation already in flight stays in its original workspace when its reply is late.
  await page.evaluate(data=>{adoptWorkspace('workspace-a');detectionData=data;detectionWorkspace=detectionContext();render();},data);
  await page.locator('#detection-scheme').evaluate(element=>element.closest('details').open=true);
  if(!await page.locator('.web-session-panel').evaluate(element=>element.open))await page.locator('.web-session-panel > summary').click();
  for(const [name,value] of [['role','editor'],['root','/app'],['authorization','Bearer LATE_REPLY_SAMPLE'],['assert-path','/app/me'],['marker','identity:editor']])await page.locator('#detection-session-'+name).fill(value);
  delayCreate=true;const pending=page.waitForRequest(request=>request.url().endsWith('/api/native/web-sessions/create'));
  await page.locator('[data-detection-action="session-create"]').click();await pending;
  await page.evaluate(()=>{adoptWorkspace('workspace-b');render();});
  assert.equal(typeof releaseCreate,'function');releaseCreate();await page.waitForFunction(()=>!detectionRunning);
  assert.equal(await page.locator('#detection-session-authorization').inputValue(),'');
  assert(await page.evaluate(()=>detectionContext()==='workspace-b'&&!detectionMessage.includes('session-editor')&&!(detectionData?.web_sessions||[]).length));
  assert(!posts.some(post=>post.path==='/api/tasks'));assert.equal(dialogs,0);assert.deepEqual(errors,[]);
  console.log('Native session browser passed: EN/TR 1440/390, explicit create/assertion/program, secret input clearing, preserved role selections, scoped references, unavailable actions, refresh, concurrent revoke, escaped metadata and workspace draft/late-reply isolation; all network mocked.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
