// SPDX-License-Identifier: AGPL-3.0-only
// Browser contracts with all origins mocked; no target probes are sent.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const task=fixture.tasks[0],asset=task.assets[0],port=asset.services[0].port;
asset.services[0].fingerprint={...(asset.services[0].fingerprint||{}),web_scans:[{version:1,origin:'http://fixture.test',root:'',status:'limited',requests:1,bytes:123,blocked:2,limitations:['Static discovery; JavaScript unassessed'],surfaces:[{path:'/<img src=x onerror=alert(1)>',source:'form',method:'POST',inputs:['password'],password:true}],pages:[{path:'/',status:200,media_type:'text/html',depth:0,bytes:123,body_hash:'a'.repeat(64),body_complete:true,checks:[{id:'native-http-cookie-policy',title:'Cookie protection attribute assessment',status:'risk_indicator',severity:'low',evidence:'No cookie values retained',recommendation:'Review cookie policy',details:{}}]}]}]};
task.advanced={...(task.advanced||{}),web_scanner:{enabled:true,max_pages:4,max_requests:6,max_depth:1,max_bytes:262144,max_seconds:10}};
const checkpoint={version:1,origin:'http://fixture.test:'+port,root:'/app',policy_hash:'b'.repeat(64),omitted:0,seen:['c'.repeat(64)],pending:[{path:'/app/next',depth:1,source:'link'}],templates:{'/app/next':1},queries:{}};
asset.services[0].fingerprint.web_scans[0].version=2;asset.services[0].fingerprint.web_scans[0].origin=checkpoint.origin;asset.services[0].fingerprint.web_scans[0].root=checkpoint.root;asset.services[0].fingerprint.web_scans[0].checkpoint=checkpoint;asset.services[0].fingerprint.web_scans[0].coverage={pending:1,candidates:2,duplicates:1};
const catalog={version:1,dialect:'openapi-3',source_path:'/app/openapi.json',blocked_refs:1,omitted:0,notes:['Remote references not fetched'],operations:[{protocol:'openapi',kind:'http',method:'GET',path:'/app/users/{id}',name:'getUser',security:'public',inputs:[{name:'id',location:'path',required:true,schema:{kind:'integer',format:'int64',nullable:false,minimum:1,maximum:null,min_length:null,max_length:null,min_items:null,max_items:null,pattern_present:false,enum_count:0,example_kinds:['number'],properties:0,complete:true}}],content_types:[],requires_body:false,server_kind:'relative',server_origin_hash:'',complete:true}]};
asset.services[0].fingerprint.web_scans[0].api={documents:[{path:'/app/openapi.json',dialect:'openapi-3',operations:1,blocked_refs:1,omitted:0,notes:[]}],operations:[{key:'a'.repeat(64),declaration:{...catalog.operations[0],name:'<img src=x onerror=alert(1)>'},sources:['/app/openapi.json'],state:'response_observed',reason:'response_only',status_code:200}],omitted:0};
const browserDefaults={enabled:false,max_states:4,max_interactions:4,max_events:128,settle_ms:300,max_resource_bytes:262144,max_memory_mib:1536,max_cpu_seconds:10};
asset.services[0].fingerprint.web_scans.push({version:4,origin:'https://fixture.test:'+port,root:'/app',status:'limited',requests:1,bytes:123,blocked:0,limitations:[],surfaces:[],pages:[],coverage:{},browser:{version:1,status:'limited',isolation:'unix-ipc-only',requests:1,bytes:123,peak_memory_mib:800,cpu_ms:1234,interactions:1,omitted_events:0,limitations:['Anonymous browser discovery'],states:[{sequence:1,id:'c'.repeat(64),source:'interaction',path:'/app/<img src=x onerror=alert(1)>',query_names:['view'],client_route:'/route/{id}',dom_hash:'d'.repeat(64),dom_complete:true,outcome:'observed'}],events:[{state:1,source:'fetch',path:'/app/data',identity_hash:'e'.repeat(64),query_names:['view'],method:'GET',resource_type:'Fetch',outcome:'response_observed',reason:'response_only',requested:true,status_code:200,bytes:123}]}});
asset.services[0].fingerprint.web_scans.push({version:5,origin:checkpoint.origin,root:'/app',assessed_at:1234,status:'unassessed',requests:2,bytes:128,blocked:0,limitations:['Historical evidence; latest attempt produced no authenticated page'],surfaces:[],coverage:{maintenance_requests:1,maintenance_bytes:64},session:{reference:{id:'public-reference',role:'<img src=x onerror=alert(1)>'},initial_generation:1,final_generation:2,asserted_at:1234,state:'unassessed',reason:'<img src=x onerror=alert(1)>'},pages:[{path:'/app/role',status:200,media_type:'text/html',bytes:64,session_generation:2,body_hash:'f'.repeat(64),checks:[]}]});
asset.services[0].fingerprint.web_scans[2].browser={version:2,status:'limited',requests:1,bytes:64,interactions:0,states:[{sequence:1,source:'navigation',path:'/app/role',session_generation:2,query_names:[],client_query_names:[],outcome:'observed',dom_hash:'c'.repeat(64)}],events:[{state:1,source:'fetch',path:'/app/role',method:'GET',resource_type:'Fetch',outcome:'response_observed',reason:'session_unavailable',session_generation:2,query_names:[],requested:true,status_code:200,bytes:64}],limitations:[]};
const roleBrowser=asset.services[0].fingerprint.web_scans[2].browser;roleBrowser.version=3;roleBrowser.cpu_ms=250;roleBrowser.peak_memory_mib=800;roleBrowser.states[0].sequence=2;roleBrowser.events[0].state=2;
roleBrowser.states.unshift({sequence:1,source:'navigation',path:'/app/role',session_generation:1,query_names:[],client_query_names:[],outcome:'not_assessed',dom_hash:null});
roleBrowser.contexts=[{index:1,generation:1,first_state:1,state_count:1,interactions:0,cpu_ms:100,peak_memory_mib:700,outcome:'refreshed'},{index:2,generation:2,first_state:2,state_count:1,interactions:0,cpu_ms:150,peak_memory_mib:800,outcome:'observed'}];
roleBrowser.version=4;roleBrowser.journey={steps:1,runs:[{context:1,generation:1,outcome:'refreshed',checkpoints:[{step:0,state:null,outcome:'not_assessed',reason:'session_changed'}]},{context:2,generation:2,outcome:'unassessed',checkpoints:[{step:0,state:2,outcome:'matched',reason:'condition_matched'},{step:1,state:null,outcome:'not_assessed',reason:'budget'}]}]};
const state={tasks:fixture.tasks,events:[],settings:{theme:'light',language:'en',nuclei:{enabled:false}},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}};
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
   if(url.pathname==='/api/native/web-api/preview')return route.fulfill({json:{catalog,network_requests:0,task_created:false}});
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
 for(const language of ['en','tr'])for(const width of [1440,390]){
  state.settings.language=language;
  await page.setViewportSize({width,height:1000});
  await page.evaluate(language=>{state.settings.language=language;newScan();},language);
  await page.locator('#scan-name').fill('Native web fixture');await page.locator('#scan-targets').fill('http://127.0.0.1/');
  await page.locator('[data-action=scan-step-next]').click();await page.locator('[data-action=scan-step-next]').click();
  assert(!(await page.locator('[name=native_web_enabled]').isChecked()));
  await page.locator('[name=native_web_enabled]').check();
  assert(await page.locator('[name=assessments]').isDisabled());assert(await page.locator('[name=assessments]').isChecked());
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Native web settings overflow');
  await page.locator('[name=native_web_pages]').fill('8');await page.locator('[name=native_web_requests]').fill('12');await page.locator('[name=native_web_depth]').fill('1');
  await page.locator('.native-web-options details > summary').first().click();
  for(const name of ['robots','sitemap','soft404'])await page.locator('[name=native_web_'+name+']').check();
  await page.locator('[name=native_web_queries]').fill('2');await page.locator('[name=native_web_templates]').fill('3');await page.locator('[name=native_web_retries]').fill('1');
  await page.locator('[name=native_web_allow_paths]').fill('/robots.txt\n/sitemap.xml\n/app');await page.locator('[name=native_web_deny_paths]').fill('/app/private');await page.locator('[name=native_web_redact_path_keys]').fill('ticket');
  await page.locator('.native-api-options > summary').click();
  assert(!(await page.locator('[name=native_web_api_get_discovery]').isChecked()));
  await page.locator('.native-api-path').fill('/app/openapi.json');
  await page.locator('.native-api-file').setInputFiles({name:'fixture.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify({openapi:'3.1.0',paths:{'/app/users/{id}':{get:{}}},example:'PRIVATE_SAMPLE'}))});
  const beforeImport=posts.length;
  await page.locator('[data-native-api=preview]').click();await page.waitForFunction(()=>!document.querySelector('[data-native-api=apply]').disabled);
  assert.equal(posts.length,beforeImport+1);assert.equal(posts.at(-1).path,'/api/native/web-api/preview');
  assert.deepEqual(JSON.parse(await page.locator('[name=native_web_api_catalogs]').inputValue()),[],'Preview must not apply a contract');
  await page.locator('[data-native-api=apply]').click();assert.equal(posts.length,beforeImport+1,'Apply must not queue/preview a task');
  assert(await page.locator('[data-native-api=apply]').isDisabled());
  assert.deepEqual(JSON.parse(await page.locator('[name=native_web_api_catalogs]').inputValue()),[catalog]);
  assert(!(await page.locator('[name=native_web_api_catalogs]').inputValue()).includes('PRIVATE_SAMPLE'));
  await page.locator('.native-api-applied .native-api-inventory > summary').click();
  await page.locator('.native-api-applied .native-api-operation > summary').click();
  await page.locator('[name=native_web_api_get_discovery]').check();await page.locator('[name=native_web_api_get_paths]').fill('/app/users/42');await page.locator('[name=native_web_api_operations]').fill('32');
  await page.locator('.native-browser-options > summary').click();
  assert(!(await page.locator('[name=native_web_browser_enabled]').isChecked()));
  await page.locator('[name=native_web_browser_enabled]').check();await page.locator('[name=native_web_browser_interactions]').fill('2');await page.locator('[name=native_web_browser_resource_kib]').fill('1024');await page.locator('[name=native_web_browser_cpu_seconds]').fill('8');await page.locator('[name=native_web_kib]').fill('4096');
  assert(await page.locator('[name=native_web_browser_enabled]').isChecked());assert(await page.locator('[name=native_web_browser_enabled]').isDisabled());
  await page.locator('[name=native_web_browser_profile]').selectOption('workflow');
  assert.equal(await page.locator('[name=native_web_browser_states]').inputValue(),'4');assert.equal(await page.locator('[name=native_web_browser_interactions]').inputValue(),'2');assert.equal(await page.locator('[name=native_web_requests]').inputValue(),'12');
  assert.equal(await page.locator('[name=native_web_browser_states]').getAttribute('max'),'32');assert.equal(await page.locator('[name=native_web_requests]').getAttribute('max'),'256');
  await page.locator('[name=native_web_browser_states]').fill('16');await page.locator('[name=native_web_browser_interactions]').fill('12');await page.locator('[name=native_web_requests]').fill('91');
  assert(await page.locator('[name=native_web_browser_profile] option[value=bounded]').evaluate(option=>option.disabled));await page.locator('[name=native_web_browser_profile]').focus();await page.locator('[name=native_web_browser_profile]').press('Home');assert.equal(await page.locator('[name=native_web_browser_profile]').inputValue(),'workflow','Keyboard selection must skip the incompatible Bounded option');assert(await page.locator('[name=native_web_browser_enabled]').isDisabled());
  await page.evaluate(()=>{const f=document.getElementById('scan-form');f.nativeSessionChoices=[6,1,5].map((steps,index)=>({id:'role-'+index,role:['admin','viewer','editor'][index],state:'ready',browser_journey_steps:steps,browser_journey_interactions:steps,browser_journey_min_requests:6+6*steps}));f.elements.native_web_sessions.value=JSON.stringify(f.nativeSessionChoices.map(({id,role})=>({id,role})));updateScanSelection(f);});
  const minimum=await page.locator('.native-session-message').textContent();assert(minimum.includes('113'));assert(minimum.includes(language==='tr'?'Tanımlı akışların':'Declared journey'));assert(minimum.includes(language==='tr'?'değerlendirme dışında':'unassessed'));
  const workflow=await page.evaluate(()=>nativeWebScanOptions(scanFormData(document.getElementById('scan-form'))));assert.equal(workflow.browser.profile,'workflow');assert.equal(workflow.browser.enabled,true);assert.equal(workflow.browser.max_states,16);assert.equal(workflow.max_requests,91);
  await page.evaluate(()=>{const f=document.getElementById('scan-form');f.elements.native_web_sessions.value='[]';f.nativeSessionChoices=[];updateScanSelection(f);});
  await page.locator('[name=native_web_browser_states]').fill('4');await page.locator('[name=native_web_browser_interactions]').fill('2');await page.locator('[name=native_web_requests]').fill('12');await page.locator('[name=native_web_browser_profile]').selectOption('bounded');
  assert.equal(await page.locator('[name=native_web_requests]').getAttribute('max'),'64');
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Discovery policy settings overflow');
  await page.locator('[data-action=scan-step-back]').click();await page.locator('.native-preflight-refresh').click();
  await page.waitForFunction(()=>document.querySelector('.native-preflight-result').textContent.includes('SOCKET'));
  const preview=posts.at(-1).body;assert.equal(preview.nuclei,false);assert.equal(preview.assessments,true);// extended_checks is true in Options::default() and in the form, so the launcher
// preview correctly carries it; asserting false contradicted the shipped default.
assert.equal(preview.advanced.extended_checks,true);
  const familyDefaults={};
  for(const family of ['authorization','bfla','command','crlf','ldap','markup','nosql','sql','sql_diff','sql_timing','ssrf','stored_xss','template','traversal','xpath','xss_execution','xxe','redirect']){
    familyDefaults[family+'_checks']=false;
    familyDefaults['max_'+family+'_checks']=['stored_xss','xxe'].includes(family)?1:2;
  }
  Object.assign(familyDefaults,{authorization_expectations:[],bfla_expectations:[],stored_xss_fixtures:[],xxe_fixtures:[]});
  assert.deepEqual(preview.advanced.web_scanner,{...familyDefaults,enabled:true,full_site:true,max_pages:8,max_requests:12,max_depth:1,max_bytes:4194304,max_seconds:10,discover_robots:true,discover_sitemap:true,soft404_checks:true,sensitive_checks:false,allow_paths:['/robots.txt','/sitemap.xml','/app'],deny_paths:['/app/private'],redact_path_keys:['ticket'],redact_identifiers:true,max_query_variants:2,max_template_variants:3,max_retries:1,resume:null,api_catalogs:[catalog],api_get_discovery:true,api_get_paths:['/app/users/42'],max_api_operations:32,reflection_checks:false,max_reflection_checks:2,browser:{...browserDefaults,enabled:true,max_interactions:2,max_resource_bytes:1048576,max_cpu_seconds:8}});
  await page.locator('[data-action=scan-step-next]').click();await page.locator('[data-action=scan-step-next]').click();
  const reviewState=await page.evaluate(()=>({step:document.getElementById('scan-form').dataset.step,review:document.getElementById('scan-review').textContent,invalid:[...document.querySelectorAll('#scan-form :invalid')].map(e=>[e.name,e.validationMessage])}));
  assert(reviewState.review.includes(language==='tr'?'Cumo yerel web tarayıcısı':'Cumo native web scanner'),JSON.stringify({language,width,...reviewState}));
  await page.locator('#scan-form [type=submit]').click();await page.waitForFunction(()=>!dialog.open);
  const submitted=posts.at(-1).body;assert.deepEqual(submitted.advanced.web_scanner,preview.advanced.web_scanner);assert.equal(submitted.nuclei,false);
  await page.evaluate(({id,host,port})=>assetDetail(id,host,port,'fingerprint'),{id:task.id,host:asset.host,port});
  await page.locator('.native-web-report .native-web-page > summary').first().click();
  await page.locator('.native-web-coverage > summary').first().click();
  assert((await page.locator('.native-web-coverage').first().textContent()).includes(language==='tr'?'Bekleyen adaylar':'Pending candidates'));
  await page.locator('.native-web-report .native-api-inventory > summary').click();await page.locator('.native-web-report .native-api-operation > summary').click();
  assert((await page.locator('.native-web-report .native-api-inventory').textContent()).includes(language==='tr'?'Yalnızca HTTP yanıtı':'HTTP response only'));
  await page.locator('.native-browser-report > summary').first().click();await page.locator('.native-browser-state > summary').first().click();await page.locator('.native-browser-event > summary').first().click();
  assert((await page.locator('.native-browser-report').first().textContent()).includes(language==='tr'?'Tarayıcı durum ve ağ kapsamı':'Browser state and network coverage'));
  assert.equal(await page.locator('.native-web-report').count(),3);
  const roleReport=page.locator('.native-web-report').nth(2);await roleReport.locator('.native-web-coverage > summary').click();await roleReport.locator('.native-web-page > summary').click();
  assert((await roleReport.textContent()).includes(language==='tr'?'Keşif bağlamı':'Discovery context'));assert((await roleReport.textContent()).includes('1–2'));assert((await roleReport.textContent()).includes(language==='tr'?'Sayfalar ve sayaçlar':'Pages and counters'));
  assert((await roleReport.textContent()).includes(language==='tr'?'Oturum bakım istekleri':'Session maintenance requests'));assert((await roleReport.textContent()).includes('Historical evidence; latest attempt produced no authenticated page'),JSON.stringify({language,width,text:await roleReport.textContent()}));
  await roleReport.locator('.native-browser-report > summary').click();await roleReport.locator('.native-browser-contexts > summary').click();await roleReport.locator('.native-browser-journey > summary').click();assert.equal(await roleReport.locator('.native-browser-journey-run').count(),2);assert((await roleReport.locator('.native-browser-journey').textContent()).includes(language==='tr'?'Kontrol noktası eşleşti':'Checkpoint matched'));assert((await roleReport.locator('.native-browser-journey').textContent()).includes(language==='tr'?'Paylaşılan bütçe':'Shared allowance'));assert.equal(await roleReport.locator('.native-browser-context').count(),2);assert((await roleReport.locator('.native-browser-contexts').textContent()).includes(language==='tr'?'Oturum yenilendi':'Session refreshed'));await roleReport.locator('.native-browser-state > summary').last().click();await roleReport.locator('.native-browser-event > summary').click();assert((await roleReport.locator('.native-browser-event').textContent()).includes((language==='tr'?'Oturum nesli':'Session generation')+': 2'));assert((await roleReport.locator('.native-browser-event').textContent()).includes(language==='tr'?'Canlı oturum kimliği':'Live session identity'));
  assert(!(await roleReport.locator('.native-browser-report').textContent()).includes('NaN'),'Missing historical counters must display unavailable, not NaN');
  assert((await roleReport.locator('.native-browser-report').textContent()).includes((language==='tr'?'Kaydedilmeyen tarayıcı olayları':'Omitted browser events')+': —'));
  assert((await roleReport.locator('.native-web-page').textContent()).includes((language==='tr'?'Oturum nesli':'Session generation')+': 2'));assert.equal(await page.locator('.native-web-report img').count(),0);
  assert.deepEqual(JSON.parse(await page.locator('.native-web-report .native-api-operation [data-no-translate]').first().textContent()),catalog.operations[0].inputs[0].schema,'Recorded API schema must remain exact in both interface languages');
  assert((await page.locator('.native-web-report').first().textContent()).includes('JavaScript unassessed'),JSON.stringify({language,width,text:await page.locator('.native-web-report').first().textContent()}));
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  const roleInventory=await page.evaluate(catalog=>nativeApiRoleInventory({api_catalog:{...catalog,operations:[{...catalog.operations[0],path:'/app/status',inputs:[]}]},checks:[{path:'/app/status',role:'viewer',status_code:403,outcome:'checked'}]}),catalog);assert(roleInventory.includes('HTTP 403'));assert(!roleInventory.includes('api_reason_'));
  const before=posts.length;await page.locator('[data-action=native-web-resume]').click();assert.equal(posts.length,before,'Preparing continuation must not create or preview a task');
  assert.equal(await page.locator('#scan-targets').inputValue(),checkpoint.origin+'/app');assert.equal(await page.locator('#scan-ports').inputValue(),String(port));
  await page.locator('[data-action=scan-step-next]').click();await page.locator('.native-preflight-refresh').click();await page.waitForFunction(()=>document.querySelector('.native-preflight-result').textContent.includes('SOCKET'));
  assert.deepEqual(posts.at(-1).body.advanced.web_scanner.resume,checkpoint);assert.equal(posts.at(-1).body.nuclei,false);assert.equal(posts.at(-1).body.advanced.udp,false);
  await page.evaluate(()=>dialog.close());
 }
 const options=await page.evaluate(task=>additionalPortAnalysisOptions(task),task);assert.equal(options.advanced.web_scanner.enabled,true);
 assert.deepEqual(errors,[]);
 console.log('Native web browser passed: independent Nuclei-off configuration, preserved dependencies, EN/TR, 1440/390 layouts, policy/query/retry settings, offline API preview/apply, isolated browser configuration/conflict locks, browser state/network/XSS evidence and API observation escaping, coverage counters, explicit continuation preparation, report escaping and safe re-analysis settings.');
}finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
