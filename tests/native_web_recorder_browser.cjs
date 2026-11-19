// SPDX-License-Identifier: AGPL-3.0-only
// Every origin is mocked. Private values are synthetic privacy markers.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const task=fixture.tasks[0],asset=task.assets[0];task.status='imported';asset.services[0].port=8443;
const state={workspace:{id:'workspace-a'},tasks:[task],events:[],settings:{theme:'light',language:'en',nuclei:{enabled:false}},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}};
const data={reports:[],inventory:[],web_reports:[],web_sessions:[]};
const png='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jX1sAAAAASUVORK5CYII=';
const nestedElement={frames:['iframe#private-frame'],shadow:['private-login'],selector:'#private-identity'};
const controls=[{element:nestedElement,tag:'INPUT',kind:'password',label:'<img src=x onerror=alert(1)>'},{element:{frames:[],shadow:[],selector:'form#private-login'},tag:'FORM',kind:'post',label:'Explicit login'}];
const posts=[],errors=[];
let recording=null,serial=0,currentControls=controls,viewCount=0,replayCount=0,delayStart=false,releaseStart,delayCommand=false,releaseCommand,delayView=false,releaseView,malformedPreview=false,rejectCommand=false;
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1100}});let dialogs=0;
  page.on('pageerror',error=>errors.push(error.message));page.on('dialog',async dialog=>{dialogs++;await dialog.dismiss();});
  await page.route('**/*',async route=>{
   const request=route.request(),url=new URL(request.url()),workspace=request.headers()['x-cumo-workspace'];
   if(request.method()==='POST'){
    const body=request.postDataJSON();posts.push({path:url.pathname,body,workspace});
    if(url.pathname==='/api/native/web-sessions/record/start'){
     const started={id:'recording-'+(++serial),session_id:'recorded-session-'+serial,state:'preparing',steps:0,sequence:17,reason:'',requests:1,bytes:20};
     recording=started;currentControls=controls;
     if(delayStart){delayStart=false;await new Promise(resolve=>{releaseStart=resolve;});}
     return route.fulfill({json:{recording:started}});
    }
    if(url.pathname==='/api/native/web-sessions/record/view'){
     viewCount++;assert.equal(body.id,recording.id);
     if(recording.state==='preparing')recording={...recording,state:'waiting'};
     if(recording.state==='verifying'){
      recording={...recording,state:'ready',sequence:recording.sequence+7};
      data.web_sessions=[{id:recording.session_id,task_id:task.id,host:asset.host,role:'editor',origin:'https://'+asset.host+':8443',root:'/app',state:'ready',reason:'Protected GET verified',requests:3,bytes:123,browser_login_steps:recording.steps}];
     }
     const response={recording:{...recording},preview:recording.state==='waiting'?{png:malformedPreview?'\" onerror=alert(1) ':png,controls:currentControls}:null};
     if(delayView){delayView=false;await new Promise(resolve=>{releaseView=resolve;});}
     return route.fulfill({json:response});
    }
    if(url.pathname==='/api/native/web-sessions/record/command'){
     assert.equal(body.id,recording.id);assert.equal(body.sequence,recording.sequence,'Commands must use the server sequence');
     if(delayCommand){delayCommand=false;await new Promise(resolve=>{releaseCommand=resolve;});}
     if(rejectCommand){rejectCommand=false;return route.fulfill({status:409,json:{error:'Rejected PRIVATE_SERVER_ERROR_SAMPLE'}});}
     recording={...recording,steps:recording.steps+1,sequence:recording.sequence+3,state:'waiting'};
     return route.fulfill({json:{recording}});
    }
    if(url.pathname==='/api/native/web-sessions/record/finish'){
     assert.deepEqual(body,{id:recording.id,sequence:recording.sequence});recording={...recording,state:'verifying',sequence:recording.sequence+11};return route.fulfill({json:{recording}});
    }
    if(url.pathname==='/api/native/web-sessions/record/replay'){
     replayCount++;assert.deepEqual(body,{id:recording.id});assert.equal(recording.state,'ready');return route.fulfill({json:{session:data.web_sessions[0]}});
    }
    if(url.pathname==='/api/native/web-sessions/record/cancel')return route.fulfill({json:{recording:{...recording,state:'revoked'}}});
    throw new Error('Unexpected POST '+url.pathname);
   }
   if(url.pathname==='/api/state')return route.fulfill({json:state});
   if(url.pathname==='/api/detection')return route.fulfill({json:workspace==='workspace-b'?{reports:[],inventory:[],web_reports:[],web_sessions:[]}:data});
   if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
   if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
   if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
   return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#tasks');
  const button=action=>page.locator('[data-web-recorder-action="'+action+'"]');
  const last=action=>posts.filter(post=>post.path.endsWith('/record/'+action)).at(-1);
  const count=action=>posts.filter(post=>post.path.endsWith('/record/'+action)).length;
  // waitForRequest resolves when the browser starts the request; the fixture records it
  // in the route handler a tick later. Poll the recorded array so assertions never race.
  const waitPost=async action=>{for(let i=0;i<120&&!posts.some(p=>p.path.endsWith('/record/'+action));i++)await new Promise(r=>setTimeout(r,25));};
  async function openPanel(language='en'){
   // The /api/state fixture must serve the language under test; otherwise an async
   // refresh() after the in-page assignment restores 'en' and the panel re-renders in English.
   state.settings.language=language;
   await page.evaluate(({language,data})=>{webRecorderReset();state.settings.language=language;page='nvd';detectionData=data;detectionWorkspace=detectionContext();detectionLoading=false;document.activeElement?.blur();render();},{language,data});
   await page.locator('#detection-scheme').evaluate(element=>element.closest('details').open=true);
   await page.locator('.web-session-panel').evaluate(element=>element.open=true);
   await page.locator('#web-recorder').evaluate(element=>element.open=true);
   await page.waitForFunction(()=>!document.querySelector('[data-web-recorder-action="start"]').disabled);
   for(const [name,value] of [['role','editor'],['root','/app'],['authorization','Bearer PRIVATE_START_SAMPLE'],['cookie','session=PRIVATE_COOKIE_SAMPLE'],['assert-path','/app/me'],['marker','identity:editor']])await page.locator('#detection-session-'+name).fill(value);
  }
  async function start(){await button('start').click();await waitPreview();}
  async function waitPreview(){await page.waitForFunction(()=>document.querySelectorAll('#web-recorder-control option').length===3&&!document.getElementById('web-recorder-control').disabled);}
  async function select(index='0'){await waitPreview();await page.locator('#web-recorder-control').selectOption(index);}
  async function noPrivateLeak(){
   const serialized=await page.evaluate(()=>JSON.stringify({state,detectionData,draft:captureDetectionDraft(),storage:Object.fromEntries(Object.keys(localStorage).map(key=>[key,localStorage.getItem(key)]))}));
   for(const marker of ['PRIVATE_START_SAMPLE','PRIVATE_COOKIE_SAMPLE','PRIVATE_FILL_SAMPLE','PRIVATE_PERMIT_SAMPLE','PRIVATE_SERVER_ERROR_SAMPLE',png,'private-identity','private-frame','<img src=x onerror=alert(1)>'])assert(!serialized.includes(marker),'Private marker escaped into persisted/public state: '+marker);
   assert(await page.evaluate(()=>captureDetectionDraft().values.every(([id])=>!id.startsWith('web-recorder-'))));
  }
  for(const language of ['en','tr'])for(const width of [1440,390]){
   await page.setViewportSize({width,height:1100});await openPanel(language);
   assert(await button('fill').isDisabled());assert(await button('finish').isDisabled());assert(await button('replay').isDisabled());assert(await page.locator('#web-recorder-value').isDisabled());
   const replayBefore=replayCount;await start();
   const creation=last('start');assert.equal(creation.workspace,'workspace-a');assert.equal(creation.body.start,'/app/login');assert.equal(creation.body.session.role.authorization,'Bearer PRIVATE_START_SAMPLE');assert.equal(creation.body.session.assertion.path,'/app/me');assert(!creation.body.session.browser_login,'Recording must not infer a login program');
   for(const name of ['authorization','cookie','marker','program','ca'])assert.equal(await page.locator('#detection-session-'+name).inputValue(),'');
   assert.equal(await page.locator('#web-recorder img').count(),1);assert.equal(await page.locator('#web-recorder img').getAttribute('src'),'data:image/png;base64,'+png);
   assert.equal(await page.locator('#web-recorder script,#web-recorder img[onerror]').count(),0);assert((await page.locator('#web-recorder-control').textContent()).includes('<img src=x onerror=alert(1)>'));
   assert((await page.locator('#web-recorder-control').textContent()).includes(language==='tr'?'çerçeve':'frame'));
   assert(await button('finish').isDisabled());assert(await button('fill').isDisabled());await select();
   await page.locator('#web-recorder-value').fill('PRIVATE_FILL_SAMPLE');await noPrivateLeak();
   delayCommand=true;const beforeFill=count('command'),fillRequest=page.waitForRequest(request=>request.url().endsWith('/record/command'));
   await page.evaluate(()=>{const button=document.querySelector('[data-web-recorder-action="fill"]');button.click();button.click();});await fillRequest;
   // waitForRequest fires when the request starts; the fixture counter is incremented in the
   // route handler slightly later. Wait for the counter instead of racing it, then assert
   // that the rapid double click produced exactly one command (never two).
   for(let i=0;i<60&&count('command')<beforeFill+1;i++)await new Promise(r=>setTimeout(r,50));
   await new Promise(r=>setTimeout(r,300)); // give a duplicate post time to appear
   assert.equal(count('command'),beforeFill+1,'Rapid clicks must not post twice');assert(await button('navigate').isDisabled());assert(await button('start').isDisabled());assert(!await button('cancel').isDisabled());assert.equal(await page.locator('#web-recorder-value').inputValue(),'');
   assert.deepEqual(last('command').body.command,{type:'fill',element:nestedElement,value:{source:'literal',value:'PRIVATE_FILL_SAMPLE'}});assert.equal(last('command').body.sequence,17);
   releaseCommand();await waitPreview();
   // A control reorder must retain the selected element rather than its old index.
   await select();currentControls=[...controls].reverse();const beforeView=viewCount;
   await page.waitForFunction(()=>document.getElementById('web-recorder-control').value==='1');assert(viewCount>beforeView);
   assert((await page.locator('#web-recorder-control option:checked').textContent()).includes('private-identity'));
   // A view requested before a mutation cannot restore an older command sequence.
   delayView=true;releaseView=null;const staleRequest=await page.waitForRequest(request=>request.url().endsWith('/record/view'));
   await page.locator('#web-recorder-value').fill('PRIVATE_FILL_SAMPLE');const staleResponse=page.waitForResponse(response=>response.request()===staleRequest);
   await button('fill').click();await page.waitForFunction(()=>document.getElementById('web-recorder-status').textContent.includes('2/8'));
   releaseView();await staleResponse;
   await page.locator('#web-recorder-path').fill('/app/home');await button('navigate').click();
   await page.waitForFunction(()=>document.getElementById('web-recorder-status').textContent.includes('3/8'));assert.equal(last('command').body.sequence,23);assert.deepEqual(last('command').body.command,{type:'navigate',path:'/app/home'});
   await select('1');await button('click').click();await waitPreview();assert.equal(last('command').body.command.type,'click');assert(!Object.hasOwn(last('command').body.command,'permit'),'Click must not infer a POST permit');
   await select('0');const beforeMissingPermit=count('command');await button('submit').click();assert.equal(count('command'),beforeMissingPermit,'Submit must require an operator permit');
   const permit={path:'/app/login',encoding:'form',fields:{username:null,password:'PRIVATE_PERMIT_SAMPLE'}};
   await page.locator('#web-recorder-permit').fill(JSON.stringify(permit));await noPrivateLeak();await button('submit').click();await waitPreview();assert.deepEqual(last('command').body.command,{type:'submit',element:controls[1].element,permit});assert.equal(await page.locator('#web-recorder-permit').inputValue(),'');
   // Server errors cannot echo private details or retain values in the form.
   await select('1');await page.locator('#web-recorder-value').fill('PRIVATE_FILL_SAMPLE');rejectCommand=true;const rejected=page.waitForResponse(response=>response.url().endsWith('/record/command')&&response.status()===409);await button('fill').click();await rejected;
   assert.equal(await page.locator('#web-recorder-value').inputValue(),'');assert(!(await page.locator('#web-recorder-status').textContent()).includes('PRIVATE_SERVER_ERROR_SAMPLE'));await waitPreview();
   recording={...recording,steps:8,sequence:recording.sequence+5};await page.waitForFunction(()=>document.getElementById('web-recorder-status').textContent.includes('8/8'));
   for(const action of ['fill','click','submit','navigate'])assert(await button(action).isDisabled());assert(!await button('finish').isDisabled());assert(await page.locator('#web-recorder-value').isDisabled());assert(await button('replay').isDisabled());
   await button('finish').click();await page.waitForFunction(()=>!document.querySelector('[data-web-recorder-action="replay"]').disabled);
   assert.equal(replayCount,replayBefore,'Finish and verification must not replay automatically');assert.equal(await page.locator('#web-recorder img').count(),0);assert(await button('fill').isDisabled());
   await button('replay').click();await page.waitForFunction(()=>!document.querySelector('[data-web-recorder-action="replay"]').disabled);assert.equal(replayCount,replayBefore+1);await noPrivateLeak();
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Recorder overflows at '+language+' '+width);
   const cancelled=page.waitForRequest(request=>request.url().endsWith('/record/cancel'));await page.locator('#web-recorder > summary').click();await cancelled;await waitPost('cancel');assert.equal(last('cancel').workspace,'workspace-a');assert.equal(await page.locator('#web-recorder img').count(),0);assert.equal(await page.locator('#web-recorder-control option').count(),1);
  }
  // A malformed PNG never becomes an image or executable markup.
  await openPanel();malformedPreview=true;await button('start').click();await page.waitForFunction(()=>document.getElementById('web-recorder-status').textContent.includes('Unable to load'));assert.equal(await page.locator('#web-recorder img').count(),0);malformedPreview=false;await button('cancel').click();
  // An active recording is cancelled with its original workspace before adoption.
  await openPanel();await start();const oldId=recording.id,cancelled=page.waitForRequest(request=>request.url().endsWith('/record/cancel'));
  await page.evaluate(()=>{adoptWorkspace('workspace-b');render();});await cancelled;assert.deepEqual(last('cancel'),{path:'/api/native/web-sessions/record/cancel',body:{id:oldId},workspace:'workspace-a'});assert.equal(await page.locator('#web-recorder img').count(),0);
  // Closing while start is in flight still cancels the late recording id.
  await page.evaluate(()=>adoptWorkspace('workspace-a'));await openPanel();delayStart=true;const started=page.waitForRequest(request=>request.url().endsWith('/record/start'));await button('start').click();await started;
  assert(!await button('cancel').isDisabled());await page.locator('#web-recorder > summary').click();const lateClose=page.waitForRequest(request=>request.url().endsWith('/record/cancel'));releaseStart();await lateClose;assert.equal(last('cancel').workspace,'workspace-a');assert.equal(await page.locator('#web-recorder img').count(),0);
  // A late start response cannot populate or relabel the newly selected workspace.
  await openPanel();delayStart=true;const lateStart=page.waitForRequest(request=>request.url().endsWith('/record/start'));await button('start').click();await lateStart;
  await page.evaluate(()=>{adoptWorkspace('workspace-b');render();});const lateCancel=page.waitForRequest(request=>request.url().endsWith('/record/cancel'));releaseStart();await lateCancel;
  assert.equal(last('cancel').workspace,'workspace-a');assert.equal(await page.locator('#web-recorder img').count(),0);assert.equal(await page.locator('#web-recorder-value').inputValue(),'');
  await page.evaluate(()=>adoptWorkspace('workspace-a'));await openPanel();await start();const navigationCancel=page.waitForRequest(request=>request.url().endsWith('/record/cancel'));await page.evaluate(()=>{page='assets';render();});await navigationCancel;assert.equal(last('cancel').workspace,'workspace-a');
  assert.equal(dialogs,0);assert.deepEqual(errors,[]);assert(!posts.some(post=>post.path==='/api/tasks'));
  console.log('Native recorder browser passed: EN/TR 1440/390, explicit commands/permits, server sequences, private PNG/control escaping, draft/storage isolation, immediate secret clearing, duplicate prevention, stale views, bounded steps, explicit finish/replay, close/navigation/workspace cancellation and late-reply isolation; all network mocked.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
