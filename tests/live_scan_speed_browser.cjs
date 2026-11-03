// SPDX-License-Identifier: AGPL-3.0-only
// Exercise both live views; every scan request is intercepted.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),os=require('node:os');
const root=path.resolve(__dirname,'..'),output=fs.mkdtempSync(path.join(os.tmpdir(),'cumo-live-speed-'));
const task=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8')).tasks[0];
Object.assign(task,{id:'live-fixture',name:'Live fixture',web_scan:true,status:'running',phase:'Web crawl',scan_tuning:{operations_per_second:10,concurrency:4},speed_limits:{operations_per_second:500,concurrency:50},live_scan:{tuning:{operations_per_second:10,concurrency:4},operations_per_second:3.2,in_flight:2,history:[1,3,2,4],nuclei_history:[],control_pending:false}});
const state={tasks:[task],events:[],settings:{theme:'light',language:'en',scan_rate:100,socket_concurrency:16}},requests=[];
let rejectNext=false;
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',async route=>{
   const request=route.request(),pathname=new URL(request.url()).pathname;
   if(pathname==='/api/tasks/live-fixture/workspace')return route.fulfill({json:{task,events:[]}});
   if(pathname==='/api/state')return route.fulfill({json:state});
   if(pathname==='/api/tasks/live-fixture/speed'){
    const tuning=request.postDataJSON();requests.push({path:pathname,tuning});
    if(rejectNext){rejectNext=false;return route.fulfill({status:400,json:{error:'Live pacing exceeds policy'}});}
    await new Promise(resolve=>setTimeout(resolve,80));
    task.scan_tuning=tuning;task.live_scan.tuning=tuning;
    return route.fulfill({json:{ok:true,tuning}});
   }
   if(request.method()==='POST'){requests.push({path:pathname});return route.fulfill({json:{}});}
   if(pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(pathname==='/'?'index.html':pathname.slice(1));
   return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#web-scan');
  const panel=page.locator('[data-speed-task="live-fixture"]').first();await panel.waitFor();
  const rate=panel.locator('[data-speed-key="operations_per_second"]');
  await rate.focus();await rate.press('ArrowRight');
  await page.waitForFunction(()=>liveSpeedRequests.size===0&&state.tasks[0].scan_tuning?.operations_per_second===16);
  assert.equal(requests.at(-1).tuning.operations_per_second,16);
  assert.equal(requests.at(-1).tuning.concurrency,4);
  const concurrency=panel.locator('[data-speed-key="concurrency"]');
  await concurrency.evaluate(input=>{const values=JSON.parse(input.dataset.values);input.value=values.indexOf(2);input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));});
  await page.waitForFunction(()=>liveSpeedRequests.size===0&&state.tasks[0].scan_tuning?.concurrency===2);
  // Polling keeps the focused slider node and its keyboard focus.
  await rate.focus();await rate.evaluate(input=>input.dataset.sentinel='retained');
  await page.evaluate(()=>refresh());
  assert.equal(await rate.getAttribute('data-sentinel'),'retained');
  assert(await rate.evaluate(input=>input===document.activeElement));
  assert.equal(await panel.locator('[data-speed-measured]').textContent(),'3.2');
  for(const width of [1440,768,390]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Overflow at ${width}`);
   await page.screenshot({path:path.join(output,`web-speed-${width}.png`),fullPage:true});
  }
  await rate.evaluate(input=>input.blur());
  await page.evaluate(()=>taskDetail('live-fixture'));
  const native=page.locator('#dialog.task-dialog [data-speed-task]');await native.waitFor();
  const normalRate=native.locator('[data-speed-key="operations_per_second"]');
  await normalRate.evaluate(input=>{input.value=0;input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));});
  await page.waitForFunction(()=>liveSpeedRequests.size===0&&state.tasks[0].scan_tuning?.operations_per_second===1);
  assert.equal(requests.length,3);
  rejectNext=true;
  await normalRate.evaluate(input=>{input.value=3;input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));});
  await page.waitForFunction(()=>liveSpeedRequests.size===0&&document.querySelector('#dialog [data-speed-task]')?.dataset.speedError);
  assert.equal(await normalRate.getAttribute('aria-valuetext'),'1','A rejected update restores the accepted slider value');
  assert.match(await native.locator('.speed-apply-status').textContent(),/exceeds policy/);
  assert.equal(requests.length,4);
  task.phase='nuclei';
  await page.evaluate(()=>refresh(false));
  assert(await normalRate.isDisabled(),'Nuclei must not advertise a live request-rate update its limiter ignores');
  assert(await native.locator('[data-nuclei-speed-note]').isVisible());
  assert(await native.locator('[data-speed-key="concurrency"]').isEnabled());
  assert(requests.every(request=>request.path.endsWith('/speed')),'Speed changes must never stop, rerun or create a scan');
  assert.deepEqual(errors,[]);
  console.log('Live speed browser passed: web/native controls, keyboard speed increase, concurrency decrease, live metrics, polling focus, rejected update rollback, no lifecycle calls, responsive widths. Screenshots: '+output);
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
