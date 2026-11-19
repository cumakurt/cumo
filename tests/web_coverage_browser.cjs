// SPDX-License-Identifier: AGPL-3.0-only
// Read-only coverage presentation. Every browser request is fulfilled locally.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
const task=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8')).tasks[0];
Object.assign(task,{id:'coverage-fixture',name:'Coverage fixture',web_scan:true,status:'completed',phase:'finished',live_scan:null,
 web_coverage:{state:'partial',reports:1,responses:3},
 web_execution:[{origin:'https://fixture.test',role:'reader',status:'limited',assessed_at:1794403200,families:[
  {id:'sql',state:'partial',evaluated:1,candidates:2,omitted:1},
  {id:'redirect',state:'no_candidates',evaluated:0,candidates:0,omitted:0},
  {id:'xxe',state:'disabled',evaluated:null,candidates:null,omitted:null}
 ]}]
});
const state={tasks:[task],events:[],settings:{theme:'light',language:'en'}};
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],writes=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',route=>{
   const request=route.request(),pathname=new URL(request.url()).pathname;
   if(request.method()!=='GET')writes.push(pathname);
   if(pathname==='/api/state')return route.fulfill({json:state});
   if(pathname==='/api/tasks/coverage-fixture/workspace')return route.fulfill({json:{task,events:[]}});
   if(pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(pathname==='/'?'index.html':pathname.slice(1));
   return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#web-scan');
  const panel=page.locator('.web-assessment-coverage');await panel.waitFor();
  assert.equal(await panel.getAttribute('data-coverage-state'),'partial');
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Scan completed · partial coverage/);
  assert.match(await panel.textContent(),/No eligible inputs/);
  assert.match(await panel.textContent(),/Not selected/);
  assert.match(await panel.textContent(),/reader/);
  assert.match(await panel.textContent(),/zero findings do not prove/);
  assert.equal(await panel.locator('tr[data-family=sql] td').last().textContent(),'1');
  for(const width of [1440,768,390]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Coverage overflow at ${width}`);
  }
  await page.evaluate(()=>{state.tasks[0].web_coverage={state:'unassessed',reports:0,responses:0};state.tasks[0].web_execution=[];render();});
  assert.match(await panel.textContent(),/No family execution ledger/);
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/coverage unassessed/);
  await page.evaluate(()=>{state.tasks[0].status='paused';state.tasks[0].web_coverage={state:'paused',reports:0,responses:0};render();});
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/Scan paused/);
  await page.evaluate(()=>{state.tasks[0].status='completed';state.tasks[0].web_coverage={state:'partial',reports:1,responses:3};state.settings.language='tr';render();});
  assert.match(await panel.textContent(),/Değerlendirme kapsamı/);
  assert.match(await page.locator('#web-scan-status-banner').textContent(),/kapsam kısmi/);
  assert.deepEqual(writes,[]);assert.deepEqual(errors,[]);
  console.log('Web coverage browser passed: limited completed task, family states/counts, missing evidence, paused lifecycle, EN/TR, three widths, no mutations or page errors.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
