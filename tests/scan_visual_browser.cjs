// SPDX-License-Identifier: AGPL-3.0-only
// Static visual fixtures only. Every browser request is intercepted; no app server or scanner runs.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),out=path.join(root,'target/code-validation/visual');fs.mkdirSync(out,{recursive:true});
const base=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8')).tasks[0];
const web={...structuredClone(base),id:'visual-web',name:'Website security review',targets:'https://fixture.test/',web_scan:true,status:'running',finished_at:null,checked:3,total:20,phase:'Web crawl',live_scan:{tuning:{operations_per_second:20,concurrency:4},operations_per_second:8.4,in_flight:3,history:[2,4,6,5,9,8,12,8],web:[]},speed_limits:{operations_per_second:500,concurrency:50}};
web.assets=[{host:'fixture.test',services:[{port:443,name:'https',fingerprint:{web_scans:[{origin:'https://fixture.test',status:'limited',requests:48,pages:Array.from({length:12},(_,i)=>({path:'/catalog/product-'+i,identity_hash:'page-'+i,status:i===11?403:200,kind:'page',media_type:'text/html'})),coverage:{pending:9,failures:0}}]}}]}];
web.live_scan.web=[{origin:'https://fixture.test',phase:'detection',active_check:'sql',pending:40,pages:12,requests:48,preview:[],rule_checks:[{id:'policy',title:'HTTP policy',evaluated:12,indicators:2,observed:10,unassessed:0}],families:[{id:'sql',state:'running',evaluated:null,candidates:null},{id:'reflection',state:'evaluated',evaluated:4,candidates:4},{id:'xxe',state:'disabled',evaluated:null,candidates:null}]}];
const network={...structuredClone(base),id:'visual-network',name:'Office network inventory',targets:'192.0.2.0/24',web_scan:false,status:'paused',finished_at:null,checked:8,total:20,phase:'service analysis',live_scan:{...web.live_scan,tuning:{operations_per_second:100,concurrency:8}},speed_limits:{operations_per_second:10000,concurrency:1024}};
const state={tasks:[web,network,{...structuredClone(network),id:'visual-complete',name:'Previous assessment',status:'completed',live_scan:undefined}],events:[],settings:{theme:'light',language:'en',scan_rate:100,socket_concurrency:16}};
(async()=>{const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],posts=[];page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',route=>{
  const req=route.request(),url=new URL(req.url());
  if(req.method()!=='GET'){posts.push(url.pathname);return route.fulfill({status:400,json:{error:'Mutations are not allowed in visual fixtures'}});}
  if(url.pathname==='/api/state')return route.fulfill({json:state});
  const match=url.pathname.match(/^\/api\/tasks\/([^/]+)\/workspace$/);if(match)return route.fulfill({json:{task:state.tasks.find(t=>t.id===match[1]),events:[]}});
  if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
  const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
 });
 await page.goto('http://fixture.invalid/#tasks');await page.locator('.scan-activity-summary').waitFor();
 assert.equal(await page.locator('.scan-status-legend strong').allTextContents().then(x=>x.join(',')),'1,1,1,0');
 for(const theme of ['light','dark'])for(const width of [1440,768,390]){
  state.settings.theme=theme;
  await page.setViewportSize({width,height:1000});await page.evaluate(theme=>{state.settings.theme=theme;applyTheme();},theme);
  for(const view of ['tasks','web-scan','overview','settings']){
   await page.evaluate(view=>{location.hash=view;},view);await page.waitForFunction(view=>page===view,view);
   await page.evaluate(()=>document.activeElement?.blur());
   assert.equal(await page.locator('html').getAttribute('data-theme'),theme);
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${view}/${theme}/${width} overflows`);
   if(view==='web-scan'){
    assert.equal(await page.locator('.web-execution-stages .is-active h3').textContent(),'SQL errors');
    assert.equal(await page.locator('.web-scan-phase.pending[data-phase=crawling]').count(),1);
    await page.locator('.web-execution details').evaluate(e=>e.open=true);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Execution details/${theme}/${width} overflows`);
    assert.equal(await page.locator('.web-check-families [data-state=disabled]').count(),1);
    if(width!==768)await page.locator('.web-execution').screenshot({path:path.join(out,`web-execution-${theme}-${width}.png`)});
    await page.locator('.web-execution details').evaluate(e=>e.open=false);
   }
   if(width!==768&&view!=='settings')await page.screenshot({path:path.join(out,`${view}-${theme}-${width}.png`),fullPage:true});
  }
  await page.evaluate(()=>taskDetail('visual-network'));await page.locator('#scan-evidence-summary').waitFor();
  assert(await page.locator('#scan-evidence-summary').evaluate(e=>e.clientHeight>=e.firstElementChild.offsetHeight),'Evidence counters must not collapse inside the scrolling dialog');
  assert(await page.locator('#task-phase-strip').evaluate(e=>e.clientHeight>=e.firstElementChild.offsetHeight),'Phase indicators must remain visible');
  assert.equal(await page.locator('.scan-configuration').getAttribute('open'),null);
  assert.equal(await page.locator('#dialog [data-action=task-resume]').count(),1);
  assert(await page.evaluate(()=>{const d=document.getElementById('dialog');return d.scrollWidth<=d.clientWidth+1;}),'Task dialog overflow');
  if(width!==768)await page.locator('#dialog').screenshot({path:path.join(out,`network-detail-${theme}-${width}.png`)});
  await page.keyboard.press('Escape');
 }
 assert.deepEqual(posts,[]);assert.deepEqual(errors,[]);
 console.log('Static visual fixtures passed: Web Scan, network tasks/details, overview and settings; light/dark; 1440/768/390; no mutations or target traffic. '+out);
}finally{await browser.close();}})().catch(e=>{console.error(e);process.exitCode=1;});
