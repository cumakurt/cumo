// SPDX-License-Identifier: AGPL-3.0-only
// Exercise report scope using synthetic records and intercepted requests.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
const fixture=JSON.parse(fs.readFileSync(path.join(root,'examples/sample-tasks.json'),'utf8'));
const first=structuredClone(fixture.tasks[0]);
const second={...structuredClone(first),id:'second-task',name:'Second fixture task'};
const state={tasks:[first,second],events:[{message:'Fixture event',timestamp:1700000000}],settings:{theme:'light',language:'en'},revision:1,workspace:{id:'fixture-workspace'}};

(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage(),requests=[];
  await page.route('**/*',route=>{
   const request=route.request(),url=new URL(request.url()),pathname=url.pathname;
   assert.equal(request.method(),'GET');
   if(pathname==='/api/state')return route.fulfill({json:state});
   if(pathname==='/api/state/revision')return route.fulfill({json:{revision:1}});
   if(pathname.startsWith('/api/report')){
    requests.push({pathname,tasks:url.searchParams.get('tasks'),workspace:request.headers()['x-cumo-workspace']});
    if(pathname.endsWith('.html'))return route.fulfill({body:'<h1>Assessment</h1>',contentType:'text/html'});
    return route.fulfill({json:{document:'<h1>Report pack</h1>'}});
   }
   if(pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog={};',contentType:'application/javascript'});
   const file=path.join(root,'ui',pathname==='/'?'index.html':pathname.slice(1));
   return fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#reports');
  const search=page.locator('#global-search');
  await search.fill('compliance');
  await page.waitForFunction(()=>document.querySelectorAll('.report-card').length===1);
  assert.equal(await page.locator('.report-card h2').textContent(),'Compliance mapping pack');
  await search.fill('unmatched-format');
  await page.getByText('No matching reports',{exact:true}).waitFor();
  await search.fill('');
  await page.waitForFunction(()=>document.querySelectorAll('.report-card').length===11);
  await page.locator('#task-filter').selectOption(second.id);
  for(const name of ['executive','developer','compliance']){
   const [attachment]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:`Download ${name} pack`}).click()]);
   assert.equal(attachment.suggestedFilename(),`cumo-report-${name}.html`);
   assert.deepEqual(requests.at(-1),{pathname:`/api/report/${name}/${second.id}`,tasks:null,workspace:'fixture-workspace'});
  }
  const downloadAssessment=()=>Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download HTML',exact:true}).click()]);
  await downloadAssessment();
  assert.deepEqual(requests.at(-1),{pathname:'/api/report.html',tasks:second.id,workspace:'fixture-workspace'});
  await page.locator('#task-filter').selectOption('all');
  await downloadAssessment();
  assert.deepEqual(requests.at(-1),{pathname:'/api/report.html',tasks:null,workspace:'fixture-workspace'});
  await page.evaluate(()=>{location.hash='activity';});
  assert.equal(await page.locator('#content .panel-header .badge').textContent(),'1 event');
  await page.locator('#global-search').fill('unmatched event');
  await page.waitForFunction(()=>document.querySelector('#content .panel-header .badge')?.textContent==='0 events');
  console.log('Report pack and assessment scopes, downloads, and activity counts passed.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
