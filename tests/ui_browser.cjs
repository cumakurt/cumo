// SPDX-License-Identifier: AGPL-3.0-only
// Optional browser QA: provide Playwright via CUMO_PLAYWRIGHT_MODULE or node resolution.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs');
const path=require('node:path');
async function chooseTab(page,name){
 const tab=page.getByRole('tab',{name,exact:true});
 if(await tab.isVisible())return tab.click();
 const picker=page.locator('#content .mobile-section-picker select').first();
 await picker.selectOption({label:name});
}
const root=path.resolve(__dirname,'..');
const output=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'cumo-ui-'));
const screenshot=name=>path.join(output,name);
const fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const state={tasks:fixture.tasks,events:[],settings:{theme:'light',language:'en',timeout_ms:600,workers:16}};
const assert=require('node:assert/strict');
(async()=>{
const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
try {
const page=await browser.newPage({viewport:{width:1440,height:1050},deviceScaleFactor:1});
const errors=[];page.on('pageerror',e=>errors.push(e.message));
await page.route('**/*',async route=>{
 const path=new URL(route.request().url()).pathname;
 if(path==='/api/state')return route.fulfill({json:state});
 if(path==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
 const file=root+'/ui/'+(path==='/'?'index.html':path.slice(1));
 if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});
 return route.fulfill({json:{}});
});
await page.goto('http://127.0.0.1:8362');
await page.getByRole('heading',{name:'Operation overview',exact:true}).waitFor();
// Desktop rail preference survives routing/reload without changing mobile drawer behavior.
await page.getByRole('button',{name:'Collapse navigation',exact:true}).click();
assert.equal(await page.locator('.sidebar').evaluate(el=>el.getBoundingClientRect().width),72);
assert.equal(await page.locator('.shell').evaluate(el=>el.getBoundingClientRect().left),72);
assert.equal(await page.getByRole('button',{name:'Expand navigation',exact:true}).getAttribute('aria-expanded'),'false');
assert.equal(await page.evaluate(()=>localStorage.getItem('cumo.navigationCollapsed')),'true');
await page.getByRole('link',{name:'Assets',exact:true}).click();
await page.getByRole('heading',{name:'Asset inventory',exact:true}).waitFor();
assert.equal(await page.locator('.sidebar').evaluate(el=>el.getBoundingClientRect().width),72);
await page.reload();
await page.getByRole('heading',{name:'Asset inventory',exact:true}).waitFor();
assert.equal(await page.locator('.sidebar').evaluate(el=>el.getBoundingClientRect().width),72);
await page.screenshot({path:screenshot('collapsed-navigation.png'),fullPage:true});
await page.getByRole('button',{name:'Expand navigation',exact:true}).focus();await page.keyboard.press('Enter');
assert.equal(await page.locator('.sidebar').evaluate(el=>el.getBoundingClientRect().width),232);
assert.equal(await page.evaluate(()=>localStorage.getItem('cumo.navigationCollapsed')),'false');
await page.goto('http://127.0.0.1:8362/#overview');
await page.getByRole('heading',{name:'Operation overview',exact:true}).waitFor();
for(const width of [1440,1024,1000,768,700,390]){
 await page.setViewportSize({width,height:1050});
 await page.screenshot({path:screenshot(`overview-${width}.png`),fullPage:true});
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Overflow at ${width}: ${JSON.stringify(await page.evaluate(()=>Array.from(document.querySelectorAll('body *')).filter(e=>e.getBoundingClientRect().right>innerWidth+1&&e.getBoundingClientRect().width>0).slice(0,12).map(e=>({tag:e.tagName,class:e.className,right:e.getBoundingClientRect().right}))))}`);
}
// The accessible name is state-dependent (Expand/Collapse navigation on desktop),
// so locate the control by its stable data-action and assert the exposed state.
await page.locator('[data-action=menu]').click();
assert.equal(await page.locator('[data-action=menu]').getAttribute('aria-expanded'),'true');
await page.locator('.sidebar a').last().focus();await page.keyboard.press('Tab');
assert(await page.locator('.brand').evaluate(el=>el===document.activeElement));
await page.keyboard.press('Escape');
assert.equal(await page.locator('[data-action=menu]').getAttribute('aria-expanded'),'false');
await page.keyboard.press('Control+k');
assert(await page.locator('#command-palette-input').evaluate(el=>el===document.activeElement));
await page.keyboard.press('Escape');
await page.locator('#global-search:visible, #view-search:visible').fill('missing-host-fixture');
await page.getByRole('heading',{name:'No matching assets',exact:true}).waitFor();
await page.locator('#global-search:visible, #view-search:visible').fill('');
await page.getByRole('button',{name:'Full map'}).click();
await page.getByRole('heading',{name:'Network map',level:1,exact:true}).waitFor();
await page.locator('.service-endpoint').first().click();
assert(await page.locator('dialog').isVisible());await page.keyboard.press('Escape');
await page.setViewportSize({width:1440,height:1050});
await page.goto('http://127.0.0.1:8362/#tasks');
await page.getByRole('heading',{name:'Scan tasks',exact:true}).waitFor();
await page.screenshot({path:screenshot('tasks.png'),fullPage:true});
await page.goto('http://127.0.0.1:8362/#overview');
await page.getByRole('button',{name:/Inspect evidence/}).first().click();
assert(await page.locator('dialog').isVisible());await page.keyboard.press('Escape');
await page.getByRole('button',{name:'New scan',exact:true}).first().click();
assert(await page.locator('#scan-form').isVisible());await page.keyboard.press('Escape');
await page.goto('http://127.0.0.1:8362/#analysis');
await page.getByRole('heading',{name:'Analysis',exact:true}).waitFor();
assert.equal(await page.locator('.analysis-metrics>div').nth(0).locator('strong').textContent(),'2');
assert.equal(await page.locator('.analysis-metrics>div').nth(1).locator('strong').textContent(),'3');
for(const name of ['General analysis','Attack surface','Findings analysis','Evidence quality']){
 await chooseTab(page,name);
 await page.screenshot({path:screenshot(`analysis-${name.toLowerCase().replaceAll(' ','-')}.png`),fullPage:true});
}
await chooseTab(page,'General analysis');
await page.keyboard.press('ArrowRight');
assert.equal(await page.getByRole('tab',{name:'Attack surface',exact:true}).getAttribute('aria-selected'),'true');
await page.locator('.analysis-extra-filters summary').click();
await page.locator('#analysis-port').selectOption('23');
assert.equal(await page.locator('.analysis-metrics>div').nth(1).locator('strong').textContent(),'1');
await page.getByRole('button',{name:'Reset filters',exact:true}).click();
await chooseTab(page,'General analysis');
await page.locator('[data-action=analysis-severity][data-value=medium]').click();
assert.equal(await page.locator('#analysis-severity').inputValue(),'medium');
assert.equal(await page.locator('#analysis-review').inputValue(),'open');
await page.getByRole('button',{name:'Inspect evidence',exact:true}).first().click();
assert(await page.locator('dialog').isVisible());await page.keyboard.press('Escape');
await page.getByRole('button',{name:'Reset filters',exact:true}).click();
await chooseTab(page,'Attack surface');
await page.locator('.analysis-matrix-hit').first().click();
assert(await page.locator('dialog').isVisible());await page.keyboard.press('Escape');
const downloadPromise=page.waitForEvent('download');
await page.getByRole('button',{name:'Export analysis CSV',exact:true}).click();
const analysisDownload=await downloadPromise;assert.equal(analysisDownload.suggestedFilename(),'cumo-analysis.csv');
for(const width of [1440,700,390]){
 await page.setViewportSize({width,height:1050});
 for(const name of ['General analysis','Attack surface','Findings analysis','Evidence quality']){
  await chooseTab(page,name);
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Analysis ${name} overflows at ${width}`);
 }
 await chooseTab(page,'General analysis');
 await page.screenshot({path:screenshot(`analysis-${width}.png`),fullPage:true});
}
await page.setViewportSize({width:1440,height:1050});
await page.goto('http://127.0.0.1:8362/#overview');
state.settings.theme='dark';await page.reload();
await page.getByRole('heading',{name:'Operation overview',exact:true}).waitFor();
await page.screenshot({path:screenshot('dark.png'),fullPage:true});
state.settings.language='tr';await page.reload();
await page.getByRole('heading',{name:'Operasyon özeti',exact:true}).waitFor();
assert.equal(await page.locator('html').getAttribute('lang'),'tr');
await page.screenshot({path:screenshot('tr.png'),fullPage:true});
await page.goto('http://127.0.0.1:8362/#analysis');
await page.getByRole('heading',{name:'Analiz',exact:true}).waitFor();
await chooseTab(page,'Kanıt kalitesi');
await page.screenshot({path:screenshot('analysis-dark-tr.png'),fullPage:true});
await page.goto('http://127.0.0.1:8362/#overview');
Object.assign(state.settings,{theme:'light',language:'en'});state.tasks=[];await page.reload();
await page.getByRole('heading',{name:'Your network is waiting to be mapped',exact:true}).waitFor();
await page.screenshot({path:screenshot('empty.png'),fullPage:true});
state.tasks=fixture.tasks;
for(const view of ['analysis','tasks','assets','findings','network','reports','settings']){
 await page.setViewportSize({width:390,height:900});
 await page.goto(`http://127.0.0.1:8362/#${view}`);await page.reload();
 await page.locator('.page-heading h1').waitFor();
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${view} overflows at 390`);
 if(view==='tasks')assert.equal(await page.locator('.task-table tbody tr').count(),fixture.tasks.length);
 if(view==='tasks')await page.screenshot({path:screenshot('tasks-mobile.png'),fullPage:true});
}
// Match the layered service presentation using recorded fields, including a version.
const branded=structuredClone(fixture.tasks[0]);
branded.assets[0].services=[{port:443,protocol:'TCP',name:'HTTPS',basis:'TLS handshake',evidence:'fixture',fingerprint:{service_name:'HTTPS',product:'IIS',version:'10.0',operating_system:'Windows',technologies:[{name:'jQuery'},{name:'Bootstrap'},{name:'ASP.NET-MVC'}]}}];
state.tasks=[branded];
await page.goto('http://127.0.0.1:8362/#assets');await page.reload();
const stack=page.locator('.asset-register .service-stack').first();
await stack.locator('[data-brand="jquery"]').waitFor();
assert.match(await stack.locator('[data-layer="server"]').innerText(),/IIS.*10.0/s);
assert.match(await stack.locator('[data-layer="system"]').innerText(),/Windows/);
assert.equal(await stack.locator('[data-hint="true"]').count(),0);
assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Service layers overflow mobile viewport');
await stack.screenshot({path:screenshot('network-service-badges.png')});
await stack.click();await page.locator('dialog[open] [data-brand="bootstrap"]').first().waitFor();
await page.keyboard.press('Escape');
state.tasks=fixture.tasks;
await page.route('**/api/state*',route=>route.abort());
await page.goto('http://127.0.0.1:8362/#overview');await page.reload();
await page.getByRole('heading',{name:'Cannot open the workspace',exact:true}).waitFor();
await page.getByRole('button',{name:'Retry connection',exact:true}).waitFor();
await page.screenshot({path:screenshot('error.png'),fullPage:true});
await page.unroute('**/api/state*');await page.getByRole('button',{name:'Retry connection',exact:true}).click();
await page.getByRole('heading',{name:'Operation overview',exact:true}).waitFor();
assert.deepEqual(errors,[]);
} finally {await browser.close();}
console.log(`Screenshots: ${output}`);
console.log('Browser checks passed: responsive widths, menu/Escape, topology port, finding, new scan, tasks, dark theme, Turkish and empty state. Fixture data only; no scans started.');
})().catch(e=>{console.error(e);process.exit(1)});
