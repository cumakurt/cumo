// SPDX-License-Identifier: AGPL-3.0-only
// Presentation regression checks use synthetic local records; never run target scans.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),output=fs.mkdtempSync(path.join(os.tmpdir(),'cumo-visual-'));
const fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const state={tasks:fixture.tasks,events:[],settings:{theme:'light',language:'en'}};
const work={cases:[{key:'synthetic-overdue',title:'Synthetic overdue review',host:'192.0.2.20',port:23,task_id:fixture.tasks[0].id,state:'open',due_at:1,priority:{score:1,factors:[]},history:[]}],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]};
(async()=>{const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}});page.setDefaultTimeout(12000);
 const errors=[],mutations=[];page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',async route=>{const request=route.request(),u=new URL(request.url());if(request.method()!=='GET')mutations.push(u.pathname);
  if(u.pathname==='/api/state')return route.fulfill({json:state});if(u.pathname==='/api/operations')return route.fulfill({json:work});
  if(u.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
  const file=root+'/ui/'+(u.pathname==='/'?'index.html':u.pathname.slice(1));if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});
 });
 await page.goto('http://127.0.0.1:8362');await page.getByRole('heading',{name:'Operation overview',exact:true}).waitFor();
 await page.getByRole('button',{name:/Synthetic overdue review/}).click();await page.getByRole('heading',{name:'Finding work item',exact:true}).waitFor();await page.keyboard.press('Escape');
 // Groups stay collapsed until the current page needs them; an explicit open
 // survives a reload so the rail does not reshuffle on every visit.
 assert.equal(await page.locator('.nav-group[open]').count(),0);
 await page.locator('.nav-group[data-group=operate] summary').click();
 assert.notEqual(await page.locator('.nav-group[data-group=operate]').getAttribute('open'),null);
 await page.getByRole('link',{name:'Operations center',exact:true}).click();
 await page.getByRole('heading',{name:'Operations center',exact:true}).waitFor();
 await page.reload();assert.notEqual(await page.locator('.nav-group[data-group=operate]').getAttribute('open'),null);
 await page.getByRole('button',{name:'Collapse navigation',exact:true}).click();assert(await page.getByRole('link',{name:'NVD catalog',exact:true}).isVisible());await page.getByRole('button',{name:'Expand navigation',exact:true}).click();
 await page.getByRole('button',{name:'Compact tables',exact:true}).click();assert.equal(await page.locator('body').getAttribute('data-density'),'compact');await page.reload();assert.equal(await page.locator('body').getAttribute('data-density'),'compact');
 await page.getByRole('button',{name:'Compact tables',exact:true}).click();
 await page.goto('http://127.0.0.1:8362/#network');await page.locator('.address-group summary').first().waitFor();
 const group=page.locator('.address-group').first();await group.locator('summary').click();assert.equal(await group.getAttribute('open'),null);await page.evaluate(()=>render());assert.equal(await page.locator('.address-group').first().getAttribute('open'),null);await page.locator('.address-group summary').first().click();
 const host=page.locator('.topology-host').first();await host.click();await page.locator('.inspection-dialog').waitFor();assert.equal(await page.locator('.topology-record.inspected').count(),1);
 await page.locator('#asset-notes').fill('Unsaved synthetic draft');await page.getByRole('button',{name:'Next record',exact:true}).click();await page.getByRole('button',{name:'Previous record',exact:true}).click();assert.equal(await page.locator('#asset-notes').inputValue(),'Unsaved synthetic draft');
 await page.getByRole('tab',{name:'Evidence',exact:true}).focus();await page.keyboard.press('ArrowRight');assert.equal(await page.getByRole('tab',{name:'Vendor & technologies',exact:true}).getAttribute('aria-selected'),'true');
 await page.getByRole('button',{name:'Next record',exact:true}).click();await page.getByRole('tab',{name:/^Findings/}).click();await page.locator('.finding-row[data-action=finding-detail]').first().click();await page.getByRole('heading',{name:'Sample · Telnet service exposed',exact:true}).waitFor();
 await page.getByRole('button',{name:'Affected asset',exact:true}).click();await page.getByRole('button',{name:'Back to evidence',exact:true}).click();await page.getByRole('heading',{name:'Sample · Telnet service exposed',exact:true}).waitFor();
 await page.keyboard.press('Escape');assert.equal(await page.locator('.topology-record.inspected').count(),0);
 await page.goto('http://127.0.0.1:8362/#assets');await page.locator('.column-settings summary').click();await page.locator('#column-asset-register-4').check();assert(await page.locator('tbody tr').first().locator('[data-column-index="4"]').isVisible());await page.locator('[data-action=column-move][data-index="4"][data-direction="-1"]').click();assert.equal(await page.locator('thead th').nth(3).getAttribute('data-column-index'),'4');await page.reload();await page.getByRole('heading',{name:'Asset inventory',exact:true}).waitFor();assert.equal(await page.locator('thead th').nth(3).getAttribute('data-column-index'),'4');if(!await page.locator('[data-action=columns-reset]').isVisible())await page.locator('.column-settings summary').click();await page.locator('[data-action=columns-reset]').click();assert(!await page.locator('tbody tr').first().locator('[data-column-index="4"]').isVisible());await page.locator('#global-search').fill('192.0.2.10');await page.locator('[data-action=asset-detail]').first().click();await page.keyboard.press('Escape');assert.equal(await page.locator('#global-search').inputValue(),'192.0.2.10');assert.equal(await page.locator('tbody tr').count(),1);
 await page.goto('http://127.0.0.1:8362/#overview');await page.getByRole('button',{name:'New scan',exact:true}).first().click();await page.locator('[data-action=scan-step-next]').click();assert.equal(await page.locator('#scan-form').getAttribute('data-step'),'0');await page.locator('#scan-name').fill('Synthetic reviewed scan');await page.locator('#scan-targets').fill('192.0.2.10');await page.locator('[data-action=scan-step-next]').click();assert.equal(await page.locator('#scan-form').getAttribute('data-step'),'1');await page.locator('[data-action=scan-step-next]').click();await page.locator('[data-action=scan-step-next]').click();assert.equal(await page.locator('#scan-form').getAttribute('data-step'),'3');assert((await page.locator('#scan-review').textContent()).includes('192.0.2.10'));await page.locator('[data-action=scan-step-back]').click();await page.locator('[data-action=scan-step][data-step="0"]').click();assert.equal(await page.locator('#scan-targets').inputValue(),'192.0.2.10');await page.keyboard.press('Escape');
 await page.goto('http://127.0.0.1:8362/#analysis');await page.locator('.analysis-extra-filters summary').click();await page.locator('#analysis-port').selectOption('23');assert.equal(await page.locator('.analysis-metrics>div').nth(1).locator('strong').textContent(),'1');await page.locator('[data-action=analysis-clear][data-key=port]').click();assert.equal(await page.locator('.analysis-metrics>div').nth(1).locator('strong').textContent(),'3');
 await page.locator('.analysis-extra-filters summary').click();await page.screenshot({path:path.join(output,'analysis-1440.png'),fullPage:true});
 for(const width of [1440,1024,768,700,320,390]){await page.setViewportSize({width,height:1000});await page.goto('http://127.0.0.1:8362/#overview');await page.getByRole('heading',{name:'Operation overview',exact:true}).waitFor();assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`overview overflow ${width}`);if(width<=760){assert(await page.locator('#breadcrumb').evaluate(el=>el.clientWidth>0),`breadcrumb must remain visible at ${width}px`);assert(await page.locator('.topbar .avatar').evaluate(el=>el.getBoundingClientRect().right>innerWidth-50),`workspace settings must align to the right at ${width}px`);}await page.screenshot({path:path.join(output,`overview-${width}.png`),fullPage:true});}
 await page.goto('http://127.0.0.1:8362/#analysis');await page.locator('#content .mobile-section-picker select').selectOption({label:'Attack surface'});assert.equal(await page.locator('#analysis-tab-surface').getAttribute('aria-selected'),'true');await page.locator('.analysis-matrix-hit').first().click();assert.deepEqual(await page.locator('dialog').evaluate(e=>({width:e.getBoundingClientRect().width,top:e.getBoundingClientRect().top,height:e.getBoundingClientRect().height})),{width:390,top:0,height:1000});await page.locator('dialog .mobile-section-picker select').selectOption({label:'Vendor & technologies'});assert.equal(await page.locator('dialog [aria-selected=true]').textContent(),'Vendor & technologies');await page.screenshot({path:path.join(output,'inspection-390.png'),fullPage:false});await page.keyboard.press('Escape');
 // The accessible name is state-dependent (Expand/Collapse navigation on desktop), so locate
// the control by its stable data-action and assert the exposed state (AUD-0017 follow-up).
 const mobileMenu=page.locator('[data-action=menu]'),sidebar=page.locator('#sidebar');
 await mobileMenu.focus();await page.keyboard.press('Shift+Tab');
 assert.equal(await page.evaluate(()=>document.activeElement.className),'skip','Closed navigation must be skipped by the keyboard');
 await mobileMenu.press('Enter');
 assert.equal(await mobileMenu.getAttribute('aria-expanded'),'true');
 assert.equal(await page.evaluate(()=>document.activeElement.className),'brand');
 await page.keyboard.press('Tab');
 assert.equal(await page.evaluate(()=>document.activeElement.id),'workspace-switcher','Workspace selector must be in the navigation tab order');
 await page.keyboard.press('Shift+Tab');await page.keyboard.press('Shift+Tab');
 assert.equal(await page.evaluate(()=>document.activeElement.getAttribute('href')),'#about','Reverse tab wraps within the navigation');
 await page.keyboard.press('Tab');
 assert.equal(await page.evaluate(()=>document.activeElement.className),'brand','Forward tab wraps within the navigation');
 await page.locator('.nav-group[data-group=reference] summary').click();
 await page.getByRole('link',{name:'NVD catalog',exact:true}).focus();
 await page.evaluate(()=>render());
 assert.equal(await page.evaluate(()=>document.activeElement.getAttribute('href')),'#nvd','Refreshing the workspace preserves navigation focus');
 await page.keyboard.press('Escape');
 assert.equal(await mobileMenu.getAttribute('aria-expanded'),'false');
 assert(await sidebar.evaluate(el=>el.inert));
 assert.equal(await page.evaluate(()=>document.activeElement.dataset.action),'menu');
 await mobileMenu.press('Enter');
 await sidebar.locator('a[href="#analysis"]').click();
 assert.equal(await mobileMenu.getAttribute('aria-expanded'),'false','Selecting the current page closes the navigation');
 await page.setViewportSize({width:1440,height:1000});
 await page.getByRole('button',{name:'Focus mode',exact:true}).click();
 assert.equal(await sidebar.isVisible(),false);
 await page.setViewportSize({width:390,height:1000});
 await mobileMenu.click();
 assert(await sidebar.isVisible(),'A desktop focus preference must not block mobile navigation');
 await page.keyboard.press('Escape');
 await page.setViewportSize({width:1440,height:1000});
 await page.getByRole('button',{name:'Focus mode',exact:true}).click();
 await page.setViewportSize({width:1440,height:1000});await page.goto('http://127.0.0.1:8362/#tasks');const menu=page.locator('.row-menu').first();if(await menu.count()){await menu.locator('summary').click();assert(await menu.locator('button').first().isVisible());await menu.locator('button').first().focus();await page.keyboard.press('Escape');assert.equal(await menu.getAttribute('open'),null);}
 Object.assign(state.settings,{theme:'dark',language:'tr'});await page.goto('http://127.0.0.1:8362/#overview');await page.reload();await page.getByRole('heading',{name:'Operasyon özeti',exact:true}).waitFor();await page.screenshot({path:path.join(output,'overview-dark-tr.png'),fullPage:true});
 assert.deepEqual(mutations,[]);assert.deepEqual(errors,[]);console.log('Visual browser passed: grouped navigation, real overdue work, persistent density, map expansion, shared inspection/drafts/back/keyboard, preserved filters, removable filters, mobile sections, responsive and TR/dark. No mutations or scans.');console.log('Screenshots: '+output);
}finally{await browser.close();}})().catch(e=>{console.error(e);process.exitCode=1;});
