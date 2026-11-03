// SPDX-License-Identifier: AGPL-3.0-only
// Dedicated launcher and evidence counters, with every request intercepted.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),output=fs.mkdtempSync(path.join(os.tmpdir(),'cumo-web-workspace-'));
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage(),errors=[];page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>{
   const pathname=new URL(route.request().url()).pathname;
   if(pathname==='/api/state')return route.fulfill({json:{tasks:[],events:[],settings:{theme:'light',language:'en'}}});
   if(pathname==='/api/web-scan/prepare')return route.fulfill({json:{request:{name:'Fixture',targets:'fixture.test',ports:'80'},effective:{targets:['fixture.test'],ports:'80',profile:'full',crawl:{paths:true},nuclei:false},warnings:[]}});
   if(pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(pathname==='/'?'index.html':pathname.slice(1));
   if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});
   return route.fulfill({json:{}});
  });
  await page.goto('http://127.0.0.1:8362/#web-scan');
  await page.locator('#web-scan-targets').fill('fixture.test');
  await page.locator('.web-scan-advanced > summary').click();
  await page.locator('[data-action=web-scan-preview]').click();
  await page.locator('.web-scan-summary').waitFor();
  assert.equal(await page.evaluate(()=>webScanEffectiveState().crawl),true);
  for(const width of [1440,1024,768,390]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Overflow at ${width}`);
   assert(await page.locator('#web-scan-targets').isVisible());
   assert(await page.locator('[data-action=web-scan-start]').first().isVisible());
   await page.screenshot({path:path.join(output,`launcher-${width}.png`),fullPage:true});
  }
  assert.deepEqual(errors,[]);
  console.log('Web scan workspace passed: prepare response, crawl policy, targets and start accessibility, four responsive widths, no JavaScript errors. Screenshots: '+output);
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
