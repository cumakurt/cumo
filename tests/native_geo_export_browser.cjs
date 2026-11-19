// SPDX-License-Identifier: AGPL-3.0-only
// Every origin is mocked; this workflow must never create a task or fetch map tiles.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
(async()=>{const browser=await chromium.launch({headless:true,chromiumSandbox:true,executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium'});try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],posts=[];let delay=false,release,failure=false;
 page.on('pageerror',error=>errors.push(error.message));
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());assert.equal(url.origin,'http://127.0.0.1:8362');
  if(request.method()==='POST'){
   assert.equal(url.pathname,'/api/native/geolocation-kml');posts.push(request.postDataJSON());
   if(delay)await new Promise(resolve=>{release=resolve;});
   if(failure)return route.fulfill({status:400,json:{error:'<img src=x onerror="window.mapXss=true"> Invalid coordinate'}});
   return route.fulfill({json:{filename:'cumo-locations.kml',content_type:'application/vnd.google-earth.kml+xml',kml:'<?xml version="1.0"?><kml xmlns="http://www.opengis.net/kml/2.2"/>',points:1,duplicates:0,network_requests:0,task_created:false}});
  }
  if(url.pathname==='/api/state')return route.fulfill({json:{tasks:[],events:[],settings:{theme:'light',language:'en'},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100}}}});
  if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[],discoveries:[]}});
  if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
  if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
  const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));
  if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});
 });
 await page.goto('http://127.0.0.1:8362/#reports');await page.locator('[data-action=geolocation-kml]').click();
 const input=page.locator('#location-map-values'),save=page.locator('#location-map-download'),status=page.locator('#location-map-status'),generate=page.locator('#location-map-form [type=submit]');
 assert(await save.isDisabled());await input.fill('192.0.2.5,41,29,Office & lab');await generate.click();
 await page.waitForFunction(()=>!document.getElementById('location-map-download').disabled);
 assert.deepEqual(posts[0],{values:'192.0.2.5,41,29,Office & lab'});
 const pending=page.waitForEvent('download');await save.click();const download=await pending;assert.equal(download.suggestedFilename(),'cumo-locations.kml');await download.cancel();
 await input.fill('2001:db8::1,0,0');assert(await save.isDisabled());
 delay=true;await generate.click();while(!release)await new Promise(resolve=>setTimeout(resolve,10));await input.fill('2001:db8::2,1,1');release();delay=false;
 await page.waitForFunction(()=>!document.querySelector('#location-map-form [type=submit]').disabled);assert(await save.isDisabled());
 failure=true;await generate.click();await page.waitForFunction(()=>document.getElementById('location-map-status').textContent.includes('Invalid coordinate'));
 assert.equal(await page.locator('#location-map-form img').count(),0);assert.equal(await page.evaluate(()=>window.mapXss),undefined);assert(await save.isDisabled());
 for(const width of [1440,390]){await page.setViewportSize({width,height:1000});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));}
 assert((await status.textContent()).includes('Invalid coordinate'));assert.deepEqual(errors,[]);
 console.log('Offline KML browser passed: actual form/API/download, stale-input invalidation, escaped errors, no external map or scan requests.');
 }finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1;});
