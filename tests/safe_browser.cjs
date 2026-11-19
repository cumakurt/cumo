// SPDX-License-Identifier: AGPL-3.0-only
// All requests are fulfilled from local synthetic fixtures. No scanner or AD server is started.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');const fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
const observation={protocol:'SSH',verification:'protocol_verified',version:'9.6',tls:'not_assessed',resolved_address:'192.0.2.10',domain:'',ad_controller:false,observed_at:100,method:'Synthetic read-only fixture',checks:[{id:'ssh_host_key',title:'Host key trust',status:'not_assessed',severity:'info',reason:'Fixture',evidence:'No authentication attempted',impact:'Unknown',remediation:'Review authorized policy'}]};
fixture.tasks[0].assets[0].services[0].fingerprint={safe_observation:observation,resolved_address:'192.0.2.10',service_name:'SSH'};
// These observations establish no open port, but must still be selectable in the map.
fixture.tasks[0].assets.push({host:'192.0.2.50',services:[],discovery:{host_checks:[{id:'host-only-fixture',title:'Host evidence fixture',status:'not_assessed',evidence:'Host evidence body'}]}},{host:'local-link:fixture',services:[],discovery:{host_checks:[{id:'link-only-fixture',title:'Link evidence fixture',status:'observed',evidence:'Link evidence body'}]}});
const state={tasks:fixture.tasks,events:[],settings:{theme:'light',language:'en'},custom_rules:[],vulnerability_intel_status:{mirror:{last_success:100,catalog_complete:false}}};
(async()=>{const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});try{
 const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[],posts=[];page.on('pageerror',e=>errors.push(e.message));page.setDefaultTimeout(15000);
 await page.route('**/*',async route=>{const request=route.request(),url=new URL(request.url());if(request.method()==='POST')posts.push({path:url.pathname,body:request.postDataJSON()});
 if(url.pathname==='/api/state')return route.fulfill({json:state});
 if(url.pathname==='/api/ad')return route.fulfill({json:{reports:[{id:'ad-fixture',created_at:100,domains:['example.test'],scope:'192.0.2.10',findings:[{check_id:'password_policy',controller:'192.0.2.10',domain:'example.test',severity:'high',status:'risk_indicator',title:'Fixture AD policy',evidence:'<script>fixture</script>',remediation:'Review fixture policy',description:'Recorded policy',severity_reason:'Fixture rationale',affected_object:'object-1',readonly_check:'Read policy',impact:'Fixture impact'},{check_id:'tls',controller:'192.0.2.10',domain:'example.test',severity:'info',status:'not_assessed',title:'Fixture TLS unknown',evidence:'TLS not verified',remediation:'Review CA trust'}],controllers:[{address:'192.0.2.10',hostname:'WIN-DC.Example.Test',domain:'example.test',forest:'example.test',directory_type:'active_directory',root_dse:{},services:{ldap:'reachable',smb_signing:'required'},checks:{Policy:'search_completed'},coverage:{Policy:{entries:1,pages:1,response_bytes:256,range_requests:0,complete:true,limit_reason:''}}}]}],discoveries:[]}});
 if(url.pathname==='/api/ad/discover')return route.fulfill({json:{id:'synthetic-ad-discovery'}});
 if(url.pathname==='/api/ad/assess')return route.fulfill({json:{id:'synthetic-ad-assessment'}});
 if(url.pathname==='/api/operations')return route.fulfill({json:{cases:[],operations:{monitors:[],assets:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}},certificates:[],backups:[]}});
 if(url.pathname==='/api/surface/preview')return route.fulfill({json:{scope:'192.0.2.0/30',target_count:2,tcp_ports:[22],read_only:true,automatic_ad:true}});
 if(url.pathname==='/api/tasks')return route.fulfill({json:{id:'synthetic-standard-ad-task'}});
 if(url.pathname==='/api/surface/scan')return route.fulfill({json:{id:'synthetic-safe-task',automatic_ad:true}});
 if(url.pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
 const file=root+'/ui/'+(url.pathname==='/'?'index.html':url.pathname.slice(1));if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});return route.fulfill({json:{}});
 });
 await page.goto('http://127.0.0.1:8362/#analysis');await page.getByRole('heading',{name:'Analysis',exact:true}).waitFor();
 await page.locator('[data-action="analysis-tab"][data-tab="surface"]').first().click();await page.getByRole('heading',{name:'Evidence-based attack surface',exact:true}).waitFor();
 assert(await page.locator('.surface-node').count()>0);await page.locator('.surface-node').first().click();assert(await page.locator('.surface-evidence').count());
 for(const [name,evidence] of [['evidence: Host evidence fixture','Host evidence body'],['evidence: Link evidence fixture','Link evidence body']]){const node=page.getByRole('button',{name,exact:true});await node.focus();await page.keyboard.press('Enter');assert((await page.locator('.surface-evidence').textContent()).includes(evidence));}
 assert.equal(await page.getByRole('button',{name:'scope: local-link:fixture',exact:true}).count(),1);
 assert.equal(await page.locator('#navigation a[href="#ad"]').count(),0);
 await page.getByRole('tab',{name:'Active Directory',exact:true}).click();
 await page.getByRole('heading',{name:'AD findings analysis',exact:true}).waitFor();
 assert.equal(posts.length,0,'analysis must not start scans');
 assert.equal(await page.locator('#analysis-results article').count(),2);
 await page.getByLabel('AD control status',{exact:true}).selectOption('risk_indicator');
 assert.equal(await page.locator('#analysis-results article').count(),1);
 await page.locator('#analysis-results article summary').click();
 assert((await page.locator('#analysis-results article').textContent()).includes('<script>fixture</script>'));
 assert.equal(await page.locator('#analysis-results article script').count(),0);
 const downloadEvent=page.waitForEvent('download');await page.getByRole('button',{name:'Export filtered AD JSON',exact:true}).click();
 const exported=JSON.parse(fs.readFileSync(await (await downloadEvent).path(),'utf8'));assert.equal(exported.findings.length,1);assert.equal(exported.findings[0].reportId,'ad-fixture');assert(!exported.controllers[0].report);
 await page.getByRole('button',{name:'Reset AD filters',exact:true}).click();
 state.tasks=[];await page.reload();await page.getByRole('tab',{name:'Active Directory',exact:true}).click();
 await page.getByText('Fixture AD policy',{exact:false}).first().waitFor();
 assert.equal(await page.locator('#analysis-results article').count(),2,'AD reports work without scan tasks');state.tasks=fixture.tasks;

 assert.equal(await page.locator('#ad-form').count(),0);
 await page.getByRole('heading',{name:'DC collection coverage',exact:true}).waitFor();
 for(const width of [1440,390]){await page.setViewportSize({width,height:1000});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`AD analysis overflow ${width}`);await page.screenshot({path:`/tmp/cumo-ad-analysis-${width}.png`,fullPage:true});}
 await page.setViewportSize({width:1440,height:1000});
 await page.getByRole('link',{name:'DC discovery and assessment',exact:true}).click();
 await page.locator('#ad-scan-section > summary').click();
 await page.locator('#ad-form').locator('..').locator('..').locator('summary').first().click();
 await page.locator('#ad-controllers').fill('192.0.2.10 WIN-DC.Example.Test');
 await page.locator('#ad-scope').fill('192.0.2.10');
 await page.getByText('Optional authorized LDAP credentials',{exact:true}).click();
 assert.equal(await page.locator('#ad-form input[name="authorized"]').isChecked(),false);
 await page.locator('#ad-ca').fill('synthetic-public-ca');await page.locator('#ad-user').fill('reader@example.test');await page.locator('#ad-password').fill('synthetic-not-a-secret');
 await page.locator('#ad-form input[name="authorized"]').check();
 await page.getByRole('button',{name:'Run read-only assessment',exact:true}).click();
 await page.waitForFunction(()=>document.querySelector('#ad-form [role="status"]').textContent.includes('completed'));
 assert.equal(await page.locator('#ad-password').inputValue(),'');
 const adPost=posts.find(p=>p.path==='/api/ad/assess');assert(adPost);assert.equal(adPost.body.ca_certificate,'synthetic-public-ca');assert.equal(adPost.body.controllers[0].hostname,'WIN-DC.Example.Test');
 await page.locator('#ad-subnet').fill('192.0.2.10');await page.locator('#ad-subnet-form input[name="authorized"]').check();
 await page.getByRole('button',{name:'Queue subnet discovery',exact:true}).click();
 await page.waitForFunction(()=>document.querySelector('#ad-subnet-form [role="status"]').textContent.includes('queued'));
 assert(posts.some(p=>p.path==='/api/ad/discover'&&p.body.targets==='192.0.2.10'));

 await page.goto('http://127.0.0.1:8362/#tasks');await page.locator('#surface-scan-form').locator('..').locator('..').locator('summary').click();
 assert((await page.locator('#surface-scan-form').textContent()).includes('Mandatory service detection'));
 await page.locator('#surface-targets').fill('192.0.2.0/30');await page.locator('#surface-ports').fill('22');await page.locator('#surface-scan-form input[name="authorized"]').check();
 await page.getByRole('button',{name:'Preview scope',exact:true}).click();await page.waitForFunction(()=>document.querySelector('#surface-preview').textContent.includes('target_count'));
 await page.locator('#surface-targets').fill('192.0.2.10');await page.getByRole('button',{name:'Queue safe scan',exact:true}).click();assert((await page.locator('#surface-preview').textContent()).includes('Scope changed'));assert(!posts.some(p=>p.path==='/api/surface/scan'));
 await page.locator('#surface-targets').fill('192.0.2.0/30');await page.getByRole('button',{name:'Queue safe scan',exact:true}).click();await page.waitForFunction(()=>surfacePreview===null&&location.hash==='#tasks');assert.equal(posts.filter(p=>p.path==='/api/surface/scan').length,1);
 for(const width of [1440,390]){await page.setViewportSize({width,height:1000});await page.goto('http://127.0.0.1:8362/#analysis');if(width<761)await page.locator('[data-section-select="Analysis views"]').selectOption('analysis-tab-surface');else await page.getByRole('tab',{name:'Attack surface',exact:true}).click();assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`Analysis overflow ${width}`);await page.screenshot({path:`/tmp/cumo-safe-surface-${width}.png`,fullPage:true});}
 await page.setViewportSize({width:390,height:1000});await page.goto('http://127.0.0.1:8362/#analysis');
 await page.getByRole('button',{name:'New scan',exact:true}).first().click();
 await page.locator('#scan-name').fill('Normal scan with AD');await page.locator('#scan-targets').fill('192.0.2.0/30');
 await page.locator('[data-action="scan-step-next"]').click();
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Advanced port profile overflow');
 await page.locator('[data-preset="Containers and APIs"]').click();assert((await page.locator('#scan-ports').inputValue()).includes('10250'));
 await page.locator('[data-preset="Active Directory"]').click();assert((await page.locator('#scan-ports').inputValue()).includes('9389'));
 await page.locator('[data-action="scan-step-next"]').click();await page.locator('#scan-ad-enabled').check();
 assert.equal(await page.locator('[name="advanced_host_liveness"]').isChecked(),false);
 assert.equal(await page.locator('#scan-vulnerability-enabled').isChecked(),true);
 await page.locator('[data-action="scan-step-next"]').click();assert((await page.locator('#scan-review').textContent()).includes('Active Directory assessment'));
 await page.getByRole('button',{name:'Create scan task',exact:true}).click();await page.locator('dialog').waitFor({state:'hidden'});
 const normalAd=posts.find(p=>p.path==='/api/tasks');assert(normalAd);assert.equal(normalAd.body.ad_discovery,true);assert.equal(normalAd.body.advanced.host_liveness,false);assert.equal(normalAd.body.audit.enabled,false);assert.equal(normalAd.body.safe_discovery,undefined);
 await page.goto('http://127.0.0.1:8362/#nvd');
 await page.getByText('Software inventory and package assessment',{exact:true}).click();
 await page.getByText('Authenticated SSH / WinRM collection',{exact:true}).click();
 await page.locator('#detection-user').fill('operator');await page.locator('#detection-configuration').check();await page.locator('#detection-authorized').check();
 await page.getByRole('button',{name:'Collect inventory and selected checks',exact:true}).click();
 await page.waitForFunction(()=>document.querySelector('#detection-panel [role="status"]').textContent.includes('Working')===false);
 const collection=posts.find(p=>p.path==='/api/detection/inventory/collect');assert(collection);assert.equal(collection.body.authorized,true);assert.equal(collection.body.configuration,true);assert.equal(collection.body.transport,'ssh');assert.equal(collection.body.username,'operator');
 assert.deepEqual(errors,[]);assert(posts.every(p=>['/api/surface/preview','/api/surface/scan','/api/detection/inventory/collect','/api/tasks','/api/ad/assess','/api/ad/discover'].includes(p.path)));console.log('Safe browser passed: Analysis map selection, AD analysis filters/export and scan-only forms, explicit scope preview, changed-scope rejection, safe queue request, standard scan AD option, advanced TCP profiles, authenticated collection and 1440/390 layouts. All network requests mocked.');
 }finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1;});
