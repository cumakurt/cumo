// SPDX-License-Identifier: AGPL-3.0-only
// All requests are intercepted: shared browser preferences must not retarget an open tab.
const {chromium}=require(process.env.CUMO_PLAYWRIGHT_MODULE||'playwright');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
const fixture=JSON.parse(fs.readFileSync(root+'/examples/sample-tasks.json','utf8'));
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CUMO_CHROMIUM||'/usr/bin/chromium',headless:true,chromiumSandbox:true});
 try{
  const context=await browser.newContext(),posts=[],errors=[];
  let failWorkspace='';
  await context.route('**/*',async route=>{
   const request=route.request(),pathname=new URL(request.url()).pathname;
   const workspace=request.headers()['x-cumo-workspace']||'workspace-a';
   if(request.method()==='POST'){posts.push({path:pathname,workspace});return route.fulfill({json:{ok:true}});}
   if(pathname==='/api/state'){
    if(workspace===failWorkspace)return route.fulfill({status:503,json:{error:'Fixture workspace unavailable'}});
    return route.fulfill({json:{tasks:fixture.tasks,events:[],settings:{theme:'light',language:'en'},workspace:{id:workspace,name:workspace},workspaces:[]}});
   }
   if(pathname==='/icon-catalog.js')return route.fulfill({body:'const technologyIconCatalog='+fs.readFileSync(root+'/ui/catalog/brands.json','utf8')+';',contentType:'application/javascript'});
   const file=root+'/ui/'+(pathname==='/'?'index.html':pathname.slice(1));
   if(fs.existsSync(file)&&fs.statSync(file).isFile())return route.fulfill({path:file});
   return route.fulfill({json:{}});
  });
  const first=await context.newPage(),second=await context.newPage();
  for(const page of [first,second])page.on('pageerror',error=>errors.push(error.message));
  await first.goto('http://127.0.0.1:8362/#findings');
  await first.locator('.finding-select').first().check();
  await second.goto('http://127.0.0.1:8362/#findings');
  await second.evaluate(async()=>{adoptWorkspace('workspace-b');await refresh(true,true);});
  await first.evaluate(()=>refresh(true,true));
  assert.equal(await first.evaluate(()=>state.workspace.id),'workspace-a');
  assert.equal(await first.evaluate(()=>localStorage.getItem('cumo.workspaceId')),'workspace-b','Background refresh must not overwrite the last explicitly selected workspace');
  await first.evaluate(()=>api('/api/finding',{task_id:state.tasks[0].id,id:state.tasks[0].findings[0].id,status:'reviewed'}));
  await second.evaluate(()=>api('/api/finding',{task_id:state.tasks[0].id,id:state.tasks[0].findings[0].id,status:'reviewed'}));
  assert.deepEqual(posts.map(row=>row.workspace),['workspace-a','workspace-b'],'Each open tab must send mutations to its displayed workspace');
  // A newly opened/reloaded tab still starts with the last selected preference.
  await first.reload();await first.locator('.finding-select').first().waitFor();
  assert.equal(await first.evaluate(()=>state.workspace.id),'workspace-b');
  await first.locator('.finding-select').first().check();
  await first.evaluate(()=>{findingFocusIndex=0;inspectionDrafts.set('shared-imported-id',[['notes','Workspace B draft']]);adoptWorkspace('workspace-a');});
  assert.deepEqual(await first.evaluate(()=>({selected:selectedFindingKeys.size,focus:findingFocusIndex,drafts:inspectionDrafts.size})),{selected:0,focus:-1,drafts:0},'Volatile selections and drafts must not cross workspaces with identical imported IDs');
  assert.equal(await first.locator('.finding-select').count(),0);
  assert.equal(await first.evaluate(()=>state.tasks.length),0);
  assert.equal(await first.locator('#content [role=status]').textContent(),'Loading workspace…');
  failWorkspace='workspace-a';
  await first.evaluate(()=>refresh(true,true));
  await first.getByRole('alert').filter({hasText:'Cannot open the workspace'}).waitFor();
  assert.equal(await first.locator('.finding-select').count(),0);
  failWorkspace='';
  await first.getByRole('button',{name:'Retry connection'}).click();
  await first.locator('.finding-select').first().waitFor();
  assert.equal(await first.locator('.finding-select').first().isChecked(),false);
  assert.equal(await first.evaluate(()=>currentWorkspaceId()),'workspace-a');
  assert.deepEqual(errors,[]);
  console.log('Workspace isolation passed: independent tab request headers, reload preference, adoption and cleared bulk selections/inspection drafts. All mutations intercepted.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
