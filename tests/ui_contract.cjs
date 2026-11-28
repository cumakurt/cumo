// SPDX-License-Identifier: AGPL-3.0-only
// Exercise rendered views and export escaping without a browser or network.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const nodes = new Map();
const listeners = new Map();
(async()=>{
function node(id) {
  if (!nodes.has(id)) nodes.set(id, {
    attributes:{},removeAttribute(key){delete this.attributes[key];},setAttribute(key,value){this.attributes[key]=String(value);},getAttribute(key){return this.attributes[key];},
    content: 'test-session', innerHTML: '', textContent: '', value: '',
    classList: {toggle(){},add(){},remove(){}},
    contains(){return false;}, querySelector(){return null;}, querySelectorAll(){return [];},
    focus(){},setSelectionRange(){},click(){},remove(){},addEventListener(){}, append(){}, close(){this.open=false;},
    showModal(){this.open=true;},
  });
  return nodes.get(id);
}
const sandbox = {
  console, URL, URLSearchParams, Blob, AbortSignal, Date, JSON, Map, Set,
  localStorage:{values:new Map(),getItem(key){return this.values.get(key)||null;},setItem(key,value){this.values.set(key,String(value));}},
  location:{hash:'#overview'}, setTimeout(){},clearTimeout(){},setInterval(){},
  matchMedia(){return {matches:false,addEventListener(){}};},
  document:{querySelector:node,querySelectorAll(){return [];},
    getElementById(id){return id==='tasks-smb-scan-form'?null:node(id);},
    addEventListener(type,handler){
      const previous=listeners.get(type);
      listeners.set(type, previous ? async event=>{await previous(event);return handler(event);} : handler);
    },createElement:node,documentElement:{dataset:{}},body:{dataset:{},append(){},classList:{remove(){},toggle(){},contains(){return false;}}}},
  window:{addEventListener(){},scrollTo(){}},
};
vm.createContext(sandbox);
vm.runInContext('const technologyIconCatalog='+fs.readFileSync(path.join(root,'ui/catalog/brands.json'),'utf8')+';',sandbox);
const source=fs.readFileSync(path.join(root,'ui/app.js'),'utf8');
// Leave initialization to a real browser; test the same view/export functions directly.
const shell=fs.readFileSync(path.join(root,'ui/index.html'),'utf8');
for(const [,file] of shell.matchAll(/<script src="\/([^"]+)" defer>/g)){
  if(file==='icon-catalog.js')continue;
  const code=file==='app.js'?source.replace('hydrateIcons();refresh();setInterval(', 'hydrateIcons();setInterval('):fs.readFileSync(path.join(root,'ui',file),'utf8');
  vm.runInContext(code,sandbox,{filename:file});
}
const run = code => vm.runInContext(code,sandbox);
const clickAction = button => listeners.get('click')({preventDefault(){},target:{closest(selector){return selector==='[data-action]'?button:null;}}});
run('initialLoad=false');
let checks=0;
// Explicit guest-session scope and optional DNS zone reach the existing scan API;
// neither is enabled by ordinary task defaults.
const nativeDefaults=JSON.parse(JSON.stringify(run("nativeScanOptions(new Map([['advanced_tcp','on']]))")));
assert.equal(nativeDefaults.afp_guest_inventory,false);
assert.equal(nativeDefaults.dns_zone,'');
assert.equal(nativeDefaults.ldap_search_base,'');
assert.deepEqual(nativeDefaults.http_metadata_paths,[]);
// UDP discovery must stay opt-in even though the port list keeps its default text.
assert.equal(nativeDefaults.udp,false);
assert.equal(nativeDefaults.udp_ports,'53,123,161');
assert.deepEqual(nativeDefaults.http_virtual_hosts,[]);
assert.equal(nativeDefaults.socks_echo_target,'');
assert.equal(nativeDefaults.mms_identify,false);
assert.equal(nativeDefaults.ssh_userauth_username,'');
assert.equal(nativeDefaults.ssh_userauth_public_key,'');
assert.equal(nativeDefaults.ssh_userauth_hostkey,'');
const nativeOptIn=JSON.parse(JSON.stringify(run("nativeScanOptions(new Map([['advanced_tcp','on'],['advanced_extended_checks','on'],['advanced_afp_guest_inventory','on'],['advanced_dns_zone',' example.test '],['advanced_ldap_search_base',' DC=example,DC=test '],['advanced_http_metadata_paths',' /~reader '+String.fromCharCode(10)+'/settings.ini.bak '],['advanced_http_virtual_hosts',' app.example.test '+String.fromCharCode(10)+'portal.example.test '],['advanced_socks_echo_target',' 192.0.2.10:7007 '],['advanced_mms_identify','on'],['advanced_ssh_userauth_username',' selected-user '],['advanced_ssh_userauth_public_key',' ssh-ed25519 PUBLIC_SCOPE '],['advanced_ssh_userauth_hostkey',' SHA256:PUBLIC_PIN ']]))")));
assert.equal(nativeOptIn.afp_guest_inventory,true);
assert.equal(nativeOptIn.extended_checks,true);
assert.equal(nativeOptIn.dns_zone,'example.test');
assert.equal(nativeOptIn.ldap_search_base,'DC=example,DC=test');
assert.deepEqual(nativeOptIn.http_metadata_paths,['/~reader','/settings.ini.bak']);
assert.deepEqual(nativeOptIn.http_virtual_hosts,['app.example.test','portal.example.test']);
assert.equal(nativeOptIn.socks_echo_target,'192.0.2.10:7007');
assert.equal(nativeOptIn.mms_identify,true);
assert.equal(nativeOptIn.ssh_userauth_username,'selected-user');
assert.equal(nativeOptIn.ssh_userauth_public_key,'ssh-ed25519 PUBLIC_SCOPE');
assert.equal(nativeOptIn.ssh_userauth_hostkey,'SHA256:PUBLIC_PIN');
assert.deepEqual(nativeDefaults.nrpe_checks,[]);
assert.deepEqual(nativeDefaults.ftp_data_ports,[]);
assert.equal(nativeDefaults.cics_inventory,false);
assert.equal(nativeDefaults.netbus_inventory,false);
const configured = JSON.parse(JSON.stringify(run("nativeScanOptions(new Map([['advanced_tcp','on'],['advanced_extended_checks','on'],['advanced_cics_inventory','on'],['advanced_netbus_inventory','on'],['advanced_nrpe_checks','check_load,check_users'],['advanced_ftp_data_ports','50000 50001']]))")));
assert.deepEqual(configured.nrpe_checks,['check_load','check_users']);
assert.deepEqual(configured.ftp_data_ports,[50000,50001]);
assert.equal(configured.cics_inventory,true);
assert.equal(configured.netbus_inventory,true);
const certHtml=run(`certificateInventoryPanel({metadata_complete:true,serial_number_hex:'12ab',public_key_algorithm:'RSA',public_key_bits:2048,signature_algorithm:'sha256WithRSAEncryption',extensions:[{oid:'1.2.3',critical:true,value:'<script>window.unsafe=true</script>',der_hex:'abcd'}],subject:'<img src=x onerror=window.unsafe=true>'})`);
assert(certHtml.includes('12ab')&&certHtml.includes('2048')&&certHtml.includes('1.2.3'));
assert(!certHtml.includes('<script>')&&!certHtml.includes('<img src=x'));
checks+=31;
// Profile/case lookups must behave identically with and without the index, including
// the ambiguous multi-owner case; the index exists only to avoid a per-row scan.
run(`opsData={operations:{assets:[
  {aliases:['192.0.2.10'],owner:'Ops',environment:'production'},
  {aliases:['192.0.2.20'],owner:'A',environment:'test'},
  {aliases:['192.0.2.20'],owner:'B',environment:'test'}
]},cases:[{task_id:'t1',finding_id:'f1',sla:{deadline:1700000000}}]}`);
assert.equal(run("currentOwner('192.0.2.10')"),'Ops');
assert.equal(run("currentProfileField('192.0.2.20','owner')"),'Ambiguous profile mapping');
assert.equal(run("currentOwner('198.51.100.9')"),'Not recorded');
assert.equal(run("findingCaseFor('t1','f1').sla.deadline"),1700000000);
assert.equal(run("findingCaseFor('t1','missing')"),undefined);
// Leave the shared sandbox as the view-render loop expects it.
run('opsData=null');
checks+=5;
// A table already in the saved column order must not be re-ordered or re-appended.
const columnTable={__appends:0,dataset:{columnKey:'finding-register'},
  querySelectorAll(selector){return selector==='thead th'?[{},{},{}]:this.__rows||[];}};
const columnRows=[0,1,2].map(()=>{
  const cells=[0,1,2].map(index=>({dataset:{columnIndex:String(index)},hidden:false}));
  return {children:cells,append(){columnTable.__appends++;}};
});
columnTable.__rows=columnRows;
run('tableColumnPreferences={}');
run('applyTableColumns')({querySelectorAll(){return [columnTable];}});
assert.equal(columnTable.__appends,0,'an already-ordered table must not be re-appended');
checks+=1;

for(const view of ['assuranceView','operationsView','analysisView','iconCatalogView','overviewView','assetsView','findingsView','webSecurityView','webScanView','nvdView','accountsView','tasksView','networkView','webView','remoteDesktopView','smbScanView','screenshotsView','rulesView','reportsView','activityView','settingsView','capabilitiesView','connectedServicesView','aboutView']) {
  const html=run(`${view}()`);assert.ok(html.includes('<h1>'),view);assert.ok(!html.includes('undefined'),view);checks++;
}
assert.equal(run(`(()=>{const original=webSecurityScope;let calls=0;webSecurityScope=()=>{calls++;return original();};try{webSecurityView();return calls;}finally{webSecurityScope=original;}})()`),1,'The web findings register and counts share one filtered snapshot');
// The operations view uses scoped, observed records and actionable priority order.
sandbox.operationFixture=JSON.parse(fs.readFileSync(path.join(root,'examples/sample-tasks.json'),'utf8'));
run(`state.tasks=operationFixture.tasks;taskFilter='all';query='';
  state.tasks[0].findings.push(
    {id:'high-priority',host:'192.0.2.10',port:80,title:'High priority fixture',severity:'high',status:'open'},
    {id:'critical-priority',host:'192.0.2.10',port:22,title:'Critical priority fixture',severity:'critical',status:'open'},
    {id:'resolved-priority',host:'192.0.2.10',port:80,title:'Resolved fixture',severity:'critical',status:'resolved'});
`);
const operations=run('overviewView()');
// The overview starts every scan type exactly like Scan tasks does: network,
// web, SMB and Active Directory. Each card must carry its launcher action.
for(const action of ['new-scan','tasks-scan-web','tasks-scan-smb','tasks-scan-ad']){
  assert.ok(operations.includes(`data-action="${action}"`),`overview exposes ${action}`);
  assert.ok(run('tasksView()').includes(`data-action="${action}"`),`scan tasks exposes ${action}`);
}
assert.equal((operations.match(/class="stat stat-link scan-capability"/g)||[]).length,4,'overview shows four scan capabilities');
assert.equal((run('tasksView()').match(/class="stat stat-link scan-capability"/g)||[]).length,4,'scan tasks shows four scan capabilities');
assert.ok(!operations.includes('coverage-ring'));
assert.ok(operations.includes('192.0.2.10'));
assert.ok(operations.includes('data-action="port-detail"'));
assert.ok(operations.includes('Physical links are not inferred'));
assert.ok(operations.indexOf('Critical priority fixture')<operations.indexOf('High priority fixture'));
assert.ok(!operations.includes('Resolved fixture'));
assert.ok(operations.includes('data-action="finding-detail"'));
assert.ok(operations.includes('Last activity'));
assert.ok(operations.includes('Inspect results'));
run(`state.tasks.push({...JSON.parse(JSON.stringify(state.tasks[0])),id:'other-operation',name:'Other operation',findings:[{id:'other-finding',host:'192.0.2.10',port:22,title:'Other operation finding',severity:'critical',status:'open'}]});taskFilter=state.tasks[0].id;`);
assert.ok(!run('overviewView()').includes('Other operation finding'));
assert.ok(run('topologyPanel(assets())').includes('2 open findings'));
run('query="does-not-exist"');
assert.ok(run('overviewView()').includes('No matching assets'));
assert.ok(!run('priorityFindings()').includes('Critical priority fixture'));
// Quarantined records stay reachable, but the overview describes current
// exposure only; the recovery view owns the load-time quarantine list.
// The Analysis tab bar keeps one position on every tab: directly under the
// heading and before the filter controls, metrics and result panel.
for(const tab of ['summary','surface','exposure','evidence','ad','web-security','web']){
  const html=run(`(()=>{analysisTab='${tab}';return analysisView();})()`);
  const headingAt=html.indexOf('<h1>');
  const tabAt=html.indexOf('class="analysis-tabs"');
  const controlsAt=html.indexOf('class="analysis-controls"');
  const metricsAt=html.indexOf('class="analysis-metrics"');
  assert.equal((html.match(/class="analysis-tabs"/g)||[]).length,1,`${tab} renders one tab bar`);
  assert.ok(tabAt>headingAt,`${tab} tab bar follows the heading`);
  if(controlsAt>=0)assert.ok(controlsAt>tabAt,`${tab} tab bar precedes the filter controls`);
  if(metricsAt>=0)assert.ok(metricsAt>tabAt,`${tab} tab bar precedes the metrics`);
}
run("analysisTab='summary'");
run(`state.quarantine=[{kind:'web_scan_report',reason:'invalid native web page evidence',location:'https://192.0.2.10:443/:443 · web_scan_report'}];`);
assert.ok(!run('overviewView()').includes('192.0.2.10:443'));
const recovery=run('opsRecovery()');
assert.ok(recovery.includes('https://192.0.2.10:443/:443'));
assert.ok(recovery.includes('web_scan_report'));
run('state.quarantine=[]');
run('query=""');
for(const [status,action] of [['running','task-pause'],['paused','task-resume'],['queued','task-stop'],['completed','task-detail'],['failed','task-detail']]){
  sandbox.operationStatus=status;
  assert.ok(run('nextScanAction({id:"fixture",status:operationStatus})').includes(`data-action="${action}"`));
}
assert.ok(run('nextScanAction({id:"fixture",status:"running"})').includes('data-action="task-stop"'));
assert.ok(run('nextScanAction({id:"fixture",status:"paused"})').includes('data-action="task-stop"'));
// Related-evidence spokes must keep their text block flexible: a sibling
// <small> with width:100% inside the flex row collapsed the title to one
// character per line, which is the reported overlap in finding details.
const cluster=run(`relatedEvidenceCluster('task', {id:'a',host:'192.0.2.10',port:443,title:'Hub finding',severity:'medium',finding_type:'nvd'}, [{id:'b',host:'192.0.2.10',port:443,title:'HTML response omits an explicit Referrer-Policy',severity:'medium',finding_type:'nvd'},{id:'c',host:'192.0.2.10',port:443,title:'CVE-2025-23419 nginx resolver off-by-one in ngx_resolver_copy',severity:'high',vulnerability_id:'CVE-2025-23419',finding_type:'nvd',status:'reviewed'}])`);
assert.ok(cluster.includes('class="evidence-node-text"'),'spokes need a flexible text block');
assert.ok(cluster.includes('CVE-2025-23419 nginx resolver off-by-one'));
assert.ok(cluster.includes('CVE-2025-23419'));
assert.ok(cluster.includes('Reviewed'),'review state stays readable on the spoke');
assert.ok(!/class="evidence-node spoke"[^]*<small class="mono">[^]*<\/small><\/button>/.test(cluster),'the CVE label must not be a direct flex child');
assert.equal(run('relatedEvidenceCluster("task",{id:"a",host:"192.0.2.10",port:1,title:"Hub"},[])'),'');
assert.ok(run('taskTiming({status:"completed",created_at:1,finished_at:2})').includes('Finished'));
assert.ok(run('taskTiming({status:"queued",created_at:1,scheduled_at:2})').includes('Scheduled'));
// Analysis exports share the spreadsheet escaping contract and never export audit secrets.
run('globalThis.analysisDownload=null;globalThis.analysisOriginalDownload=download;download=(filename,mime,text)=>{globalThis.analysisDownload={filename,mime,text};};state.tasks[0].findings[0].title="=HYPERLINK(unsafe)";state.tasks[0].assets[0].services[0].audit={matches:[{username:"DO_NOT_EXPORT_ACCOUNT"}]};exportAnalysis();download=analysisOriginalDownload;');
assert.ok(sandbox.analysisDownload.text.includes("'=HYPERLINK(unsafe)"));
assert.ok(!sandbox.analysisDownload.text.includes('DO_NOT_EXPORT_ACCOUNT'));
run('state.tasks=[];taskFilter="all";query=""');
const fixture=JSON.parse(fs.readFileSync(path.join(root,'examples/sample-tasks.json'),'utf8'));
fixture.tasks[0].name='<img src=x onerror=alert(1)>';
fixture.tasks[0].assets[0].notes='</textarea><script>alert(1)</script>';
fixture.tasks[0].assets[0].tags='=HYPERLINK("bad")';
sandbox.fixture=fixture;
run('state.tasks=fixture.tasks;state.events=[{timestamp:1,message:"<script>bad</script>"}];');
for(const view of ['assuranceView','operationsView','analysisView','iconCatalogView','overviewView','assetsView','findingsView','webSecurityView','webScanView','tasksView','networkView','webView','remoteDesktopView','smbScanView','screenshotsView','activityView']) {
  const html=run(`${view}()`);assert.ok(!html.includes('<img src=x'),view);assert.ok(!html.includes('<script>'),view);assert.ok(!html.includes('undefined'),view);checks++;
}
{
  const analysis=run('analysisView()');
  assert.ok(analysis.includes('analysis-metric-card'));
  assert.ok(analysis.includes('analysis-metric-value'));
  assert.ok(analysis.includes('analysis-ring')||analysis.includes('No scans in this window')||analysis.includes('No matching assets'));
  assert.ok(analysis.includes('Priority investigation queue')||analysis.includes('Öncelikli inceleme kuyruğu')||analysis.includes('No scans in this window')||analysis.includes('No matching assets'));
}
{
  const previous=run('state.tasks');
  run('state.tasks=[{id:"run-1",name:"Live",status:"running",targets:"192.0.2.1",ports:"80",checked:1,total:10,assets:[],findings:[],created_at:1,phase:"nuclei"}]');
  const controls=run('nextScanAction(state.tasks[0])');
  assert.ok(controls.includes('data-action="task-pause"'));
  assert.ok(controls.includes('data-action="task-stop"'));
  assert.ok(controls.includes('data-keep-visible="1"'));
  const tasksHtml=run('tasksView()');
  assert.ok(tasksHtml.includes('data-action="task-stop"'));
  assert.ok(tasksHtml.includes('Stop scan')||tasksHtml.includes('Taramayı durdur'));
  sandbox.previousTasks=previous;
  run('state.tasks=previousTasks');
}
run('assetDetail(state.tasks[0].id,state.tasks[0].assets[0].host)');
assert.ok(!nodes.get('dialog-content').innerHTML.includes('<script>'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('&lt;/textarea&gt;'));
assert.equal(run('csvCell("=SUM(A1:A3)")'),'"\'=SUM(A1:A3)"');
assert.equal(run('csvCell("  +cmd")'),'"\'  +cmd"');
for(const value of ['\uFEFF=1','\uFF1D1','\t+1','\u0000@x','\r\n-1','\uFF0B1','\uFF0D1','\uFF201'])assert.equal(run(`csvCell(${JSON.stringify(value)})`),'"\''+value+'"',`CSV formula prefix must be neutralised: ${JSON.stringify(value)}`);
assert.equal(run('csvCell("a=1")'),'"a=1"');
run('globalThis.downloaded=null;download=(filename,mime,text)=>{globalThis.downloaded={filename,mime,text};};exportCsv();');
assert.ok(sandbox.downloaded.text.includes("'=HYPERLINK"));
{
  const previousPage=run('page');
  run("page='assets';protocolFilter='unmatched-protocol';exportCsv()");
  assert.equal(sandbox.downloaded.text.split('\r\n').length,1);
  run("page='reports';exportCsv()");
  assert.ok(sandbox.downloaded.text.includes("'=HYPERLINK"));
  run("protocolFilter='all';page="+JSON.stringify(previousPage));
  run(`smbScanSelected='sample';smbScanDetail={id:'sample',hosts:[{host:'host',shares:[{name:'=1+1',access_findings:[{title:'test'}]}]}]};
    smbScanAction({dataset:{action:'smb-scan-csv'}});smbScanSelected='';smbScanDetail=null;`);
  assert.ok(sandbox.downloaded.text.includes('"\'=1+1"'));
  assert.match(run('dictionaryView()'),/class="badge outline">0 files<\/span>/);
}
assert.ok(run('assetIdentity(state.tasks[0],state.tasks[0].assets[0])').includes('Source observation'));
assert.ok(!run('assetIdentity(state.tasks[0],state.tasks[0].assets[0])').includes('<script>'));
assert.ok(run('priorityDistribution()').includes('data-action="priority-filter"'));
assert.ok(!run('priorityDistribution()').includes('NaN'));
assert.ok(run('assetsView()').includes('data-column-key="asset-register"'));
assert.ok(run('findingsView()').includes('data-column-key="finding-register"'));
assert.ok(run('findingsView()').includes('value="critical"'));
assert.ok(run('findingsView()').includes('value="not_applicable"'));
run("state.settings.language='tr';severityFilter='critical';statusFilter='open'");
{
  const trFindings=run('findingsView()');
  assert.ok(trFindings.includes('value="critical"'));
  assert.ok(trFindings.includes('>kritik<'));
  assert.ok(trFindings.includes('value="open"'));
}
run("state.settings.language='en';severityFilter='all';statusFilter='all'");
assert.ok(fs.readFileSync(path.join(root,'ui/operations.js'),'utf8').includes('refreshGeneration'));
assert.ok(fs.readFileSync(path.join(root,'ui/assurance.js'),'utf8').includes('currentWorkspaceId'));
assert.deepEqual(Array.from(run('columnPlan("asset-register",8).hidden')),[4,5,6]);
assert.equal(run('taskPhaseRows({...state.tasks[0],status:"running",phase:"screenshots · 1/2"})[3].status'),'Running');
assert.equal(run('taskPhaseRows({...state.tasks[0],status:"paused",phase:"nuclei"})[4].status'),'Paused');
assert.equal(run('taskPhaseRows({...state.tasks[0],status:"completed",assets:[],checked:0,nuclei_report:{}})[3].status'),'Not recorded');
assert.ok(run('evidenceEvents(state.tasks[0].findings[0].host,state.tasks[0].findings[0].port,state.tasks[0].findings[0].rule_id,state.tasks[0].findings[0].id).length')>0);
assert.equal(run('evidenceEvents("missing-host",80,"none","none").length'),0);
// Report links now call the backend document renderer with the selected task scope.
sandbox.fetch=async (url,options={})=>{
  if(!url.startsWith('/api/report.'))return {ok:true,json:async()=>({})};
  sandbox.reportUrl=url;sandbox.reportHeaders=options.headers||{};
  return {ok:true,blob:async()=>new Blob(['report'])};
};
run('state.workspace={id:"workspace-fixture",name:"Fixture"};taskFilter=state.tasks[0].id');
await run("downloadReport('html')");
const reportUrl=new URL(sandbox.reportUrl,'http://localhost');
assert.equal(reportUrl.pathname,'/api/report.html');
assert.equal(reportUrl.searchParams.get('tasks'),run('taskFilter'));
assert.equal(sandbox.reportHeaders['X-Cumo-Workspace'],'workspace-fixture');
assert.ok(fs.readFileSync(path.join(root,'ui/app.js'),'utf8').includes("confidenceFilter='all'"));
assert.ok(fs.readFileSync(path.join(root,'ui/operations.js'),'utf8').includes('?workspace='));
run('findingGroupByRule=true;page="findings";state.tasks=fixture.tasks;taskFilter="all";query="";severityFilter="all";statusFilter="all";confidenceFilter="all"');
const groupedFindings=run('findingsView()');
assert.ok(groupedFindings.includes('data-finding-index="0"'));
if(run('findings().length')>=2)assert.ok(groupedFindings.includes('data-finding-index="1"'));
run('findingGroupByRule=false');
run('query="no-match"');assert.ok(run('assetsView()').includes('No matching assets'));
run('query="";taskFilter="sample-offline"');assert.equal(run('assets().length'),2);
// CSS syntax parsing is intentionally separate from browser layout assertions.
run("newScan('All')");assert.ok(nodes.get('dialog-content').innerHTML.includes('value="1-65535"'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('Credential auditing / brute force'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('name="audit_safety_profile"'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('value="conservative" selected'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('name="audit_attempts" type="number" min="1" max="3" value="3"'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('name="audit_delay" type="number" min="2000"'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('name="assessments" checked'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('When enabled, all supported built-in checks'));
assert.ok(!nodes.get('dialog-content').innerHTML.includes('All supported evidence checks and passive workspace rules run on every scan.'));
assert.ok(!nodes.get('dialog-content').innerHTML.includes('name="rule_ids"'));assert.ok(!run('aboutView()').includes('Download source'));assert.ok(!run('overviewView()').includes('LESS NOISE. MORE VISIBILITY.'));
assert.ok(run('aboutView()').includes('AGPL-3.0-only'));
assert.ok(run('aboutView()').includes('Cumo · Attack Surface Mapping'));
assert.ok(fs.readFileSync(path.join(root,'ui/index.html'),'utf8').includes('Attack Surface Mapping'));
assert.ok(run('aboutView()').includes('cumakurt@gmail.com'));assert.ok(run('accountsView()').includes('Accepted account checks'));assert.ok(run('rulesView()').includes('Unified rule catalog'));assert.ok(run('rulesView()').includes('Rust vulnerability checks · all when enabled'));assert.ok(!run('rulesView()').includes('rule-toggle'));
assert.ok(run('tasksView()').includes('data-action="compare-scans"'));
run('compareDialog()');assert.ok(nodes.get('dialog-content').innerHTML.includes('id="comparison-form"'));assert.ok(nodes.get('dialog-content').innerHTML.includes('baseline'));
sandbox.comparisonFixture={same_scope:false,baseline_name:'<script>baseline</script>',current_name:'Current',added_hosts:[],missing_hosts:[],added_services:[],missing_services:[],changed_services:[],finding_changes:[]};
assert.ok(!run('comparisonView(comparisonFixture)').includes('<script>'));assert.ok(run('comparisonView(comparisonFixture)').includes('The scan scope or completed coverage differs'));
sandbox.comparisonFixture.added_services=[{host:'fixture',port:53,protocol:'UDP',name:'DNS'}];
assert.ok(run('comparisonView(comparisonFixture)').includes('fixture:53/UDP'));
// Absence is an observation gap, not a remediation decision (including legacy responses).
for (const kind of ['finding_no_longer_observed', 'finding_closed']) {
  sandbox.comparisonFixture.meaningful_changes=[{kind,host:'fixture',port:80,detail:'Missing evidence'}];
  const html=run('comparisonView(comparisonFixture)');
  assert.ok(html.includes('Findings no longer observed'));
  assert.ok(!html.includes('Findings closed'));
  run('state.settings.language="tr"');
  assert.ok(run('comparisonView(comparisonFixture)').includes('Artık gözlenmeyen bulgular'));
  run('state.settings.language="en"');
}

assert.ok(run('reportsView()').includes('remediation-export'));
for (const control of ['Version-based CVE intelligence','vulnerability-import-nvd','vulnerability-update-nvd','vulnerability-search','nvd-live-update']) {
  assert.ok(!run('findingsView()').includes(control));
  assert.ok(run('nvdView()').includes(control));
}
sandbox.remediationFinding={id:'finding-fixture',host:'203.0.113.10',port:443,title:'CVE fixture',rule_id:'intel-cve-2024-12345',finding_type:'version_match_candidate',confidence:'product_and_version_match',vulnerability_id:'CVE-2024-12345',cvss_score:9.8,known_exploited:true,description:'Advisory summary <script>bad</script>',http_exchange:{method:'GET',path:'/search?q=<redacted>',request_headers:[['User-Agent','Cumo/0.1']],request_body_prefix:null,status:500,response_headers:[['content-type','text/html']],response_body_prefix:'<b>body</b> password=<redacted>',response_sha256:'a'.repeat(64),response_length:42,truncated:true},references:['https://vendor.example/advisory','javascript:alert(1)'],severity:'high',status:'open',evidence:'Observed evidence',recommendation:'=HYPERLINK("bad")',taskId:'sample-offline',taskName:'Fixture task'};
run('state.tasks[0].findings=[remediationFinding];globalThis.downloaded=null;download=(filename,mime,text)=>{globalThis.downloaded={filename,mime,text};};exportRemediationPlan()');
assert.equal(sandbox.downloaded.filename,'cumo-remediation-plan.csv');assert.ok(sandbox.downloaded.text.includes("'=HYPERLINK"));assert.ok(sandbox.downloaded.text.includes('Recommended action'));assert.ok(sandbox.downloaded.text.includes('CVE-2024-12345'));assert.ok(sandbox.downloaded.text.includes('Known exploited (CISA KEV)'));
assert.ok(run('findingsView()').includes('CVE fixture'));
run("findingDetail('sample-offline',remediationFinding.id)");assert.ok(nodes.get('dialog-content').innerHTML.includes('Evidence timeline'));assert.ok(nodes.get('dialog-content').innerHTML.includes('Observed'));assert.ok(nodes.get('dialog-content').innerHTML.includes('CVE-2024-12345'));assert.ok(nodes.get('dialog-content').innerHTML.includes('https://vendor.example/advisory'));assert.ok(!nodes.get('dialog-content').innerHTML.includes('href="javascript:'));assert.ok(nodes.get('dialog-content').innerHTML.includes('finding-type'));assert.ok(nodes.get('dialog-content').innerHTML.includes('confidence-meter'));
// CVE descriptions and bounded exchanges render readably, escaped, and only when present.
assert.ok(nodes.get('dialog-content').innerHTML.includes('Vulnerability description'));assert.ok(nodes.get('dialog-content').innerHTML.includes('Advisory summary &lt;script&gt;bad&lt;/script&gt;'));assert.ok(!nodes.get('dialog-content').innerHTML.includes('<script>bad</script>'));assert.ok(nodes.get('dialog-content').innerHTML.includes('Captured exchange'));assert.ok(nodes.get('dialog-content').innerHTML.includes('/search?q=&lt;redacted&gt;'));assert.ok(nodes.get('dialog-content').innerHTML.includes('password=&lt;redacted&gt;'));assert.ok(!nodes.get('dialog-content').innerHTML.includes('<b>body</b>'));
sandbox.plainFinding={...sandbox.remediationFinding,id:'finding-plain',description:undefined,http_exchange:undefined};
run('state.tasks[0].findings=[plainFinding]');run("findingDetail('sample-offline',plainFinding.id)");
assert.ok(!nodes.get('dialog-content').innerHTML.includes('Vulnerability description'));assert.ok(!nodes.get('dialog-content').innerHTML.includes('Captured exchange'));
run('state.tasks[0].findings=[remediationFinding]');
assert.equal(run("safeHttpUrl('https://vendor.example/advisory')"),'https://vendor.example/advisory');
assert.equal(run("safeHttpUrl('javascript:alert(1)')"),'');
assert.equal(run("safeHttpUrl('http://192.0.2.1/')"),'http://192.0.2.1/');
const unsafeCapture=run("screenshotCard({url:'javascript:alert(1)',status_code:200,title:'x',content_type:'text/html'},'sample-offline','203.0.113.10',443)");
assert.ok(!unsafeCapture.includes('href="javascript:'));
assert.ok(unsafeCapture.includes('javascript:alert(1)'));
assert.ok(run('rulesView()').includes('Load 1,584 catalog entries'));
assert.ok(run('rulesView()').includes('<strong>62</strong>'));
sandbox.relatedPeer={...sandbox.remediationFinding,id:'finding-peer',title:'Related exposure',rule_id:'exposure-git-head',finding_type:'exposure_observation',vulnerability_id:'CVE-2024-12345',confidence:'observed'};
run('state.tasks[0].findings=[remediationFinding,relatedPeer]');
run("findingDetail('sample-offline',remediationFinding.id)");
assert.ok(nodes.get('dialog-content').innerHTML.includes('evidence-cluster'));assert.ok(nodes.get('dialog-content').innerHTML.includes('Related exposure'));
const summaryTask={id:'summary-fixture',status:'completed',assets:[{host:'192.0.2.10',services:[{port:443,protocol:'tcp',audit:{matches:[{}],errors:[]},web_probe_error:null}],discovery:{}}],findings:[{severity:'high'},{severity:'low'}],error:null};sandbox.summaryTask=summaryTask;
assert.deepEqual(JSON.parse(JSON.stringify(run('taskSummary(summaryTask)'))),{assets:1,services:1,findings:2,severities:{critical:0,high:1,medium:0,low:1,info:0},acceptedAccounts:1,errors:0});
class NotificationMock{static permission='granted';static requestPermission=async()=> 'granted';constructor(title,options){sandbox.lastNotification={title,options};}}
sandbox.Notification=NotificationMock;sandbox.transitionBefore={tasks:[{id:'summary-fixture',status:'running'}]};sandbox.transitionAfter={tasks:[summaryTask]};
await run('configureDesktopNotifications({checked:true})');assert.equal(sandbox.localStorage.getItem('cumo.desktopNotifications'),'true');
run("toast=message=>{globalThis.lastToast=message};notifyTaskCompletions(transitionBefore,transitionAfter)");assert.equal(sandbox.lastNotification.title,'Scan completed');assert.ok(sandbox.lastToast.includes('2 findings'));
assert.ok(run('capabilitiesView()').includes('The default-on scan option runs all 62 supported built-in evidence checks'));assert.ok(run('capabilitiesView()').includes('accepted accounts separately'));assert.ok(run('capabilitiesView()').includes('Safe Rust PoC tooling is available'));
assert.ok(run('capabilitiesView()').includes('Open Rust PoC workbench'));
assert.ok(run('capabilitiesView()').includes('Operations center & assurance'));
assert.ok(run('capabilitiesView()').includes('Recurring scan monitors with change alerts'));
assert.ok(!run('capabilitiesView()').includes('Recurring schedules, append-scan'));
assert.ok(run('capabilitiesView()').includes('Append scan merge is available'));
assert.ok(run('capabilitiesView()').includes('What needs attention today')||run('overviewView()').includes('Needs attention'));
assert.ok(run('settingsView()').includes('value="tr"'));
assert.ok(run('settingsView()').includes('id="desktop-notifications"'));
assert.ok(run('settingsView()').includes('name="scan_rate_preset"'));
assert.ok(run('settingsView()').includes('value="normal"'));
assert.ok(run('settingsView()').includes('value="very_high"'));
assert.ok(run('settingsView()').includes('data-action="workspace-create"'));
assert.ok(typeof sandbox.openWorkspaceCreateDialog==='function');
assert.ok(typeof sandbox.openWorkspaceDeleteDialog==='function');
run('openWorkspaceDeleteDialog("ws-1","<img src=x onerror=alert(1)>")');
assert.ok(!node('dialog-content').innerHTML.includes('<img src=x onerror=alert(1)>'));
assert.ok(node('dialog-content').innerHTML.includes('&lt;img src=x onerror=alert(1)&gt;'));
assert.ok(source.includes("replace('{…}',esc(name))"));
assert.ok(source.includes('invalidateWorkspaceCaches'));
assert.ok(source.includes('refreshGeneration'));
assert.ok(typeof sandbox.openTaskAppendDialog==='function');
assert.ok(typeof sandbox.openSavedViewSaveDialog==='function');
assert.ok(typeof sandbox.openSavedViewDeleteDialog==='function');
assert.ok(typeof sandbox.adoptWorkspace==='function');
assert.ok(source.includes("'task-dialog'"));
assert.ok(source.includes("'scan-dialog'"));
const styleSource=fs.readFileSync(path.join(root,'ui/style.css'),'utf8');
assert.ok(styleSource.includes('dialog[open].task-dialog'));
assert.ok(styleSource.includes('overflow-wrap:anywhere'));
run('state.tasks=[{id:"wide-fixture",name:"Wide fixture",status:"running",phase:"host liveness",checked:1,total:10,targets:"192.168.1.0/24",ports:"1-65535",advanced:{tcp:true,host_liveness:true},assets:[],findings:[],created_at:1,discovery_mode:"pcap"}];taskDetail("wide-fixture")');
assert.ok(node('dialog-content').innerHTML.includes('task-phase-strip'));
assert.ok(node('dialog-content').innerHTML.includes('192.168.1.0/24'));
assert.ok(!source.includes("prompt(tr('Name the new workspace'))"));
assert.ok(!source.includes("confirm(tr('Delete workspace"));
assert.ok(!source.includes('confirm(tr('));
assert.ok(!/\bconfirm\s*\(/.test(source));
assert.ok(!/\bprompt\s*\(/.test(source));
const uxSource=fs.readFileSync(path.join(root,'ui/ux.js'),'utf8');
assert.ok(!/\bconfirm\s*\(/.test(uxSource));
assert.ok(!/\bprompt\s*\(/.test(uxSource));
assert.ok(uxSource.includes('openSavedViewSaveDialog'));
assert.ok(uxSource.includes('saved-view-save-form'));
assert.ok(uxSource.includes('input,textarea,select,[contenteditable="true"]'));
assert.ok(uxSource.includes('confidenceFilter'));
assert.ok(uxSource.includes('findingFocusIndex>=filtered.length'));
run('state.workspace={id:"default-ws",name:"Default"};adoptWorkspace("new-ws");initialLoad=false');
assert.equal(run('currentWorkspaceId()'),'new-ws');
assert.equal(sandbox.localStorage.getItem('cumo.workspaceId'),'new-ws');
run('state.tasks=[{id:"append-fixture",name:"Append fixture",status:"finished",assets:[],findings:[]}];openTaskAppendDialog("append-fixture")');
assert.ok(node('dialog-content').innerHTML.includes('task-append-confirm'));
assert.ok(node('dialog-content').innerHTML.includes('Append scan'));
assert.ok(run('settingsView()').includes('data-action="workspace-create"'));
assert.ok(!run('settingsView()').includes('id="scan-rate"'));
assert.ok(!run('settingsView()').includes('Interface quality check'));
assert.ok(!run('settingsView()').includes('ui-quality'));
assert.ok(!source.includes('auditUiQuality'));
assert.ok(run('navigation.some(item=>item?.[0]==="nvd"&&item[2]==="NVD catalog")'));
assert.equal(run('pageNames.nvd'),'NVD catalog');
run('page="nvd";render()');
assert.ok(node('content').innerHTML.includes('vulnerability-update-nvd'));
assert.ok(node('content').innerHTML.includes('NVD update log'));
assert.ok(node('navigation').innerHTML.includes('href="#nvd" aria-current="page"'));
assert.equal(node('breadcrumb').textContent,'NVD catalog');
assert.equal(sandbox.document.title,'NVD catalog · Cumo · Attack Surface Mapping');
assert.ok(run('findingsView()').includes('data-action="go-nvd"'));
assert.ok(run('settingsView()').includes('data-action="go-nvd"'));
run('page="overview"');
summaryTask.finished_at=10;sandbox.summaryTask=summaryTask;assert.ok(run('taskSummaryPanel(summaryTask)').includes('Scan summary'));
run("state.settings.language='tr'");assert.equal(run("tr('Settings')"),'Ayarlar');assert.equal(run("tr('Turkish')"),'Türkçe');
// Whole-word translation must not rewrite identifiers that merely contain a UI word.
assert.equal(run("localizeText('allowlist.local')"),'allowlist.local');
assert.equal(run("localizeText('3 tasks')"),'3 görev');
for(const [english,turkish] of [['Vulnerability scan','Zafiyet taraması'],['Scan scope','Tarama kapsamı'],['Advanced discovery','Gelişmiş keşif'],['FOFA search and subdomains','FOFA araması ve alt alan adları'],['Local workspace','Yerel çalışma alanı'],['Task history & queue','Görev geçmişi ve kuyruğu'],['Compare scans','Taramaları karşılaştır'],['Added hosts','Eklenen sunucular'],['Remediation plan','Düzeltme planı'],['Audit safety profile','Kimlik denetimi güvenlik profili'],['Conservative · 3 attempts/service, 2 s delay','Temkinli · servis başına 3 deneme, 2 sn bekleme']]){sandbox.english=english;sandbox.turkish=turkish;assert.equal(run('tr(english)'),turkish);}
assert.equal(run("tr('NVD catalog')"),'NVD kataloğu');
assert.equal(run("tr('Attack Surface Mapping')"),'Saldırı Yüzeyi Haritalama');
assert.equal(run("tr('NVD catalog & updates')"),'NVD kataloğu ve güncellemeler');
run('page="nvd";render()');assert.equal(node('breadcrumb').textContent,'NVD kataloğu');assert.ok(node('navigation').innerHTML.includes('NVD kataloğu'));run('page="overview"');
run("state.settings.language='en'");
assert.ok(run('connectedServicesView()').includes('FOFA search and subdomains'));
assert.ok(run('connectedServicesView()').includes('Credentials are sent to fofa.info over HTTPS and are not saved'));
node('fofa-domain').value='example.com';
await clickAction({dataset:{action:'fofa-subdomains'}});
assert.equal(run('fofaQuery'),'domain="example.com"');
// Local PoC debug targets remain literal loopback HTTP fixture URLs.
assert.equal(run("localFixtureTarget('http://127.0.0.1:8080')"),'http://127.0.0.1:8080/');
assert.equal(run("localFixtureTarget('http://[::1]:8080/test')"),'http://[::1]:8080/test');
for(const target of ['https://example.com','file:///tmp/test','http://127.0.0.1.example.com','http://user:password@127.0.0.1','http://127.0.0.1/#fragment']){
  sandbox.unsafeTarget=target;assert.throws(()=>run('localFixtureTarget(unsafeTarget)'));
}
// The real reference endpoint returns an object wrapper, including metadata and rules.
sandbox.catalog=JSON.parse(fs.readFileSync(path.join(root,'resources/cumo-reference-rules.json'),'utf8'));
run('acceptReferenceCatalog(catalog)');
assert.equal(run('referenceRules.length'),sandbox.catalog.rules.length);
assert.equal((run('referenceView()').match(/data-action="reference-rule-detail"/g)||[]).length,25);
assert.ok(run('rulesView()').includes('every recovered source record'));
run("referencePage=1");assert.ok(run('referenceView()').includes('Page 2'));
run("referenceQuery='absolutely-no-such-rule'");assert.ok(run('referenceView()').includes('No matching reference rules'));
run("referenceQuery='';referenceMode='exploit'");assert.ok(run('referenceSelection().every(({rule})=>rule.HasExp||rule.ExploitSteps)'));
assert.throws(()=>run('acceptReferenceCatalog([])'),/rules array/);
// Source inventory includes opaque/Go records that cannot be shown as rule structures.
sandbox.inventory=JSON.parse(fs.readFileSync(path.join(root,'resources/cumo-reference-inventory.json'),'utf8'));
run('referenceInventory=inventory');
assert.ok(run('referenceView()').includes('Complete source inventory'));
assert.ok(run('referenceInventorySummary()').includes(String(sandbox.inventory.summary.source_records)));
const indexed=sandbox.inventory.examples.find(record=>Number.isInteger(record.catalog_index));
sandbox.inventoryIndex=indexed.catalog_index;
run('referenceDetail(inventoryIndex)');
assert.ok(nodes.get('dialog-content').innerHTML.includes(indexed.status));
assert.ok(nodes.get('dialog-content').innerHTML.includes('Original execution verified'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('does not confirm execution'));
run("referenceRules=[{Name:'Typed CVE fixture',CVEIDs:'CVE-2026-0000'},{Name:'Object fixture',CVEIDs:{id:'CVE-2026-0001'}}];referenceMode='all';referenceQuery='CVE-2026'");
assert.equal(run('referenceSelection().length'),2);
assert.ok(run('referenceView()').includes('CVE-2026-0000'));
// Defaults apply once; an explicit user inclusion survives subsequent state refreshes.
run("initializeRuleSelection([{id:'custom-disabled',default_enabled:false},{id:'custom-enabled',default_enabled:true}])");
assert.ok(run("excludedRules.has('custom-disabled')"));
assert.ok(!run("excludedRules.has('custom-enabled')"));
run("excludedRules.delete('custom-disabled');initializeRuleSelection([{id:'custom-disabled',default_enabled:false}])");
assert.ok(!run("excludedRules.has('custom-disabled')"));
run("referenceQuery=''");

run('referenceRules=[{Name:"<script>bad</script>",Product:"<img src=x onerror=bad>",Description:"</textarea><script>bad</script>",ScanSteps:["<script>"],ExploitSteps:null}];referencePage=0;referenceMode="all"');
assert.ok(!run('referenceView()').includes('<script>'));
run('referenceDetail(0)');assert.ok(!nodes.get('dialog-content').innerHTML.includes('<script>'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('Source inspection'));
run('state.custom_rules=[sampleCustomRule()];state.custom_rules[0].description="</textarea><script>bad</script>";customRuleEditor()');
assert.ok(nodes.get('dialog-content').innerHTML.includes('Save custom library'));
assert.ok(!nodes.get('dialog-content').innerHTML.includes('<script>'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('&lt;/textarea&gt;'));
assert.ok(run("button('custom-rules-validate','Validate','check')").includes('type="button"'));
node('custom-rules-json').value=JSON.stringify({version:1,rules:[run('sampleCustomRule()')]});
assert.equal(run('customDraft().rules[0].id'),'custom-web-port');
node('custom-rule-index').value='0';node('custom-rule-host').value='127.0.0.1';
node('custom-rule-service').value=JSON.stringify({port:8080,protocol:'tcp',name:'unknown',evidence:'offline',basis:'port'});
sandbox.fetch=async(url,request)=>{sandbox.validationRequest={url,body:JSON.parse(request.body)};return {ok:true,json:async()=>({valid:true,findings:[],message:'<script>not markup</script>'})};};
await clickAction({dataset:{action:'custom-rules-validate'}});
assert.equal(sandbox.validationRequest.url,'/api/rules/validate');
assert.equal(sandbox.validationRequest.body.rule.id,'custom-web-port');
assert.equal(sandbox.validationRequest.body.service.port,8080);
assert.ok(node('custom-rule-result').textContent.includes('not markup'));
 sandbox.fetch=async url=>({ok:true,json:async()=>({version:1,tasks:[],custom_rules:[run('sampleCustomRule()')],vulnerability_intel:[],kev_ids:[]})});
await clickAction({dataset:{action:'json-export'}});
const taskBackup=JSON.parse(sandbox.downloaded.text);
assert.equal(taskBackup.version,1);
assert.equal(taskBackup.custom_rules[0].id,'custom-web-port');
assert.ok(Array.isArray(taskBackup.tasks));
assert.ok(Array.isArray(taskBackup.vulnerability_intel));
node('custom-rules-json').value='{}';assert.throws(()=>run('customDraft()'),/version 1/);
// Rust capability metadata drives supported phases; opening a runner sends no requests.
sandbox.pocCatalog={language:'rust',total:2,execution_scope:'explicit-loopback-fixture',rules:[{index:0,id:'cumo-poc-0',name:'<script>sample</script>',disabled:false,scan_supported:true,exploit_supported:false,scan_issues:[],exploit_issues:['native callback <script>'],scan_steps:1,exploit_steps:1},{index:1,id:'cumo-poc-1',name:'Unsupported',disabled:false,scan_supported:false,exploit_supported:false,scan_issues:['unknown DSL'],exploit_issues:['Go runtime'],scan_steps:0,exploit_steps:0}]};
run('acceptPocCatalog(pocCatalog)');
assert.ok(run('pocRuntimeView()').includes('Rust supported'));
assert.ok(!run('pocRuntimeView()').includes('<script>'));
run("pocFilter='supported'");assert.equal(run('pocFiltered().length'),1);
run("pocFilter='all';pocDebug(0)");
assert.ok(nodes.get('dialog-content').innerHTML.includes('No requests sent.'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('value="exploit" disabled'));
assert.ok(!nodes.get('dialog-content').innerHTML.includes('<script>'));
run('pocDebug(1)');assert.ok(nodes.get('dialog-content').innerHTML.includes('type="submit" disabled'));
sandbox.FormData=class {constructor(form){this.values=form.values;}get(key){return this.values[key];}};
sandbox.calls=[];
sandbox.fetch=async(url,request)=>{sandbox.calls.push({url,body:JSON.parse(request.body)});return {ok:true,json:async()=>({status:'matched',matched:true,steps:[{index:0,method:'GET',path:'/',status_code:200,matched:true,duration_ms:1}]})};};
run('refresh=async()=>{}');
const runForm={id:'poc-run-form',dataset:{index:'0'},values:{phase:'scan',target:'http://127.0.0.1:8080'},querySelector(){return {disabled:false,isConnected:true};}};
await listeners.get('submit')({preventDefault(){},target:runForm});
assert.equal(sandbox.calls.length,1);assert.equal(sandbox.calls[0].url,'/api/poc-rules/run');
assert.equal(sandbox.calls[0].body.phase,'scan');assert.equal(sandbox.calls[0].body.target,'http://127.0.0.1:8080/');
assert.ok(node('poc-run-result').textContent.includes('matched'));
runForm.values.phase='exploit';
await listeners.get('submit')({preventDefault(){},target:runForm});
assert.equal(sandbox.calls.length,1);assert.ok(node('poc-run-error').textContent.includes('unsupported'));
// Advanced options serialize independently; UDP-only evidence remains visible and escaped.
run("newScan('Minimal')");
for (const key of ['tcp','udp','icmp_ping','mdns','upnp','netbios','llmnr','os_fingerprinting','fid','cdn_waf']) {
  assert.ok(nodes.get('dialog-content').innerHTML.includes(`name="advanced_${key}"`));
}
sandbox.FormData=class {
  constructor(form){this.values=form.values;}
  get(key){return this.values[key]??null;}
  has(key){return Object.hasOwn(this.values,key);}
  getAll(key){return this.has(key)?[this.values[key]]:[];}
};
sandbox.calls=[];
const scanForm={id:'scan-form',dataset:{},elements:{namedItem(){return null;}},querySelectorAll(){return [];},values:{name:'IPv6 fixture',targets:'::1',ports:'80',advanced_udp:'on',advanced_icmp_ping:'on',advanced_mdns:'on',advanced_upnp:'on',advanced_udp_ports:'53,123'},querySelector(){return {disabled:false,isConnected:true};}};
await listeners.get('submit')({preventDefault(){},target:scanForm});
assert.equal(sandbox.calls.length,1);
assert.equal(sandbox.calls[0].url,'/api/tasks');
assert.equal(sandbox.calls[0].body.advanced.tcp,false);
assert.equal(sandbox.calls[0].body.advanced.udp,true);
assert.equal(sandbox.calls[0].body.advanced.icmp_ping,true);
assert.equal(sandbox.calls[0].body.advanced.udp_ports,'53,123');
sandbox.udpAsset={host:'::1',services:[],notes:'</textarea><script>bad</script>',tags:'fixture',discovery:{address:'::1',ping:{status:'unknown',evidence:'no reply'},udp:[{port:1900,status:'responded',protocol:'SSDP / UPnP',evidence:'<script>bad</script>',records:[{kind:'SSDP',name:'server',value:'<img src=x>'}]}]}};
run('state.tasks[0].assets.push(udpAsset);taskFilter="all";query="";assetDetail(state.tasks[0].id,"::1")');
assert.ok(nodes.get('dialog-content').innerHTML.includes('SSDP / UPnP'));
assert.ok(!nodes.get('dialog-content').innerHTML.includes('<script>'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('&lt;img src=x&gt;'));
assert.equal(run('discoveryResponded(udpAsset)'),true);
assert.equal(run('discoveryResponded({services:[],discovery:{udp:[{status:"unknown"}]}})'),false);
// User-requested stricter semantics: responded alone is not enough. Unverified
// and generic UDP protocols must not count as a live/responding host.
assert.equal(run('discoveryResponded({services:[],discovery:{udp:[{status:"responded",protocol:"UDP (unverified)"}]}})'),false);
assert.equal(run('discoveryResponded({services:[],discovery:{udp:[{status:"responded",protocol:"UDP"}]}})'),false);
run('exportCsv()');assert.ok(sandbox.downloaded.text.includes('"::1","UDP","1900","SSDP / UPnP","responded"'));
sandbox.edgeFixture={fingerprint:{os_hints:[{family:'Linux',confidence:'banner_hint_unverified',evidence:'<script>bad</script>'}],edge_services:[{name:'Cloudflare',kind:'CDN',confidence:'observed_header_claim',evidence:'server: cloudflare'}],web_fids:{'http://[::1]:80/':'cumo-fid-v1:fixture'}}};
const advancedIdentity=run('fingerprintPanel(edgeFixture)');
assert.ok(advancedIdentity.includes('Cloudflare'));assert.ok(advancedIdentity.includes('cumo-fid-v1:fixture'));assert.ok(!advancedIdentity.includes('<script>'));
// Full-mirror controls display byte-based download progress, source/detector counts and escaped live diagnostics.
sandbox.nvdFixture={running:true,phase:'downloading',current_year:2026,total_years:25,checked_years:3,cached_years:3,received_bytes:5*1048576,expected_bytes:10*1048576,source_cves:45000,indexed_cves:12000,ranges:40000,catalog_complete:false,log:[{phase:'downloading',year:2026,timestamp:1792108800,detail:'<script>bad</script>'}],errors:[]};
run('state.vulnerability_intel_status={mirror:nvdFixture};state.settings.language="en"');
const nvdView=run('nvdMirrorView()');
assert.ok(nvdView.includes('data-action="vulnerability-update-nvd" disabled'));
assert.ok(nvdView.includes('50%'));assert.ok(nvdView.includes('aria-valuenow="50"'));
assert.ok(nvdView.includes('CVEs with supported detectors'));assert.ok(nvdView.includes('NVD update log'));
assert.ok(!nvdView.includes('<script>'));assert.ok(nvdView.includes('&lt;script&gt;'));
assert.equal(run('JSON.stringify(stateWithoutMirror({tasks:[],vulnerability_intel_status:{mirror:{received_bytes:1}}}))'),run('JSON.stringify(stateWithoutMirror({tasks:[],vulnerability_intel_status:{mirror:{received_bytes:2}}}))'),'live progress alone must not replace forms or focused inputs');
run('updateNvdLive()');assert.ok(node('nvd-live-update').innerHTML.includes('50%'));
run('state.settings.language="tr"');assert.equal(run("tr('Update NVD now')"),'NVD’yi şimdi güncelle');assert.equal(run("tr(nvdPhases.downloading)"),'Yıllık dosya indiriliyor');
run('state.settings.language="en";state.vulnerability_intel_status.mirror.phase="partial";state.vulnerability_intel_status.mirror.running=false;state.vulnerability_intel_status.mirror.errors=["<img src=x onerror=bad>"]');
assert.ok(run('nvdMirrorView()').includes('NVD update needs attention'));assert.ok(!run('nvdMirrorView()').includes('<img src=x'));
sandbox.calls=[];
sandbox.fetch=async(url,request)=>{sandbox.calls.push({url,body:JSON.parse(request.body)});return {ok:true,json:async()=>({ok:true,started:true})};};
const nvdButton={dataset:{action:'vulnerability-update-nvd'},disabled:false,isConnected:true};
await clickAction(nvdButton);
assert.equal(sandbox.calls.length,1);assert.equal(sandbox.calls[0].url,'/api/vulnerability-intel/nvd/update');assert.deepEqual(sandbox.calls[0].body,{});
// Exercise the actual local catalog, identity boundaries and every rendering path.
assert.equal(run("technologyBrand('FortiGate-100F')"),'fortinet');
for(const value of ['Fortinet','FortiOS 7.4.1','FortiGate/7.2','Fortinet, Inc.'])assert.equal(run(`technologyBrand(${JSON.stringify(value)})`),'fortinet');
for(const [value,key]of [['WordPress 6.7','wordpress'],['PHP/8.3','php'],['Apache/2.4.57','apache'],['Dahua','dahua'],['Microsoft-IIS','microsoft'],['Hikvision','hikvision'],['Traefik','traefik']])assert.equal(run(`technologyBrand(${JSON.stringify(value)})`),key);
for(const value of ['443','unknown','notfortinet','fortinet.evil.example','<img src=x onerror=bad>','nginxcorp invented'])assert.equal(run(`technologyBrand(${JSON.stringify(value)})`),null);
assert.ok(run("technologyIcon('HTTP',{brand:false})").includes('data-protocol="web"'));
assert.ok(run("technologyIcon('SSH',{brand:false})").includes('data-protocol="terminal"'));
assert.ok(run("technologyIcon('SSH',{brand:false})").includes('data-service="ssh"'));
assert.ok(run("technologyIcon('SMB',{brand:false})").includes('data-service="smb"'));
assert.ok(run("technologyIcon('SMB',{brand:false})").includes('data-protocol="files"'));
assert.equal(run('protocolServiceKey("ssh")'),'ssh');
assert.ok(run('assetsView()').includes('protocol-filter-bar')||run('assetsView()').includes('Asset inventory'));
// Visual UX round 2: heartbeat, SLA heat, sparklines, console tones, skeletons, compare diffs
assert.equal(run('taskLogTone("Nuclei template match")'),'nuclei');
assert.equal(run('taskLogTone("Scan failed with timeout")'),'error');
assert.equal(run('taskLogTone("Phase: discovery starting")'),'phase');
assert.ok(run('sparkline([1,3,2,5])').includes('polyline'));
assert.ok(run('diffFingerprintRow("nginx/1.18","nginx/1.24")').includes('diff-fingerprint'));
assert.ok(run('skeletonBlock(2)').includes('skeleton-stack'));
assert.ok(run('scanProgressBar({status:"running",phase:"discovery",checked:10,total:100})').includes('scan-progress'));
assert.ok(run('scanProgressBar({status:"running",phase:"discovery",checked:10,total:100})').includes('phase-discovery'));
assert.equal(run('scanProgressPercent({status:"running",phase:"discovery",checked:10,total:100})'),10);
assert.equal(run('scanProgressPercent({status:"running",phase:"nuclei",checked:145,total:8636,nuclei_report:{status:"running",percent:37,requests:1200}})'),37);
assert.ok(run('scanProgressBar({status:"running",phase:"nuclei",checked:145,total:8636,nuclei_report:{status:"running",percent:37,requests:1200}})').includes('37%'));
assert.ok(run('scanProgressBar({status:"running",phase:"nuclei",checked:145,total:8636,nuclei_report:{status:"running",percent:37,requests:1200}})').includes('phase-nuclei'));
assert.ok(styleSource.includes('.scan-progress .progress{height:10px'));
run(`opsData=null;opsError='';`);
assert.ok(run('operationsView()').includes('skeleton-stack'));
assert.ok(run('assuranceView()').includes('skeleton-stack')||run('assuranceView()').includes('Loading'));
run(`state.tasks=fixture.tasks;state.tasks[0].status='running';state.tasks[0].phase='service analysis';state.tasks[0].checked=25;state.tasks[0].total=100;taskFilter='all';query='';`);
assert.ok(run('attentionPanel()').includes('attention-item live')||run('attentionPanel()').includes('scan-progress'));
assert.ok(run('tasksView()').includes('scan-progress'));
assert.ok(run('tasksView()').includes('task-row-live'));
run(`opsData={cases:[{task_id:state.tasks[0].id,finding_id:state.tasks[0].findings[0].id,sla:{deadline:Math.floor(Date.now()/1000)-86400},due_at:Math.floor(Date.now()/1000)-86400,state:'open',key:'sla-fixture',title:'SLA',host:state.tasks[0].findings[0].host}],operations:{assets:[],monitors:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}}};`);
assert.ok(run('findingRow(state.tasks[0].findings[0],0)').includes('heat-overdue'));
run('assetDetail(state.tasks[0].id,state.tasks[0].assets[0].host)');
assert.ok(nodes.get('dialog-content').innerHTML.includes('port-choice protocol-tint'));
run(`comparisonResult={baseline_id:state.tasks[0].id,current_id:state.tasks[0].id,baseline_name:'A',current_name:'B',same_scope:true,added_hosts:[],missing_hosts:[],added_services:[],missing_services:[],changed_services:[{host:'h',port:22,protocol:'TCP',before:'OpenSSH_8',after:'OpenSSH_9',name:'ssh'}],finding_changes:[],meaningful_changes:[{kind:'fingerprint_changed',host:'h',port:22,before:'OpenSSH_8',after:'OpenSSH_9',detail:'changed'}]};`);
assert.ok(run('comparisonView(comparisonResult)').includes('diff-fingerprint'));
run(`opsData={cases:[],operations:{assets:[],monitors:[],alerts:[],webhooks:[],deliveries:[],verifications:[],backup:{}}};assuranceData={policy:{enabled:false,revision:1,max_rate:1,max_concurrency:1,window_start:0,window_end:0,allowed:'',denied:'',ports:'1-65535'},investigations:[],suggestions:[],baselines:[],drift:[],inventory:{rows:[],unexpected:[]},sla:{}};`);
assert.ok(!run("serviceIdentityIcon({name:'HTTP',port:443,evidence:'Fortinet'})").includes('data-brand='));
assert.ok(run("serviceIdentityIcon({name:'HTTP',fingerprint:{vendor:'Fortinet'}})").includes('data-brand="fortinet"'));
assert.ok(run("assetIdentityIcon({services:[{fingerprint:{operating_system:'Windows (unverified banner hint)'}}]})").includes('data-brand="windows"'));
assert.ok(run("assetIdentityIcon({services:[{fingerprint:{hardware_vendor:'Apple, Inc.',mac_address:'aa:bb:cc:dd:ee:ff'}}]})").includes('data-brand="apple"'));
assert.ok(run("assetIdentityIcon({services:[{fingerprint:{hardware_vendor:'Intel Corporate'}}]})").includes('data-brand="intel"'));
assert.ok(run("assetIdentityIcon({services:[{fingerprint:{product:'MikroTik RouterOS'}}]})").includes('data-device="router"')||run("assetIdentityIcon({services:[{fingerprint:{product:'MikroTik RouterOS'}}]})").includes('data-brand='));
assert.ok(run("assetIdentityIcon({services:[{fingerprint:{product:'UniFi Switch 24'}}]})").includes('data-device="switch"'));
assert.ok(run("assetIdentityIcon({services:[{name:'RTSP',fingerprint:{service_name:'RTSP'}}]})").includes('data-device="camera"'));
assert.ok(run("assetIdentityIcon({services:[{name:'SSH'},{name:'RDP'},{name:'SMB'},{name:'HTTPS'}]})").includes('data-device="server"'));
assert.ok(run("assetIdentityIcon({services:[]})").includes('data-device="unknown"'));
assert.ok(run("serviceTechnologyBadges({fingerprint:{product:'WordPress',vendor:'WordPress',technologies:[{name:'PHP'}]}})").match(/data-brand=/g).length===2);
assert.ok(!run('technologyIcon("<img src=x onerror=bad>")').includes('<img src=x'));
assert.ok(run("fingerprintPanel({fingerprint:{vendor:'Fortinet',product:'FortiGate',technologies:[{name:'PHP'}],edge_services:[{name:'Cloudflare',kind:'cdn'}]}})").includes('data-brand="fortinet"'));
assert.ok(run("fingerprintPanel({fingerprint:{technologies:[{name:'WordPress'}]}})").includes('data-brand="wordpress"'));
for(const [value,key]of [['Apple, Inc.','apple'],['Intel Corporate','intel'],['Samsung Electronics Co.,Ltd','samsung'],['TP-LINK TECHNOLOGIES CO.,LTD.','tplink'],['ASUSTek COMPUTER INC.','asus'],['Raspberry Pi Trading Ltd','raspberrypi'],['Huawei Technologies Co.,Ltd','huawei']])assert.equal(run(`technologyBrand(${JSON.stringify(value)})`),key);
const ouiPanel=run("fingerprintPanel({fingerprint:{mac_address:'00:11:22:33:44:55',hardware_vendor:'Apple, Inc.',operating_system:'Linux (unverified banner hint)'}})");
assert.ok(ouiPanel.includes('data-brand="apple"'));
assert.ok(ouiPanel.includes('data-brand="linux"'));
assert.ok(ouiPanel.includes('00:11:22:33:44:55'));
assert.equal(run("technologyBrand('Android (unverified banner hint)')"),'android');
assert.equal(run("technologyBrand('macOS (unverified banner hint)')"),'macos');
run('state.settings.language="tr"');assert.equal(run("tr('Technology icon catalog')"),'Teknoloji ikon kataloğu');assert.equal(run("tr('Protocol symbols')"),'Protokol simgeleri');run('state.settings.language="en"');
const manifest=JSON.parse(fs.readFileSync(path.join(root,'ui/catalog/brands.json'),'utf8'));
assert.equal(Object.keys(manifest.icons).length,311);
assert.ok(run("Object.keys(registeredPortNames.tcp).length")>5000);
assert.match(run("serviceProtocolBadge({name:'Unknown',port:22})"),/Port hint/);
assert.doesNotMatch(run("serviceProtocolBadge({name:'SSH',port:443,fingerprint:{service_name:'SSH'}})"),/Port hint|HTTPS/i);
assert.match(run("serviceProtocolBadge({name:'Unknown',port:65001})"),/Unidentified/);
assert.match(run("serviceProtocolBadge({name:'UDP',port:53},'UDP')"),/53 \/ UDP/);
const stack=run("serviceTechnologyBadges({fingerprint:{product:'IIS',version:'10.0',operating_system:'Windows',technologies:[{name:'jQuery'},{name:'Bootstrap'},{name:'ASP.NET-MVC'}]}})");
for(const key of ['jquery','bootstrap','microsoft','windows'])assert.ok(stack.includes('data-brand="'+key+'"'));
assert.ok(stack.includes('10.0')&&stack.includes('data-layer="system"'));
for(const [key,record]of Object.entries(manifest.icons)){
 assert.match(key,/^[a-z0-9-]+$/);assert.ok(record.aliases.length);assert.match(record.source,/^https:\/\//);
 if(record.png){const bytes=Buffer.from(record.png,'base64');assert.equal(bytes.subarray(0,8).toString('hex'),'89504e470d0a1a0a');assert.ok(bytes.length<200000);}
 else{assert.match(record.hex,/^[0-9A-F]{6}$/i);assert.match(record.path,/^[a-zA-Z0-9\s.,+\-]+$/);}
 assert.ok(run(`technologyLogo(${JSON.stringify(key)})`).includes('data-brand="'+key+'"'));
}
run('query="FortiGate"');assert.ok(run('iconCatalogView()').includes('data-brand="fortinet"'));assert.ok(!run('iconCatalogView()').includes('data-brand="wordpress"'));run('query=""');
const htmlSource=fs.readFileSync(path.join(root,'ui/index.html'),'utf8');assert.ok(htmlSource.indexOf('/icon-catalog.js')<htmlSource.indexOf('/technology-icons.js'));assert.ok(htmlSource.indexOf('/technology-icons.js')<htmlSource.indexOf('/app.js'));
run('state.tasks=fixture.tasks;query="";taskFilter="all";state.tasks[0].assets[0].services[0].fingerprint={vendor:"Fortinet",product:"FortiGate",technologies:[{name:"PHP"},{name:"WordPress"}]}');
assert.ok(run('assetsView()').includes('data-brand="fortinet"'));
assert.ok(run('networkView()').includes('data-brand="fortinet"'));
run('assetDetail(state.tasks[0].id,state.tasks[0].assets[0].host)');assert.ok(nodes.get('dialog-content').innerHTML.includes('data-brand="fortinet"'));assert.ok(nodes.get('dialog-content').innerHTML.includes('data-brand="wordpress"'));
assert.ok(run('screenshotCard({url:"https://example.com/",status_code:200},state.tasks[0].id,state.tasks[0].assets[0].host,state.tasks[0].assets[0].services[0].port)').includes('data-brand="php"'));
run('newScan()');assert.ok(nodes.get('dialog-content').innerHTML.includes('65,536 targets after exclusions'));assert.ok(!nodes.get('dialog-content').innerHTML.includes('/24–/32'));
// Factory matches are accepted-account records, with a visible and localized source.
sandbox.factoryCatalog={profiles:[{id:'rabbitmq-factory-guest',product:'RabbitMQ Management',protocols:['http-basic','https-basic'],reference:'https://www.rabbitmq.com/docs/access-control',condition:'Default guest access is normally loopback-only. Read-only management API; no AMQP session or configuration change.'}]};
run('state.factory_credentials=factoryCatalog;state.tasks=fixture.tasks;taskFilter="all";query="";state.tasks[0].assets[0].services[0].audit={attempts:1,matches:[{username:"guest",protocol:"http-basic",password_index:0,factory_profile:"rabbitmq-factory-guest"}],errors:[]}');
assert.ok(run('accountsView()').includes('Factory default'));assert.ok(run('accountsView()').includes('RabbitMQ Management'));assert.ok(run('accountsView()').includes('Documented factory credential profiles'));assert.ok(!run('accountsView()').includes('password:"guest"'));
run('state.settings.language="tr"');assert.equal(run("tr('Factory default')"),'Fabrika varsayılanı');assert.equal(run("tr('Manufacturer documentation')"),'Üretici dokümantasyonu');run('state.settings.language="en"');
run('query="rabbitmq-factory-guest"');assert.ok(run('accountsView()').includes('RabbitMQ Management'));run('query=""');
// Nuclei controls, default task selection, live status and translated evidence.
assert.ok(run('settingsView()').includes('id="nuclei-settings-form"'));
assert.ok(run('settingsView()').includes('/usr/local/cumo/nuclei/nuclei'));
assert.ok(run('settingsView()').includes('data-action="nuclei-update"'));
assert.ok(run('settingsView()').includes('name="minimum_severity"'));
assert.ok(run('settingsView()').includes('name="interactsh_server"'));
assert.ok(run('settingsView()').includes('pin your own server'));
run('newScan()');assert.ok(nodes.get('dialog-content').innerHTML.includes('name="nuclei_enabled" type="checkbox" checked'));
run('state.settings.nuclei={enabled:false}');run('newScan()');assert.ok(!nodes.get('dialog-content').innerHTML.includes('name="nuclei_enabled" type="checkbox" checked'));
run('state.settings.nuclei=undefined;state.nuclei_status={binary_present:true,templates_present:true,update:{running:true,phase:"Downloading official Nuclei templates",log:["<script>bad</script>"]}}');
assert.ok(run('nucleiStatusContents()').includes('disabled'));
assert.ok(!run('nucleiStatusContents()').includes('<script>'));
run('updateNucleiLive()');assert.ok(node('nuclei-update-live').innerHTML.includes('Updating templates'));
run('state.settings.language="tr"');assert.equal(run("tr('Nuclei web assessment')"),'Nuclei web zafiyet taraması');assert.equal(run("tr('Save Nuclei settings')"),'Nuclei ayarlarını kaydet');run('state.settings.language="en"');
assert.ok(run('nucleiTaskContents({nuclei:{},nuclei_report:{status:"failed",targets:2,matches:1,requests:3,error:"<script>bad</script>"}})').includes('&lt;script&gt;'));
// Sidebar count tracks running scans, including settings refreshes without a page render.
run('state.tasks=[{id:"running-log",name:"<script>log</script>",status:"running",checked:1,total:10,assets:[],findings:[],targets:"192.0.2.1",created_at:1},{id:"waiting-log",status:"queued",assets:[],findings:[]},{id:"paused-log",status:"paused",assets:[],findings:[]}];page="overview"');
assert.equal(run('runningTaskCount()'),1);assert.ok(run('runningTaskBadge()').includes('>1</span>'));
run('state.tasks=state.tasks.map(t=>({name:t.id,targets:"192.0.2.1",checked:0,total:10,created_at:1,...t}));render()');assert.ok(node('navigation').innerHTML.includes('id="running-task-count"'));
run('updateRunningTaskCount()');assert.equal(node('running-task-count').textContent,'1');assert.equal(node('running-task-count').hidden,false);
run('state.tasks[0].status="completed";updateRunningTaskCount()');assert.equal(node('running-task-count').hidden,true);
run('state.tasks[0].status="running"');
run('state.tasks=state.tasks.map(t=>({name:t.id,targets:"192.0.2.1",checked:0,total:10,created_at:1,...t}))');
assert.ok(run('tasksView()').includes('data-action="task-live-log"'));
node('task-log-console').dataset={task:'running-log'};
sandbox.logReplies=[{task:{id:'running-log',name:'Log fixture',status:'running',phase:'service analysis',checked:2,total:10,asset_count:1,finding_count:0},entries:[{sequence:1,timestamp:1,message:'First <script>stage</script>'}],reset:true,generation:0,cursor:1,dropped:0,limit:1000},{task:{id:'running-log',name:'Log fixture',status:'completed',phase:'finished',checked:10,total:10},entries:[{sequence:2,timestamp:2,message:'Completed'}],reset:false,generation:0,cursor:2,dropped:0,limit:1000}];
sandbox.logCalls=[];sandbox.fetch=async url=>{sandbox.logCalls.push(url);return {ok:true,json:async()=>sandbox.logReplies.shift()};};
await run('openTaskLog("running-log")');assert.equal(run('taskLogSession.entries.length'),1);assert.ok(node('task-log-entries').innerHTML.includes('&lt;script&gt;'));assert.ok(!node('dialog-content').innerHTML.includes('<script>log'));
node('task-log-entries').scrollTop=25;run('taskLogSession.follow=false');
await run('pollTaskLog()');assert.equal(run('taskLogSession.entries.length'),2);assert.equal(node('task-log-entries').scrollTop,25);assert.ok(sandbox.logCalls[1].includes('after=1&generation=0'));assert.ok(node('task-log-summary').innerHTML.includes('completed'));
run('taskLogSession.paused=true');await run('pollTaskLog()');assert.equal(sandbox.logCalls.length,2);
await listeners.get('input')({target:{id:'task-log-filter',value:'completed'}});assert.ok(!node('task-log-entries').innerHTML.includes('First'));assert.ok(node('task-log-entries').innerHTML.includes('Completed'));
run('state.settings.language="tr"');assert.equal(run("tr('Live logs')"),'Canlı loglar');assert.equal(run("tr('Running scans')"),'Çalışan taramalar');run('state.settings.language="en";taskLogSession=null');
// Certificate verification must select a certificate case, never the first unrelated endpoint issue.
run(`state.tasks[0].findings.push({id:'unrelated-case-fixture',host:'192.0.2.10',port:443,rule_id:'ssh-legacy-algorithm'});state.tasks[0].findings.push({id:'tls-case-fixture',host:'192.0.2.10',port:443,rule_id:'tls-cert-expired'});opsData={cases:[{key:'unrelated-case',host:'192.0.2.10',port:443,task_id:state.tasks[0].id,finding_id:'unrelated-case-fixture'},{key:'certificate-case',host:'192.0.2.10',port:443,task_id:state.tasks[0].id,finding_id:'tls-case-fixture'}]}`);
assert.equal(run("certificateFindingCase('192.0.2.10',443).key"),'certificate-case');assert.equal(run("certificateFindingCase('198.51.100.1',443)"),undefined);
// Workspace caches and late API replies must not leak AD metadata across scopes.
run("adAnalysisFilters.domain='private.test';adAnalysisPage=2;adWorkspace=currentWorkspaceId();adData={reports:[{id:'private-fixture'}]};surfacePreview={scope:'old'};surfacePreviewInput='old';detectionData={reports:[]}");
assert.equal(run('currentAdReports().length'),1);
run("adoptWorkspace('review-workspace-b')");assert.equal(run('adAnalysisFilters.domain'),'all');assert.equal(run('adAnalysisPage'),0);assert.equal(run('currentAdReports().length'),0);assert.equal(run('surfacePreview'),null);assert.equal(run('detectionData'),null);
run("globalThis.pendingAdReplies=[];globalThis.apiBeforeReview=api;api=()=>new Promise(resolve=>pendingAdReplies.push(resolve));page='overview'");
const oldAdRequest=run('refreshAd(true)');
run("adoptWorkspace('review-workspace-c')");
const currentAdRequest=run('refreshAd(true)');
run("pendingAdReplies[0]({reports:[{id:'old-workspace-report'}]})");await oldAdRequest;
assert.equal(run('adLoading'),true);assert.equal(run('currentAdReports().length'),0);
run("pendingAdReplies[1]({reports:[{id:'current-workspace-report'}]})");await currentAdRequest;
assert.equal(run('currentAdReports()[0].id'),'current-workspace-report');assert.equal(run('adLoading'),false);
run('api=apiBeforeReview');
assert.equal(run("scanPortsWithAd('1-65535')"),'1-65535');
assert.ok(run("scanPortsWithAd('22')").includes('389'));
for(const [name,ports] of Object.entries(run('presets'))){const unique=new Set();for(const part of ports.split(',')){const [start,end=start]=part.split('-').map(Number);assert(start>=1&&end>=start&&end<=65535,name);for(let port=start;port<=end;port++)unique.add(port);}assert(unique.size>0,name);}
assert.ok(run("presets['Active Directory']").includes('9389'));assert.ok(run("presets['Containers and APIs']").includes('10250'));
run("state.vulnerability_intel_status={mirror:{running:true,phase:'loading',catalog_complete:false}}");
assert.equal(run("nvdScanWaiting({status:'queued',assessments:true,safe_discovery:{}})"),false);
assert.equal(run("nvdScanWaiting({status:'queued',assessments:true})"),true);
assert.ok(run("adControllerHtml({address:'192.0.2.10',hostname:'DC.EXAMPLE.TEST',domain:'example.test',services:{},root_dse:{},checks:{Policy:'search_completed',Spn:'not_assessed'}},'fixture',0)").includes('1/2'));
run(`globalThis.adOverviewFixtures=[
 {id:'old',created_at:10,controllers:[{address:'192.0.2.10',directory_type:'active_directory',domain:'example.test'}],findings:[{controller:'192.0.2.10',check_id:'spn',affected_object:'old-mask',severity:'critical',status:'risk_indicator'}]},
 {id:'new',created_at:20,controllers:[{address:'192.0.2.10',directory_type:'active_directory',domain:'example.test',checks:{Policy:'search_completed',Spn:'not_assessed'}}],findings:[{controller:'192.0.2.10',check_id:'smb_signing',title:'SMB signing',severity:'medium',status:'confirmed_misconfiguration'},{controller:'192.0.2.10',check_id:'Spn',severity:'info',status:'not_assessed'}]},
 {id:'other',created_at:15,controllers:[{address:'192.0.2.11',directory_type:'ldap_unconfirmed'}],findings:[]}
]`);
assert.equal(run('buildAdOverview(adOverviewFixtures).controllers.length'),2);
assert.equal(run('buildAdOverview(adOverviewFixtures).verifiedControllers'),1);
assert.equal(run('buildAdOverview(adOverviewFixtures).confirmed'),1);
assert.equal(run('buildAdOverview(adOverviewFixtures).unassessed'),1);
assert.equal(run('buildAdOverview(adOverviewFixtures).queriesCompleted'),1);
assert.equal(run('buildAdOverview(adOverviewFixtures).priorities.length'),1);
assert.equal(run("buildAdOverview(adOverviewFixtures,{severity:'critical'}).priorities.length"),0);
assert.equal(run("buildAdOverview(adOverviewFixtures,{status:'risk_indicator'}).priorities.length"),0);
assert.equal(run('buildAdOverview(adOverviewFixtures.slice().reverse()).controllers[0].reportId'),'new');
run(`adWorkspace=detectionContext();adData={reports:[{id:'ad-test',created_at:20,scope:'192.0.2.10',
 controllers:[{address:'192.0.2.10',hostname:'<img src=x>',services:{}}],findings:[]}]};`);
const adHtml=run('adScanView()');
assert.ok(adHtml.includes('id="ad-dc-ip"')&&adHtml.includes('id="ad-subnet-form"'));
assert.ok(adHtml.includes('technical-html')&&adHtml.includes('executive-pdf'));
assert.ok(adHtml.includes('&lt;img src=x&gt;')&&!adHtml.includes('<img src=x>'));
assert.ok(!run('tasksView()').includes('id="ad-form"'));
assert.ok(run('renderNavigation()').includes('href="#active-directory"'));
const adDirect=JSON.parse(JSON.stringify(run(`adAssessmentRequest(new Map(Object.entries({
 dc_ip:'192.0.2.10',hostname:'dc.example.test',scope:'',dns:'',username:'reader@example.test',
 password:'ephemeral-fixture',ca_certificate:'',directory_inventory:'on',authorized:'on'
})))`)));
assert.equal(adDirect.allowed_networks,'192.0.2.10');
assert.deepEqual(adDirect.controllers,[{address:'192.0.2.10',hostname:'dc.example.test'}]);
assert.equal(adDirect.directory_inventory,true);
assert.equal(adDirect.dns_server,null);
assert.equal(adDirect.domains.length,0);
assert.throws(()=>run(`adAssessmentRequest(new Map(Object.entries({dc_ip:'',hostname:'',scope:'',domains:'example.test'})))`),/allowlist/);
run("adWorkspace='';adData=null;");
// Desktop captures share recorded evidence, workspace-scoped images and a
// protocol-specific history; legacy services without the field remain valid.
sandbox.screenshotFixtures=[structuredClone(fixture.tasks[0]),structuredClone(fixture.tasks[0])];
for(const [index,task] of sandbox.screenshotFixtures.entries()){
 task.id=index?'capture-baseline':'capture-current';task.name=index?'Baseline desktop':'Current desktop';task.created_at=index?100:200;task.finished_at=task.created_at+10;
 const service=task.assets[0].services[0];service.desktop_captures=[
  {kind:'rdp',screenshot:index?'baseline-rdp.png':'current-rdp.png',captured_at:task.finished_at+1,width:1280,height:720},
  {kind:'vnc',screenshot:null,screenshot_error:'<img src=x onerror=unsafe()> desktop failure',captured_at:task.finished_at+2,width:null,height:null}
 ];
}
run('state.tasks=screenshotFixtures;state.settings.language="en";taskFilter="all";query="";screenshotKind="rdp";screenshotFilter="all";screenshotPage=0;inspectionContext=null;captureReturn=null');
const rdpGallery=run('screenshotsView()');
assert.ok(rdpGallery.includes('current-rdp.png'));assert.ok(rdpGallery.includes('baseline-rdp.png'));
assert.ok(rdpGallery.includes('data-kind="rdp"'));assert.ok(rdpGallery.includes('id="screenshots-tab-vnc"'));assert.ok(rdpGallery.includes('1280 × 720'));
assert.ok(run('renderNavigation()').includes('href="#screenshots"'));
assert.ok(run('renderNavigation()').includes('href="#remote-desktop"'));
assert.ok(run('remoteDesktopView()').includes('data-action="capture-open"'));
run(`state.tasks[0].assets[0].services[0].fingerprint={protocol_checks:[
  {id:'imported-vncshot',details:{'Reported security advertisements':['<img src=x>']}}
]};remoteDesktopSource='vncshot'`);
const desktopInventory=run('remoteDesktopView()');
assert.match(desktopInventory,/Imported report · vncshot/);
assert.ok(desktopInventory.includes('&lt;img src=x&gt;')&&!desktopInventory.includes('<img src=x>'));
assert.ok(!desktopInventory.includes('data-id="capture-baseline"'));
run("remoteDesktopSource='all';delete state.tasks[0].assets[0].services[0].fingerprint");
assert.equal(run('captureRecords(state.tasks[0].assets[0].host,state.tasks[0].assets[0].services[0].port,"","rdp").length'),2);
run('screenshotKind="vnc";screenshotFilter="error"');
assert.ok(run('screenshotsView()').includes('&lt;img src=x'));assert.ok(!run('screenshotsView()').includes('<img src=x'));
run('screenshotFilter="ok"');assert.ok(run('screenshotsView()').includes('No matching screenshots'));
run('screenshotKind="rdp";screenshotFilter="all";taskFilter=state.tasks[0].id');assert.ok(!run('screenshotsView()').includes('baseline-rdp.png'));
run('taskFilter="all";query="not-a-capture"');assert.ok(run('screenshotsView()').includes('No matching screenshots'));
assert.match(run('(()=>{const tasks=state.tasks;state.tasks=[];try{return screenshotsView();}finally{state.tasks=tasks;}})()'),/No confirmed RDP service in this scan/);
run('query="";openCapture(state.tasks[0].id,state.tasks[0].assets[0].host,state.tasks[0].assets[0].services[0].port,"","rdp")');
assert.ok(node('dialog-content').innerHTML.includes('current-rdp.png'));assert.ok(node('dialog-content').innerHTML.includes('baseline-rdp.png'));
assert.ok(node('dialog-content').innerHTML.includes('remote desktop protocol'));assert.ok(!node('dialog-content').innerHTML.includes('HTTP undefined'));
run('state.settings.language="tr"');assert.equal(run('tr("Screenshots")'),'Ekran Görüntüleri');
run('state.settings.language="en";captureViewer=null');checks+=12;
// Dedicated web scan page v2: no-limit prepare contract, profiles, target file parsing,
// phase timeline, live feed, source tags, explorer and web reports.
sandbox.webScanFixture={
 id:'web-scan-fixture',name:'<img src=x onerror=alert(1)> web scan',targets:'https://example.test/ + app.test',status:'running',phase:'<script>phase</script>',checked:4,total:20,created_at:1000,
 web_scan:true,
 assets:[{host:'example.test',services:[{port:443,web_pages:[{url:'https://example.test/'}],fingerprint:{web_scans:[{requests:12,pages:[{url:'https://example.test/a'}]}]}}]}],
 findings:[
  {id:'cumo-1',host:'example.test',port:443,title:'<img src=x onerror=alert(1)> Cumo finding',severity:'critical',status:'open',rule_id:'web-xss',finding_type:'web_xss_execution',created_at:1001},
  {id:'nuclei-1',host:'example.test',port:443,title:'Nuclei <script>bad</script>',severity:'high',status:'open',rule_id:'CVE-2026-0001',finding_type:'nuclei_template_match',created_at:1002}
 ],
 nuclei_report:{requests:5}
};
run(`state.tasks=[webScanFixture];webScanKnownTaskIds=["web-scan-fixture"];webScanTaskId="web-scan-fixture";
webScanPreview={request:{name:'<img src=x onerror=alert(1)> scan',targets:['<img src=x onerror=alert(1)>','app.test'],scheme:'auto',port:null,nuclei:true,profile:'full'},effective:{targets:['<img src=x onerror=alert(1)>','app.test'],ports:null,scheme:'auto',profile:'full',families:['headers','xss','sqli'],crawl:true,nuclei:true},warnings:['<script>warn</script>']};
webScanFilters=webScanFilterDefaults("web-scan-fixture")`);
const webScanHtml=run('webScanView()');
for(const needle of ['id="web-scan-form"','id="web-scan-name"','id="web-scan-targets"','id="web-scan-target-file"','id="web-scan-target-count"','data-action="web-scan-load-file"','id="web-scan-profile"','data-action="web-scan-preview"','data-action="web-scan-start"','data-action="web-scan-refresh"','data-action="web-scan-report-html"','data-action="web-scan-report-pdf"','data-action="web-scan-sort"','web-scan-source-badge','data-source="cumo"','data-source="nuclei"','id="web-scan-source-filter"','id="web-scan-family-filter"','Live scan flow','Findings explorer','Web scan analysis','Cumo engine','Nuclei','web-scan-timeline','data-phase="queued"','data-phase="crawling"','data-phase="detection"','data-phase="completed"','web-scan-feed','Latest findings','web-scan-chip','data-family="headers"','data-family="xss"','data-family="sqli"','Profile policy','Target count','Effective targets','Effective ports','Crawl and path discovery'])assert.ok(webScanHtml.includes(needle),needle);
assert.ok(webScanHtml.includes('data-action="finding-detail"'));
assert.ok(webScanHtml.includes('web-scan-phase active" data-phase="crawling" aria-current="step"'));
for(const legacy of ['id="web-scan-target"','id="web-scan-pages"','id="web-scan-requests"','id="web-scan-depth"','id="web-scan-kib"','id="web-scan-seconds"','class="web-scan-limits"'])assert.ok(!webScanHtml.includes(legacy),legacy);
for(const profile of ['full','discovery','headers','xss','sqli','sql_diff','sql_timing','traversal','template','nosql','ssrf','xss_execution','command','ldap','xpath','crlf','redirect'])assert.ok(webScanHtml.includes(`<option value="${profile}"`),profile);
assert.ok(webScanHtml.includes('Full automated scan'));
for(const profile of ['passive','api','quick','owasp'])assert.ok(run('webScanProfileKeys()').includes(profile));
assert.deepEqual(JSON.parse(JSON.stringify(run("webScanProfileFamilies('quick')"))),['reflection','sql','crlf']);
assert.deepEqual(JSON.parse(JSON.stringify(run("webScanProfileFamilies('passive')"))),['passive_policy']);
assert.ok(!run("webScanProfileFamilies('owasp')").includes('ldap'));
const previousWebDraftProfile=run('webScanDraft.profile');
run("webScanDraft.profile='quick';webScanPreview=null;");
const quickPolicy=run('webScanPolicyCard()');
for(const needle of ['32 pages','256 requests','120 seconds'])assert.ok(quickPolicy.includes(needle),needle);
assert.ok(!quickPolicy.includes('only after the crawl completes'));
run('webScanDraft.profile='+JSON.stringify(previousWebDraftProfile));
const boundedPreview=run("webScanEffectiveState({request:{advanced:{web_scanner:{max_pages:7,max_requests:19,max_seconds:11}}},effective:{profile:'quick',mode:'bounded',limits:{pages:7,requests:19,seconds:11}}})");
assert.equal(boundedPreview.limits.requests,19);
checks+=12;

// Sensitive discovery stays opt-in, serializes under advanced.web_scanner and
// only renders redacted evidence. Escaped findings never become raw markup.
const sensitiveDefaults=JSON.parse(JSON.stringify(run("nativeWebScanOptions(new Map([['native_web_enabled','on']]))")));
assert.equal(sensitiveDefaults.sensitive_checks,false);
const fieldRule={path:'/api/me',pointer:'/taxId',digits:10,allowed_roles:['finance']};
sandbox.fieldRule=fieldRule;
const policyOptions=JSON.parse(JSON.stringify(run("nativeWebScanOptions(new Map([['native_web_enabled','on'],['native_web_field_policies',JSON.stringify([fieldRule])],['native_web_reviewed_build_sha256','a'.repeat(64)]]))")));
assert.deepEqual(policyOptions.field_policies,[fieldRule]);
assert.deepEqual(policyOptions.reviewed_build_sha256,['a'.repeat(64)]);
const sensitiveOptIn=JSON.parse(JSON.stringify(run("nativeWebScanOptions(new Map([['native_web_enabled','on'],['native_web_sensitive_checks','on']]))")));
assert.equal(sensitiveOptIn.sensitive_checks,true);
const sensitiveDisabled=JSON.parse(JSON.stringify(run("nativeWebScanOptions(new Map([['native_web_sensitive_checks','on']]))")));
assert.equal(sensitiveDisabled.sensitive_checks,false);
run("newScan('All')");
assert.ok(fs.readFileSync(path.join(root,'ui/app.js'),'utf8').includes("fields.has('native_web_sensitive_checks')"));
sandbox.sensitiveReportFixture={status:'partial',limits:{candidates:12,tested:10,omitted:2,soft404_controls:4},findings:[
 {id:'sd-0123456789abcdef',url:'/app/<img src=x onerror=alert(1)>.bak',method:'GET',class:'backup',detection:'content_signature',risk:'high',confidence:'confirmed',soft404:'not_matched',evidence:{status:200,content_type:'text/plain',content_length:812,content_signature:'pem',body_sha256:'a'.repeat(64),body_prefix:'<script>unsafe</script> -----BEGIN PRIVATE KEY-----<redacted>',response_headers:[['content-type','text/plain'],['x-unsafe','<img src=x>']],truncated:true},remediation:{summary:'Remove the backup',steps:['Delete it']},http_exchange:{method:'GET',path:'/app/<redacted>',request_headers:[['User-Agent','Cumo/0.1']],request_body_prefix:null,status:200,response_headers:[['content-type','text/plain']],response_body_prefix:'-----BEGIN PRIVATE KEY-----\\n<redacted>',response_sha256:'c'.repeat(64),response_length:812,truncated:true}},
 {id:'sd-fedcba9876543210',url:'/config.json',method:'GET',class:'config',detection:'status',risk:'medium',confidence:'low',soft404:'unknown',evidence:{status:403,content_type:null,content_length:0,content_signature:'unknown',body_sha256:'b'.repeat(64),body_prefix:null,response_headers:[],truncated:false},remediation:{summary:'Restrict access',steps:['Block it']}}
],suppressed:[{url:'/<script>hidden</script>',reason:'soft404',similarity:0.99}]};
const sensitiveHtml=run('nativeSensitivePanel(sensitiveReportFixture)');
for(const needle of ['Sensitive file and backup discovery','Partial','Candidates','Tested','Omitted','Soft-404 controls','Backup file','Configuration file','Confirmed','Not matched','Content signature','PEM key or material','Truncated','Redacted evidence and headers','Suppressed candidates (not findings)','Matched a soft-404 control','0.990','Sensitive discovery is diagnostic'])assert.ok(sensitiveHtml.includes(needle),needle);
assert.ok(sensitiveHtml.includes('812'));
assert.ok(sensitiveHtml.includes('/app/&lt;img src=x onerror=alert(1)&gt;.bak'));
assert.ok(!sensitiveHtml.includes('<script>'));assert.ok(!sensitiveHtml.includes('<img src=x'));
assert.ok(sensitiveHtml.includes('&lt;script&gt;unsafe&lt;/script&gt;'));
// The bounded sensitive-discovery exchange renders escaped headers and prefixes.
assert.ok(sensitiveHtml.includes('Captured exchange'));assert.ok(sensitiveHtml.includes('/app/&lt;redacted&gt;'));assert.ok(sensitiveHtml.includes('-----BEGIN PRIVATE KEY-----'));assert.ok(!sensitiveHtml.includes('<b>body</b>'));
assert.ok(run("nativeWebScanPanel([{origin:'https://example.test',assessed_at:1,status:'complete',requests:1,bytes:1,blocked:0,sensitive:sensitiveReportFixture}])").includes('Sensitive file and backup discovery'));
run("webScanFixture.assets[0].services[0].fingerprint.web_scans[0].sensitive=sensitiveReportFixture");
assert.ok(run('webScanStatistics(webScanFixture)').includes('Sensitive file and backup discovery'));
sandbox.emptySensitiveReport={status:'complete',limits:{candidates:0,tested:0,omitted:0,soft404_controls:0},findings:[],suppressed:[]};
const emptySensitiveHtml=run('nativeSensitivePanel(emptySensitiveReport)');
assert.ok(emptySensitiveHtml.includes('No sensitive file, backup, configuration, database, log, VCS or directory findings were reported.'));
assert.ok(!emptySensitiveHtml.includes('Suppressed candidates (not findings)'));
assert.equal(run('nativeSensitivePanel(null)'),'');
run("state.settings.language='tr'");
assert.equal(run("tr('Sensitive file and backup discovery')"),'Hassas dosya ve yedek keşfi');
assert.equal(run("tr('Suppressed candidates (not findings)')"),'Bastırılan adaylar (bulgu değildir)');
run("state.settings.language='en'");
checks+=13;
assert.ok(webScanHtml.includes('Crawl and path discovery only'));
// Target validation must reject malformed input while the operator types, for
// both the normal scan dialog and the web scan launcher.
for(const value of ['192.168.1.10','192.168.1.0/24','2001:db8::1','example.com','service.1-test.example','https://example.com:8443/app?q=a,b','192.0.2.1-3','192.168.0-1.*'])assert.equal(run(`scanTargetIssue(${JSON.stringify(value)})`),'',value);
for(const value of ['192.168.1.300','http://','bad host','ftp://example.com','https://example.com:0/','10.0.0.0/33','http://user:pass@example.com/','example.com/x?y=1']){
  assert.notEqual(run(`scanTargetIssue(${JSON.stringify(value)})`),'',value);
}
for(const value of ['192.168.1.10','localhost','example.com','[::1]','http://localhost','https://example.com:8443/app','example.com/path'])assert.equal(run(`webTargetIssue(${JSON.stringify(value)})`),'',value);
for(const value of ['192.168.1.300','http://localhost:99999','https://','ftp://example.com','example .com','http://user:pass@example.com/','example.com/*','192.168.1.10/path']){
  assert.notEqual(run(`webTargetIssue(${JSON.stringify(value)})`),'',value);
}
assert.ok(run("targetListIssue('192.168.1.0/24 192.168.1.999')").includes('192.168.1.999'));
assert.equal(run("targetListIssue('192.168.1.0/24 example.com')"),'');
// The launcher shows the warning immediately in the rendered error region and
// marks the field invalid, then clears it when the value becomes acceptable.
node('web-scan-targets').value='http://localhost:99999';
assert.ok(run('updateWebScanTargetValidation()').includes('port'));
assert.ok(node('web-scan-target-error').textContent.includes('port'));
assert.equal(node('web-scan-targets').attributes['aria-invalid'],'true');
node('web-scan-targets').value='http://localhost';
assert.equal(run('updateWebScanTargetValidation()'),'');
assert.equal(node('web-scan-target-error').textContent,'');
assert.equal(node('web-scan-targets').attributes['aria-invalid'],'false');
node('scan-targets').value='192.168.1.999';
assert.ok(run('updateScanTargetValidation()').includes('Invalid IPv4 address'));
assert.ok(node('scan-target-error').textContent.includes('Invalid IPv4 address'));
node('scan-targets').value='192.168.1.0/24';
node('scan-exclusions').value='192.168.1.5';
assert.equal(run('updateScanTargetValidation()'),'');
checks+=8;
assert.ok(!webScanHtml.includes('<img src=x'));assert.ok(!webScanHtml.includes('<script>'));assert.ok(!webScanHtml.includes('undefined'));
assert.equal(run("webScanFindingSource({finding_type:'nuclei_template_match'})"),'nuclei');
assert.deepEqual(JSON.parse(JSON.stringify(run("parseWebScanTargetText('https://example.test/search?q=a,b\\napp.test, other.test')"))),['https://example.test/search?q=a,b','app.test','other.test']);
assert.deepEqual(JSON.parse(JSON.stringify(run("parseWebScanTargetText('https://example.test/path;jsessionid=abc')"))),['https://example.test/path;jsessionid=abc']);
assert.equal(run("webScanFindingSource({finding_type:'web_policy_indicator'})"),'cumo');
assert.equal(run("webScanFindingSource({finding_type:'exposure_observation'})"),'');
assert.equal(run("webScanFindingsFor(webScanFixture).length"),2);
assert.ok(run("renderNavigation()").includes('href="#web-scan"'));
assert.equal(run('pageNames["web-scan"]'),'Web scan');
// Phase mapping tolerates unknown phases and reports explicit terminal states.
assert.equal(run("webScanPhaseIndex({status:'queued'})"),0);
assert.equal(run("webScanPhaseIndex({status:'running',phase:'crawling'})"),1);
assert.equal(run("webScanPhaseIndex({status:'running',phase:'detection'})"),2);
assert.equal(run("webScanPhaseIndex({status:'running',phase:'unrecognised-phase'})"),1);
assert.equal(run("webScanPhaseIndex({status:'completed'})"),3);
assert.equal(run("webScanPhaseIndex({status:'failed',phase:'crawling'})"),1);
assert.ok(run("webScanTimeline({status:'running',phase:'detection'})").includes('web-scan-phase active" data-phase="detection" aria-current="step"'));
assert.ok(run("webScanTimeline({status:'queued'})").includes('web-scan-phase active" data-phase="queued"'));
assert.ok(run("webScanTimeline({status:'completed'})").includes('web-scan-phase terminal success" data-phase="completed"'));
assert.ok(run("webScanTimeline({status:'failed',phase:'crawling'})").includes('web-scan-phase terminal error" data-phase="crawling"'));
assert.ok(run("webScanTimeline({status:'limited'})").includes('web-scan-phase terminal warning" data-phase="queued"'));
assert.ok(run("webScanStateNotice({status:'partial'})").includes('Scan partial'));

assert.equal(run("webScanPageCount({assets:[{host:'fixture.test',services:[{fingerprint:{web_scans:[{origin:'https://fixture.test',pages:[{path:'/a'},{path:'/a'},{path:'/b'}]}]}}]}]})"),2);
assert.equal(run("webScanEffectiveState({request:{targets:'a.test\\nb.test'},effective:{crawl:{enabled:true}}}).crawl"),true);
assert.equal(run("webScanEffectiveState({effective:{crawl:{enabled:false}}}).crawl"),false);
assert.ok(!run("webScanTimeline({status:'failed',phase:'crawling'})").includes('web-scan-phase done\" data-phase=\"detection'));

assert.equal(run("webScanEffectiveState({effective:{crawl:{paths:true}}}).crawl"),true);
assert.deepEqual(JSON.parse(JSON.stringify(run("webScanEffectiveState({request:{targets:'a.test\\nb.test'}}).targets"))),['a.test','b.test']);
// Every scan type lives in Workspace; Web security and Web landscape are
// Analysis tabs, so they must not also appear as top-level navigation links.
for(const route of ['overview','tasks','active-directory','assets','findings','network-scan','web-scan','smb-scan','analysis','network','remote-desktop','screenshots','operations','assurance','accounts','reports','activity','rules','nvd','icons','capabilities','services']){
 assert.equal((run('renderNavigation()').match(new RegExp('href="#'+route+'"','g'))||[]).length,1,route);
}
for(const route of ['web-security','web']){
 assert.equal((run('renderNavigation()').match(new RegExp('href="#'+route+'"','g'))||[]).length,0,`${route} is an Analysis tab, not a navigation link`);
 const tabId=route==='web'?'web':'web-security';
 assert.ok(run("analysisView()").includes(`data-tab="${tabId}"`),`${route} renders as an Analysis tab`);
}
// The four scan types share one navigation group instead of being split up.
const workspaceGroup=run("NAV_GROUPS.find(([id])=>id==='workspace')[2]");
for(const route of ['network-scan','web-scan','smb-scan','active-directory'])assert.ok(workspaceGroup.includes(route),`${route} sits in Workspace`);
const investigateGroup=run("NAV_GROUPS.find(([id])=>id==='investigate')[2]");
for(const route of ['web-security','web','web-scan','smb-scan'])assert.ok(!investigateGroup.includes(route),`${route} left Investigate`);
// Analysis-only pages still report the Analysis breadcrumb section.
run("page='web-security'");assert.equal(run('pageSection()'),'Analysis');
run("page='web'");assert.equal(run('pageSection()'),'Analysis');
run("page='overview'");assert.equal(run('pageSection()'),'Workspace');
// Profile policy derives all non-fixture families for `full` and crawl-only for `discovery`.
run("webScanPreview=null;webScanDraft.profile='full'");
assert.equal(run('webScanPolicyState().families.length'),15);
run("webScanDraft.profile='discovery'");
assert.equal(run('webScanPolicyState().families.length'),0);
assert.ok(run('webScanPolicyCard()').includes('Crawl and path discovery only'));
run("webScanDraft.profile='full'");
// Live feed is bounded to the latest ten findings, newest first.
sandbox.feedFixture={id:'feed-fixture',status:'running',findings:Array.from({length:12},(_,index)=>({id:`f-${index}`,host:'example.test',port:443,title:`Feed ${index}`,severity:'medium',status:'open',finding_type:'web_xss_execution',created_at:index+1}))};
assert.equal(run("webScanRecentFindings(feedFixture).length"),10);
assert.equal(run("webScanRecentFindings(feedFixture)[0].id"),'f-11');
assert.equal(run("webScanRecentFindings(feedFixture)[9].id"),'f-2');
assert.ok(run("webScanLiveFeed(feedFixture)").includes('data-id="f-11"'));
// Missing live metrics are labelled, never filled with fabricated values.
assert.ok(run("webScanLivePanel({id:'empty-metrics',name:'Empty metrics',targets:'example.test',status:'running',findings:[]})").includes('Not reported yet'));
assert.equal(run("webScanPageCount({id:'no-assets'})"),null);
assert.equal(run("webScanRequestCounts({id:'no-requests'})"),null);
// Target list and file parsing are client-side, trimmed, de-duplicated and bounded.
assert.deepEqual(JSON.parse(JSON.stringify(run("parseWebScanTargetText(' example.com\\nhttps://app.test/x, example.com;second.test ')"))),['example.com','https://app.test/x','second.test']);
assert.deepEqual(JSON.parse(JSON.stringify(run("parseWebScanTargetFile('example.com\\nhttps://app.test/x\\nexample.com\\n')"))),['example.com','https://app.test/x']);
assert.throws(()=>run("parseWebScanTargetFile('good\\u0000bad')"),/binary/i);
assert.throws(()=>run("parseWebScanTargetFile('')"),/did not contain/i);
sandbox.manyLines=Array.from({length:1001},()=> 'example.test').join(String.fromCharCode(10));
assert.throws(()=>run('parseWebScanTargetFile(manyLines)'),/1000/);
run("state.settings.language='tr'");
assert.equal(run("tr('Web scan')"),'Web taraması');
assert.equal(run("tr('Web scan launcher')"),'Web taraması başlatıcı');
assert.equal(run("tr('Findings explorer')"),'Bulgu gezgini');
assert.equal(run("tr('Full automated scan')"),'Tam otomatik tarama');
assert.equal(run("tr('Latest findings')"),'Son bulgular');
run("state.settings.language='en'");
run('initialLoad=false;page="web-scan";render()');
assert.equal(node('breadcrumb').textContent,'Web scan');
assert.ok(node('navigation').innerHTML.includes('href="#web-scan" aria-current="page"'));
assert.ok(node('content').innerHTML.includes('id="web-scan-form"'));
run('page="overview"');
sandbox.calls=[];
sandbox.fetch=async(url,request)=>{sandbox.calls.push({url,body:JSON.parse(request.body)});return {ok:true,json:async()=>({request:{name:'Fixture scan',targets:['https://example.test/','app.test','example.com'],scheme:'auto',port:null,nuclei:true,profile:'discovery'},effective:{targets:['https://example.test/','app.test','example.com'],ports:null,scheme:'auto',profile:'discovery',families:[],crawl:true,nuclei:true},warnings:[]})};};
for(const [id,value] of [['web-scan-name','Fixture scan'],['web-scan-targets','https://example.test/'+String.fromCharCode(10)+'app.test, example.com'],['web-scan-scheme','auto'],['web-scan-port',''],['web-scan-profile','discovery']])node(id).value=value;
node('web-scan-nuclei').checked=true;
await clickAction({dataset:{action:'web-scan-preview'},disabled:false,isConnected:true});
assert.equal(sandbox.calls.length,1);
assert.equal(sandbox.calls[0].url,'/api/web-scan/prepare');
assert.deepEqual(sandbox.calls[0].body,{name:'Fixture scan',targets:['https://example.test/','app.test','example.com'],scheme:'auto',port:null,nuclei:true,profile:'discovery'});
node('web-scan-build-digests').value='b'.repeat(64);
assert.deepEqual(Array.from(run('webScanRequestFromForm().reviewed_build_sha256')),['b'.repeat(64)]);
node('web-scan-build-digests').value='';
assert.ok(!('limits' in sandbox.calls[0].body));
assert.ok(run('webScanPolicyCard()').includes('Crawl and path discovery only'));
sandbox.calls=[];
sandbox.fetch=async(url,request)=>{const body=JSON.parse(request.body);sandbox.calls.push({url,body});return url==='/api/web-scan/prepare'?{ok:true,json:async()=>({request:{name:'Prepared web scan',targets:['example.test'],web_scan:true},effective:{targets:['example.test'],ports:[443],scheme:'https',profile:'full',families:['headers','xss'],crawl:true,nuclei:false},warnings:[]})}:{ok:true,json:async()=>({id:'created-web-task'})};};
await clickAction({dataset:{action:'web-scan-start'},disabled:false,isConnected:true});
assert.equal(sandbox.calls[0].url,'/api/web-scan/prepare');
// Enqueue-time policy/limit checks run before anything is created.
assert.equal(sandbox.calls[1].url,'/api/scan/preview');
assert.deepEqual(sandbox.calls[1].body,{name:'Prepared web scan',targets:['example.test'],web_scan:true});
assert.equal(sandbox.calls[2].url,'/api/tasks');
assert.deepEqual(sandbox.calls[2].body,{name:'Prepared web scan',targets:['example.test'],web_scan:true});
assert.equal(run('webScanTaskId'),'created-web-task');
assert.equal(run('webScanRememberedTaskIds()')[0],'created-web-task');
run('webScanTaskId="web-scan-fixture"');
sandbox.reportUrl='';sandbox.reportHeaders={};
sandbox.fetch=async(url,options={})=>{sandbox.reportUrl=url;sandbox.reportHeaders=options.headers||{};return {ok:true,blob:async()=>new Blob(['report'])};};
await clickAction({dataset:{action:'web-scan-report-pdf'},disabled:false,isConnected:true});
assert.equal(sandbox.reportUrl,'/api/report.pdf?tasks=web-scan-fixture&template=web');
assert.equal(sandbox.reportHeaders['X-Cumo-Workspace'],run('currentWorkspaceId()'));
// Remembered created-task ids are bounded and owned per workspace.
run("globalThis.workspaceBeforeTaskMemory=state.workspace;adoptWorkspace('ws-a');for(let i=0;i<55;i++)rememberWebScanTaskId('task-'+i);");
assert.equal(run("webScanRememberedTaskIds('ws-a').length"),50);
assert.equal(run("webScanRememberedTaskIds('ws-a')[0]"),'task-54');
run("adoptWorkspace('ws-b');rememberWebScanTaskId('ws-b-task');");
assert.deepEqual(JSON.parse(JSON.stringify(run("webScanRememberedTaskIds('ws-b')"))),['ws-b-task']);
assert.equal(run("webScanRememberedTaskIds('ws-a').length"),50);
run("adoptWorkspace(workspaceBeforeTaskMemory.id);state.workspace=workspaceBeforeTaskMemory;localStorage.values.delete('cumo.workspaceId')");
// Task identity, request races and task-specific freshness are pure VM tests.
assert.equal(run("webScanEventBelongs({message:'Task task-1: complete'},'task-1')"),true);
for(const message of ['Task task-10: complete','Task other-task-1: complete','Task task-1_suffix: complete','Task task-1é: complete','Task task-1\u0345: complete']){
 sandbox.taskEventMessage=message;
 assert.equal(run("webScanEventBelongs({message:taskEventMessage},'task-1')"),false);
}
run("state.settings.language='en';state.tasks=[{...webScanFixture,id:'poll-a'},{...webScanFixture,id:'poll-b'}];webScanTaskId='poll-a';disconnected=false;webScanTaskUpdatedAt.clear();globalThis.originalTaskApi=api;api=()=>new Promise((resolve,reject)=>{globalThis.finishTaskPoll=resolve;globalThis.failTaskPoll=reject;});");
const lateFailure=run('refreshWebScanTask()');
run("webScanTaskId='poll-b'");sandbox.failTaskPoll(new Error('Old request failed'));
await lateFailure;
assert.equal(run('disconnected'),false,'A previous task failure must not disconnect the new selection');
assert.equal(run('refreshInFlight'),0);
run("webScanTaskId='poll-a'");
const lateSuccess=run('refreshWebScanTask()');
run("webScanTaskId='poll-b'");sandbox.finishTaskPoll({task:{id:'poll-a',status:'failed'},events:[]});await lateSuccess;
assert.equal(run("state.tasks[0].status"),'running','A previous selection response must not replace its retained state');
run("webScanUpdatedAt=Date.now()-20000;webScanTaskUpdatedAt.set('poll-a',Date.now());");
assert.ok(!run('webScanStatusBanner(state.tasks[0])').includes('Live updates delayed'));
assert.ok(run('webScanStatusBanner(state.tasks[1])').includes('Live updates delayed'),'Refreshing task A must not make task B appear fresh');
run("webScanTaskId='poll-a';api=async()=>({task:{id:'wrong-task'},events:[]});");
await run('refreshWebScanTask()');
assert.equal(run('disconnected'),true,'Malformed selected-task responses must surface a refresh failure');
run('api=originalTaskApi;disconnected=false;webScanTaskUpdatedAt.clear();');
const pendingRisk=run("webScanRiskPanel({...webScanFixture,status:'paused',findings:[]})");
assert.ok(!pendingRisk.includes('Scan is running.'));
checks+=12;
const execution=run(`webScanExecutionPanel({...webScanFixture,live_scan:{web:[{origin:'https://fixture.test',phase:'detection',active_check:'sql',rule_checks:[{title:'Header observation',evaluated:3,indicators:0,observed:3,unassessed:0}],families:[{id:'sql',state:'running',evaluated:null,candidates:null},{id:'xxe',state:'disabled'}]}]}})`);
assert.ok(execution.includes('Crawler discovery') && execution.includes('Cumo security checks'));
assert.ok(execution.includes('SQL errors') && execution.includes('Running') && execution.includes('Disabled'));
assert.ok(execution.includes('Observations are not vulnerabilities'));
assert.ok(run('webScanExecutionPanel({...webScanFixture,assets:[],live_scan:null})').includes('No execution evidence recorded yet.'));
checks+=4;
const alternating=run("webScanTimeline({status:'running',live_scan:{web:[{phase:'detection',pending:40}]}})");
assert.ok(alternating.includes('Discovery continues after checks'));
assert.ok(!alternating.includes('web-scan-phase done" data-phase="crawling"'));
checks+=2;
const coverageFixture={status:'completed',web_scan:true,assets:[],live_scan:null,web_coverage:{state:'partial',reports:1,responses:3},web_execution:[{origin:'https://fixture.test',role:'anonymous',status:'limited',families:[{id:'sql',state:'partial',evaluated:1,candidates:2,omitted:1},{id:'redirect',state:'no_candidates',evaluated:0,candidates:0,omitted:0},{id:'xxe',state:'disabled',evaluated:null,candidates:null,omitted:null}]}]};
const coverageBefore=JSON.stringify(coverageFixture);
sandbox.coverageFixture=coverageFixture;
const coveragePanel=run('webScanCoveragePanel(coverageFixture)');
assert.ok(coveragePanel.includes('Partial coverage'));
assert.ok(coveragePanel.includes('No eligible inputs')&&coveragePanel.includes('Not selected'));
assert.ok(coveragePanel.includes('Open redirect'));
assert.ok(coveragePanel.includes('zero findings do not prove'));
assert.ok(run('webScanStatusBanner(coverageFixture)').includes('Scan completed · partial coverage'));
assert.equal(JSON.stringify(coverageFixture),coverageBefore);
assert.equal(run("webScanAssessmentCoverage({status:'completed',assets:[],live_scan:null}).state"),'unassessed');
assert.ok(run("webScanCoveragePanel({status:'completed',assets:[],live_scan:null})").includes('No family execution ledger'));
for(const lifecycle of ['queued','running','paused']){
 sandbox.coverageLifecycle=lifecycle;
 assert.equal(run("webScanAssessmentCoverage({status:coverageLifecycle,assets:[]}).state"),lifecycle==='queued'?'pending':lifecycle);
}
const hostileCoverage=structuredClone(coverageFixture);hostileCoverage.web_execution[0].origin='<img src=x onerror=bad>';hostileCoverage.web_execution[0].role='<script>bad</script>';sandbox.hostileCoverage=hostileCoverage;
assert.ok(!run('webScanCoveragePanel(hostileCoverage)').includes('<img src=x'));
assert.ok(!run('webScanCoveragePanel(hostileCoverage)').includes('<script>bad'));
sandbox.manyCoverageRows={...coverageFixture,web_execution:[{origin:'https://fixture.test',families:Array.from({length:300},()=>({id:'sql',state:'evaluated',evaluated:1,candidates:1,omitted:0}))}]};
const boundedCoverage=run('webScanCoveragePanel(manyCoverageRows)');
assert.equal((boundedCoverage.match(/data-family=/g)||[]).length,256);
assert.ok(boundedCoverage.includes('256 / 300'));
assert.equal(run("webScanAssessmentCoverage({status:'completed',assets:[],web_coverage:{state:'invented'}}).state"),'unassessed');
checks+=16;
// Destructive assurance and session actions must wait for an explicit confirmation.
run("globalThis.confirmApiCalls=[];globalThis.confirmSaved={api,refresh,refreshAssurance,refreshDetection};api=async path=>{confirmApiCalls.push(path);return {};};refresh=refreshAssurance=refreshDetection=async()=>{};assuranceData={...(assuranceData||{}),baselines:[{id:'baseline-1',name:'<Edge rule>'}]};detectionData={...(detectionData||{}),web_sessions:[{id:'session-1',role:'<admin>',origin:'https://app.test',state:'ready'}]};");
await run("handleAssuranceAction({dataset:{action:'as-baseline-delete',id:'baseline-1'}})");
assert.deepEqual([...sandbox.confirmApiCalls],[]);
assert.ok(nodes.get('dialog-content').innerHTML.includes('data-action="as-baseline-delete-confirm"'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('&lt;Edge rule&gt;'));
await run("handleAssuranceAction({dataset:{action:'as-baseline-delete-confirm',id:'baseline-1'}})");
assert.deepEqual([...sandbox.confirmApiCalls],['/api/assurance/baseline-delete']);
const revokeButton={dataset:{detectionAction:'session-revoke',session:'session-1'},disabled:false};
await listeners.get('click')({preventDefault(){},target:{closest(selector){return selector==='[data-detection-action]'?revokeButton:null;}}});
assert.deepEqual([...sandbox.confirmApiCalls],['/api/assurance/baseline-delete']);
assert.equal(revokeButton.disabled,false);
assert.ok(nodes.get('dialog-content').innerHTML.includes('data-detection-action="session-revoke-confirm"'));
assert.ok(nodes.get('dialog-content').innerHTML.includes('&lt;admin&gt;'));
run("api=confirmSaved.api;refresh=confirmSaved.refresh;refreshAssurance=confirmSaved.refreshAssurance;refreshDetection=confirmSaved.refreshDetection;");
checks+=8;
const postcss=require('postcss');postcss.parse(fs.readFileSync(path.join(root,'ui/style.css'),'utf8'));
checks+=45;
console.log(`UI contracts passed: ${checks} empty/populated views, reference wrapper/paging/filters, custom editor/offline validation, XSS escaping, CSV/report flow and CSS syntax.`);
})().catch(error=>{console.error(error);process.exitCode=1;});
