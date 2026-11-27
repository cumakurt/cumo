// SPDX-License-Identifier: AGPL-3.0-only
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const context={document:{addEventListener(){}},console};vm.createContext(context);
vm.runInContext(fs.readFileSync(require('node:path').join(__dirname,'../ui/ad.js'),'utf8'),context);
const row=(status='risk_indicator',extra={})=>({controller:'192.0.2.1',domain:'lab.test',check_id:'policy',severity:'high',status,title:'Policy fixture',evidence:'Bounded evidence',remediation:'Review lockout policy',...extra});
const dc={address:'192.0.2.1',hostname:'dc.lab.test',domain:'lab.test',forest:'lab.test',services:{ldaps_error:'Fixture TLS failure'},checks:{Policy:'not_assessed'},coverage:{}};
context.reports=[{id:'old',created_at:100,controllers:[dc],findings:[row()]},{id:'new',created_at:200,truncated:true,omitted_findings:2,controllers:[dc],findings:[row('not_assessed',{severity:'info'})]},{id:'orphan',created_at:150,controllers:[],findings:[row('not_assessed',{controller:'',domain:'other.test',check_id:'dns',severity:'info'})]}];
const run=source=>vm.runInContext(source,context),before=JSON.stringify(context.reports);
context.tiedReports=[
 {...context.reports[0],id:'ad-200-1-9',created_at:200},
 {...context.reports[1],id:'ad-200-1-10',created_at:200}
];
assert.equal(run('buildAdAnalysis(tiedReports).risks'),0);
assert.equal(run('buildAdOverview(tiedReports).priorities.length'),0);
assert.equal(run('tiedReports[0].id'),'ad-200-1-9');
assert.equal(run('buildAdAnalysis(reports).rows.length'),2);
assert.equal(run('buildAdAnalysis(reports).risks'),0);
assert.equal(run('buildAdAnalysis(reports,{severity:"high"}).rows.length'),0,'filter must not resurrect older risk');
assert.equal(run('buildAdAnalysis(reports,{history:"all"}).rows.length'),3);
assert.equal(run('buildAdAnalysis(reports,{report:"old"}).risks'),1);
assert.equal(run('buildAdAnalysis(reports,{domain:"other.test"}).rows[0].check_id'),'dns');
assert.equal(run('buildAdAnalysis(reports,{controller:"192.0.2.1"}).rows.length'),1);
assert.equal(run('buildAdAnalysis(reports,{check:"dns"}).rows.length'),1);
assert.equal(run('buildAdAnalysis(reports,{search:"lockout"}).rows.length'),2);
assert.equal(run('buildAdAnalysis(reports,{search:"dc.lab.test"}).rows.length'),1);
assert.equal(run('buildAdAnalysis(reports,{status:"risk_indicator"}).rows.length'),0);
assert.equal(run('buildAdAnalysis(reports,{days:"7"},1000000).rows.length'),0);
assert.equal(run('buildAdAnalysis([]).rows.length'),0);
assert.equal(run('buildAdAnalysis(reports).rows.find(r=>r.reportId==="new").omitted'),2);
assert.equal(run('buildAdAnalysis(reports).controllers[0].report'),undefined,'filtered export must not embed unfiltered reports');
assert.equal(JSON.stringify(context.reports),before);
context.state={settings:{language:'en'}};
context.inventory={
 checks:{VisibleUsers:'search_completed',VisibleOrganizationalUnits:'search_incomplete'},
 coverage:{VisibleUsers:{entries:12},VisibleOrganizationalUnits:{entries:1}},
 inventory_metrics:{disabled_users:{matched:2,readable:10},inactive_enabled_users_180d:{matched:0,readable:0}}
};
const inventory=run('adInventoryHtml(inventory)');
assert.match(inventory,/Organizational units<\/dt><dd>1 · Partial count/);
assert.match(inventory,/Disabled users<\/dt><dd>2 \/ 10 readable/);
assert.match(inventory,/No readable values/);
assert.equal(run('adInventoryHtml({checks:{}})'), '');
const fields=new Map(Object.entries({controllers:'',dc_ip:'192.0.2.22',hostname:'',domains:'example.test',scope:'',dns:'',username:'fixture-reader',password:'fixture-value',ca_certificate:'',authorized:'on',directory_inventory:'on'}));
context.fields=fields;
assert.equal(run('adAssessmentRequest(fields).allowed_networks'),'192.0.2.22');
assert.equal(run('adAssessmentRequest(fields).directory_inventory'),true);
fields.set('username','');fields.set('password','');
assert.equal(run('adAssessmentRequest(fields).directory_inventory'),false);
fields.set('dc_ip','');
assert.throws(()=>run('adAssessmentRequest(fields)'),/allowlist/);
assert.match(run('adAssessmentMessage({controllers:[{services:{directory_access:"tls_required"}}]})'),/trusted certificate/);
assert.match(run('adAssessmentMessage({controllers:[{services:{directory_access:"queries_partial"}}]})'),/partial/);
fields.set('dc_ip','192.0.2.22');fields.set('username','fixture-reader');fields.set('password','fixture-value');fields.set('named_inventory','on');
assert.equal(run('adAssessmentRequest(fields).named_inventory'),true);
fields.delete('named_inventory');
assert.equal(run('adAssessmentRequest(fields).named_inventory'),false);

let downloaded;
let fetched;
Object.assign(context,{
 state:{settings:{language:'tr'}},currentWorkspaceId:()=> 'fixture-workspace',
 token:'fixture-token',AbortSignal,URL:{createObjectURL:()=> 'blob:fixture',revokeObjectURL(){}},setTimeout:()=>{},
 fetch:async (route,options)=>{fetched={route,headers:options.headers};return {ok:true,blob:async()=>({})};},
});
context.document.createElement=()=>({click(){downloaded=this.download;}});
assert.equal(run('adExportFormats.some(([id])=>id==="xlsx")'),true);
fields.set('username','fixture-reader');fields.set('password','fixture-value');fields.set('healthcheck','on');
assert.equal(run('adAssessmentRequest(fields).healthcheck'),true);
fields.delete('healthcheck');
assert.equal(run('adAssessmentRequest(fields).healthcheck'),false);
const healthcheckDc={address:'192.0.2.9',domain:'lab.test',coverage:{},healthcheck:{score:30,maturity:2,assessed:12,risky:2,not_assessed:3,categories:{anomalies:30},rules:[
 {id:'A-Krbtgt',title:'Krbtgt rotation',category:'anomalies',model:'GoldenTicket',status:'risk',points:30,value:900,threshold:732,maturity:2,source:'directory',details:['object-aaaaaaaaaaaa'],note:'The krbtgt password was last set 900 day(s) before the assessment'},
 {id:'A-LDAPSigningDisabled',title:'LDAP signing',category:'anomalies',model:'NetworkSniffing',status:'not_assessed',points:0,maturity:2,source:'gpo',details:[],note:'Requires group policy file parsing from SYSVOL'}]}};
Object.assign(context,{esc:value=>String(value),attr:value=>String(value),table:(headers,rows)=>`<table>${rows.join('')}</table>`});
const rendered=run('adHealthcheckHtml('+JSON.stringify(healthcheckDc)+')');
assert.match(rendered,/A-Krbtgt · Krbtgt rotation/);
assert.match(rendered,/900/);
assert.match(rendered,/Requires group policy file parsing/);
assert.match(rendered,/object-aaaaaaaaaaaa/);
assert.equal(run('adHealthcheckHtml({address:"192.0.2.9"})'),'');
// The analysis tab leads with charts, then keeps every detail reachable below.
Object.assign(context,{adText:(en,tr)=>en,tr:value=>value});
const chartModel={
 controllers:[
  {dc:{address:'192.0.2.9',hostname:'dc.lab.test',domain:'lab.test',coverage:{users:{complete:true},groups:{complete:false}}},reportId:'r1',observedAt:100,limited:false},
  {dc:{address:'192.0.2.10',hostname:'dc2.lab.test',domain:'lab.test',coverage:{users:{complete:true}}},reportId:'r1',observedAt:100,limited:false,healthcheck:null}
 ],
 rows:[
  {severity:'high',status:'confirmed_misconfiguration',domain:'lab.test'},
  {severity:'medium',status:'risk_indicator',domain:'lab.test'},
  {severity:'info',status:'not_assessed',domain:'other.test'}
 ]};
chartModel.controllers[0].dc.healthcheck=JSON.parse(JSON.stringify(healthcheckDc.healthcheck));
const charts=run('adAnalysisCharts('+JSON.stringify(chartModel)+')');
assert.match(charts,/Directory risk score/);
assert.match(charts,/30/,'the global score is printed as a number');
assert.match(charts,/of 100/);
assert.match(charts,/Stale objects|Privileged accounts|Anomalies|Trusts/,'category names are printed');
assert.match(charts,/By severity/);
assert.match(charts,/By control status/);
assert.match(charts,/Exposure by domain/);
assert.match(charts,/lab\.test/);
assert.match(charts,/other\.test/);
assert.match(charts,/Collection completeness/);
// Every chart row is a real button with an accessible label, not a bare div.
const bars=(charts.match(/<button type="button" class="analysis-bar/g)||[]).length;
assert.ok(bars>=8,`chart bars are buttons (${bars})`);
assert.equal((charts.match(/<button type="button" class="analysis-bar[^>]*aria-label="/g)||[]).length,bars,'each chart bar carries an aria-label');
// Colour is never the only signal: the numeric value is printed in every bar.
assert.equal((charts.match(/class="mono">/g)||[]).length>=(charts.match(/analysis-bar-track/g)||[]).length,true,'each bar prints its number');
// Selecting a bar applies a filter instead of navigating away.
assert.match(charts,/data-ad-analysis-action="severity" data-value="high"/);
assert.match(charts,/data-ad-analysis-action="status" data-value="not_assessed"/);
assert.match(charts,/data-ad-analysis-action="domain"/);
assert.equal(run('adAnalysisCharts({controllers:[],rows:[]})'),'','no charts without data');
// The charts are wired into the Analysis tab ahead of the detail sections.
Object.assign(context,{
 date:value=>String(value),badge:value=>`<span class="badge">${value}</span>`,icon:()=>'',csvCell:value=>String(value),
 currentWorkspaceId:()=>'w',detectionContext:()=>'w',
});
run(`state.settings.language='en';query='';`);
const viewReports=[{id:'view-1',name:'Fixture',created_at:100,scope:'192.0.2.0/24',domains:['lab.test'],truncated:false,omitted_findings:0,
 controllers:[{...chartModel.controllers[0].dc,healthcheck:healthcheckDc.healthcheck}],
 findings:[{check_id:'A-Krbtgt',title:'Krbtgt rotation',severity:'critical',status:'risk_indicator',domain:'lab.test',controller:'192.0.2.9',affected_object:'object-a',description:'d',severity_reason:'r',evidence:'e',readonly_check:'ro',impact:'i',remediation:'rem'}]}];
run(`adWorkspace='w';adLoading=false;adData={reports:${JSON.stringify(viewReports)}};adAnalysisFilters=adAnalysisDefaults();analysisTab='ad';`);
const view=run('adAnalysisView()');
assert.match(view,/Directory risk score/);
assert.match(view,/Observation mix/);
assert.match(view,/AD evidence and remediation/);
assert.match(view,/DC collection coverage/);
assert.ok(view.indexOf('Directory risk score')<view.indexOf('AD evidence and remediation'),'charts precede the detail sections');
assert.ok(view.indexOf('Directory risk score')<view.indexOf('DC collection coverage'),'charts precede the coverage detail');
run("analysisTab='summary';");
Object.assign(context,{currentWorkspaceId:()=> 'fixture-workspace'});
run("state.settings.language='tr'");
(async()=>{
 await run('downloadAdReport("fixture","xlsx")');
 assert.equal(fetched.route,'/api/ad/reports/fixture/export/xlsx?language=tr');
 assert.equal(fetched.headers['X-Cumo-Workspace'],'fixture-workspace');
 assert.equal(downloaded,'cumo-ad-fixture.xlsx');
 console.log('AD analysis contracts passed, including Excel download.');
})().catch(error=>{console.error(error);process.exitCode=1;});
