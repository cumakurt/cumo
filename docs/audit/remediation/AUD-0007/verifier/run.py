from pathlib import Path
import sys,os,shutil,json,hashlib
R=Path('/depo/cuma/projelerim/cumo');O=Path(__file__).resolve().parent;A=R/'docs/audit/artifacts/followup-20261113'
sys.path.insert(0,str(R/'docs/audit/artifacts/continuation-20261112'));import run as runner;runner.OUT=O
base=Path('/tmp/cumo-aud7-verifier');base.mkdir(exist_ok=True)
for stage in ['original','fixed']:
 root=base/stage;root.mkdir(exist_ok=True)
 if not (root/'src').exists():shutil.copytree(R/'src',root/'src')
 for p in ['ui','resources','examples','tests','tools','README.md','LICENSE','NOTICE']:
  if not (root/p).exists():(root/p).symlink_to(R/p,target_is_directory=(R/p).is_dir())
 if stage=='original':
  for p in ['src/web.rs','src/epss.rs','src/vuln_intel.rs','src/integrations.rs']:(root/p).write_bytes((A/(p.replace('/','__')+'.before')).read_bytes())
  with (root/'src/web.rs').open('a') as f:f.write('\n#[cfg(test)]\n#[path="web/curlrc_tests.rs"]\nmod curlrc_tests;\n')
 target=root/'src/web/curlrc_tests.rs';target.write_text((R/'src/web/curlrc_tests.rs').read_text()+'\n'+(O/'independent_curlrc.rs').read_text())
 deps=Path('/tmp/cumo-audit-final/debug/deps');binary=str(root/'verifier-tests')
 cmd=['rustc','--edition=2024','--test',str(root/'src/main.rs'),'--crate-name','cumo_aud7_verifier','-L','dependency='+str(deps),'--extern','serde='+str(next(deps.glob('libserde-*.rlib'))),'--extern','serde_json='+str(next(deps.glob('libserde_json-*.rlib'))),'-l','ssl','-l','crypto','-o',binary]
 if runner.run(stage+'-build',cmd,600,env={'CARGO_MANIFEST_DIR':str(R),'CARGO_PKG_VERSION':'0.1.0','CARGO_PKG_AUTHORS':'Cuma KURT'})!=0:sys.exit(1)
 for selector in ['web::curlrc_tests::','curl_config_tests::']:
  result=runner.run(stage+'-'+('real-curl' if selector.startswith('web') else 'mock-feed'),[binary,selector,'--test-threads=1','--nocapture'],120,True)
  if stage=='original' and result==0:raise SystemExit('original must fail actual security assertions')
  if stage=='fixed' and result!=0:raise SystemExit('fixed security assertion failed')
(O/'source-hashes.json').write_text(json.dumps({p:hashlib.sha256((R/p).read_bytes()).hexdigest() for p in ['src/web.rs','src/epss.rs','src/vuln_intel.rs','src/integrations.rs','src/web/curlrc_tests.rs','src/curl_config_tests.rs']},indent=2)+'\n')
