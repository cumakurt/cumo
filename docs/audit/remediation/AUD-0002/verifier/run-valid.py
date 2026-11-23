#!/usr/bin/env python3
from pathlib import Path
import subprocess,sys,json,time
OUT=Path(__file__).resolve().parent
mode=sys.argv[1]
binary='/tmp/cumo-verifier-baseline-canaries' if mode.startswith('baseline') else '/tmp/cumo-verifier-canaries'
cmd=['unshare','--user','--map-current-user','--keep-caps','--net','sh','-c','ip link set lo up && sysctl -q -w net.ipv4.ip_unprivileged_port_start=0 && exec setpriv --inh-caps=-all --ambient-caps=-all --bounding-set=-all "$@"','audit-local',binary,'verifier_canaries::','--skip','screenshot_cross_host_websocket','--skip','proxy_userinfo','--skip','verifier_failed_capture','--test-threads=1','--nocapture']
start=time.monotonic()
with (OUT/(mode+'.log')).open('w') as f:
 f.write(repr(cmd)+'\n');f.flush()
 r=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,timeout=120)
 result={'exit_code':r.returncode,'seconds':round(time.monotonic()-start,3),'command':cmd}
 f.write('\nAUDIT_RESULT '+json.dumps(result)+'\n')
print(json.dumps(result))
print((OUT/(mode+'.log')).read_text())
