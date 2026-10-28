# SPDX-License-Identifier: AGPL-3.0-only
"""Release stdio configuration round trip; stdio never launches scan workers."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

binary=Path(os.environ.get('CUMO_TEST_BINARY',str(Path(__file__).resolve().parents[1]/'target/release/cumo'))).resolve()
with tempfile.TemporaryDirectory(prefix='cumo-additional-cli-') as directory:
    def start():
        return subprocess.Popen([str(binary),'--data-dir',directory,'--stdio'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    process=start()
    def request(method,path,body=None,success=True):
        process.stdin.write(json.dumps({'method':method,'path':path,'body':body})+'\n')
        process.stdin.flush()
        response=json.loads(process.stdout.readline())
        assert response['ok'] is success,response
        return response['result'] if success else response['error']
    try:
        prepared=request('POST','/api/native/prepare-sap-ports',{'instances':'00-01,99','include_static':True})
        assert prepared['network_requests']==0 and prepared['task_created'] is False
        assert 59914 in prepared['ports']
        assert request('GET','/api/state')['tasks']==[]
        task={'name':'Profile fixture','targets':'127.0.0.1','ports':'43001','nuclei':False,'assessments':False}
        for profile in ['etcd','prometheus','exporter','zookeeper','opcua','ignition','rocketmq','sapcontrol']:
            request('POST','/api/tasks',{**task,'name':profile,'advanced':{'extended_checks':True,'discovery_profile':profile,'sap_control':profile=='sapcontrol'}})
        request('POST','/api/tasks',{**task,'advanced':{'extended_checks':True,'discovery_profile':'invalid'}},success=False)
        request('POST','/api/scan/preview',{**task,'advanced':{'arp_discovery':True}},success=False)
        request('POST','/api/scan/preview',{**task,'advanced':{'tcp':False,'udp':True,'udp_ports':'53','extended_checks':True,'dns_zone':'example.test','dns_record_types':['MX','TXT','CNAME']}})
        tasks=request('GET','/api/state')['tasks']
        assert len(tasks)==8 and all(t['status']=='queued' and not t['assets'] for t in tasks)
        assert {t['advanced']['discovery_profile'] for t in tasks}=={'etcd','prometheus','exporter','zookeeper','opcua','ignition','rocketmq','sapcontrol'}
        ids={t['id'] for t in tasks}
        process.stdin.close()
        assert process.wait(timeout=15)==0
        process=start()
        tasks=request('GET','/api/state')['tasks']
        assert {t['id'] for t in tasks}==ids
        assert all(t['advanced']['extended_checks'] and t['advanced']['discovery_profile']==t['name'] for t in tasks)
        assert all(not t['assets'] for t in tasks)
        process.stdin.close()
        assert process.wait(timeout=15)==0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
print('Additional release smoke passed: eight persisted profile snapshots, offline SAP preview, UDP DNS records, rejected unknown profiles and missing ARP interface. No scan workers started.')
