// SPDX-License-Identifier: AGPL-3.0-only
// Usage: node tools/build-icon-catalog.cjs <simple-icons-16.35.0 package> <simple-icons-11.15.0 package>
// Offline, deterministic generation; package code is never loaded or executed.
const fs=require('node:fs'),path=require('node:path');
const groups={
 security:'fortinet paloaltonetworks checkpoint sophos sonicwall pfsense opnsense crowdstrike kaspersky eset bitdefender avast norton trendmicro f5 snort suricata wireshark osquery clamav wazuh metasploit fail2ban openvpn wireguard tailscale zerotier letsencrypt vault keycloak authentik authelia oauth openid keepass bitwarden 1password',
 network:'cisco junipernetworks huawei zte mikrotik ubiquiti tplink netgear dlink aruba arubanetworks broadcom alcatellucent nokia ericsson ookla pi-hole pihole adguard bind isc arista',
 hardware:'dell hp hewlettpackardenterprise lenovo ibm intel amd arm nvidia qualcomm samsung apple raspberrypi asus acer toshiba synology qnap seagate westerndigital hikvision dahua axiscommunications ubiquiti epson canon brother xerox lexmark',
 operating_system:'linux windows windows11 microsoft ubuntu debian redhat fedora centos almalinux rockylinux alpine linux archlinux opensuse suse gentoo freebsd openbsd netbsd android ios macos unraid proxmox vmware virtualbox truenas vyos openwrt',
 web:'jquery bootstrap nginx apache apachetomcat caddy lighttpd litespeed openlitespeed haproxy traefik envoy istio php wordpress drupal joomla ghost grav magento woocommerce shopify prestashop opencart moodle typo3 craftcms strapi directus payloadcms nextcloud owncloud apacheguacamole roundcube plesk cpanel webmin cockpit microsoftiis',
 runtime:'nodedotjs express fastify nestjs deno bun python django flask fastapi gunicorn uvicorn ruby rubyonrails puma java openjdk spring springboot jetty eclipsejetty dotnet aspnet blazor rust go elixir phoenixframework erlang lua perl scala groovy',
 database:'mysql mariadb postgresql mongodb redis valkey keydb memcached elasticsearch opensearch solr apachesolr cassandra apachecassandra couchdb apachecouchdb couchbase neo4j influxdb clickhouse sqlite oracle microsoftsqlserver cockroachlabs cockroachdb timescale questdb surrealdb rethinkdb ravendb arangodb supabase firebase',
 infrastructure:'docker kubernetes containerd podman rancher portainer k3s helm openshift redhatopenshift nomad consul hashicorp terraform ansible puppet chef saltproject saltstack vagrant packer ceph minio rabbitmq apachekafka apacheactivemq activemq nats mosquitto eclipse-mosquitto eclipsejetty apachezookeeper apachehadoop apachespark flink apacheflink apacheairflow',
 devops:'git github gitlab gitea forgejo bitbucket jenkins bamboo teamcity travisci circleci drone buildkite argocd tekton nexus sonatype jfrog artifactory harbor verdaccio npm pypi rubygems gradle apachemaven composer nuget sonarqube snyk',
 monitoring:'prometheus grafana alertmanager kibana logstash elastic beats datadog newrelic splunk sentry nagios icinga zabbix netdata opentelemetry jaeger zipkin graylog loki uptimekuma victoriametrics checkmk',
 cloud:'amazonaws amazonwebservices amazoncloudfront amazons3 amazonec2 awslambda microsoftazure azuredevops googlecloud cloudflare akamai fastly imperva sucuri digitalocean linode vultr hetzner ovhcloud alibabacloud tencentcloud oraclecloud scaleway vercel netlify flydotio render',
 applications:'atlassian confluence jira mattermost rocketdotchat slack discord matrix element jitsi zoom zimbra dovecot postfix exim thunderbird openldap samba openssh openssl squid varnish teamviewer anydesk rustdesk realvnc tigervnc tightvnc transmission qbittorrent deluge plex jellyfin emby homeassistant homebridge openhab nodered octoprint gogs redmine taiga youtrack nocodb n8n appsmith retool budibase ollama openai elasticsearch'
};
const extra={
 fortinet:['fortigate','fortios','fortimanager','fortianalyzer','fortiweb','fortimail','fortiswitch','fortiap','forticlient','fortinet fortigate','fortinet fortios'],
 cisco:['cisco ios','cisco ios xe','cisco asa','cisco systems','cisco systems inc','cisco systems, inc.','cisco meraki','meraki','cisco nexus'],
 junipernetworks:['juniper','junos','juniper networks'],paloaltonetworks:['palo alto','pan-os','panos','palo alto networks'],
 checkpoint:['check point','check point software'],
 huawei:['huawei technologies','huawei technologies co','huawei technologies co ltd','huawei device','huawei device co'],
 mikrotik:['routeros','mikrotik routeros','microtik'],
 ubiquiti:['unifi','ubnt','ubiquiti networks','ubiquiti networks inc','ubiquiti inc'],
 tplink:['tp-link','tp link','tp-link technologies','tp-link technologies co','tp-link technologies co ltd','tp link technologies'],
 microsoft:['microsoft corporation','microsoft-iis','microsoft iis','iis','microsoft-httpapi','microsoft httpapi','asp.net','aspnet'],microsoftsqlserver:['mssql','sql server','microsoft sql server'],
 apache:['apache httpd','apache http server','httpd','apache software foundation'],apachetomcat:['tomcat','apache tomcat'],postgresql:['postgres','postgresql global development group'],nginx:['nginx plus','nginx inc'],
 nodedotjs:['node.js','nodejs','node js'],dotnet:['.net','.net core','dotnet core'],python:['python software foundation'],openssh:['open ssh'],opensuse:['open suse'],
 amazonaws:['aws','amazon','amazon web services','amazon cloudfront','amazon cloudfront cdn'],amazonwebservices:['aws','amazon','amazon web services','amazon cloudfront','amazon cloudfront cdn'],microsoftazure:['azure','azure front door'],cloudflare:['cloudflare challenge'],
 wordpress:['wordpress.com','wordpress.org'],f5:['big-ip','bigip','f5 big-ip','f5 networks'],redis:['redis server'],
 linux:['linux (unverified banner hint)'],windows:['windows (unverified banner hint)'],
 freebsd:['freebsd (unverified banner hint)'],openbsd:['openbsd (unverified banner hint)'],macos:['macos (unverified banner hint)','mac os','mac os x','os x'],
 android:['android (unverified banner hint)'],ios:['ios (unverified banner hint)','iphone os'],ubuntu:['ubuntu (unverified banner hint)'],debian:['debian (unverified banner hint)'],
 hewlettpackardenterprise:['hpe','hewlett packard enterprise','hewlett-packard enterprise'],
 hp:['hewlett-packard','hewlett packard','hp inc','hewlett packard company'],
 dell:['dell inc','dell technologies','dell computer'],
 lenovo:['lenovo beijing','lenovo mobile','lenovo group'],
 ibm:['international business machines','ibm corp'],
 intel:['intel corporate','intel corporation','intel corp'],
 amd:['advanced micro devices'],
 arm:['arm limited','arm ltd'],
 nvidia:['nvidia corporation','nvidia corp'],
 qualcomm:['qualcomm atheros','qualcomm incorporated'],
 samsung:['samsung electronics','samsung electronics co','samsung electronics co ltd','samsung electro'],
 apple:['apple inc','apple, inc.','apple computer'],
 raspberrypi:['raspberry pi','raspberry pi foundation','raspberry pi trading','raspberry pi trading ltd'],
 asus:['asustek','asustek computer','asustek computer inc','asusTek'],
 acer:['acer inc'],
 toshiba:['toshiba corporation','toshiba corp'],
 synology:['synology diskstation','diskstation','synology incorporated'],
 qnap:['qts','qnap qts','qnap systems'],
 netgear:['netgear inc'],
 broadcom:['broadcom corporation','broadcom corp','broadcom limited','avago'],
 nokia:['nokia corporation','nokia corp'],
 ericsson:['telefonaktiebolaget lm ericsson','lm ericsson'],
 aruba:['aruba networks','hewlett packard enterprise aruba'],
 'd-link':['dlink','d-link corporation','d link corporation','d-link international'],
 dlink:['d-link','d-link corporation','d link'],
 vmware:['vmware esxi','esxi','vcenter','vmware vcenter','vmware inc'],
 openldap:['open ldap'],rabbitmq:['rabbit mq'],apachesolr:['solr'],apachecassandra:['cassandra'],apachecouchdb:['couchdb'],eclipsejetty:['jetty'],pihole:['pi-hole'],samba:['samba smbd'],
};
const packages=process.argv.slice(2);if(packages.length!==2)throw Error('Two unpacked, pinned Simple Icons package directories are required');
const catalogs=packages.map((root,i)=>{const version=i?'11.15.0':'16.35.0';if(JSON.parse(fs.readFileSync(path.join(root,'package.json'))).version!==version)throw Error('Unexpected Simple Icons version');const file=path.join(root,i?'_data/simple-icons.json':'data/simple-icons.json');const data=JSON.parse(fs.readFileSync(file));const rows=Array.isArray(data)?data:data.icons;const slug=t=>t.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\+/g,'plus').replace(/\./g,'dot').replace(/&/g,'and').replace(/[^a-z0-9]/g,'');return {root,version,rows:new Map(rows.map(r=>[r.slug||slug(r.title),r]))};});
const icons={},missing=[];
for(const [category,words]of Object.entries(groups))for(const key of words.split(' ')){
 if(icons[key])continue;const c=catalogs.find(c=>c.rows.has(key));if(!c){missing.push(key);continue;}
 const record=c.rows.get(key),svg=fs.readFileSync(path.join(c.root,'icons',key+'.svg'),'utf8');
 // Simple Icons uses a single inert path. Fail closed if the upstream format changes.
 const match=svg.match(/^<svg\s[^>]*><title>[^<]*<\/title><path d="([a-zA-Z0-9\s.,+\-]+)"\s*\/?><\/svg>\s*$/);
 if(!match||!/^([0-9A-F]{6})$/i.test(record.hex)||!/^https:\/\//.test(record.source))throw Error('Unsupported icon: '+key);
 icons[key]={title:record.title,hex:record.hex,path:match[1],aliases:[...new Set([record.title,key,...(extra[key]||[]),...(record.aliases?.aka||[])])],source:record.source,version:c.version,category};
}
const supplemental=path.resolve(__dirname,'../ui/catalog/supplement');
const metadata=JSON.parse(fs.readFileSync(path.join(supplemental,'manifest.json')));
for(const [key,item]of Object.entries(metadata.icons)){
 const png=fs.readFileSync(path.join(supplemental,key+'.png'));
 if(png.subarray(0,8).toString('hex')!=='89504e470d0a1a0a'||png.length>200000)throw Error('Invalid PNG: '+key);
 icons[key]={...item,png:png.toString('base64'),source:`https://github.com/homarr-labs/dashboard-icons/blob/${metadata.commit}/png/${key}.png`,version:metadata.commit};
}
for(const [key,aliases] of Object.entries({jira:['Atlassian Jira'],java:['JSP','JavaServer Pages'],microsoft:['ASP.NET MVC','ASP.NET-MVC','ASP'],windows:['Windows10','Windows 10','Windows Server']})){
 icons[key].aliases.push(...aliases);
}
const manifest={schema:1,packages:catalogs.map(c=>({name:'simple-icons',version:c.version,license:'CC0-1.0',source:'https://github.com/simple-icons/simple-icons'})),supplement:{name:'Dashboard Icons',commit:metadata.commit,license:'Apache-2.0'},icons};
const root=path.resolve(__dirname,'..');fs.writeFileSync(path.join(root,'ui/catalog/brands.json'),JSON.stringify(manifest));fs.copyFileSync(path.join(packages[0],'LICENSE.md'),path.join(root,'ui/catalog/LICENSE-SIMPLE-ICONS.md'));fs.copyFileSync(path.join(packages[0],'DISCLAIMER.md'),path.join(root,'ui/catalog/TRADEMARKS.md'));
console.log(JSON.stringify({icons:Object.keys(icons).length,unavailable:[...new Set(missing)].filter(key=>!icons[key]&&!Object.values(icons).some(r=>r.aliases.some(a=>a.toLowerCase().replace(/[^a-z0-9]/g,'')===key.replace(/[^a-z0-9]/g,''))))}));
