// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
// Only structured identification fields are matched. Evidence, URLs and hostnames
// are deliberately excluded, so a port or banner fragment cannot invent a vendor.
const normalizeTechnology=value=>String(value||'').normalize('NFKD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/[^a-z0-9]+/g,' ').trim();
const technologyAliases=new Map();
for(const [key,record]of Object.entries(technologyIconCatalog.icons))for(const alias of record.aliases){
 const normalized=normalizeTechnology(alias);if(!technologyAliases.has(normalized))technologyAliases.set(normalized,key);
}
function technologyBrand(value){
 const text=String(value||'').trim().slice(0,256);
 const normalized=normalizeTechnology(text);
 const withoutHint=normalizeTechnology(text.replace(/\s*\(unverified banner hint\)\s*$/i,''));
 const withoutVersion=normalizeTechnology(text.replace(/(?:[\/ _-]v?)(?=\d)[\d][\s\S]*$/i,''));
 let registrant=withoutHint.replace(/\s+(?:inc|incorporated|corporation|corp|limited|ltd|llc|co|company)(?:\s.*)?$/,'');
 for(const trailer of ['electronics','technologies','technology','computer','trading','semiconductor','communications','manufacturing','networks','systems','device','group','foundation']){
  if(registrant.endsWith(' '+trailer))registrant=registrant.slice(0,-(trailer.length+1));
 }
 const candidates=[normalized,withoutHint,withoutVersion,registrant,registrant.replace(/\s+/g,'')];
 for(const candidate of candidates){if(!candidate)continue;const key=technologyAliases.get(candidate);if(key)return key;}
 return null;
}
const protocolGlyphs={
 web:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18M5 7h14M5 17h14"/>',
 terminal:'<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m6 9 3 3-3 3m6 0h6"/>',
 database:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>',
 mail:'<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m2 5 10 8L22 5"/>',
 directory:'<rect x="8" y="2" width="8" height="6" rx="1"/><path d="M12 8v4H4v4m8-4h8v4"/><rect x="1" y="16" width="6" height="5" rx="1"/><rect x="17" y="16" width="6" height="5" rx="1"/>',
 files:'<path d="M2 6h8l2 3h10v12H2zM2 6V3h8l2 3h7v3"/>',
 remote:'<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8m-4-4v4m-4-12h8m-3-3 3 3-3 3"/>',
 dns:'<circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><circle cx="18" cy="6" r="3"/><path d="M9 6h6M6 9v9h9"/>',
 network:'<rect x="2" y="8" width="20" height="10" rx="2"/><path d="M6 13h.01M10 13h.01M14 13h4M7 8V3m10 5V3"/>',
 printer:'<path d="M6 9V2h12v7M6 17H3V9h18v8h-3M6 14h12v8H6zM17 12h.01"/>',
 camera:'<path d="M3 4h14l4 8H7zM9 12v6h9m-9 0v4"/><circle cx="17" cy="8" r="1"/>',
 firewall:'<path d="M3 3h18v10c0 5-9 9-9 9s-9-4-9-9zM3 8h18M4 13h16M9 3v5m6 0v5m-6 0v6"/>',
 lock:'<rect x="4" y="10" width="16" height="12" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 5v3"/>',
 clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/>',
 messaging:'<path d="M3 3h18v14H8l-5 4zM7 7h10M7 12h7"/>',
 switch:'<rect x="2" y="8" width="20" height="8" rx="1.5"/><path d="M6 8V5m4 3V4m4 4V5m4 3V4M6 16v3m4-3v4m4-4v3m4-3v4M5 12h.01M9 12h.01M13 12h.01M17 12h.01"/>',
 router:'<rect x="3" y="10" width="18" height="8" rx="2"/><path d="M7 10V7a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v3M8 14h.01M12 14h.01M16 14h.01M6 6l-2-2m14 2 2-2"/>',
 modem:'<rect x="4" y="9" width="16" height="9" rx="2"/><path d="M8 9V6m8 3V6M7 13h10M9 18v2m6-2v2"/>',
 phone:'<rect x="7" y="2" width="10" height="20" rx="2"/><path d="M10 18h4M11 5h2"/>',
 server:'<rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h5M12 17.5h5"/>',
 unknown:'<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M7 8h10M7 12h10M7 16h6"/>',
};
// Protocol graphics describe observed service labels; they never infer a vendor.
const serviceGlyphs={
 http:protocolGlyphs.web,
 https:'<circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3a15 15 0 0 0 0 14M10 3a15 15 0 0 1 0 11"/><rect x="14" y="15" width="8" height="7" rx="1.5"/><path d="M16 15v-2a2 2 0 0 1 4 0v2"/>',
 ssh:'<rect x="2" y="3" width="20" height="15" rx="2"/><path d="m5 8 3 3-3 3m6 0h3"/><circle cx="17" cy="19" r="3"/><path d="M14 19H9m2 0v3"/>',
 telnet:'<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m5 9 3 3-3 3m7-6h7m-7 4h5m-5 4h3"/>',
 rdp:'<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8m-4-4v4m1-13 7 4-4 1-1 4z"/>',
 vnc:'<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8m-4-4v4M5 10s3-4 7-4 7 4 7 4-3 4-7 4-7-4-7-4z"/><circle cx="12" cy="10" r="1.5"/>',
 ftp:'<path d="M2 7V4h7l3 3h10v13H2zM6 12h11m-3-3 3 3-3 3M17 17H6m3-3-3 3 3 3"/>',
 sftp:'<path d="M2 7V4h7l3 3h10v13H2z"/><rect x="8" y="12" width="8" height="7" rx="1"/><path d="M10 12v-2a2 2 0 0 1 4 0v2"/>',
 smb:'<path d="M2 7V4h7l3 3h10v11H2zM12 18v3M6 21h12"/><path d="M6 11h4v4H6zm8 0h4v4h-4z"/>',
 nfs:'<path d="M2 7V4h7l3 3h10v13H2zM7 14h10m-3-3 3 3-3 3"/>',
 dns:'<circle cx="6" cy="6" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="12" cy="19" r="3"/><path d="M9 6h6M7 9l4 7m6-7-4 7"/>',
 snmp:'<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M6 13h3l2-6 3 10 2-4h2"/>',
 smtp:'<rect x="2" y="5" width="17" height="14" rx="2"/><path d="m2 6 8 6 9-6m-4 14h7m-3-3 3 3-3 3"/>',
 imap:'<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M7 7h10M7 11h10m-5 3v5m-3-2 3 2 3-2"/>',
 pop3:'<path d="M3 13h5l2 4h4l2-4h5v8H3zM12 2v10m-4-4 4 4 4-4"/>',
 ldap:protocolGlyphs.directory,
 kerberos:'<path d="M12 2 3 6v6c0 6 9 10 9 10s9-4 9-10V6z"/><circle cx="12" cy="10" r="2"/><path d="M12 12v6m0-2h3"/>',
 mqtt:'<circle cx="5" cy="18" r="2"/><path d="M3 11a10 10 0 0 1 10 10M3 4a17 17 0 0 1 17 17"/>',
 amqp:'<circle cx="4" cy="12" r="2"/><circle cx="20" cy="5" r="2"/><circle cx="20" cy="19" r="2"/><path d="M6 12h5m0 0 7-7m-7 7 7 7"/>',
 kafka:'<circle cx="10" cy="12" r="4"/><circle cx="10" cy="3" r="2"/><circle cx="10" cy="21" r="2"/><circle cx="20" cy="7" r="2"/><circle cx="20" cy="17" r="2"/><path d="M10 5v3m0 8v3m4-9 4-2m-4 6 4 2"/>',
 ntp:protocolGlyphs.clock,
 rtsp:protocolGlyphs.camera,
 ipp:protocolGlyphs.printer,
 tls:protocolGlyphs.lock,
};
function serviceGlyph(service,family){
 if(serviceGlyphs[service])return serviceGlyphs[service];
 const glyph=protocolGlyphs[family]||protocolGlyphs.unknown;
 if(service==='unknown')return glyph;
 const label=String(service).replace(/[^a-z0-9]/gi,'').slice(0,3).toUpperCase();
 // The short service tag is drawn below and to the right of the glyph; the glyph is
 // scaled down enough that the caption never overlaps the icon strokes.
 return `<g transform="translate(0 -1) scale(.68)">${glyph}</g><text x="22" y="23" text-anchor="end" stroke="none" fill="currentColor" font-size="7" font-weight="700">${esc(label)}</text>`;
}
const protocolGroups={
 web:['http','https','http proxy','http-alt','http alternate','http/https','web','www','ws','wss'],terminal:['ssh','telnet','rlogin','rsh','openssh','ssh2'],database:['mysql','mariadb','postgres','postgresql','redis','mongodb','mssql','sql','elasticsearch','memcached','oracle','cassandra','couchdb','opensearch','influxdb','neo4j','sql server','ms sql','tds'],mail:['smtp','smtps','submission','pop3','pop3s','imap','imaps'],directory:['ldap','ldaps','kerberos','active directory'],files:['ftp','ftps','sftp','smb','smb2','cifs','nfs','rpcbind','rsync','afp','tftp','microsoft-ds','netbios-ssn','samba','webdav','iscsi'],remote:['rdp','vnc','x11','remote desktop'],dns:['dns','domain','mdns','llmnr','netbios'],network:['rpc','msrpc','dcerpc','socks','winrm','docker','kubernetes','etcd','coap','snmp','ssdp','upnp','bgp','ospf','dhcp','icmp','icmpv6','modbus','bacnet','s7comm','dnp3','ipp'],printer:['printer','printing','jetdirect','lpd','cups'],camera:['rtsp','rtmp','onvif'],firewall:['firewall','vpn','ipsec','openvpn','wireguard'],lock:['tls','ssl','https tls','radius'],clock:['ntp','time'],messaging:['mqtt','mqtts','amqp','amqps','stomp','kafka','sip','sips','xmpp','ircd','irc']
};
const deviceClassKeywords={
 switch:['switch','prosafe','unifi switch','catalyst switch','netgear switch','managed switch','layer 2 switch','layer 3 switch'],
 router:['router','routeros','gateway','openwrt','edge router','wireless router','wifi router','mikrotik'],
 modem:['modem','cable modem','dsl modem','docsis','adsl','vdsl','fiber modem','ont '],
 camera:['camera','ip camera','webcam','cctv','nvr','dvr','hikvision','dahua','axis camera','onvif'],
 printer:['printer','multifunction','laserjet','deskjet','inkjet','cups','jetdirect','print server'],
 phone:['iphone','android phone','mobile phone','smartphone','ipad','android tablet'],
 firewall:['firewall','utm','next-gen firewall','fortigate','palo alto','sophos xg'],
 server:['esxi','proxmox','hyper-v','windows server','domain controller','nas ','synology','qnap'],
};
const osBrandKeys=new Set(['windows','windows11','linux','macos','ubuntu','debian','fedora','centos','redhat','almalinux','rockylinux','archlinux','opensuse','alpine','android','ios','freebsd','openbsd','netbsd','proxmox','openwrt']);
const protocolAliases=new Map(Object.entries(protocolGroups).flatMap(([key,values])=>values.map(v=>[normalizeTechnology(v),key])));
function technologyLogo(key){
 const record=technologyIconCatalog.icons[key];if(!record)return '';
 const title=attr(record.title);
 const bright=record.hex && [0,2,4].reduce((sum,i)=>sum+parseInt(record.hex.slice(i,i+2),16),0)>660;
 const artwork=key==='microsoft'
  ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#f25022" d="M0 0h11.4v11.4H0z"/><path fill="#7fba00" d="M12.6 0H24v11.4H12.6z"/><path fill="#00a4ef" d="M0 12.6h11.4V24H0z"/><path fill="#ffb900" d="M12.6 12.6H24V24H12.6z"/></svg>'
  : record.png?`<img src="data:image/png;base64,${record.png}" alt="" width="24" height="24" loading="lazy">`:`<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#${record.hex}" d="${attr(record.path)}"/></svg>`;
 return `<span class="technology-logo ${bright?'logo-on-dark':''}" data-brand="${attr(key)}" role="img" aria-label="${title}" title="${title}">${artwork}</span>`;
}
// Longest-first ordering only depends on the static alias table, so sort it once
// instead of on every service lookup (this runs per asset, per badge and per chip).
const protocolAliasList=[...protocolAliases.keys()].sort((a,b)=>b.length-a.length);
function protocolServiceKey(value){
 const normalized=normalizeTechnology(value);
 if(!normalized)return 'unknown';
 for(const alias of protocolAliasList){
  if(normalized===alias||normalized.startsWith(alias+' ')||normalized.endsWith(' '+alias)||normalized.includes(' '+alias+' ')){
   const token=alias.split(' ')[0];
   return token.replace(/[^a-z0-9]+/g,'')||protocolAliases.get(alias)||'unknown';
  }
 }
 const family=protocolAliases.get(normalized);
 return family||normalized.split(' ')[0]||'unknown';
}
function protocolFamilyKey(value,category='unknown'){
 const normalized=normalizeTechnology(value);
 const key=protocolServiceKey(value);
 return protocolAliases.get(normalized)||protocolAliases.get(key)||category||'unknown';
}
function technologyIcon(value,{brand=true,category='unknown',selectable=false}={}){
 const key=brand?technologyBrand(value):null;if(key)return technologyLogo(key);
 const protocol=protocolFamilyKey(value,category);
 const service=protocolServiceKey(value);
 const label=value||tr('Unidentified service');
 const mark=`<span class="technology-logo protocol-logo" data-protocol="${attr(protocol)}" data-service="${attr(service)}" role="img" aria-label="${attr(label)}" title="${attr(label)}"><svg viewBox="0 0 24 24" aria-hidden="true">${serviceGlyph(service,protocol)}</svg></span>`;
 if(!selectable)return mark;
 const selected=typeof protocolFilter!=='undefined'&&protocolFilter===service;
 return `<button type="button" class="protocol-chip ${selected?'selected':''}" data-action="protocol-filter" data-protocol="${attr(service)}" data-family="${attr(protocol)}" aria-pressed="${selected?'true':'false'}" title="${attr(tr('Filter by protocol')+': '+label)}">${mark}<span data-no-translate>${esc(label)}</span></button>`;
}
function serviceIdentityIcon(service,{selectable=false}={}){
 const f=service.fingerprint||{};
 for(const value of [f.product,f.vendor,...(f.technologies||[]).map(t=>t.name)]){const key=technologyBrand(value);if(key)return technologyLogo(key);}
 return technologyIcon(f.service_name||service.name,{brand:false,selectable});
}
// Generic device captions are tooltips only. This module loads before app.js
// registers trText, so they use a local lookup instead of dictionary keys.
const iconText=(en,turkish)=>typeof state!=='undefined'&&state.settings.language==='tr'?turkish:en;
function deviceGlyph(kind,label){
 const title=label||kind;
 return `<span class="technology-logo protocol-logo device-logo" data-protocol="${attr(kind)}" data-service="${attr(kind)}" data-device="${attr(kind)}" role="img" aria-label="${attr(title)}" title="${attr(title)}"><svg viewBox="0 0 24 24" aria-hidden="true">${protocolGlyphs[kind]||protocolGlyphs.unknown}</svg></span>`;
}
function protocolFilterChipBar(){
 const counts=new Map();
 for(const asset of assets()){
  for(const service of asset.services||[]){
   const name=service.fingerprint?.service_name||service.name||'';
   const key=protocolServiceKey(name);
   if(!key||key==='unknown')continue;
   counts.set(key,(counts.get(key)||0)+1);
  }
 }
 if(!counts.size)return '';
 const chips=[...counts.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])).slice(0,16).map(([key,count])=>{
  const selected=protocolFilter===key;
  const family=protocolFamilyKey(key);
  return `<button type="button" class="protocol-chip ${selected?'selected':''}" data-action="protocol-filter" data-protocol="${attr(key)}" data-family="${attr(family)}" aria-pressed="${selected?'true':'false'}">${technologyIcon(key,{brand:false})}<span data-no-translate>${esc(key)}</span><small class="mono">${count}</small></button>`;
 }).join('');
 const clear=protocolFilter?`<button type="button" class="button small" data-action="protocol-filter-clear">${tr('Clear protocol filter')}</button>`:'';
 return `<div class="protocol-filter-bar" role="toolbar" aria-label="${attr(tr('Protocol filter'))}"><span class="muted">${tr('Protocols')}</span>${chips}${clear}</div>`;
}
function assetMatchesProtocol(asset){
 if(!protocolFilter||protocolFilter==='all')return true;
 return (asset.services||[]).some(service=>{
  const name=service.fingerprint?.service_name||service.name||'';
  return protocolServiceKey(name)===protocolFilter||protocolFamilyKey(name)===protocolFilter;
 });
}
function matchDeviceClass(text){
 const normalized=normalizeTechnology(text);
 if(!normalized)return null;
 for(const [kind,keywords] of Object.entries(deviceClassKeywords)){
  if(keywords.some(keyword=>normalized.includes(normalizeTechnology(keyword))))return kind;
 }
 return null;
}
function assetIdentityIcon(asset){
 const services=asset?.services||[];
 for(const service of services){
  const kind=service.fingerprint?.device_class;
  if(kind)return deviceGlyph(kind,kind);
 }
 const osKeys=new Set();
 for(const service of services){
  const f=service.fingerprint||{};
  for(const value of [f.operating_system,...(f.os_hints||[]).map(hint=>hint.family)]){
   const key=technologyBrand(value);
   if(key&&osBrandKeys.has(key))osKeys.add(key);
  }
 }
 if(osKeys.size===1){
  const [key]=osKeys;
  return technologyLogo(key);
 }
 for(const service of services){
  const vendor=service.fingerprint?.hardware_vendor;
  const key=technologyBrand(vendor);
  if(key)return technologyLogo(key);
 }
 for(const service of services){
  const f=service.fingerprint||{};
  for(const value of [f.product,f.vendor,f.service_name,service.name,...(f.technologies||[]).map(t=>t.name)]){
   const kind=matchDeviceClass(value);
   if(kind)return deviceGlyph(kind,value||kind);
  }
  const protocol=protocolAliases.get(normalizeTechnology(f.service_name||service.name));
  if(protocol==='camera'||protocol==='printer'||protocol==='firewall')return deviceGlyph(protocol,f.service_name||service.name||protocol);
 }
 for(const service of services){
  const f=service.fingerprint||{};
  for(const value of [f.product,f.vendor,...(f.technologies||[]).map(t=>t.name)]){
   const key=technologyBrand(value);
   if(key)return technologyLogo(key);
  }
 }
 const names=services.map(service=>normalizeTechnology(service.fingerprint?.service_name||service.name));
 if(names.some(name=>['ssh','rdp','smb','smb2','mssql','mysql','postgres','postgresql'].includes(name))||services.length>=4){
  return deviceGlyph('server',iconText('Server','Sunucu'));
 }
 if(services.some(service=>(service.web_pages||[]).length))return deviceGlyph('web',iconText('Web host','Web sunucusu'));
 return deviceGlyph('unknown',iconText('Unidentified asset','Tanımlanamayan varlık'));
}
function technologyLayers(service){
 const f=service.fingerprint||{},seen=new Set(),layers={application:[],server:[],system:[]};
 function add(layer,name,version){
  if(!name)return;
  const key=normalizeTechnology(name);
  if(!key||seen.has(key))return;
  seen.add(key);
  const brand=technologyBrand(name);
  const initials=String(name).match(/[a-z0-9]/gi)?.slice(0,2).join('').toUpperCase()||'·';
  const mark=brand?technologyLogo(brand):`<span class="stack-monogram" aria-hidden="true">${esc(initials)}</span>`;
  if(layer==='application'&&/^(?:microsoft )?(?:iis|httpapi|nginx|apache http server|apache httpd|apache tomcat|lighttpd|caddy|openresty)(?: |$)/.test(key))layer='server';
  layers[layer].push(`<span class="technology-badge" data-no-translate>${mark}<span>${esc(name)}${version?' <bdi>'+esc(version)+'</bdi>':''}</span></span>`);
 }
 add('application',f.product,f.version);
 for(const item of f.technologies||[])add('application',item.name,item.version);
 add('application',f.vendor);
 for(const edge of f.edge_services||[])add('application',edge.name);
 add('system',f.operating_system);
 return Object.entries(layers).filter(([,chips])=>chips.length).map(([layer,chips])=>
  `<span class="stack-layer" data-layer="${layer}"><span class="stack-label">${layer==='system'?iconText('OS','Sistem'):layer==='server'?iconText('Server','Sunucu'):iconText('Software','Yazılım')}</span><span class="stack-chips">${chips.join('')}</span></span>`).join('');
}
function serviceTechnologyBadges(service){
 const layers=technologyLayers(service);
 return layers?`<span class="service-technologies service-stack">${layers}</span>`:'';
}
function serviceProtocolBadge(service,transport='TCP'){
 const f=service.fingerprint||{}, recorded=f.service_name||service.name||'';
 const unidentified=/^(unknown|unidentified|tcp|udp)?$/i.test(recorded);
 const registry=registeredPortNames[transport.toLowerCase()]?.[service.port];
 const hint=unidentified?Boolean(registry):!f.service_name&&/port convention|protocol not verified|identity not verified/i.test(service.basis||'');
 const name=unidentified?(registry||iconText('Unidentified','Tanımlanamadı')):recorded;
 const family=protocolFamilyKey(name);
 return `<span class="stack-protocol" data-family="${attr(family)}" data-hint="${hint}">${technologyIcon(unidentified&&!registry?'unknown':name,{brand:false})}<strong data-no-translate>${esc(name)}</strong><bdi>${Number(service.port)} / ${esc(transport)}</bdi>${hint?`<span class="stack-hint">${iconText('Port hint','Port ipucu')}</span>`:''}</span>`;
}
function serviceStackButton(service,task,host,css,showHost=false){
 const name=service.fingerprint?.service_name||service.name;
 return `<button type="button" class="${css} protocol-tint service-stack" data-action="port-detail" data-protocol="${attr(protocolServiceKey(name))}" data-family="${attr(protocolFamilyKey(name))}" ${dataAttrs(task,host)} data-port="${Number(service.port)}">${showHost?'<span class="stack-host">'+esc(host)+'</span>':''}${serviceProtocolBadge(service)}${technologyLayers(service)}</button>`;
}
const iconCategoryLabels={security:'Security',network:'Networking',hardware:'Hardware',operating_system:'Operating systems',web:'Web platforms',runtime:'Languages & runtimes',database:'Databases',infrastructure:'Infrastructure',devops:'Development & delivery',monitoring:'Monitoring',cloud:'Cloud & edge',applications:'Applications'};
function iconCatalogView(){
 const entries=Object.entries(technologyIconCatalog.icons).filter(([,r])=>matches(r.title,r.category,tr(iconCategoryLabels[r.category]),...r.aliases));
 return heading('Technology icon catalog','Local logos for identified vendors, products and technologies.')+`<div class="notice">${icon('info')}<span>Icons illustrate recorded identities. Port numbers never establish a brand. Unknown products use protocol symbols. Trademarks belong to their owners.</span></div><section class="panel">${toolbar('',`<span>${entries.length} / ${Object.keys(technologyIconCatalog.icons).length} <span>brand icons</span> · ${Object.keys(protocolGroups).length} <span>protocol families</span></span>`)}<div class="technology-catalog">${entries.slice(0,120).map(([key,r])=>`<article class="technology-catalog-item">${technologyLogo(key)}<div><strong>${esc(r.title)}</strong><small>${esc(tr(iconCategoryLabels[r.category]))}</small><details><summary>Aliases & attribution</summary><p data-no-translate>${r.aliases.map(esc).join(' · ')}</p><a href="${attr(r.source)}" target="_blank" rel="noopener noreferrer">${esc(r.png?'Dashboard Icons':'Simple Icons')} · ${esc(r.version)}</a></details></div></article>`).join('')}</div>${entries.length>120?'<p class="muted">Showing the first 120 matches. Use search to narrow the catalog.</p>':''}<p><a href="/icon-attribution" target="_blank" rel="noopener">Icon licenses & attribution</a></p><h3>Protocol symbols</h3><p class="muted">${tr('Select a protocol to filter assets and the network map. Click again to clear.')}</p><div class="service-technologies protocol-picker-row">${Object.entries(protocolGroups).map(([key,aliases])=>{const sample=aliases[0];const service=protocolServiceKey(sample);const selected=protocolFilter===service||protocolFilter===key;return `<button type="button" class="protocol-chip ${selected?'selected':''}" data-action="protocol-filter" data-protocol="${attr(service)}" data-family="${attr(key)}" aria-pressed="${selected?'true':'false'}" title="${attr(aliases.join(', '))}">${technologyIcon(sample,{brand:false})}<span data-no-translate>${esc(aliases.slice(0,4).join(' / '))}</span></button>`;}).join('')}</div></section>`;
}
