# Cohort-50-01 catalog draft (coordinator)

Promote only IDs with fixture-backed observed/parse paths (not placeholder `Implementation pending`).

## Broadcast / local discovery

| behavior | native_check_id | adapter |
|---|---|---|
| broadcast-ataoe-discover | native-broadcast-ataoe-discover | native_broadcast_ataoe/native_local_broadcast/advanced |
| broadcast-bjnp-discover | native-broadcast-bjnp-discover | native_broadcast_bjnp/native_local_broadcast/advanced |
| broadcast-db2-discover | native-broadcast-db2-discover | native_broadcast_db2/native_local_broadcast/advanced |
| broadcast-dhcp-discover | native-broadcast-dhcp-discover | native_broadcast_dhcp/native_local_broadcast/advanced |
| broadcast-dhcp6-discover | native-broadcast-dhcp6-discover | native_broadcast_dhcp6/native_local_broadcast/advanced |
| broadcast-dns-service-discovery | native-broadcast-dns-service-discovery | native_broadcast_dns_sd/native_local_broadcast/advanced |
| broadcast-dropbox-listener | native-broadcast-dropbox-listener | native_broadcast_dropbox/native_local_broadcast/advanced |
| broadcast-eigrp-discovery | native-broadcast-eigrp-discovery | native_broadcast_eigrp/native_local_broadcast/advanced |
| broadcast-hid-discoveryd | native-broadcast-hid-discoveryd | native_broadcast_hid/native_local_broadcast/advanced |
| broadcast-igmp-discovery | native-broadcast-igmp-discovery | native_broadcast_igmp/native_local_broadcast/advanced |
| broadcast-jenkins-discover | native-broadcast-jenkins-discover | native_broadcast_jenkins/native_local_broadcast/advanced |
| broadcast-listener | native-broadcast-listener | native_broadcast_listener/native_local_broadcast/advanced |
| broadcast-ms-sql-discover | native-broadcast-ms-sql-discover | native_broadcast_mssql/native_local_broadcast/advanced |
| broadcast-netbios-master-browser | native-broadcast-netbios-master-browser | native_broadcast_netbios_mb/native_local_broadcast/advanced |
| broadcast-networker-discover | native-broadcast-networker-discover | native_broadcast_networker/native_local_broadcast/advanced |
| broadcast-novell-locate | native-broadcast-novell-locate | native_broadcast_novell/native_local_broadcast/advanced |
| broadcast-ospf2-discover | native-broadcast-ospf2-discover | native_broadcast_ospf/native_local_broadcast/advanced |
| broadcast-pc-anywhere | native-broadcast-pc-anywhere | native_broadcast_pcanywhere/native_local_broadcast/advanced |
| broadcast-pc-duo | native-broadcast-pc-duo | native_broadcast_pcduo/native_local_broadcast/advanced |
| broadcast-pim-discovery | native-broadcast-pim-discovery | native_broadcast_pim/native_local_broadcast/advanced |
| broadcast-ping | native-broadcast-ping | native_broadcast_ping/native_local_broadcast/advanced |
| broadcast-pppoe-discover | native-broadcast-pppoe-discover | native_broadcast_pppoe/native_local_broadcast/advanced |
| broadcast-rip-discover | native-broadcast-rip-discover | native_broadcast_rip/native_local_broadcast/advanced |
| broadcast-ripng-discover | native-broadcast-ripng-discover | native_broadcast_ripng/native_local_broadcast/advanced |
| broadcast-sonicwall-discover | native-broadcast-sonicwall-discover | native_broadcast_sonicwall/native_local_broadcast/advanced |
| broadcast-sybase-asa-discover | native-broadcast-sybase-asa-discover | native_broadcast_sybase/native_local_broadcast/advanced |
| broadcast-tellstick-discover | native-broadcast-tellstick-discover | native_broadcast_tellstick/native_local_broadcast/advanced |
| broadcast-upnp-info | native-broadcast-upnp-info | native_broadcast_upnp/native_local_broadcast/advanced |
| broadcast-versant-locate | native-broadcast-versant-locate | native_broadcast_versant/native_local_broadcast/advanced |
| broadcast-wpad-discover | native-broadcast-wpad-discover | native_broadcast_wpad/native_local_broadcast/advanced |
| broadcast-wsdd-discover | native-broadcast-wsdd-discover | native_broadcast_wsdd/native_local_broadcast/advanced |
| broadcast-xdmcp-discover | native-broadcast-xdmcp-discover | native_broadcast_xdmcp/native_local_broadcast/advanced |
| eap-info | native-eap-info | native_eap_info/native_local_broadcast/advanced |
| llmnr-resolve | native-llmnr-resolve | native_llmnr_resolve/native_local_broadcast/advanced |
| lltd-discovery | native-lltd-discovery | native_lltd_discovery/native_local_broadcast/advanced |
| mrinfo | native-mrinfo | native_mrinfo/native_local_broadcast/advanced |
| mtrace | native-mtrace | native_mtrace/native_local_broadcast/advanced |
| multicast-profinet-discovery | native-multicast-profinet-discovery | native_mcast_profinet/native_local_broadcast/advanced |
| targets-ipv6-multicast-echo | native-targets-ipv6-multicast-echo | native_targets_mcast_echo/native_local_broadcast/advanced |

## Unicast safe

| behavior | native_check_id | adapter |
|---|---|---|
| db2-das-info | native-db2-das-info | native_db2_das/native_unicast_safe/advanced |
| eppc-enum-processes | native-eppc-enum-processes | native_eppc/native_unicast_safe/advanced |
| firewalk | native-firewalk | native_firewalk/native_unicast_safe/advanced |
| ip-forwarding | native-ip-forwarding | native_ip_forward/native_unicast_safe/advanced |
| ipidseq | native-ipidseq | native_ipidseq/native_unicast_safe/advanced |
| ipv6-node-info | native-ipv6-node-info | native_ipv6_nodeinfo/native_unicast_safe/advanced |
| nat-pmp-mapport | native-nat-pmp-mapport | native_natpmp_map/native_unicast_safe/advanced |
| p2p-conficker | native-p2p-conficker | native_conficker/native_unicast_safe/advanced |
| path-mtu | native-path-mtu | native_path_mtu/native_unicast_safe/advanced |
| qscan | native-qscan | native_qscan/native_unicast_safe/advanced |
| smb-mbenum | native-smb-mbenum | native_smb_mbenum/native_unicast_safe/advanced |

Limits blurb template (customize per ID):

> Explicit `local_broadcast_discovery` (or `extended_checks` for unicast) with selected interface; bounded discovery window; source/transaction validation; dedupe; at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query. Independent fixtures only.
