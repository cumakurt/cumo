// Audit-only independent variants, inserted into temporary web::curlrc_tests.
#[test]
fn independent_ambient_config_variants() {
    const NAME:&str="web::curlrc_tests::independent_ambient_config_variants";
    if let Ok(peer)=std::env::var("CUMO_AUD7_PEER") {
        let mut fields=peer.split('|');
        let mode=fields.next().unwrap();let host=fields.next().unwrap();let address:SocketAddr=fields.next().unwrap().parse().unwrap();
        if mode=="get" {
            assert!(http_get(host,address,"http","/public",Duration::from_secs(1),"").is_some(),"allowed GET positive control");
        } else {
            let mut service:Service=serde_json::from_value(serde_json::json!({"port":address.port(),"protocol":"TCP","name":"HTTP","evidence":"","basis":"fixture"})).unwrap();
            let url=crate::targets::http_url("http",host,address.port(),"/public");
            discover(&mut service,address,&url,Duration::from_secs(1),"");
            assert_eq!(service.web_pages.len(),1,"selected HEAD metadata positive control");
        }
        return;
    }
    for mode in ["get","discover"] {
        for (label,host,ipv6,config_home,file) in [("ipv4","127.0.0.1",false,"CURL_HOME",".curlrc"),("hostname","localhost",false,"CURL_HOME",".curlrc"),("ipv6","::1",true,"CURL_HOME",".curlrc"),("xdg","localhost",false,"XDG_CONFIG_HOME","curlrc")] {
            let selected=Fixture::new(Mode::Verified,ipv6);let outside=Fixture::new(Mode::Verified,false);
            let dir=std::env::temp_dir().join(crate::operations::id("aud7-independent"));std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(file),format!("url = \"http://{}/public\"\nheader = \"Authorization: Bearer SYNTHETIC_AMBIENT_CANARY\"\nheader = \"X-Independent-Canary: SYNTHETIC_AMBIENT_CANARY\"\n",outside.address)).unwrap();
            let mut child=Command::new(std::env::current_exe().unwrap());
            child.args([NAME,"--exact","--nocapture"]).env_remove("CURL_HOME").env_remove("XDG_CONFIG_HOME").env(config_home,&dir).env("CUMO_AUD7_PEER",format!("{mode}|{host}|{}",selected.address));
            let status=child.status().unwrap();let _=std::fs::remove_dir_all(dir);
            assert!(status.success(),"isolated allowed-probe child must pass");
            let allowed=selected.requests();let denied=outside.requests();
            assert!(!allowed.is_empty(),"selected peer actually receives a request");
            println!("context={label} mode={mode} allowed={} ambient_extra={}",allowed.len(),denied.len());
            assert!(denied.is_empty(),"default config added an unselected request");
            assert!(allowed.iter().all(|r|!r.contains("SYNTHETIC_AMBIENT_CANARY")),"ambient credential/header reached selected fixture");
        }
    }
}
