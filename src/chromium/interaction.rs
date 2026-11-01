// SPDX-License-Identifier: AGPL-3.0-only
//! Guarded typed DOM primitives. Callers supply private values, never executable user code.
use serde::Deserialize;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Locator {
    #[serde(default)]
    pub frames: Vec<String>,
    #[serde(default)]
    pub shadow: Vec<String>,
    pub selector: String,
}
impl Locator {
    pub fn validate(&self) -> Result<(), String> {
        let valid = |selector: &str| {
            !selector.trim().is_empty()
                && selector.len() <= 256
                && !selector.chars().any(char::is_control)
        };
        if self.frames.len() > 2
            || self.shadow.len() > 4
            || !valid(&self.selector)
            || self
                .frames
                .iter()
                .chain(&self.shadow)
                .any(|selector| !valid(selector))
        {
            return Err("Browser locators require bounded CSS selectors, at most two frames and four shadow roots".into());
        }
        Ok(())
    }
}
fn locator(element: &Locator) -> serde_json::Value {
    serde_json::json!({"frames":element.frames,"shadow":element.shadow,"selector":element.selector})
}
pub(crate) fn check(
    element: &Locator,
    origin: &str,
    path: &str,
    fragment: Option<&str>,
    contains: Option<&str>,
) -> String {
    let args = serde_json::json!({"element":locator(element),"origin":origin,"path":path,"fragment":fragment,"contains":contains});
    format!(
        "(()=>{{try{{const a={args};{LOCATE}return location.origin===a.origin&&location.pathname===a.path&&(a.fragment===null||location.hash===a.fragment)&&!!e&&(a.contains===null||String(e.textContent||'').includes(a.contains));}}catch(_){{return false;}}}})()"
    )
}
pub(crate) fn action(element: &Locator, value: Option<&str>, origin: &str) -> String {
    let args = serde_json::json!({"element":locator(element),"value":value,"origin":origin});
    format!(
        "(()=>{{try{{const a={args};{LOCATE}if(!e||location.origin!==a.origin||e.disabled)return false;if(a.value!==null){{const w=e.ownerDocument.defaultView;let p;if(e.tagName==='TEXTAREA')p=w.HTMLTextAreaElement.prototype;else if(e.tagName==='INPUT'&&['text','search','email','url','tel','number','password'].includes(e.type))p=w.HTMLInputElement.prototype;else return false;if(e.readOnly)return false;Object.getOwnPropertyDescriptor(p,'value').set.call(e,a.value);e.dispatchEvent(new w.Event('input',{{bubbles:true}}));e.dispatchEvent(new w.Event('change',{{bubbles:true}}));return true;}}if(e.tagName==='A'){{const u=new URL(e.href);if(u.origin!==a.origin||u.username||u.password)return false;}}else if(e.tagName==='BUTTON'){{if(e.type!=='button')return false;}}else if(!['button','tab','link'].includes(e.getAttribute('role')))return false;e.click();return true;}}catch(_){{return false;}}}})()"
    )
}
pub(crate) fn submit(element: &Locator, origin: &str, path: &str) -> String {
    let args = serde_json::json!({"element":locator(element),"origin":origin,"path":path});
    format!(
        "(()=>{{try{{const a={args};{LOCATE}if(!e||e.disabled||location.origin!==a.origin)return false;const f=e.tagName==='FORM'?e:e.form;if(!f||f.tagName!=='FORM')return false;const button=e!==f;const method=button&&e.hasAttribute('formmethod')?e.formMethod:f.method;if(method.toUpperCase()!=='POST')return false;const u=new URL(button&&e.hasAttribute('formaction')?e.formAction:f.action);if(u.origin!==a.origin||u.pathname!==a.path||u.search||u.username||u.password)return false;if(e!==f&&(!['BUTTON','INPUT'].includes(e.tagName)||e.type!=='submit'))return false;f.ownerDocument.defaultView.HTMLFormElement.prototype.requestSubmit.call(f,e===f?undefined:e);return true;}}catch(_){{return false;}}}})()"
    )
}
const LOCATE: &str = "a.origin=new URL(a.origin).origin;const one=(r,s)=>{const x=r.querySelectorAll(s);return x.length===1?x[0]:null;};const visible=e=>{if(!e||!e.isConnected||!e.getClientRects().length)return false;let n=e;for(let i=0;n&&i<64;i++){const s=n.ownerDocument.defaultView.getComputedStyle(n);if(s.display==='none'||s.visibility==='hidden'||s.visibility==='collapse'||Number(s.opacity)===0)return false;n=n.parentElement||n.getRootNode().host;}return !n;};let r=document;for(const s of a.element.frames){const f=one(r,s);if(!visible(f)||!f.contentDocument)return false;r=f.contentDocument;if(r.location.origin!==a.origin)return false;}for(const s of a.element.shadow){const h=one(r,s);if(!visible(h)||!h.shadowRoot)return false;r=h.shadowRoot;}const e=one(r,a.element.selector);if(!visible(e))return false;";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chromium::{Driver, Fulfillment, Handler, Limits, ScriptedCommand, Snapshot, Stop};
    use std::{
        collections::VecDeque,
        time::{Duration, Instant},
    };
    fn element(selector: &str) -> Locator {
        Locator {
            frames: vec![],
            shadow: vec![],
            selector: selector.into(),
        }
    }
    #[test]
    fn locators_require_bounded_unambiguous_traversal_descriptions() {
        assert!(element("input[name='name']").validate().is_ok());
        for selector in ["", "   ", "a\nbutton", &"x".repeat(257)] {
            assert!(element(selector).validate().is_err());
        }
        let mut nested = element("button");
        nested.frames = vec!["iframe".into(); 3];
        assert!(nested.validate().is_err());
        nested.frames.clear();
        nested.shadow = vec!["custom-element".into(); 5];
        assert!(nested.validate().is_err());
    }
    struct Fixture {
        initial: bool,
        navigation: &'static str,
        request_url: &'static str,
        commands: VecDeque<ScriptedCommand>,
        results: Vec<bool>,
        submissions: usize,
    }
    impl Handler for Fixture {
        fn active(&mut self) -> bool {
            true
        }
        fn next_navigation(&mut self) -> Option<String> {
            self.initial.then(|| {
                self.initial = false;
                self.navigation.into()
            })
        }
        fn begin_state(&mut self, _: usize, _: &str) {}
        fn request(&mut self, url: &str, method: &str, _: &str, _: &str) -> Option<Fulfillment> {
            let frame = format!("{}/frame", self.request_url.strip_suffix("/login").unwrap());
            if method == "GET" && url == frame {
                return Some(Fulfillment {
                    status: 200,
                    headers: vec![("Content-Type".into(), "text/html".into())],
                    body: b"<!doctype html><p id='frame-ready'>frame</p>".to_vec(),
                });
            }
            if url != self.request_url || method != "GET" {
                return None;
            }
            Some(Fulfillment {status:200,headers:vec![("Content-Type".into(),"text/html".into())],body:br##"<!doctype html><html><body>
                <form method='post' action='/login' onsubmit='event.preventDefault();document.querySelector("#result").textContent="submitted"'>
                <input id='name' name='name'><button id='normal' type='submit'>Submit</button>
                <button id='wrong-path' type='submit' formaction='/outside'>Wrong path</button>
                <button id='wrong-method' type='submit' formmethod='get'>Wrong method</button>
                <button id='wrong-origin' type='submit' formaction='https://outside.test/login'>Wrong origin</button>
                <button id='hidden' style='display:none' type='submit'>Hidden</button>
                </form><iframe id='same-frame' src='/frame'></iframe><p id='result'>pending</p><div class='duplicate'>one</div><div class='duplicate'>two</div>
                </body></html>"##.to_vec()})
        }
        fn event(&mut self, _: &str, _: &str) {}
        fn snapshot(&mut self, _: usize, _: &str, snapshot: &Snapshot) {
            self.submissions += usize::from(snapshot.html.contains(">submitted</p>"));
        }
        fn interaction_allowed(&mut self, _: &str, _: &str) -> bool {
            false
        }
        fn scripted(&self) -> bool {
            true
        }
        fn scripted_command(&mut self) -> Option<ScriptedCommand> {
            self.commands.pop_front()
        }
        fn scripted_result(&mut self, success: bool) {
            self.results.push(success);
        }
    }
    #[test]
    #[ignore = "requires isolated Chromium"]
    fn typed_dom_primitives_canonicalize_explicit_default_ports_and_frame_origins() {
        let origin = "http://127.0.0.1:80";
        let mut frame = element("#frame-ready");
        frame.frames = vec!["#same-frame".into()];
        let commands = VecDeque::from([
            ScriptedCommand::Check("location.origin==='http://127.0.0.1'".into()),
            ScriptedCommand::Check(check(
                &element("#result"),
                origin,
                "/login",
                None,
                Some("pending"),
            )),
            ScriptedCommand::Check(check(&frame, origin, "/login", None, Some("frame"))),
            ScriptedCommand::Interact(action(&element("#name"), Some("placeholder"), origin)),
            ScriptedCommand::Check("document.querySelector('#name').value==='placeholder'".into()),
            ScriptedCommand::Interact(submit(&element("#normal"), origin, "/login")),
            ScriptedCommand::Check(check(
                &element("#result"),
                origin,
                "/login",
                None,
                Some("submitted"),
            )),
        ]);
        let mut fixture = Fixture {
            initial: true,
            navigation: "http://127.0.0.1:80/login",
            request_url: "http://127.0.0.1/login",
            commands,
            results: vec![],
            submissions: 0,
        };
        let outcome = Driver::run(
            &mut fixture,
            Limits {
                states: 4,
                interactions: 2,
                settle_ms: 100,
                memory_mib: 1536,
                cpu_seconds: 10,
            },
            Instant::now() + Duration::from_secs(20),
        );
        assert_eq!(outcome.stop, Stop::Complete, "{outcome:?}");
        assert_eq!(fixture.results, vec![true; 7]);
        assert_eq!(fixture.submissions, 1);
    }
    #[test]
    #[ignore = "requires isolated Chromium"]
    fn typed_dom_submit_rejects_overrides_hidden_ambiguous_and_ordinary_clicks() {
        let origin = "http://fixture.test";
        let mut commands = VecDeque::new();
        for selector in [
            "#wrong-path",
            "#wrong-method",
            "#wrong-origin",
            "#hidden",
            ".duplicate",
        ] {
            commands.push_back(ScriptedCommand::Interact(submit(
                &element(selector),
                origin,
                "/login",
            )));
        }
        commands.push_back(ScriptedCommand::Interact(action(
            &element("#normal"),
            None,
            origin,
        )));
        let value = "placeholder\"\\value";
        commands.push_back(ScriptedCommand::Interact(action(
            &element("#name"),
            Some(value),
            origin,
        )));
        commands.push_back(ScriptedCommand::Check(format!(
            "document.querySelector('#name').value==={}",
            serde_json::to_string(value).unwrap()
        )));
        commands.push_back(ScriptedCommand::Interact(submit(
            &element("#normal"),
            origin,
            "/login",
        )));
        commands.push_back(ScriptedCommand::Check(check(
            &element("#result"),
            origin,
            "/login",
            None,
            Some("submitted"),
        )));
        let mut fixture = Fixture {
            initial: true,
            navigation: "http://fixture.test/login",
            request_url: "http://fixture.test/login",
            commands,
            results: vec![],
            submissions: 0,
        };
        let outcome = Driver::run(
            &mut fixture,
            Limits {
                states: 12,
                interactions: 10,
                settle_ms: 100,
                memory_mib: 1536,
                cpu_seconds: 10,
            },
            Instant::now() + Duration::from_secs(20),
        );
        assert_eq!(outcome.stop, Stop::Complete, "{outcome:?}");
        assert_eq!(
            fixture.results,
            vec![
                false, false, false, false, false, false, true, true, true, true
            ]
        );
        assert_eq!(fixture.submissions, 1);
    }
}
