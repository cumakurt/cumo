// SPDX-License-Identifier: AGPL-3.0-only
//! Runtime-only access from a fresh scan to an explicitly selected observed session.
use super::*;
pub(crate) struct Access {
    entry: Arc<Entry>,
    root: String,
    generation: u64,
    asserted_at: Option<u64>,
}
impl Registry {
    pub(crate) fn crawl_access(
        &self,
        reference: &model::Reference,
        endpoint: Endpoint<'_>,
        root: &str,
        policy: &dyn Fn(&str) -> bool,
    ) -> Result<Access, String> {
        reference.validate()?;
        let entry = self.entry(&reference.id)?;
        let metadata = entry.snapshot()?;
        let host = crate::targets::Target::parse(endpoint.host)?.host;
        let root = if root.is_empty() { "/" } else { root };
        if !entry.live()
            || metadata.state != "ready"
            || metadata.role != reference.role
            || !entry.binding.host.eq_ignore_ascii_case(&host)
            || entry.binding.address != endpoint.address
            || entry.binding.interface != endpoint.interface
            || entry.binding.tls != endpoint.tls
            || !valid_root(root)
            || !within(&entry.binding.root, root)
        {
            return Err("Session is unavailable or does not cover this scan's pinned origin/interface/subtree".into());
        }
        {
            let runtime = entry
                .runtime
                .try_lock()
                .map_err(|_| "Session is busy or unavailable")?;
            let runtime = runtime
                .as_ref()
                .ok_or("Session is not ready; recreate explicitly")?;
            if !policy(&runtime.input.assertion.path)
                || runtime.input.refresh.iter().any(|step| !policy(&step.path))
            {
                return Err(
                    "Explicit session maintenance conflicts with the selected path rules".into(),
                );
            }
        }
        Ok(Access {
            entry,
            root: root.into(),
            generation: metadata.generation,
            asserted_at: metadata.asserted_at,
        })
    }
}
impl Access {
    pub fn source(&self) -> &Binding {
        &self.entry.binding
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn asserted_at(&self) -> Option<u64> {
        self.asserted_at
    }
    pub fn live(&self) -> bool {
        self.entry.live()
    }
    pub fn deadline(&self, global: Instant) -> Instant {
        global.min(self.entry.expires)
    }
    pub fn guard(&self) -> impl Fn() -> bool + Send + Sync + 'static + use<> {
        let entry = self.entry.clone();
        move || entry.live()
    }
    pub fn fetch(
        &mut self,
        path: &str,
        bound: usize,
        budget: &mut Budget,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        self.perform(Some(path), bound, None, budget, active)
    }
    pub fn browser_fetch(
        &mut self,
        path: &str,
        bound: usize,
        budget: &mut Budget,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        self.perform(Some(path), bound, Some(self.generation), budget, active)
    }
    pub fn verify(
        &mut self,
        budget: &mut Budget,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        self.perform(None, 32768, None, budget, active)
    }
    pub fn storage_script(&self, marker: &str) -> Result<Option<String>, String> {
        if !self.live() {
            return Err("Session is expired or revoked".into());
        }
        let guard = self
            .entry
            .runtime
            .try_lock()
            .map_err(|_| "Session is busy or unavailable")?;
        let runtime = guard.as_ref().ok_or("Session is not ready")?;
        if runtime.input.browser_storage.is_empty() {
            return Ok(None);
        }
        let mut rows = Vec::new();
        let mut bytes = 0;
        for storage in &runtime.input.browser_storage {
            let value = flow::input(&storage.value, &runtime.variables)?;
            bytes += value.len();
            if bytes > 32768 {
                return Err("Browser storage initialization exceeds 32 KiB".into());
            }
            rows.push((
                if matches!(storage.area, model::StorageArea::Local) {
                    "localStorage"
                } else {
                    "sessionStorage"
                },
                &storage.key,
                value,
            ));
        }
        let origin = serde_json::to_string(&self.entry.binding.origin())
            .map_err(|_| "Invalid browser storage origin")?;
        let marker =
            serde_json::to_string(marker).map_err(|_| "Invalid browser initialization marker")?;
        let rows =
            serde_json::to_string(&rows).map_err(|_| "Invalid browser storage initialization")?;
        Ok(Some(format!(
            "(()=>{{let ready=false;try{{if(location.origin==={origin}){{for(const [area,key,value] of {rows})globalThis[area].setItem(key,value);ready=true;}}}}catch(_){{}}Object.defineProperty(globalThis,{marker},{{value:ready}});}})()"
        )))
    }
    pub fn journey(&self) -> Result<Option<super::journey::Resolved>, String> {
        if !self.live() {
            return Err("Session is expired or revoked".into());
        }
        let guard = self
            .entry
            .runtime
            .try_lock()
            .map_err(|_| "Session is busy or unavailable")?;
        let runtime = guard.as_ref().ok_or("Session is not ready")?;
        runtime
            .input
            .browser_journey
            .as_ref()
            .map(|program| program.resolve(&runtime.variables))
            .transpose()
    }
    pub fn browser_cookies(&self) -> Result<Vec<serde_json::Value>, String> {
        if !self.live() {
            return Err("Session is expired or revoked".into());
        }
        let mut guard = self
            .entry
            .runtime
            .try_lock()
            .map_err(|_| "Session is busy or unavailable")?;
        let runtime = guard.as_mut().ok_or("Session is not ready")?;
        Ok(runtime
            .jar
            .browser_cookies(&self.entry.binding.origin(), self.entry.binding.tls))
    }
    fn perform(
        &mut self,
        path: Option<&str>,
        bound: usize,
        expected: Option<u64>,
        budget: &mut Budget,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        if !self.live()
            || path.is_some_and(|path| {
                !crate::web_scanner::valid_session_request(path)
                    || !within(&self.root, path.split('?').next().unwrap_or(""))
            })
        {
            return Err(
                "Session is expired/revoked or the collection path leaves the scan subtree".into(),
            );
        }
        // Reserve an assertion and a collection before beginning either. Refresh may
        // consume more of this same budget; it never creates an independent allowance.
        if path.is_some() && !budget.can_collect(bound) {
            return Err(
                "Shared session budget cannot cover identity assertion and collection".into(),
            );
        }
        let before = (budget.requests, budget.bytes);
        let mut guard = self
            .entry
            .runtime
            .try_lock()
            .map_err(|_| "Session is busy or unavailable")?;
        let runtime = guard
            .as_mut()
            .ok_or("Session is not ready; recreate explicitly")?;
        let result = if let Some(path) = path {
            flow::discover(&self.entry, runtime, path, bound, expected, budget, active)
        } else {
            flow::verify(&self.entry, runtime, budget, active)
        };
        self.generation = runtime.generation;
        if result.is_ok() || expected.is_some_and(|generation| generation != self.generation) {
            self.entry.update(
                "ready",
                "Success assertion checked before scoped discovery",
                budget,
                before,
                Some(self.generation),
            )?;
            self.asserted_at = Some(crate::store::now());
        } else if let Err(reason) = &result {
            *guard = None;
            self.entry.update("failed", reason, budget, before, None)?;
        }
        result
    }
}
