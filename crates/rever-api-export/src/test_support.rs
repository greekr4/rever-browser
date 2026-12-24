//! What the tests of every module start from: one bundle with a read that has a
//! path flag and a query flag, and a write that has a typed JSON body.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rever_cli_spec::cli_spec::{CapturedCall, Record};
use rever_cli_spec::shelf::Shelf;
use serde_json::{Value, json};

use crate::bundle::ApiBundle;
use crate::call::{BoxFuture, Credentials, Reply, Request, Runner, Transport};

/// The bundle of the design, section 4.3, with an endpoint that has a typed JSON body.
pub(crate) const BUNDLE: &str = r#"{
  "version": 1,
  "kind": "rever-api",
  "generator": "rever 0.3.2",
  "site": "api-shop-test",
  "title": "api.shop.test",
  "baseUrl": "https://api.shop.test",
  "writes": false,
  "auth": { "mode": "env", "env": { "cookie": "REVER_API_COOKIE", "authorization": "REVER_API_AUTHORIZATION" } },
  "headers": { "user-agent": "Mozilla/5.0", "origin": "https://shop.test" },
  "endpoints": [
    {
      "command": {
        "name": "get-api-product-id0",
        "desc": "Observed GET 9 time(s), last status 200.",
        "method": "GET", "path": "/api/product/{id0}", "effect": "read", "evidenceRequestIds": [],
        "params": { "id0": { "kind": "string", "required": true } },
        "query": { "sig": { "kind": "string", "required": false } },
        "sessionHeaders": [],
        "responsePointers": ["id", "name", "price"]
      },
      "tag": "product", "calls": 9, "lastStatus": 200,
      "summary": { "purpose": "Fetches one product by id.", "detail": "Every request carries a sig query." }
    },
    {
      "command": {
        "name": "post-api-items",
        "desc": "Observed POST 3 time(s), last status 201.",
        "method": "POST", "path": "/api/items", "effect": "write", "evidenceRequestIds": [],
        "params": {},
        "query": {},
        "body": { "json": {
          "zip": { "kind": "int", "required": false },
          "count": { "kind": "int", "required": false },
          "done": { "kind": "bool", "required": false },
          "title": { "kind": "string", "required": false }
        } },
        "sessionHeaders": ["x-csrf-token"],
        "responsePointers": []
      },
      "jsonTypes": { "zip": "string", "count": "number", "done": "bool" },
      "tag": "items", "calls": 3, "lastStatus": 201
    }
  ]
}"#;

pub(crate) fn bundle() -> ApiBundle {
    ApiBundle::from_json(BUNDLE).expect("the fixture is a bundle")
}

/// One endpoint of a bundle: `name` calls `method` and `path`, was seen once and takes
/// no flag. A test sets what else it needs.
pub(crate) fn endpoint(name: &str, method: &str, path: &str) -> Value {
    json!({
        "command": {
            "name": name, "desc": "", "method": method, "path": path, "effect": "read",
            "evidenceRequestIds": [], "params": {}, "query": {}, "sessionHeaders": [],
            "responsePointers": []
        },
        "tag": "items", "calls": 1, "lastStatus": 200
    })
}

/// The bundle of `base_url` with `endpoints`.
pub(crate) fn bundle_with(base_url: &str, endpoints: Vec<Value>) -> ApiBundle {
    let text = json!({
        "version": 1, "kind": "rever-api", "site": "a-test", "title": "a.test",
        "baseUrl": base_url, "endpoints": endpoints,
    })
    .to_string();
    ApiBundle::from_json(&text).expect("a bundle")
}

/// A fresh folder per test under the system temp dir, named after what the test is
/// of; no tempfile crate. It goes when the test ends.
pub(crate) struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    pub(crate) fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rever-api-export-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("makes the folder");
        Self { dir }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Flag values in the order given.
pub(crate) fn flags(pairs: &[(&str, &str)]) -> Record<String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// One entry of a HAR file: a call of `kind` (as Chrome names it, e.g. `xhr`) that
/// carries `headers`, or with `None` an entry a HAR from another tool writes, typed
/// by its MIME type.
pub(crate) fn har_entry(
    kind: Option<&str>,
    method: &str,
    url: &str,
    status: u16,
    headers: &[(&str, &str)],
) -> Value {
    let mut entry = json!({
        "startedDateTime": "2026-12-11T09:00:00.000Z",
        "request": {
            "method": method,
            "url": url,
            "headers": headers
                .iter()
                .map(|(name, value)| json!({ "name": name, "value": value }))
                .collect::<Vec<_>>(),
        },
        "response": {
            "status": status,
            "headers": [],
            "content": { "mimeType": "application/json", "size": 2 },
        },
    });
    if let Some(kind) = kind {
        entry["_resourceType"] = json!(kind);
    }
    entry
}

/// A HAR 1.2 file of `entries` as text.
pub(crate) fn har(entries: &[Value]) -> String {
    serde_json::to_string(&json!({
        "log": { "version": "1.2", "creator": { "name": "test" }, "entries": entries }
    }))
    .expect("a HAR of strings writes")
}

/// The site file the Client tab keeps for `https://a.test`, with its one endpoint
/// `GET /api/items`, at `dir/site.json`.
pub(crate) fn site_file(dir: &Path) -> PathBuf {
    let mut shelf = Shelf::default();
    shelf.ingest(
        &[CapturedCall {
            request_id: "1".to_owned(),
            method: "GET".to_owned(),
            url: "https://a.test/api/items".to_owned(),
            resource_type: Some("XHR".to_owned()),
            status: Some(200),
            ..CapturedCall::default()
        }],
        1_000,
    );
    let path = dir.join("site.json");
    let text = serde_json::to_string(&shelf.sites()[0]).expect("a site of strings writes");
    std::fs::write(&path, text).expect("writes the site file");
    path
}

/// A reply of 200 that carries `body`.
pub(crate) fn ok(body: &str) -> Reply {
    Reply {
        status: 200,
        body: body.to_owned(),
        error: None,
        set_cookies: Vec::new(),
    }
}

/// A runner of `bundle` over a transport that answers `reply` and keeps every
/// request it is asked to send.
pub(crate) fn runner(
    bundle: &ApiBundle,
    credentials: Credentials,
    reply: Reply,
) -> (Runner, Arc<Fake>) {
    let fake = Arc::new(Fake::answering(reply));
    (Runner::new(bundle.clone(), credentials, fake.clone()), fake)
}

/// The transport of the tests: it keeps every request and answers the same reply.
pub(crate) struct Fake(Mutex<Vec<Request>>, pub(crate) Reply);

impl Fake {
    pub(crate) fn answering(reply: Reply) -> Self {
        Self(Mutex::new(Vec::new()), reply)
    }

    pub(crate) fn sent(&self) -> Vec<Request> {
        self.0.lock().expect("not poisoned").clone()
    }
}

impl Default for Fake {
    fn default() -> Self {
        Self::answering(Reply::default())
    }
}

impl Transport for Fake {
    fn send<'a>(&'a self, request: &'a Request) -> BoxFuture<'a, Reply> {
        Box::pin(async move {
            self.0.lock().expect("not poisoned").push(request.clone());
            self.1.clone()
        })
    }
}
