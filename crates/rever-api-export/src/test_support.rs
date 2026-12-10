//! What the tests of every module start from: one bundle with a read that has a
//! path flag and a query flag, and a write that has a typed JSON body.

use std::sync::{Arc, Mutex};

use rever_cli_spec::cli_spec::Record;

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

/// Flag values in the order given.
pub(crate) fn flags(pairs: &[(&str, &str)]) -> Record<String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// A reply of 200 that carries `body`.
pub(crate) fn ok(body: &str) -> Reply {
    Reply {
        status: 200,
        body: body.to_owned(),
        error: None,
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
