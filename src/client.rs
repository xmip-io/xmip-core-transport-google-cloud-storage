//! Xmip's side: the calls a Location and an archive make, each one request
//! with a bearer token over one connection.
//!
//! The JSON API, because it is one HTTP call per operation and answers in
//! a shape serde reads. The token is what its identity's presenter says,
//! `Authorization: Bearer` (`authenticate/bearer`), as it is, or one had for a
//! service account's key and renewed as a call finds it near its end
//! (`http::grant`).
//!
//! A listing stamps each object with its `generation`, and a receive gets
//! and deletes it on the condition `ifGenerationMatch` that it still lies
//! in that generation: one written again or deleted since is answered
//! `412` or `404` and nothing is done to it ([`AsListed::Changed`]). The
//! generation and not the `etag`, on Google's advice: "You should
//! generally use generation and metageneration preconditions instead of
//! `ETag` preconditions" (Cloud Storage, *Request preconditions*,
//! docs.cloud.google.com/storage/docs/request-preconditions, read
//! 2026-11-19). An upload that must write over nothing — a receive's
//! claim, an archive's object — carries `ifGenerationMatch=0`, which "only
//! proceeds if no object with the specified name exists in the bucket"
//! (the same page).

use std::fmt;
use std::time::Duration;

use serde_json::Value;
use transport::Outgoing;
use transport::error::{Result, protocol_error};
use transport::listed::{AsListed, Buckets, Object, Page, followed};

use codec::percent::encode;
use http::endpoint::{Body, Connections, Offer};
use http::grant::Authorization;
use http::status;
use net::Endpoint;
use net::http::{Request, Response};

/// One Cloud Storage endpoint as a Location or an archive speaks to it,
/// each request bearing the token its identity's presenter says, or one had for its service
/// account's key.
pub struct Client {
    endpoint: Endpoint,
    authorization: Authorization,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared with the transport
    /// that made this client.
    connections: Connections,
}

/// Its `Authorization` carries a secret, so is never shown.
impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Speak to the Cloud Storage endpoint at `endpoint` — `http://host:port`
    /// or `https://host:port` — presenting `authorization`, the `Authorization`
    /// value its identity's presenter said, `Bearer <token>`, or one renewed
    /// for a service account's key (`http::grant`).
    ///
    /// # Errors
    /// Where `endpoint` is not an HTTP URL, or a token would go to it in
    /// the clear ([`Authorization::to`]).
    pub fn new(endpoint: &str, authorization: impl Into<Authorization>) -> Result<Self> {
        let endpoint = Endpoint::parse(endpoint)?;
        Ok(Self {
            authorization: authorization.into().to(&endpoint)?,
            endpoint,
            timeout: None,
            connections: Connections::new(),
        })
    }

    /// Give up on an endpoint that stops answering after `timeout`; wait
    /// as long as the connection does where it is `None`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Keep connections among `connections`, which the transport holds
    /// across every client it makes.
    #[must_use]
    pub fn sharing(mut self, connections: Connections) -> Self {
        self.connections = connections;
        self
    }

    /// The object `name` in `bucket` in whichever generation it lies, or
    /// `None` where none does.
    ///
    /// # Errors
    /// Where the endpoint refused for another reason or could not be
    /// reached.
    pub fn read(&self, bucket: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let request = Request::new("GET", object(bucket, name)).query("alt", "media");
        let answer = self.exchange(request)?;
        if answer.status == NOT_FOUND {
            return Ok(None);
        }
        judge(answer).map(|answer| Some(answer.body))
    }

    /// Upload `body` as the object `name` in `bucket`, in one piece, over
    /// whatever lies there, written as it is read.
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached, or `body` could
    /// not be read.
    pub fn put(&self, bucket: &str, name: &str, body: &dyn Body) -> Result<()> {
        judge(self.exchange_from(upload(bucket, name), body)?).map(|_| ())
    }

    /// Upload `bytes` as the object `name` in `bucket` only where no object
    /// lies under the name: the `generation` it was written in, which the
    /// object resource the upload answers names, or `None` where one lay
    /// there and nothing was written.
    ///
    /// # Errors
    /// Where the endpoint refused for another reason or could not be
    /// reached, or answered no object resource naming its `generation`.
    pub fn put_new(&self, bucket: &str, name: &str, bytes: &[u8]) -> Result<Option<String>> {
        let request = upload(bucket, name).query(IF_GENERATION_MATCH, "0");
        let answer = self.exchange_from(request, &Outgoing::held(bytes))?;
        if answer.status == PRECONDITION_FAILED {
            return Ok(None);
        }
        let resource: Value = serde_json::from_slice(&judge(answer)?.body)
            .map_err(|e| protocol_error(format!("an upload answered with no JSON: {e}")))?;
        let generation = resource
            .get("generation")
            .and_then(Value::as_str)
            .map(str::to_string);
        generation
            .map(Some)
            .ok_or_else(|| protocol_error("an uploaded object without its generation"))
    }

    /// `request` made on the condition that its object lies in
    /// `generation`: the answer, or [`AsListed::Changed`] where it lies in
    /// another (`412`) or not at all (`404`).
    fn as_listed(&self, request: Request, generation: &str) -> Result<AsListed<Response>> {
        let answer = self.exchange(request.query(IF_GENERATION_MATCH, generation))?;
        if matches!(answer.status, PRECONDITION_FAILED | NOT_FOUND) {
            return Ok(AsListed::Changed);
        }
        judge(answer).map(AsListed::Held)
    }

    fn call(&self, request: Request) -> Result<Response> {
        judge(self.exchange(request)?)
    }

    /// The answer to `request`, whatever its status.
    fn exchange(&self, mut request: Request) -> Result<Response> {
        let body = std::mem::take(&mut request.body);
        self.exchange_from(request, &Outgoing::held(&body))
    }

    /// The answer to `request`'s head, its body `body` written after it as
    /// it is read, whatever its status.
    fn exchange_from(&self, request: Request, body: &dyn Body) -> Result<Response> {
        let request = request.header(codec::header::HOST, &self.endpoint.authority());
        self.authorization.exchange(request, |request| {
            self.connections.exchange_from(
                &self.endpoint,
                self.timeout,
                Offer::Http11,
                request,
                body,
            )
        })
    }
}

/// A receive's calls on a bucket, the bucket named in each: what the
/// capability's `listed::Bucket` asks.
impl Buckets for Client {
    fn unique_generation(&self) -> bool {
        true
    }

    /// The object names under `prefix` in `bucket`, each with its
    /// `generation`, a thousand an answer, each answer after the first
    /// asked by the `nextPageToken` of the one before. Where the endpoint
    /// did not answer with a listing naming each object's `generation`, an
    /// error.
    fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<Object>> {
        followed(|token| {
            let mut request = Request::new("GET", objects(bucket)).query("prefix", prefix);
            if let Some(token) = token {
                request = request.query("pageToken", token);
            }
            page(&self.call(request)?.body)
        })
    }

    /// The object `name` in `bucket` as listed, in `generation`.
    fn get(&self, bucket: &str, name: &str, generation: &str) -> Result<AsListed<Vec<u8>>> {
        let request = Request::new("GET", object(bucket, name)).query("alt", "media");
        let listed = self.as_listed(request, generation)?;
        Ok(listed.map(|answer| answer.body))
    }

    /// Delete the object `name` in `bucket` as listed, in `generation`.
    fn delete(&self, bucket: &str, name: &str, generation: &str) -> Result<AsListed<()>> {
        let request = Request::new("DELETE", object(bucket, name));
        Ok(self.as_listed(request, generation)?.map(|_| ()))
    }

    /// A receive's claim, uploaded only where none lies:
    /// [`Client::put_new`], which an archive's object is too.
    fn create(&self, bucket: &str, name: &str, bytes: &[u8]) -> Result<Option<String>> {
        self.put_new(bucket, name, bytes)
    }

    fn origin(&self, bucket: &str, name: &str) -> String {
        crate::origin(bucket, name)
    }
}

/// The objects a listing's answer names, and the token of the next: an
/// answer may name none and still not be the last.
///
/// # Errors
/// Where it is not JSON, or an object lacks its name or `generation`.
fn page(answer: &[u8]) -> Result<Page> {
    let listing: Value = serde_json::from_slice(answer)
        .map_err(|e| protocol_error(format!("a listing that is not JSON: {e}")))?;
    let text = |of: &Value, field: &str| of.get(field).and_then(Value::as_str).map(str::to_string);
    let items = listing.get("items").and_then(Value::as_array);
    let listed: Result<Vec<Object>> = items
        .into_iter()
        .flatten()
        .map(|item| {
            let named = |field: &str| {
                text(item, field)
                    .ok_or_else(|| protocol_error(format!("a listed object without its {field}")))
            };
            Ok((named("name")?, named("generation")?))
        })
        .collect();
    Ok((listed?, text(&listing, "nextPageToken")))
}

/// The condition a request carries on the generation its object lies in.
const IF_GENERATION_MATCH: &str = "ifGenerationMatch";

/// The answer to a request whose object is not there.
const NOT_FOUND: u16 = 404;

/// The answer to a request whose condition does not hold.
const PRECONDITION_FAILED: u16 = 412;

fn objects(bucket: &str) -> String {
    format!("/storage/v1/b/{}/o", encode(bucket, false))
}

fn object(bucket: &str, name: &str) -> String {
    format!("{}/{}", objects(bucket), encode(name, false))
}

/// The head of a media upload as the object `name` in `bucket`, its body
/// the object's bytes written after it.
fn upload(bucket: &str, name: &str) -> Request {
    Request::new("POST", format!("/upload{}", objects(bucket)))
        .query("uploadType", "media")
        .query("name", name)
        .header(codec::header::CONTENT_TYPE, codec::mime::OCTET_STREAM)
}

/// A 2xx answer as it is; anything else as a failure naming the status and
/// the message the service put in the body, retryable where HTTP says come
/// back.
fn judge(response: Response) -> Result<Response> {
    status::judge("Cloud Storage", response, reason, |_| false)
}

/// The message an error answer carries, or nothing.
fn reason(response: &Response) -> String {
    serde_json::from_slice::<Value>(&response.body)
        .ok()
        .and_then(|error| {
            error
                .pointer("/error/message")?
                .as_str()
                .map(str::to_string)
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Event, Session};
    use http::{bearer, fixture};
    use std::assert_matches;
    use std::thread::JoinHandle;
    use transport::in_memory::PAGE;
    use transport::{Taken, socket};

    /// A session answering `requests` from a client presenting its token,
    /// and the client.
    fn both_ends(requests: usize) -> (Client, JoinHandle<(Session, Vec<Event>)>) {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let session = Session::new("ya29.token").timing_out_after(Some(Duration::from_secs(2)));
        let far_end = fixture::serving(session, listener, requests, Session::serve_one);
        let authorization = bearer::authorization("ya29.token");
        let client = Client::new(&format!("http://{address}"), &authorization)
            .expect("endpoint")
            .timing_out_after(Some(Duration::from_secs(2)));
        (client, far_end)
    }

    /// What `answer` held, or `None` where the object changed.
    fn held<T>(answer: AsListed<T>) -> Option<T> {
        match answer {
            AsListed::Held(held) => Some(held),
            AsListed::Changed => None,
        }
    }

    #[test]
    fn the_calls_reach_a_session_and_come_back_shaped_as_the_json_api_shapes_them() {
        let (client, far_end) = both_ends(6);
        for (name, bytes) in [("in/a b.edi", b"UNA"), ("out/c.edi", b"UNB")] {
            client
                .put("orders", name, &Outgoing::held(bytes))
                .expect("put");
        }
        assert_eq!(
            client.list("orders", "in/").expect("list"),
            vec![("in/a b.edi".to_string(), "1".to_string())],
            "the first object written, in its generation"
        );
        let got = client.get("orders", "in/a b.edi", "1").expect("get");
        assert_eq!(held(got), Some(b"UNA".to_vec()));
        let deleted = client.delete("orders", "in/a b.edi", "1").expect("delete");
        assert_eq!(held(deleted), Some(()));
        assert_eq!(client.read("orders", "in/a b.edi").expect("read"), None);
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(session.objects().len(), 1);
        assert_matches!(&events[2], Event::Listed { prefix, .. } if prefix == "in/");
        let origin = "google-cloud-storage://orders/in/a b.edi".to_string();
        assert_eq!(events[3], Event::Retrieved(origin.clone()));
        assert_eq!(events[4], Event::Deleted(origin));
        assert_eq!(events[5], Event::Refused("notFound".to_string()));
    }

    #[test]
    fn a_listing_longer_than_one_answer_is_followed_to_its_end() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let names = || (0..=PAGE).map(|n| format!("in/{n:04} &.edi"));
        let held = names().map(|name| (format!("orders/{name}"), Vec::new()));
        let session = Session::new("ya29.token").with_objects(held.collect());
        let far_end = fixture::serving(session, listener, 2, Session::serve_one);
        let authorization = bearer::authorization("ya29.token");
        let client = Client::new(&format!("http://{address}"), &authorization)
            .expect("endpoint")
            .timing_out_after(Some(Duration::from_secs(2)));
        let listed = client.list("orders", "in/").expect("listed");
        assert!(listed.into_iter().map(|(name, _)| name).eq(names()));
        far_end.join().expect("thread");
    }

    #[test]
    fn a_condition_not_met_or_an_object_gone_is_changed_and_one_already_there_exists() {
        let (client, far_end) = both_ends(9);
        client
            .put("orders", "in/a", &Outgoing::held(b"one"))
            .expect("generation 1");
        let there = client.put_new("orders", "in/a", b"two").expect("412");
        assert_eq!(there, None, "exists");
        let written = client.put_new("orders", "in/b", b"new").expect("written");
        assert_eq!(written.as_deref(), Some("2"), "its generation");
        assert_matches!(held(client.get("orders", "in/a", "2").expect("412")), None);
        assert_matches!(
            held(client.get("orders", "in/none", "1").expect("404")),
            None
        );
        assert_matches!(
            held(client.delete("orders", "in/a", "2").expect("412")),
            None
        );
        assert_matches!(
            held(client.delete("orders", "in/none", "1").expect("404")),
            None
        );
        assert_eq!(
            client.read("orders", "in/a").expect("read"),
            Some(b"one".to_vec())
        );
        assert_eq!(
            held(client.delete("orders", "in/b", "2").expect("ok")),
            Some(())
        );
        let (session, events) = far_end.join().expect("thread");
        let not_met = Event::Refused("conditionNotMet".to_string());
        let not_found = Event::Refused("notFound".to_string());
        assert_eq!(
            events[1..7],
            [
                not_met.clone(),
                Event::Stored(Taken::new(
                    "google-cloud-storage://orders/in/b",
                    b"new".to_vec()
                )),
                not_met.clone(),
                not_found.clone(),
                not_met,
                not_found
            ]
        );
        assert_eq!(
            session.objects().keys().collect::<Vec<_>>(),
            ["orders/in/a"],
            "nothing written over, nothing deleted that changed"
        );
    }

    #[test]
    fn a_server_failure_is_worth_repeating_and_a_client_one_is_not() {
        assert!(judge(Response::new(503)).expect_err("server").retryable);
        assert!(judge(Response::new(429)).expect_err("throttled").retryable);
        let forbidden = Response::new(403).body(br#"{"error":{"code":403,"message":"no"}}"#);
        let failure = judge(forbidden).expect_err("forbidden");
        assert!(!failure.retryable);
        assert_eq!(failure.message, "Cloud Storage answered 403 no");
        assert_matches!(Client::new("orders.local", "t"), Err(_));
    }
}
