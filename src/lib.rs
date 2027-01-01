#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads bytes a Party sent: a length or offset that does not fit is refused, \
                  never a panic; a test indexes what it checked, and its panic is its failure"
    )
)]

//! Streams that arrive as objects in a Cloud Storage bucket. One object is
//! one Stream, its name kept beside it.
//!
//! Cloud Storage is the drop box of every organization that lives in
//! Google Cloud, and its JSON API is four calls on a bucket: list under a
//! prefix, get as media, upload as media, delete. A Receive Location lists
//! a prefix, gets each object as the runtime first reads it, and deletes it
//! once the runtime accepts it after the whole receive cycle, each in the
//! `generation` its listing gave it — one written again or deleted since is
//! neither read nor deleted, and the next listing takes it as a new
//! arrival; one refused stays where it lies and is not received again
//! while its generation is unchanged, one whose cycle failed stays for the
//! next receive; a Send Location uploads each Message as an object under
//! its prefix, named as the file family names a file
//! (`transport::file_name`; ADR-0024, amendment 2026-12-02): the name it
//! was received under, else the Location's `name` pattern or its
//! identifier. Both
//! present a bearer token over plain HTTP/1.1 on a socket — `https://` with
//! the `tls` feature, which is the http technology's TLS (ADR-0033). The
//! token is the Location's secret, `secret = "<name>"`, a `password` the
//! Administration Database keeps, or a Party's `bearer` identity's (ADR-0019
//! clause 3), read at each request (ADR-0019, amendment 2026-10-29;
//! ADR-0015, amendment 2026-11-25). A secret that is a service
//! account's key file is exchanged for a token, renewed as a request finds
//! it near its end or refused (`http::grant`); a token set as it is expires
//! within the hour, and is set again.
//!
//! ```text
//! client.rs    Xmip's side: list, get, delete, read, put, put_new; serde JSON
//! bucket.rs    the bucket as the capability's receive and claim reach it
//! session.rs   the far end a test or the System Tests run on loopback
//! ```
//!
//! The endpoint, HTTP itself and the judgment of an answer come from the
//! http technology, the percent-encoding from `net`, the receive from the
//! capability (ADR-0044).
//!
//! **One node receives an object** (ADR-0024, amendment 2026-11-20): a
//! receive claims each object it hands over by uploading
//! `<name>.xmip-claim` beside it with `ifGenerationMatch=0`, which "only
//! proceeds if no object with the specified name exists in the bucket" —
//! the capability's claim, written once (`transport::listed::Claims`),
//! deleted in the generation it was written in. [`Transport::claims`]
//! answers the same claim for one object by its address.
//!
//! The origin URI is the object under the scheme that is the technology's
//! name: `google-cloud-storage://bucket/in/order-1.edi`. A Send Location
//! names the empty target, its bucket and prefix; a test or a tool names
//! the same form as an origin, or a name alone in this transport's bucket.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod bucket;
#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
mod loopback;
#[cfg(feature = "default")]
pub mod session;

#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::Client;
#[cfg(feature = "default")]
use http::endpoint::Connections;
#[cfg(feature = "default")]
use http::grant::{Grants, Reach};
#[cfg(feature = "default")]
use net::{Endpoint, Target};
#[cfg(feature = "default")]
pub use session::Session;
#[cfg(feature = "default")]
use transport::error::Result;
#[cfg(feature = "default")]
pub use transport::in_memory::Event;
#[cfg(feature = "default")]
use transport::{Arrived, Configured, Directions, ResourceClaim, Transport};
#[cfg(feature = "default")]
use transport::{NodeStart, claim::Claimant, file_name::Naming, listed::Claims};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// The scope a service account's token is asked for: listing, reading,
/// writing and deleting objects.
#[cfg(feature = "default")]
const SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";

/// What the loopback pair agrees on: one bucket, one object uploaded
/// there, one bearer token the far end expects and the near end presents.
#[cfg(feature = "default")]
const LOOPBACK_BUCKET: &str = "probe";
#[cfg(feature = "default")]
const LOOPBACK_OBJECT: &str = "probe.bin";
#[cfg(feature = "default")]
const LOOPBACK_TOKEN: &str = "ya29.probe";

/// A bucket under a prefix, as a Location receives from it and sends to it.
#[cfg(feature = "default")]
#[derive(Clone)]
pub struct GcsTransport {
    endpoint: String,
    bucket: String,
    token: String,
    prefix: String,
    /// How a send names the object it uploads: its Location's `name`
    /// pattern.
    naming: Naming,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared by every client this
    /// makes.
    connections: Connections,
    /// The tokens had for a service account's key, shared by every clone.
    grants: Grants,
    /// The claims this Location makes, and the objects it refused and left
    /// in the bucket, each with its `generation`; a clone shares them.
    claims: Claims,
    /// The identity the Location presents — its own secret or a Party's
    /// `bearer` identity — whose secret is the bearer token, read at each
    /// request (ADR-0019, amendments 2026-10-29 and 2026-12-03; ADR-0015,
    /// amendment 2026-11-25); `token` where it presents none.
    presenting: Option<transport::Presenting>,
}

/// Its token is a secret, so never shown.
#[cfg(feature = "default")]
impl std::fmt::Debug for GcsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsTransport")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("naming", &self.naming)
            .field("timeout", &self.timeout)
            .field("presenting", &self.presenting)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "default")]
impl GcsTransport {
    /// Speak to the endpoint at `endpoint` — `http://host:port` or
    /// `https://host:port`, `https://storage.googleapis.com` at Google —
    /// about `bucket`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, bucket: &str) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.to_string(),
            token: String::new(),
            prefix: String::new(),
            naming: Naming::default(),
            timeout: None,
            connections: Connections::new(),
            grants: Grants::new(SCOPE),
            claims: Claims::new(Claimant::process()),
            presenting: None,
        }
    }

    /// Present this bearer token.
    #[must_use]
    pub fn with_token(mut self, token: &str) -> Self {
        self.token = token.to_string();
        self
    }

    /// Receive only what is under `prefix` — `in/`, say — and send under it.
    #[must_use]
    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.prefix = prefix.to_string();
        self
    }

    /// The client this transport speaks through, presenting what the
    /// identity it is handed says in `Authorization`, read now, a token had
    /// for the service account's key it holds, or the token it was built
    /// with.
    ///
    /// # Errors
    /// Where the endpoint is not an HTTP URL, the secret is not set, cannot
    /// be read or is no password, or its presenter refuses it.
    pub fn client(&self) -> Result<Client> {
        let channel = http::endpoint::channel(&Endpoint::parse(&self.endpoint)?);
        let reach = Reach {
            connections: self.connections.clone(),
            timeout: self.timeout,
        };
        let authorization = self.grants.authorization(
            self.presenting.as_ref(),
            &self.token,
            &channel,
            reach,
            self.name(),
        )?;
        let client = Client::new(&self.endpoint, authorization)?;
        Ok(client
            .sharing(self.connections.clone())
            .timing_out_after(self.timeout))
    }

    /// A far end that expects this transport's token, for a test or the
    /// System Tests to run on loopback.
    #[must_use]
    pub fn session(&self) -> Session {
        Session::new(&self.token).timing_out_after(self.timeout)
    }

    /// Where a target names the bucket and object itself —
    /// `google-cloud-storage://bucket/name` — or is a name alone in this
    /// transport's bucket; the empty target, a Send Location's, names the
    /// bucket alone.
    fn resolve<'a>(&'a self, target: &'a str) -> (&'a str, &'a str) {
        Target::under(Self::SCHEMES, target).map_or((&self.bucket, target), |named| {
            (named.authority(), named.path())
        })
    }
}

#[cfg(feature = "default")]
impl Transport for GcsTransport {
    fn name(&self) -> &'static str {
        "google-cloud-storage"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("a receive lists again what is not yet told")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Polled("a receive lists the bucket and returns")
    }

    /// What [`transport::listed::Claims::listed`] wins under the prefix, each
    /// object's claim uploaded with `ifGenerationMatch=0`, its get and its
    /// delete in the generation listed; a `GET` body is read whole by
    /// `net::http`.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        self.claims.listed(&self.bucket()?, most)
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Streamed(
            "the media upload's body is written as it is read, its Content-Length the Message's",
        )
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole("an object is got whole by its first read")
    }

    /// One object, its name the prefix and the name the Message carries,
    /// else the Location's pattern's or its identifier
    /// ([`Naming::placed`]); the name a test or a tool gave, where it sent
    /// bytes it holds. An object of the name is written over, as the
    /// Message is read.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let (bucket, path) = self.resolve(target);
        let name = self.naming.placed(&outgoing, path, &self.prefix, bucket)?;
        self.client()?.put(bucket, &name, &outgoing)
    }

    fn claims(&self) -> Option<&dyn ResourceClaim> {
        Some(self)
    }
}

#[cfg(feature = "default")]
impl Configured for GcsTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// The empty target: the bucket the Location's settings name, the
    /// address the endpoint alone (ADR-0024, amendment 2026-12-02).
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    /// The bearer token is the Location's secret, never a setting
    /// ([`Configured::presenting`]); the transport is built without it.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let mut transport = Self::new(address, settings.text("bucket"));
        if let Some(prefix) = settings.optional_text("prefix") {
            transport = transport.with_prefix(prefix);
        }
        transport.naming = Naming::read(settings);
        Ok(transport)
    }

    /// The JSON API takes an OAuth 2.0 access token in `Authorization`
    /// (RFC 6750); the HMAC keys of its XML API are not spoken here, so a
    /// Party presents a `bearer` identity.
    const FRAMES: &'static [transport::Frame] = &[transport::Frame::Authorization];

    /// The Location's own secret is its token, presented as a bearer.
    const OWN: &'static [transport::Form] = &[transport::Form::new(
        transport::Frame::Authorization,
        "Bearer",
    )];

    /// The bearer token the identity's secret holds, presented with each
    /// request a Receive or a Send Location makes, read as it is made. A
    /// token names its own subject, so no setting names who presents it.
    fn presenting(mut self, presenting: transport::Presenting) -> Result<Self> {
        self.presenting = Some(presenting);
        Ok(self)
    }

    /// The connections its clients share, an HTTP/2 one's frames in a span
    /// counted on `clock`, its node's (ADR-0068, amendment 2026-11-16).
    fn timed_by(mut self, clock: &std::sync::Arc<dyn xcore::Clock>) -> Self {
        self.connections = self.connections.timed_by(clock);
        self
    }

    /// Claims made in the name of `node`, its node and that start of it,
    /// from here on; every claim an earlier start of the node still holds
    /// in the bucket is deleted by the first receive that reaches it, and
    /// one of this start, whichever Location made it, is left (ADR-0024,
    /// amendments 2026-11-20 and 2026-11-22).
    fn on_node(mut self, node: &NodeStart) -> Result<Self> {
        self.claims = Claims::recovering(Claimant::of(node));
        Ok(self)
    }
}

/// The object `name` in `bucket`, as an origin says it, under the scheme
/// above: `google-cloud-storage://bucket/name`. The one place the form is
/// written: the transport's receive, the session's answers and the
/// google-cloud-storage archive's receipt all name an object by it.
#[cfg(feature = "default")]
#[must_use]
pub fn origin(bucket: &str, name: &str) -> String {
    format!("google-cloud-storage://{bucket}/{name}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::fixture;
    use std::assert_matches;
    use std::io::Read;
    use transport::Taken;
    use transport::listed::Buckets;
    use transport::loopback::Loopback;
    use transport::payload::edge_payloads;
    use transport::socket;
    use xcore::settings::{Applies, given};

    #[test]
    fn google_cloud_storage_declares_its_settings_and_reads_through_them() {
        GcsTransport::SETTINGS.assert_sound();
        let endpoint = "https://storage.googleapis.com";
        let settings = [
            given("bucket", "orders"),
            given("prefix", "in/"),
            given("timeout", "10s"),
        ];
        let built = GcsTransport::open(endpoint, Applies::Receive, &settings).expect("built");
        assert_eq!(built.bucket, "orders");
        assert_eq!(built.prefix, "in/");
        assert_eq!(built.timeout, Some(Duration::from_secs(10)));
        assert!(
            built.token.is_empty() && built.presenting.is_none(),
            "the token is the Location's secret, which presenting gives"
        );
        let Err(refused) = GcsTransport::open(endpoint, Applies::Send, &settings[1..2]) else {
            panic!("bucket is required");
        };
        assert!(
            refused.message.contains("\"bucket\""),
            "{}",
            refused.message
        );
        let named = [given("name", "n")];
        let Err(refused) = GcsTransport::open(endpoint, Applies::Receive, &named) else {
            panic!("a Receive Location names nothing it writes");
        };
        assert!(refused.message.contains("\"name\""), "{refused}");
    }

    /// Two Messages sent to one Location land as two objects under its
    /// prefix, each under the name it was received under, and one carrying
    /// none under the Location's pattern, as the file family names a file;
    /// held bytes sent to the Location's own target name nothing, and are
    /// refused before a request is made.
    #[test]
    fn each_message_is_uploaded_under_its_own_name_in_the_prefix() {
        use transport::file_name::received_as;
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let given = [
            given("bucket", "orders"),
            given("prefix", "out/"),
            given("name", "order-{message}.edi"),
        ];
        let location = format!("google-cloud-storage://http://{address}");
        let near = GcsTransport::open(&location, Applies::Send, &given)
            .expect("built")
            .with_token("ya29.token")
            .timing_out_after(Duration::from_secs(2));
        let far_end = fixture::serving(near.session(), listener, 3, Session::serve_one);
        let (own, message) = (GcsTransport::own_target(&location), "0199f0a1-7c2e-7000");
        for name in [Some("1.edi"), Some("2.edi"), None] {
            let context = received_as(name);
            let body = name.unwrap_or("patterned").as_bytes();
            let outgoing = transport::Outgoing::held(body).carrying(&context);
            near.send_from(own, outgoing.of_message(message))
                .expect("uploaded");
        }
        let refused = near.send(own, b"held").expect_err("names nothing");
        assert!(refused.message.contains("names no file"), "{refused}");
        let (session, events) = far_end.join().expect("thread");
        let stored =
            |name: &str, bytes: &[u8]| Event::Stored(Taken::new(origin("orders", name), bytes));
        assert_eq!(
            events,
            [
                stored("out/1.edi", b"1.edi"),
                stored("out/2.edi", b"2.edi"),
                stored(&format!("out/order-{message}.edi"), b"patterned"),
            ]
        );
        assert_eq!(session.objects().len(), 3, "none written over another");
    }

    fn node(endpoint: &str, token: &str) -> GcsTransport {
        GcsTransport::new(endpoint, "orders")
            .with_token(token)
            .with_prefix("in/")
            .timing_out_after(Duration::from_secs(2))
    }

    #[test]
    fn an_object_is_got_when_read_deleted_when_accepted_and_left_when_refused_or_failed() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let near = node(&format!("http://{address}"), "ya29.token");
        // Three uploads; a list, three claims, the one get read, its
        // delete, its claim's, the other two claims'; a list, a claim, a
        // get, a delete, its claim's; a list to see what is left.
        let far_end = fixture::serving(near.session(), listener, 18, Session::serve_one);
        near.send("in/1.edi", b"UNA:+.? '").expect("a name alone");
        near.send("google-cloud-storage://orders/in/2.edi", b"")
            .expect("a full target");
        near.send("in/3.edi", b"third").expect("a name alone");
        let mut arrived = near.receive().expect("received");
        arrived.sort_by(|a, b| a.origin_uri.cmp(&b.origin_uri));
        assert_eq!(arrived.len(), 3);
        assert!(arrived.iter().all(Arrived::defers));
        let third = arrived.pop().expect("third");
        let second = arrived.pop().expect("second");
        assert_eq!(second.origin_uri, "google-cloud-storage://orders/in/2.edi");
        let first = arrived.pop().expect("first").taken().expect("accepted");
        assert_eq!(first.origin_uri, "google-cloud-storage://orders/in/1.edi");
        assert_eq!(first.bytes, b"UNA:+.? '");
        let source = second.source_record().expect("object generation");
        second.failed().expect("left");
        third
            .refused(transport::Refusal::Unacceptable)
            .expect("left");
        let again = near.receive().expect("received again");
        assert_eq!(again.len(), 1, "the failed one, not the refused one");
        assert_eq!(again[0].source_record(), Some(source));
        let again = again.into_iter().next().expect("one").taken().expect("ok");
        assert_eq!(again.origin_uri, "google-cloud-storage://orders/in/2.edi");
        assert_eq!(again.bytes, [] as [u8; 0]);
        let left = near
            .client()
            .expect("client")
            .list("orders", "in/")
            .expect("list");
        assert_eq!(
            left,
            [transport::listed::Entry::new(
                "in/3.edi".to_string(),
                "3".to_string(),
                Some("2026-10-04T08:00:00Z")
            )],
            "still there"
        );
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(session.objects().len(), 1, "only the refused one is held");
        assert_eq!(
            events[0],
            Event::Stored(Taken::new(
                "google-cloud-storage://orders/in/1.edi",
                b"UNA:+.? '".to_vec()
            ))
        );
        let named = |name: &str| format!("google-cloud-storage://orders/in/{name}");
        assert_matches!(events[3], Event::Listed { .. });
        assert_matches!(
            &events[4],
            Event::Stored(claim) if claim.origin_uri == named("1.edi.xmip-claim"),
            "claimed beside it"
        );
        assert_eq!(
            events[7..12],
            [
                Event::Retrieved(named("1.edi")),
                Event::Deleted(named("1.edi")),
                Event::Deleted(named("1.edi.xmip-claim")),
                Event::Deleted(named("2.edi.xmip-claim")),
                Event::Deleted(named("3.edi.xmip-claim"))
            ],
            "only what was read was got, only what was accepted deleted, every claim let go"
        );
        assert_matches!(events[12], Event::Listed { .. });
        assert_eq!(
            events[14..17],
            [
                Event::Retrieved(named("2.edi")),
                Event::Deleted(named("2.edi")),
                Event::Deleted(named("2.edi.xmip-claim"))
            ]
        );
        assert_matches!(events[17], Event::Listed { .. });
    }

    /// The start `start` of the node at `place`.
    fn located(place: &str, start: u128) -> NodeStart {
        let location = format!("process-{}/place-{place}", std::process::id());
        NodeStart::new(transport::NodeLocation::new(location), start)
    }

    /// Two Locations listing one bucket, built on `first` and on `second`:
    /// the first's claim is written, the second, starting, reads it, leaves
    /// it and receives nothing, and once the first accepts, the object and
    /// its claim are gone.
    fn one_receives_of(first: &NodeStart, second: &NodeStart) {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let on = |built_on: &NodeStart| {
            node(&format!("http://{address}"), "ya29.token")
                .on_node(built_on)
                .expect("on its node")
        };
        let (first, second) = (on(first), on(second));
        // An upload; the first's list and claim; the second's list, and its
        // read of the claim it finds as it starts; the first's get, delete
        // and its claim's; the second's list.
        let far_end = fixture::serving(first.session(), listener, 9, Session::serve_one);
        first.send("in/1.edi", b"once").expect("upload");
        let won = first.receive().expect("listed");
        assert!(second.receive().expect("listed").is_empty(), "held");
        let taken = won.into_iter().next().expect("won").taken().expect("ok");
        assert_eq!(taken.bytes, b"once");
        assert!(second.receive().expect("listed").is_empty(), "gone");
        let (session, events) = far_end.join().expect("thread");
        assert!(session.objects().is_empty(), "the object and its claim");
        let claim = "google-cloud-storage://orders/in/1.edi.xmip-claim".to_string();
        assert_eq!(events[4], Event::Retrieved(claim), "the first's, and left");
    }

    #[test]
    fn two_nodes_listing_one_bucket_never_both_receive_one_object() {
        one_receives_of(&located("first", 1), &located("second", 1));
    }

    #[test]
    fn two_locations_of_one_start_listing_one_bucket_never_both_receive_one_object() {
        let start = located("first", 1);
        one_receives_of(&start, &start);
    }

    #[test]
    fn a_refused_object_is_not_received_again_until_it_is_written_again() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let near = node(&format!("http://{address}"), "ya29.token");
        // An upload; a list, a claim, its delete; a list; an upload again;
        // a list, a claim, a get, a delete, its claim's.
        let far_end = fixture::serving(near.session(), listener, 11, Session::serve_one);
        near.send("in/1.edi", b"first").expect("upload");
        let refused = near.receive().expect("received").remove(0);
        refused
            .refused(transport::Refusal::Forbidden)
            .expect("left");
        assert!(near.receive().expect("listed").is_empty(), "unchanged");
        near.send("in/1.edi", b"second").expect("written again");
        let again = near
            .receive()
            .expect("listed")
            .remove(0)
            .taken()
            .expect("ok");
        assert_eq!(again.bytes, b"second", "another generation, a new arrival");
        let (session, _) = far_end.join().expect("thread");
        assert!(session.objects().is_empty(), "accepted, so deleted");
    }

    #[test]
    fn a_replacement_between_read_and_acceptance_stays_for_the_next_listing() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let near = node(&format!("http://{address}"), "ya29.token");
        // An upload; a list, a claim, a get; an upload over it; the delete
        // of the generation listed, its claim's; a list, a claim, a get, a
        // delete, its claim's.
        let far_end = fixture::serving(near.session(), listener, 12, Session::serve_one);
        near.send("in/1.edi", b"first").expect("upload");
        let listed = near.receive().expect("listed").remove(0);
        let (_, mut body, told) = listed.into_parts();
        let mut read = Vec::new();
        body.read_to_end(&mut read).expect("read");
        assert_eq!(read, b"first");
        near.send("in/1.edi", b"second").expect("written over it");
        told.acknowledge(transport::Verdict::Accepted)
            .expect("what was accepted is done with");
        let again = near.receive().expect("listed again");
        assert_eq!(again.len(), 1, "the replacement is a new arrival");
        let again = again.into_iter().next().expect("one").taken().expect("ok");
        assert_eq!(again.bytes, b"second");
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(
            events[5],
            Event::Refused("conditionNotMet".to_string()),
            "the delete names the generation listed, so the replacement stays"
        );
        assert!(session.objects().is_empty(), "the replacement accepted too");
    }

    #[test]
    fn a_replacement_between_listing_and_first_read_is_not_read_under_the_old_stamp() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let near = node(&format!("http://{address}"), "ya29.token");
        // An upload; a list, a claim; an upload over it; the get of the
        // generation listed, its claim's delete; a list, a claim, a get, a
        // delete, its claim's.
        let far_end = fixture::serving(near.session(), listener, 11, Session::serve_one);
        near.send("in/1.edi", b"first").expect("upload");
        let listed = near.receive().expect("listed").remove(0);
        near.send("in/1.edi", b"second").expect("written over it");
        let failure = listed.taken().expect_err("not read under the old stamp");
        assert!(
            failure.message.contains("changed since it was listed"),
            "{failure}"
        );
        let again = near.receive().expect("listed again");
        assert_eq!(again.len(), 1, "left by the failed cycle");
        let again = again.into_iter().next().expect("one").taken().expect("ok");
        assert_eq!(again.bytes, b"second", "read under its own stamp");
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(events[4], Event::Refused("conditionNotMet".to_string()));
        assert!(session.objects().is_empty(), "accepted, so deleted");
    }

    /// A Location whose secret is a service account's key uploads with a
    /// token had for it, and one the service refuses is renewed within the
    /// send, the body written again from its start.
    #[test]
    fn a_service_accounts_key_is_exchanged_and_a_refused_token_is_renewed() {
        use transport::secured::Kept;
        let server = fixture::TokenServer::issuing(&["ya29.first", "ya29.second"], 3600);
        let kept = std::sync::Arc::new(Kept::default());
        let key = fixture::service_account(server.uri());
        kept.set("party-x.account", xcore::SecretKind::Password, &key);
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let session = node("http://x", "ya29.second").session();
        let far_end = fixture::serving(session, listener, 2, Session::serve_one);
        let near = node(&format!("http://{address}"), "")
            .presenting(kept.presenting_in("party-x.account", GcsTransport::OWN))
            .expect("a Location presents its secret");
        near.send("order-1.edi", b"UNA").expect("uploaded");
        let (session, events) = far_end.join().expect("thread");
        assert_matches!(events[0], Event::Refused(_));
        assert_eq!(session.objects().len(), 1);
        assert_eq!(server.asked().len(), 2);
    }

    #[test]
    fn a_wrong_token_is_refused_with_the_apis_own_status_and_message() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let session = node("http://x", "ya29.token").session();
        let far_end = fixture::serving(session, listener, 1, Session::serve_one);
        let failure = node(&format!("http://{address}"), "ya29.other")
            .send("in/1.edi", b"x")
            .expect_err("refused");
        assert!(
            failure.message.contains("401 Invalid Credentials"),
            "{failure}"
        );
        assert!(!failure.retryable);
        let (_, events) = far_end.join().expect("thread");
        assert_eq!(events, vec![Event::Refused("authError".to_string())]);
    }

    /// A Location naming its secret presents the bearer token it holds,
    /// read at each request; one not set yet fails the send, to be tried
    /// again (ADR-0015, amendment 2026-11-25).
    #[test]
    fn a_location_presents_the_token_its_secret_holds() {
        use transport::secured::Kept;
        let drawn = Kept::drawn();
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let session = node("http://x", &drawn).session();
        let far_end = fixture::serving(session, listener, 1, Session::serve_one);
        let given = [given("bucket", "orders")];
        let location = format!("google-cloud-storage://http://{address}");
        let kept = std::sync::Arc::new(Kept::default());
        let near = GcsTransport::open(&location, Applies::Send, &given)
            .expect("built")
            .presenting(kept.presenting_in("partner-x.storage", GcsTransport::OWN))
            .expect("a Location presents its token");
        let unset = near.send("in/1.edi", b"x").expect_err("not set");
        assert!(unset.retryable, "{unset}");
        assert!(unset.message.contains("is not set"), "{unset}");
        kept.set("partner-x.storage", xcore::SecretKind::Password, &drawn);
        near.send("in/1.edi", b"UNA").expect("presented");
        let (_, events) = far_end.join().expect("thread");
        let stored = Taken::new(origin("orders", "in/1.edi"), b"UNA".to_vec());
        assert_eq!(events, [Event::Stored(stored)]);

        // A Party's bearer identity presents its own token.
        let party_token = Kept::drawn();
        kept.set("party-x.storage", xcore::SecretKind::Password, &party_token);
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let session = node("http://x", &party_token).session();
        let far_end = fixture::serving(session, listener, 1, Session::serve_one);
        let party = kept.party(
            "party-x",
            &[(GcsTransport::OWN, "party-x", "party-x.storage")],
        );
        assert!(
            !format!("{party:?}").contains(&party_token),
            "never its secret"
        );
        let location = format!("google-cloud-storage://http://{address}");
        let by_party = GcsTransport::open(&location, Applies::Send, &given)
            .expect("built")
            .presenting(party)
            .expect("a Location presents the Party's token");
        by_party.send("in/2.edi", b"UNB").expect("presented");
        let (_, events) = far_end.join().expect("thread");
        let stored = Taken::new(origin("orders", "in/2.edi"), b"UNB".to_vec());
        assert_eq!(events, [Event::Stored(stored)]);
    }

    #[test]
    fn objects_are_claimed_artifacts_and_an_unreachable_endpoint_is_retryable() {
        let near = node("http://127.0.0.1:1", "t");
        assert!(near.claims().is_some());
        assert_eq!(near.name(), "google-cloud-storage");
        assert!(near.directions().receives() && near.directions().sends());
        assert!(near.receive().expect_err("nothing listening").retryable);
        let failure = node("orders.local", "t")
            .send("k", b"")
            .expect_err("no scheme");
        assert!(!failure.retryable);
    }

    #[test]
    fn the_loopback_uploads_one_object_through_its_own_session() {
        let pair = GcsTransport::loopback();
        let arrived = pair.round(b"an upload").expect("round");
        assert_eq!(arrived.bytes, b"an upload");
        assert_eq!(arrived.origin_uri, "google-cloud-storage://probe/probe.bin");
        assert_eq!(pair.name(), "google-cloud-storage");
        assert_eq!(pair.ceiling(), None);
    }

    /// The capability's edge payloads (`transport::payload`).
    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let pair = GcsTransport::loopback();
        for (name, payload) in edge_payloads() {
            assert_eq!(pair.refuses(&payload), None, "{name}");
            let arrived = pair.round(&payload).expect(name);
            assert_eq!(arrived.bytes, payload, "{name}");
        }
    }
}
