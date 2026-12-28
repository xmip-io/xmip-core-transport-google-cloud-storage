//! Both ends of the `google-cloud-storage` technology on one machine: its
//! loopback, the far end that stores one object, and the near end that
//! uploads it.

use net::Endpoint;
use transport::error::Result;
use transport::listening::{self, Served};
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Transport, socket};

use crate::{Event, GcsTransport, LOOPBACK_BUCKET, LOOPBACK_OBJECT, LOOPBACK_TOKEN};

impl GcsTransport {
    /// Both ends on this machine: an ephemeral local port, one token the
    /// far end expects and the near end presents, the loopback timeout.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("http://127.0.0.1:0", LOOPBACK_BUCKET)
            .with_token(LOOPBACK_TOKEN)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Loopback for GcsTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "an object names no sender: the bucket it was taken from is in its origin",
        )
    }

    /// A bound session waiting for its one upload. The JSON API opens a
    /// connection per call, so the session serves one request at a time
    /// until one stored.
    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        let mut session = self.session();
        let bound = socket::bind_tcp(&Endpoint::parse(&self.endpoint)?.address())?;
        Ok(listening::serving_until_taken(bound, move |listener| {
            Ok(match session.serve_one(listener)? {
                Event::Stored(arrived) => Served::Taken(arrived),
                Event::Refused(reason) => Served::Refused(reason),
                _ => Served::Next,
            })
        }))
    }

    /// Upload the payload as one object, from a fresh near end presenting
    /// this transport's token, at the endpoint on `address`.
    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        let near = Self {
            endpoint: format!("http://{address}"),
            ..self.clone()
        };
        near.send(LOOPBACK_OBJECT, payload)
    }
}
