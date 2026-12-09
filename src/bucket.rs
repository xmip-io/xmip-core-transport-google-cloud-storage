//! The bucket a Receive Location takes objects from, as the capability's
//! one object-store receive and claim reach it (`transport::listed`):
//! listed under the Location's prefix, each object got and deleted in the
//! generation it was listed in (`ifGenerationMatch`), and its claim,
//! `<name>.xmip-claim`, uploaded only where none lies
//! (`ifGenerationMatch=0`, ADR-0024, amendment 2026-11-20).

use std::sync::Arc;

use transport::claim::{Artifact, Claimed, ResourceClaim};
use transport::error::Result;
use transport::listed::{Bucket, Store};

use crate::GcsTransport;

impl GcsTransport {
    /// The bucket this transport receives from, under its prefix, through
    /// a client of its own (`Client`'s `listed::Buckets`).
    ///
    /// # Errors
    /// Where the endpoint is not an HTTP URL.
    pub fn bucket(&self) -> Result<Arc<dyn Store>> {
        Ok(Arc::new(Bucket::new(
            self.client()?,
            self.bucket.clone(),
            self.prefix.clone(),
        )))
    }
}

/// One object claimed by its address,
/// `google-cloud-storage://bucket/name`, as a receive claims it.
impl ResourceClaim for GcsTransport {
    fn is_available(&self, artifact: &Artifact) -> Result<bool> {
        self.claims.is_available(&*self.bucket()?, artifact)
    }

    fn claim(&self, artifact: &Artifact) -> Result<Claimed> {
        self.claims.claim(&*self.bucket()?, artifact)
    }

    fn release(&self, claimed: Claimed) -> Result<()> {
        self.claims.release(&*self.bucket()?, &claimed)
    }
}
