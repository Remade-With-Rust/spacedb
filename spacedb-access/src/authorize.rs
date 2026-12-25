//! The enforcement engine: does this credential authorize this access, right now?
//!
//! [`authorize`] handles a single (root) capability; [`authorize_chain`] handles a
//! delegation chain. Both check, for every link: the signature (against the
//! issuer's published key) and revocation; the chain additionally enforces that
//! each sub-grant **narrows** its parent (issuer = delegator, scope ⊆, ops ⊆,
//! expiry ≤, depth −1). The leaf is then checked against the request (bearer,
//! scope, ops, expiry). Every failure is a typed [`DenyReason`] — denial is a
//! normal result, not an error. The caller supplies `now_unix`, so the engine
//! stays deterministic.

use serde::{Deserialize, Serialize};

use crate::capability::{Capability, Ops, Scope, SignedCapability};
use crate::chain::CapabilityChain;
use crate::directory::KeyDirectory;
use crate::error::AccessResult;
use crate::identity::{verify_sec1, Did};
use crate::revocation::RevocationSet;

/// A request to access something, presented by a bearer.
pub struct AccessRequest<'a> {
    pub bearer: &'a Did,
    pub scope: &'a Scope,
    pub op: Ops,
}

/// Why a delegation link was invalid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelegationError {
    /// A sub-grant's issuer is not the bearer of the link above it.
    IssuerNotDelegator,
    /// The parent grant is not delegable (`delegation_depth == 0`).
    ParentNotDelegable,
    /// The sub-grant's delegation depth exceeds `parent.depth - 1`.
    DepthExceeded,
    /// The sub-grant's scope is broader than its parent's.
    ScopeEscalation,
    /// The sub-grant requests operations its parent did not have.
    OpsEscalation,
    /// The sub-grant would outlive its parent.
    ExpiryExtension,
}

/// Why an access was denied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenyReason {
    UnknownIssuer,
    BadSignature,
    BearerMismatch,
    OutOfScope,
    OpNotGranted,
    Expired,
    /// The capability (or an ancestor in its chain) has been revoked.
    Revoked,
    /// A delegation link is invalid.
    Delegation(DelegationError),
    /// An empty capability chain was presented.
    EmptyChain,
    /// Policy required a capability, but none was presented (e.g. an AI agent
    /// with no grant).
    NoCapability,
    /// Policy required the grant chain to root at an accountable roster member,
    /// and it did not.
    NotAccountable,
}

/// The authorization decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

enum LinkSig {
    Ok,
    UnknownIssuer,
    BadSignature,
}

fn verify_link_signature(
    link: &SignedCapability,
    directory: &dyn KeyDirectory,
) -> AccessResult<LinkSig> {
    let key = match directory.published_key(&link.capability.issuer)? {
        Some(k) => k,
        None => return Ok(LinkSig::UnknownIssuer),
    };
    let canonical = link.capability.canonical_bytes()?;
    if verify_sec1(&key, &canonical, &link.issuer_signature) {
        Ok(LinkSig::Ok)
    } else {
        Ok(LinkSig::BadSignature)
    }
}

/// Check the leaf capability against the actual request.
fn check_request(cap: &Capability, request: &AccessRequest, now_unix: u64) -> Option<DenyReason> {
    if &cap.bearer != request.bearer {
        return Some(DenyReason::BearerMismatch);
    }
    if !cap.scope.covers(request.scope) {
        return Some(DenyReason::OutOfScope);
    }
    check_op_and_expiry(cap, request.op, now_unix)
}

/// [`check_request`] for a request on a whole collection, with the scope
/// borrowed as a name: the same four checks in the same order, no `Scope` built.
fn check_collection_request(
    cap: &Capability,
    bearer: &Did,
    collection: &str,
    op: Ops,
    now_unix: u64,
) -> Option<DenyReason> {
    if &cap.bearer != bearer {
        return Some(DenyReason::BearerMismatch);
    }
    if !cap.scope.covers_collection(collection) {
        return Some(DenyReason::OutOfScope);
    }
    check_op_and_expiry(cap, op, now_unix)
}

fn check_op_and_expiry(cap: &Capability, op: Ops, now_unix: u64) -> Option<DenyReason> {
    if !cap.ops.contains(op) {
        return Some(DenyReason::OpNotGranted);
    }
    if let Some(expiry) = cap.expiry {
        if now_unix >= expiry {
            return Some(DenyReason::Expired);
        }
    }
    None
}

fn expiry_within(parent: Option<u64>, sub: Option<u64>) -> bool {
    match (parent, sub) {
        (None, _) => true,             // parent never expires; sub may be anything
        (Some(_), None) => false,      // parent expires; a forever sub would outlive it
        (Some(p), Some(s)) => s <= p,  // sub must not outlive parent
    }
}

/// Check a sub-grant narrows its parent.
fn check_narrowing(parent: &Capability, sub: &Capability) -> Option<DelegationError> {
    if sub.issuer != parent.bearer {
        return Some(DelegationError::IssuerNotDelegator);
    }
    if parent.delegation_depth == 0 {
        return Some(DelegationError::ParentNotDelegable);
    }
    if sub.delegation_depth > parent.delegation_depth - 1 {
        return Some(DelegationError::DepthExceeded);
    }
    if !parent.scope.covers(&sub.scope) {
        return Some(DelegationError::ScopeEscalation);
    }
    if !sub.ops.is_subset_of(parent.ops) {
        return Some(DelegationError::OpsEscalation);
    }
    if !expiry_within(parent.expiry, sub.expiry) {
        return Some(DelegationError::ExpiryExtension);
    }
    None
}

/// Authorize `request` against a single (root) capability.
pub fn authorize(
    signed: &SignedCapability,
    request: &AccessRequest,
    directory: &dyn KeyDirectory,
    now_unix: u64,
    revocations: &RevocationSet,
) -> AccessResult<Decision> {
    match verify_link_signature(signed, directory)? {
        LinkSig::UnknownIssuer => return Ok(Decision::Deny(DenyReason::UnknownIssuer)),
        LinkSig::BadSignature => return Ok(Decision::Deny(DenyReason::BadSignature)),
        LinkSig::Ok => {}
    }
    if revocations.is_revoked(&signed.capability.id) {
        return Ok(Decision::Deny(DenyReason::Revoked));
    }
    if let Some(reason) = check_request(&signed.capability, request, now_unix) {
        return Ok(Decision::Deny(reason));
    }
    Ok(Decision::Allow)
}

/// A root capability held for repeated use — a session's credential.
///
/// [`authorize`] verifies the issuer's ECDSA signature on every call, and that
/// verify (a P-256 scalar-multiplication pair plus a SEC1 point decompression)
/// is nearly its whole cost — yet across calls nothing it depends on changes
/// except the directory's key for the issuer: the capability and its signature
/// are fixed. This type **owns** the capability, so it cannot be swapped under
/// the memo, and remembers the published key its signature last verified
/// under. Every call still reads the published key, revocation, expiry and the
/// request exactly as [`authorize`] does, and returns the same decision; the
/// signature is re-verified whenever the published key is not the remembered
/// one (rotation, or a key it never verified under).
#[derive(Clone, Debug)]
pub struct HeldCapability {
    signed: SignedCapability,
    verified_under: Option<Vec<u8>>,
    /// The directory generation `verified_under` was read at, when the directory
    /// publishes one: an unchanged generation means the key is unchanged, so the
    /// key itself need not be re-read and compared on every call.
    verified_generation: Option<u64>,
}

impl HeldCapability {
    pub fn new(signed: SignedCapability) -> Self {
        Self {
            signed,
            verified_under: None,
            verified_generation: None,
        }
    }

    /// The held capability.
    pub fn signed(&self) -> &SignedCapability {
        &self.signed
    }

    /// [`authorize`] `request` against the held capability.
    pub fn authorize(
        &mut self,
        request: &AccessRequest,
        directory: &dyn KeyDirectory,
        now_unix: u64,
        revocations: &RevocationSet,
    ) -> AccessResult<Decision> {
        if let Some(deny) = self.check_credential(directory, revocations)? {
            return Ok(Decision::Deny(deny));
        }
        if let Some(reason) = check_request(&self.signed.capability, request, now_unix) {
            return Ok(Decision::Deny(reason));
        }
        Ok(Decision::Allow)
    }

    /// [`authorize`](Self::authorize) for `bearer` performing `op` on the whole
    /// `collection` - the request every database op makes - without the caller
    /// building a `Scope` (and its owned name) per call. Same decision.
    pub fn authorize_collection(
        &mut self,
        bearer: &Did,
        collection: &str,
        op: Ops,
        directory: &dyn KeyDirectory,
        now_unix: u64,
        revocations: &RevocationSet,
    ) -> AccessResult<Decision> {
        if let Some(deny) = self.check_credential(directory, revocations)? {
            return Ok(Decision::Deny(deny));
        }
        if let Some(reason) =
            check_collection_request(&self.signed.capability, bearer, collection, op, now_unix)
        {
            return Ok(Decision::Deny(reason));
        }
        Ok(Decision::Allow)
    }

    /// The request-independent half: signature (memoized) and revocation.
    fn check_credential(
        &mut self,
        directory: &dyn KeyDirectory,
        revocations: &RevocationSet,
    ) -> AccessResult<Option<DenyReason>> {
        let issuer = &self.signed.capability.issuer;
        // Still the key the signature verified under? Asked in place - no copy
        // of the key on the per-call path.
        let generation = directory.generation();
        let unchanged = match (&self.verified_under, generation, self.verified_generation) {
            (Some(_), Some(now), Some(seen)) if now == seen => true,
            (Some(known), _, _) => directory.published_key_is(issuer, known)?,
            (None, _, _) => false,
        };
        if !unchanged {
            let key = match directory.published_key(issuer)? {
                Some(k) => k,
                None => return Ok(Some(DenyReason::UnknownIssuer)),
            };
            let canonical = self.signed.capability.canonical_bytes()?;
            if !verify_sec1(&key, &canonical, &self.signed.issuer_signature) {
                return Ok(Some(DenyReason::BadSignature));
            }
            self.verified_under = Some(key);
        }
        // The key is the verified one as of `generation` (read before the key
        // was): remember it, so the next call at this generation skips the
        // read. Only filling it while empty lost the fast path for good after
        // the first unrelated publish.
        self.verified_generation = generation;
        if revocations.is_revoked(&self.signed.capability.id) {
            return Ok(Some(DenyReason::Revoked));
        }
        Ok(None)
    }
}

/// Authorize `request` against a delegation chain: verify every link's signature,
/// that each link narrows its parent, that no link is revoked, and that the leaf
/// satisfies the request.
pub fn authorize_chain(
    chain: &CapabilityChain,
    request: &AccessRequest,
    directory: &dyn KeyDirectory,
    now_unix: u64,
    revocations: &RevocationSet,
) -> AccessResult<Decision> {
    let links = chain.links();
    if links.is_empty() {
        return Ok(Decision::Deny(DenyReason::EmptyChain));
    }

    let mut parent: Option<&Capability> = None;
    for link in links {
        match verify_link_signature(link, directory)? {
            LinkSig::UnknownIssuer => return Ok(Decision::Deny(DenyReason::UnknownIssuer)),
            LinkSig::BadSignature => return Ok(Decision::Deny(DenyReason::BadSignature)),
            LinkSig::Ok => {}
        }
        if revocations.is_revoked(&link.capability.id) {
            return Ok(Decision::Deny(DenyReason::Revoked));
        }
        if let Some(p) = parent {
            if let Some(err) = check_narrowing(p, &link.capability) {
                return Ok(Decision::Deny(DenyReason::Delegation(err)));
            }
        }
        parent = Some(&link.capability);
    }

    // The leaf is the credential actually being exercised.
    let leaf = &links.last().unwrap().capability;
    if let Some(reason) = check_request(leaf, request, now_unix) {
        return Ok(Decision::Deny(reason));
    }
    Ok(Decision::Allow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Capability, Identity, MemKeyDirectory};

    /// After an unrelated publish moves the generation, a call that confirms
    /// the issuer's key is unchanged records the new generation, so the next
    /// call takes the fast path again (it used to keep the stale one forever).
    #[test]
    fn an_unrelated_publish_does_not_lose_the_fast_path() {
        let owner = Identity::generate("did:mata:owner").unwrap();
        let agent = Did::from("did:agent:bot");
        let dir = MemKeyDirectory::new();
        dir.publish(&owner).unwrap();
        let cap = Capability::grant(
            owner.did().clone(),
            agent.clone(),
            crate::Scope::Collection("notes".into()),
            Ops::READ,
        )
        .unwrap();
        let signed = SignedCapability::sign(cap, &owner).unwrap();
        let mut held = HeldCapability::new(signed);
        let revs = RevocationSet::new();
        let allow = |held: &mut HeldCapability| {
            held.authorize_collection(&agent, "notes", Ops::READ, &dir, 0, &revs)
                .unwrap()
        };
        assert_eq!(allow(&mut held), Decision::Allow);
        assert_eq!(held.verified_generation, dir.generation());

        dir.publish(&Identity::generate("did:mata:someone-else").unwrap())
            .unwrap();
        assert_ne!(held.verified_generation, dir.generation());
        assert_eq!(allow(&mut held), Decision::Allow);
        assert_eq!(held.verified_generation, dir.generation());
        assert_eq!(allow(&mut held), Decision::Allow);
    }
}
