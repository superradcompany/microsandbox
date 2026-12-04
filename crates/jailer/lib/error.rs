use thiserror::Error;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Redacted launch-input failures. Never includes paths, input bytes, or descriptor metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AdmissionError {
    /// The host has no implementation of the required mechanism.
    #[error("required jail admission mechanism is unsupported on this host")]
    Unsupported,
    /// An encoded plan must be nonempty and fit within the bounded input budget.
    #[error("jail plan size is outside the admitted bounds")]
    PlanSize,
    /// A plan was not protected against every content or seal change.
    #[error("jail plan is not immutable")]
    UnsealedPlan,
    /// Inspection, creation, or exact reading of a capability failed.
    #[error("jail capability I/O failed")]
    Io,
    /// The manifest or received set exceeds its fixed cardinality budget.
    #[error("jail descriptor count exceeds the admitted limit")]
    DescriptorCount,
    /// A slot was declared or supplied more than once.
    #[error("jail descriptor slot is duplicated")]
    DuplicateSlot,
    /// The supplied set must equal the declared set, with no omissions or extras.
    #[error("jail descriptor set does not match its manifest")]
    DescriptorSet,
    /// One live descriptor number cannot represent multiple independently owned slots.
    #[error("jail descriptor is supplied more than once")]
    DuplicateDescriptor,
    /// The open object differs from the manifest's pinned identity.
    #[error("jail descriptor identity does not match its manifest")]
    Identity,
    /// A descriptor has the wrong object kind.
    #[error("jail descriptor has an invalid object type")]
    DescriptorType,
    /// The descriptor's flags do not exactly match its grant.
    #[error("jail descriptor access does not match its grant")]
    Access,
    /// All incoming handles must remain close-on-exec until final remapping.
    #[error("jail input descriptor is unexpectedly inheritable")]
    Inheritance,
    /// Credentials differ from the admitted invoking identity or retain host privileges.
    #[error("jail credentials do not match the admitted rootless identity")]
    Credentials,
    /// A credential observation exceeds the supported kernel/transport bound.
    #[error("jail credential observation exceeds the admitted bounds")]
    CredentialSize,
    /// The plan's schema/profile/architecture is not understood by this implementation.
    #[error("jail plan version or profile is unsupported")]
    PlanVersion,
    /// Plan bytes are malformed, noncanonical, truncated, or contain trailing data.
    #[error("jail plan encoding is invalid")]
    PlanEncoding,
    /// A typed collection or string exceeds its domain limit.
    #[error("jail plan field exceeds the admitted bounds")]
    PlanBounds,
    /// Capabilities, identities, destinations, or limits are inconsistent with the profile.
    #[error("jail plan violates the capability policy")]
    PlanPolicy,
    /// Immutable inputs must have kernel-enforced content, length, and seal protection.
    #[error("jail immutable input is not protected against mutation")]
    MutableContent,
    /// The aggregate immutable input exceeds the bounded verification budget.
    #[error("jail immutable content exceeds the admitted byte budget")]
    ContentSize,
    /// An immutable input's bytes do not match its admitted SHA-256 digest.
    #[error("jail immutable content digest does not match its manifest")]
    ContentDigest,
}
