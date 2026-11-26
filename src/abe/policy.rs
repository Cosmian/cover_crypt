mod access_policy;
mod access_structure;
mod attribute;
mod dimension;
mod rights;

#[cfg(any(test, feature = "test-utils"))]
mod tests;

#[cfg(feature = "test-utils")]
pub use access_structure::omega_size;

pub use access_policy::{AccessPolicy, BROADCAST, Name, NameRef};
pub use access_structure::AccessStructure;
pub use attribute::{
    EncryptionStatus, HybridizationStatus, QualifiedAttribute,
};
pub use dimension::{Attribute, Dimension};
pub use rights::Right;

#[cfg(any(test, feature = "test-utils"))]
pub use tests::gen_structure;
