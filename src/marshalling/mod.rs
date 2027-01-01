//! `org.keycloak.marshalling`: the ProtoStream messages of Keycloak 26.5.3's `KeycloakModelSchema`, what session
//! entities, authentication sessions, login failures and cluster events are on the wire between Infinispan nodes.
//! [`KEYCLOAK_MODEL_SCHEMA_PROTO`] is the schema as Keycloak's jar ships it; each message in it is a type here, with
//! the codec infinispan-rs runs, and [`register`] puts them all in a cache's user schema.
//!
//! Every field of a message is written as the generated Java marshaller writes it, checked against what Keycloak's own
//! classes wrote (`tests/fixtures/keycloak-model-schema/`). Keys and maps keep the order of the wire, so a value read
//! and written again is the same bytes. Java's readers require more than the schema says: most events refuse an
//! absent id, and that is the business of whoever builds the value.

#[macro_use]
mod field;

mod authentication;
mod authorization;
mod cluster;
mod model;
mod realm_events;
mod realm_predicates;
mod session_events;
mod session_operations;
mod sessions;

#[cfg(test)]
mod tests;

pub use authentication::*;
pub use authorization::*;
pub use cluster::*;
pub use field::Wrapped;
pub use model::*;
pub use realm_events::*;
pub use realm_predicates::*;
pub use session_events::*;
pub use session_operations::*;
pub use sessions::*;

use infinispan::marshall::schema::{JavaHashCode, Schema};

/// `KeycloakModelSchema.proto`, as `keycloak-model-infinispan-26.5.3.jar` ships it.
pub const KEYCLOAK_MODEL_SCHEMA_PROTO: &str = include_str!("KeycloakModelSchema.proto");

/// Registers every message of the schema, the keys with the `hashCode` their segment is chosen by.
pub fn register(schema: &mut Schema) -> infinispan::marshall::Result<()> {
    authentication::register(schema)?;
    authorization::register(schema)?;
    cluster::register(schema)?;
    model::register(schema)?;
    realm_events::register(schema)?;
    realm_predicates::register(schema)?;
    session_events::register(schema)?;
    session_operations::register(schema)?;
    sessions::register(schema)?;
    schema.key::<ClientSessionKey>()?;
    schema.key::<EmbeddedClientSessionKey>()?;
    schema.key::<LoginFailureKey>()
}

/// `String.hashCode()`, 0 for null.
fn string_hash(value: Option<&str>) -> i32 {
    value.map_or(0, |s| {
        s.encode_utf16().fold(0i32, |h, unit| {
            h.wrapping_mul(31).wrapping_add(i32::from(unit))
        })
    })
}

/// The `hashCode` of a Java record of two strings.
fn record_hash(first: &Option<String>, second: &Option<String>) -> i32 {
    string_hash(first.as_deref())
        .wrapping_mul(31)
        .wrapping_add(string_hash(second.as_deref()))
}

impl JavaHashCode for ClientSessionKey {
    fn java_hash_code(&self) -> i32 {
        record_hash(&self.user_session_id, &self.client_id)
    }
}

impl JavaHashCode for EmbeddedClientSessionKey {
    fn java_hash_code(&self) -> i32 {
        record_hash(&self.user_session_id, &self.client_id)
    }
}

impl JavaHashCode for LoginFailureKey {
    fn java_hash_code(&self) -> i32 {
        record_hash(&self.realm_id, &self.user_id)
    }
}
