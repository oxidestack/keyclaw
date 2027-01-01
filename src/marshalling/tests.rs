//! Against `tests/fixtures/keycloak-model-schema/vectors.tsv`, what Keycloak 26.5.3's own marshallers wrote.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use infinispan::marshall::schema::{JavaHashCode, Schema};
use infinispan::protostream::{Message, TagWriter, WireType};

use super::field::{Codec, Declared};
use super::*;

const VECTORS: &str = include_str!("../../tests/fixtures/keycloak-model-schema/vectors.tsv");

fn codecs() -> BTreeMap<&'static str, Codec> {
    [
        authentication::codecs(),
        authorization::codecs(),
        cluster::codecs(),
        model::codecs(),
        realm_events::codecs(),
        realm_predicates::codecs(),
        session_events::codecs(),
        session_operations::codecs(),
        sessions::codecs(),
    ]
    .into_iter()
    .flatten()
    .map(|codec| (codec.name, codec))
    .collect()
}

const WRITTEN: &str = include_str!("../../tests/fixtures/keycloak-model-schema/written.tsv");

struct Vector {
    message: &'static str,
    variant: &'static str,
    body: Vec<u8>,
    wrapped: Vec<u8>,
    hash: Option<i32>,
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .map(|line| {
            let mut columns = line.split('\t');
            let mut next = || columns.next().expect("five columns");
            Vector {
                message: next(),
                variant: next(),
                body: hex::decode(next()).unwrap(),
                wrapped: hex::decode(next()).unwrap(),
                hash: next().parse().ok(),
            }
        })
        .collect()
}

/// The declarations of the `.proto`: its messages and enums, without comments and `reserved` lines.
fn parse_proto(proto: &str) -> BTreeMap<String, (u32, Vec<String>)> {
    let mut types = BTreeMap::new();
    // The type ids come in the comments before their declarations.
    let (mut type_id, mut open) = (None, Vec::<(String, u32, Vec<String>)>::new());
    for line in proto.lines().map(str::trim) {
        if let Some(id) = line.strip_prefix("* @TypeId(") {
            type_id = Some(id.trim_end_matches(')').parse().unwrap());
        } else if let Some(name) = line
            .strip_prefix("message ")
            .or_else(|| line.strip_prefix("enum "))
        {
            let name = name.trim_end_matches([' ', '{', '}']);
            let name = match open.last() {
                Some((outer, ..)) => format!("{outer}.{name}"),
                None => name.to_owned(),
            };
            open.push((
                name,
                type_id.take().expect("a type without an id"),
                Vec::new(),
            ));
            if line.ends_with('}') {
                let (name, id, lines) = open.pop().unwrap();
                types.insert(name, (id, lines));
            }
        } else if line == "}" {
            let (name, id, lines) = open.pop().expect("a brace too many");
            types.insert(name, (id, lines));
        } else if let Some((_, _, lines)) = open.last_mut()
            && let Some(declaration) = line.strip_suffix(';')
            && !declaration.starts_with("reserved ")
        {
            lines.push(declaration.to_owned());
        }
    }
    assert!(open.is_empty());
    types
}

#[test]
fn the_types_are_the_protos() {
    let mut declared: Vec<Declared> = codecs().values().map(|codec| (codec.declared)()).collect();
    declared.extend([
        State::declared(),
        ExecutionStatus::declared(),
        SiteFilter::declared(),
    ]);
    let declared: BTreeMap<String, (u32, Vec<String>)> = declared
        .into_iter()
        .map(|d| (d.name.to_owned(), (d.type_id, d.lines)))
        .collect();
    assert_eq!(declared, parse_proto(KEYCLOAK_MODEL_SCHEMA_PROTO));
}

#[test]
fn every_message_is_registered_under_its_id() {
    let mut schema = Schema::default();
    register(&mut schema).unwrap();
    let registered: BTreeSet<String> = format!("{schema:?}")
        .trim_matches(['{', '}'])
        .split(", ")
        .map(str::to_owned)
        .collect();
    let messages: BTreeSet<String> = codecs()
        .values()
        .map(|c| format!("Id({})", (c.declared)().type_id))
        .collect();
    assert_eq!(messages.len(), 80);
    assert_eq!(registered, messages);
}

#[test]
fn recorded_bytes_are_read_and_written_again() {
    let codecs = codecs();
    let mut sampled = BTreeSet::new();
    for vector in vectors() {
        let what = format!("{} {}", vector.message, vector.variant);
        let codec = &codecs[vector.message];
        let (body, wrapped) =
            (codec.recode)(&vector.body).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(hex::encode(body), hex::encode(&vector.body), "{what}");
        assert_eq!(
            hex::encode(wrapped.as_bytes()),
            hex::encode(&vector.wrapped),
            "{what} wrapped"
        );
        if vector.variant == "sample" {
            sampled.insert(vector.message);
        }
    }
    assert!(
        sampled.iter().eq(codecs.keys()),
        "a message without a sample vector"
    );
}

/// The values built here, not read from Java's bytes, are the bytes Java's objects of the same content write.
#[test]
fn values_built_here_are_javas() {
    let codecs = codecs();
    let mut written = String::new();
    for vector in vectors() {
        let codec = &codecs[vector.message];
        let (body, wrapped) = match vector.variant {
            "sample" => {
                assert!((codec.is_sample)(&vector.body), "{}", vector.message);
                (codec.sample)()
            }
            "empty" => (codec.empty)(),
            _ => continue,
        };
        // Java's `UserStorageProviderModel` fills in a provider type of its own, so its empty value is not Java's.
        if vector.variant != "empty" || vector.message != "UserStorageProviderModel" {
            assert_eq!(
                hex::encode(body),
                hex::encode(&vector.body),
                "{}",
                vector.message
            );
        }
        writeln!(
            written,
            "{}\t{}\t{}",
            vector.message,
            vector.variant,
            hex::encode(wrapped.as_bytes())
        )
        .unwrap();
    }
    // What `record.sh --check` has Java read.
    if let Ok(dir) = std::env::var("KEYCLOAK_RS_DUMP") {
        std::fs::write(std::path::Path::new(&dir).join("written.tsv"), &written).unwrap();
    }
    assert!(
        written == WRITTEN,
        "written.tsv is not what is written here: run with KEYCLOAK_RS_DUMP=<dir> and copy it"
    );
}

#[test]
fn keys_hash_as_javas_records() {
    let mut checked = 0;
    for vector in vectors() {
        let hash = match vector.message {
            "ClientSessionKey" => ClientSessionKey::from_bytes(&vector.body)
                .unwrap()
                .java_hash_code(),
            "EmbeddedClientSessionKey" => EmbeddedClientSessionKey::from_bytes(&vector.body)
                .unwrap()
                .java_hash_code(),
            "LoginFailureKey" => LoginFailureKey::from_bytes(&vector.body)
                .unwrap()
                .java_hash_code(),
            _ => continue,
        };
        assert_eq!(
            Some(hash),
            vector.hash,
            "{} {}",
            vector.message,
            vector.variant
        );
        checked += 1;
    }
    assert!(checked >= 9);
}

#[test]
fn wrapped_content_opens_as_its_type() {
    let wrapper = SessionEntityWrapper::sample();
    let entity = wrapper.entity_ps.unwrap();
    assert_eq!(entity.type_id().unwrap(), 65602);
    assert_eq!(
        entity.unwrap::<UserSessionEntity>().unwrap(),
        UserSessionEntity::sample()
    );
    assert!(entity.unwrap::<LockEntry>().is_err());
    assert!(Wrapped::default().unwrap::<LockEntry>().is_err());
}

#[test]
fn an_unknown_field_is_skipped_and_an_unknown_constant_is_null() {
    let mut w = TagWriter::new();
    w.write_enum(12, 99);
    w.write_string(99, "later");
    w.write_int32(8, 5);
    let session = UserSessionEntity::from_bytes(&w.into_bytes()).unwrap();
    assert_eq!(
        session,
        UserSessionEntity {
            started: 5,
            ..Default::default()
        }
    );
}

/// Every message's recorded bytes cut short at every point and with every byte changed: an error or a value, never
/// a panic.
#[test]
fn truncated_and_changed_bytes_do_not_panic() {
    let codecs = codecs();
    for vector in vectors().into_iter().filter(|v| v.variant == "sample") {
        let recode = codecs[vector.message].recode;
        for end in 0..vector.body.len() {
            let _ = recode(&vector.body[..end]);
        }
        let mut bytes = vector.body.clone();
        for at in 0..bytes.len() {
            let was = bytes[at];
            for byte in [0, 1, 0x0a, 0x7f, 0x80, 0xff, was ^ 0x07] {
                bytes[at] = byte;
                let _ = recode(&bytes);
            }
            bytes[at] = was;
        }
    }
}

#[test]
fn hostile_lengths_and_nesting_are_refused() {
    for codec in codecs().values() {
        for number in 1..=15 {
            // A length far beyond the input: refused before anything is allocated for it.
            let mut w = TagWriter::new();
            w.write_tag(number, WireType::LengthDelimited);
            w.write_varint32(i32::MAX as u32);
            let _ =
                (codec.recode)(&w.into_bytes()).map(|_| panic!("{}: field {number}", codec.name));
        }
        // Groups that never close, skipped without recursion.
        let mut w = TagWriter::new();
        for _ in 0..100_000 {
            w.write_tag(100, WireType::StartGroup);
        }
        assert!((codec.recode)(&w.into_bytes()).is_err(), "{}", codec.name);
    }
}

/// The content of a `WrappedMessage` field stays bytes until it is asked for: asking is where a hostile one is read.
#[test]
fn a_hostile_wrapped_content_is_refused_when_opened() {
    let open = |content: &[u8]| {
        let mut w = TagWriter::new();
        w.write_bytes(2, content);
        let wrapper = SessionEntityWrapper::from_bytes(&w.into_bytes()).unwrap();
        let wrapped = wrapper.entity_ps.expect("field 2");
        let _ = wrapped.type_id();
        wrapped.unwrap::<UserSessionEntity>()
    };

    let mut good = SessionEntityWrapper::sample()
        .entity_ps
        .unwrap()
        .as_bytes()
        .to_vec();
    assert!(open(&good).is_ok());
    for end in 0..good.len() {
        assert!(open(&good[..end]).is_err(), "cut at {end}");
    }
    for at in 0..good.len() {
        let was = good[at];
        for byte in [0, 1, 0x0a, 0x7f, 0x80, 0xff, was ^ 0x07] {
            good[at] = byte;
            let _ = open(&good);
        }
        good[at] = was;
    }

    let envelope = |fields: &dyn Fn(&mut TagWriter)| {
        let mut w = TagWriter::new();
        fields(&mut w);
        w.into_bytes()
    };
    // The content's length far beyond the input, negative, and a varint that never ends.
    for length in [i32::MAX as u32, u32::MAX] {
        let bytes = envelope(&|w| {
            w.write_uint32(19, 65602);
            w.write_tag(17, WireType::LengthDelimited);
            w.write_varint32(length);
        });
        assert!(open(&bytes).is_err(), "length {length}");
    }
    assert!(open(&[0xff; 32]).is_err());
    // A collection that claims more elements than any input holds.
    let claims = envelope(&|w| {
        w.write_uint32(29, 1);
        w.write_uint32(27, i32::MAX as u32);
        w.write_bytes(30, &[]);
    });
    assert!(open(&claims).is_err());
    // Collections nested in each other without an end.
    let mut nested = Vec::new();
    for _ in 0..1_000 {
        nested = envelope(&|w| {
            w.write_uint32(29, 1);
            w.write_uint32(27, 1);
            w.write_bytes(30, &[]);
            w.write_bytes(17, &nested);
        });
    }
    assert!(open(&nested).is_err());
}
