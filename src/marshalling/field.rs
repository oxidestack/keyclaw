//! How each Rust field type of the table is written and read, as ProtoStream 5.0.14's generated marshallers do it:
//! an absent string, enum or message is not written, a number or boolean always is, a collection is one field per
//! element. Fields a message does not have are skipped.

use infinispan::protostream::types::Uuid;
use infinispan::protostream::wrapped::Value;
use infinispan::protostream::{Error, Message, Result, TagReader, TagWriter, TypeRef, WireType};

/// `WrappedMessage`: a message that carries its own type, as the encoding of the envelope. Its content is read when
/// [`Wrapped::unwrap`] asks for it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Wrapped(Box<[u8]>);

impl Wrapped {
    /// `message` in its envelope.
    pub fn of<M: Message>(message: &M) -> Result<Self> {
        let TypeRef::Id(id) = M::TYPE else {
            return Err(Error::Invalid("a wrapped message needs a type id"));
        };
        let mut w = TagWriter::over(Vec::with_capacity(256));
        w.write_uint32(19, id);
        w.write_message(17, |w| message.encode(w))?;
        Ok(Wrapped(w.into_bytes().into()))
    }

    /// The envelope's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The type id of the content.
    pub fn type_id(&self) -> Result<u32> {
        match Value::from_bytes(&self.0)? {
            Value::Message {
                ty: TypeRef::Id(id),
                ..
            } => Ok(id),
            _ => Err(Error::Invalid("not a wrapped message with a type id")),
        }
    }

    /// The content, if it is an `M`.
    pub fn unwrap<M: Message>(&self) -> Result<M> {
        match Value::from_bytes(&self.0)? {
            Value::Message { ty, body } if ty == M::TYPE => M::from_bytes(&body),
            _ => Err(Error::Invalid("the wrapped message is of another type")),
        }
    }
}

/// One value of a field: a string, an enum constant or a message.
pub(crate) trait Element: Sized {
    const WIRE: WireType;

    /// The type as the `.proto` names it.
    #[cfg(test)]
    const PROTO: &'static str;

    fn put(&self, number: u32, w: &mut TagWriter) -> Result<()>;

    /// `None` for an enum number that names no constant, which Java reads as null.
    fn take(r: &mut TagReader<'_>) -> Result<Option<Self>>;

    /// The value the vector recorder gives a field called `text` (`Record.java`).
    #[cfg(test)]
    fn sample(text: &str) -> Self;

    /// The value it gives the one element of a repeated field.
    #[cfg(test)]
    fn sample_item(name: &str) -> Self {
        Self::sample(name)
    }
}

impl Element for String {
    const WIRE: WireType = WireType::LengthDelimited;
    #[cfg(test)]
    const PROTO: &'static str = "string";

    fn put(&self, number: u32, w: &mut TagWriter) -> Result<()> {
        w.write_string(number, self);
        Ok(())
    }

    fn take(r: &mut TagReader<'_>) -> Result<Option<Self>> {
        Ok(Some(r.read_string()?.into_owned()))
    }

    #[cfg(test)]
    fn sample(text: &str) -> Self {
        text.to_owned()
    }

    #[cfg(test)]
    fn sample_item(name: &str) -> Self {
        format!("{name}-1")
    }
}

impl Element for Uuid {
    const WIRE: WireType = WireType::LengthDelimited;
    #[cfg(test)]
    const PROTO: &'static str = "org.infinispan.protostream.commons.UUID";

    fn put(&self, number: u32, w: &mut TagWriter) -> Result<()> {
        w.write_message(number, |w| self.encode(w))
    }

    fn take(r: &mut TagReader<'_>) -> Result<Option<Self>> {
        r.read_message(Uuid::decode).map(Some)
    }

    #[cfg(test)]
    fn sample(_: &str) -> Self {
        Uuid {
            most_significant_bits: 0x0123_4567_89ab_cdef,
            least_significant_bits: 0xfedc_ba98_7654_3210,
        }
    }
}

impl Element for Wrapped {
    const WIRE: WireType = WireType::LengthDelimited;
    #[cfg(test)]
    const PROTO: &'static str = "org.infinispan.protostream.WrappedMessage";

    fn put(&self, number: u32, w: &mut TagWriter) -> Result<()> {
        w.write_bytes(number, &self.0);
        Ok(())
    }

    fn take(r: &mut TagReader<'_>) -> Result<Option<Self>> {
        Ok(Some(Wrapped(r.read_bytes()?.into())))
    }

    #[cfg(test)]
    fn sample(text: &str) -> Self {
        if text == "entityPS" {
            Wrapped::of(&super::UserSessionEntity::sample()).unwrap()
        } else {
            Wrapped::of(&super::ClientAddedEvent::sample()).unwrap()
        }
    }
}

/// A field of a message: how many values it holds and how each is framed.
pub(crate) trait Field: Default {
    const WIRE: WireType;

    fn write(&self, number: u32, w: &mut TagWriter) -> Result<()>;

    /// Reads one occurrence of the field.
    fn read(&mut self, r: &mut TagReader<'_>) -> Result<()>;

    /// The declaration's type, as the `.proto` spells it.
    #[cfg(test)]
    fn proto() -> String;

    #[cfg(test)]
    fn sample_field(number: u32, name: &str) -> Self;
}

macro_rules! number {
    ($ty:ty, $proto:literal, $write:ident, $read:ident, $sample:expr) => {
        impl Field for $ty {
            const WIRE: WireType = WireType::Varint;

            fn write(&self, number: u32, w: &mut TagWriter) -> Result<()> {
                w.$write(number, *self);
                Ok(())
            }

            fn read(&mut self, r: &mut TagReader<'_>) -> Result<()> {
                *self = r.$read()?;
                Ok(())
            }

            #[cfg(test)]
            fn proto() -> String {
                $proto.to_owned()
            }

            #[cfg(test)]
            fn sample_field(number: u32, _: &str) -> Self {
                let sample: fn(u32) -> $ty = $sample;
                sample(number)
            }
        }
    };
}

number!(i32, "int32", write_int32, read_int32, |n| n as i32 * 1000
    + 7);
number!(i64, "int64", write_int64, read_int64, |n| i64::from(n)
    * 10_000_000_000
    + 3);
number!(bool, "bool", write_bool, read_bool, |_| true);

impl<T: Element> Field for Option<T> {
    const WIRE: WireType = T::WIRE;

    fn write(&self, number: u32, w: &mut TagWriter) -> Result<()> {
        match self {
            Some(value) => value.put(number, w),
            None => Ok(()),
        }
    }

    fn read(&mut self, r: &mut TagReader<'_>) -> Result<()> {
        *self = T::take(r)?;
        Ok(())
    }

    #[cfg(test)]
    fn proto() -> String {
        T::PROTO.to_owned()
    }

    #[cfg(test)]
    fn sample_field(_: u32, name: &str) -> Self {
        Some(T::sample(name))
    }
}

/// A repeated field: a Java list or set, in the order of the wire.
impl<T: Element> Field for Vec<T> {
    const WIRE: WireType = T::WIRE;

    fn write(&self, number: u32, w: &mut TagWriter) -> Result<()> {
        self.iter().try_for_each(|value| value.put(number, w))
    }

    fn read(&mut self, r: &mut TagReader<'_>) -> Result<()> {
        self.extend(T::take(r)?);
        Ok(())
    }

    #[cfg(test)]
    fn proto() -> String {
        format!("repeated {}", T::PROTO)
    }

    #[cfg(test)]
    fn sample_field(_: u32, name: &str) -> Self {
        vec![T::sample_item(name)]
    }
}

/// A map: one entry message (key 1, value 2) for each pair, in the order of the wire, which is the Java map's
/// iteration order. A key read twice is kept twice; the last one is the one Java's map holds.
impl<T: Element> Field for Vec<(String, T)> {
    const WIRE: WireType = WireType::LengthDelimited;

    fn write(&self, number: u32, w: &mut TagWriter) -> Result<()> {
        self.iter().try_for_each(|(key, value)| {
            w.write_message(number, |w| {
                w.write_string(1, key);
                value.put(2, w)
            })
        })
    }

    fn read(&mut self, r: &mut TagReader<'_>) -> Result<()> {
        let entry = r.read_message(|r| {
            let (mut key, mut value) = (None, None);
            loop {
                let tag = r.read_tag()?;
                if tag == const { WireType::LengthDelimited.tag(1) } {
                    key = String::take(r)?;
                } else if tag == const { T::WIRE.tag(2) } {
                    value = T::take(r)?;
                } else if tag == 0 || !r.skip_field(tag)? {
                    return Ok(key.zip(value));
                }
            }
        })?;
        self.push(entry.ok_or(Error::Invalid("a map entry without its key or value"))?);
        Ok(())
    }

    #[cfg(test)]
    fn proto() -> String {
        format!("map<string, {}>", T::PROTO)
    }

    #[cfg(test)]
    fn sample_field(_: u32, name: &str) -> Self {
        vec![(format!("{name}-key"), T::sample(&format!("{name}-value")))]
    }
}

/// The enums of the schema: `type id, Name, "proto name" { number Variant "CONSTANT" }`.
macro_rules! enumeration {
    ($(#[$doc:meta])* $id:literal $name:ident $proto:literal { $($number:literal $variant:ident $constant:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $(#[doc = $constant] $variant = $number),+
        }

        impl $name {
            /// The type id.
            pub const TYPE_ID: u32 = $id;

            /// The constant of a protobuf number.
            pub fn from_number(number: i32) -> Option<Self> {
                match number {
                    $($number => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl $crate::marshalling::field::Element for $name {
            const WIRE: infinispan::protostream::WireType = infinispan::protostream::WireType::Varint;
            #[cfg(test)]
            const PROTO: &'static str = $proto;

            fn put(&self, number: u32, w: &mut infinispan::protostream::TagWriter) -> infinispan::protostream::Result<()> {
                w.write_enum(number, *self as i32);
                Ok(())
            }

            fn take(r: &mut infinispan::protostream::TagReader<'_>) -> infinispan::protostream::Result<Option<Self>> {
                Ok(Self::from_number(r.read_enum()?))
            }

            /// The last constant, as the recorder takes it.
            #[cfg(test)]
            fn sample(_: &str) -> Self {
                [$(Self::$variant),+].into_iter().last().unwrap()
            }
        }

        #[cfg(test)]
        impl $name {
            pub(crate) fn declared() -> $crate::marshalling::field::Declared {
                $crate::marshalling::field::Declared {
                    name: $proto,
                    type_id: $id,
                    lines: vec![$(format!("{} = {}", $constant, $number)),+],
                }
            }
        }
    };
}

/// A type as the table declares it, to compare with the `.proto`.
#[cfg(test)]
#[derive(Debug, PartialEq)]
pub(crate) struct Declared {
    pub name: &'static str,
    pub type_id: u32,
    pub lines: Vec<String>,
}

/// What the tests do with a message named by a string.
#[cfg(test)]
pub(crate) struct Codec {
    pub name: &'static str,
    pub declared: fn() -> Declared,
    /// The body read and written again, and the message in its envelope.
    pub recode: fn(&[u8]) -> Result<(Vec<u8>, Wrapped)>,
    /// Whether the body reads as `sample()`.
    pub is_sample: fn(&[u8]) -> bool,
    pub sample: fn() -> (Vec<u8>, Wrapped),
    pub empty: fn() -> (Vec<u8>, Wrapped),
}

/// The messages of one group. Each line is a field of the `.proto`: `number rust_name "protoName": RustType`, where
/// the Rust type says how the field is declared: `Option<String>` is `string`, `i32` `int32`, `Vec<T>` `repeated`,
/// `Vec<(String, T)>` `map<string, T>`.
macro_rules! messages {
    ($($id:literal $name:ident { $($number:literal $field:ident $proto:literal: $ty:ty,)* })*) => {
        $(
            #[doc = concat!("`keycloak.", stringify!($name), "`.")]
            #[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
            pub struct $name {
                $(#[doc = $proto] pub $field: $ty,)*
            }

            impl infinispan::protostream::Message for $name {
                const TYPE: infinispan::protostream::TypeRef<'static> = infinispan::protostream::TypeRef::Id($id);

                fn encode(&self, w: &mut infinispan::protostream::TagWriter) -> infinispan::protostream::Result<()> {
                    let _ = w;
                    $($crate::marshalling::field::Field::write(&self.$field, $number, w)?;)*
                    Ok(())
                }

                fn decode(r: &mut infinispan::protostream::TagReader<'_>) -> infinispan::protostream::Result<Self> {
                    #[allow(unused_mut)]
                    let mut message = Self::default();
                    loop {
                        let tag = r.read_tag()?;
                        $(
                            if tag == const { <$ty as $crate::marshalling::field::Field>::WIRE.tag($number) } {
                                $crate::marshalling::field::Field::read(&mut message.$field, r)?;
                                continue;
                            }
                        )*
                        if tag == 0 || !r.skip_field(tag)? {
                            return Ok(message);
                        }
                    }
                }

                // One allocation for most messages, where the default grows an empty buffer byte by byte.
                fn to_bytes(&self) -> infinispan::protostream::Result<Vec<u8>> {
                    let mut w = infinispan::protostream::TagWriter::over(Vec::with_capacity(256));
                    self.encode(&mut w)?;
                    Ok(w.into_bytes())
                }
            }

            impl $crate::marshalling::field::Element for $name {
                const WIRE: infinispan::protostream::WireType = infinispan::protostream::WireType::LengthDelimited;
                #[cfg(test)]
                const PROTO: &'static str = stringify!($name);

                fn put(&self, number: u32, w: &mut infinispan::protostream::TagWriter) -> infinispan::protostream::Result<()> {
                    w.write_message(number, |w| infinispan::protostream::Message::encode(self, w))
                }

                fn take(r: &mut infinispan::protostream::TagReader<'_>) -> infinispan::protostream::Result<Option<Self>> {
                    r.read_message(<Self as infinispan::protostream::Message>::decode).map(Some)
                }

                #[cfg(test)]
                fn sample(_: &str) -> Self {
                    Self::sample()
                }
            }

            #[cfg(test)]
            impl $name {
                pub(crate) fn sample() -> Self {
                    Self { $($field: $crate::marshalling::field::Field::sample_field($number, $proto),)* }
                }
            }
        )*

        /// Registers the group's messages.
        pub(crate) fn register(schema: &mut infinispan::marshall::schema::Schema) -> infinispan::marshall::Result<()> {
            $(schema.message::<$name>()?;)*
            Ok(())
        }

        #[cfg(test)]
        pub(crate) fn codecs() -> Vec<$crate::marshalling::field::Codec> {
            use infinispan::protostream::Message as _;
            vec![$($crate::marshalling::field::Codec {
                name: stringify!($name),
                declared: || $crate::marshalling::field::Declared {
                    name: stringify!($name),
                    type_id: $id,
                    lines: vec![$(format!(
                        "{} {} = {}",
                        <$ty as $crate::marshalling::field::Field>::proto(),
                        $proto,
                        $number
                    ),)*],
                },
                recode: |bytes| {
                    let message = $name::from_bytes(bytes)?;
                    Ok((message.to_bytes()?, $crate::marshalling::field::Wrapped::of(&message)?))
                },
                is_sample: |bytes| $name::from_bytes(bytes) == Ok($name::sample()),
                sample: || {
                    let message = $name::sample();
                    (message.to_bytes().unwrap(), $crate::marshalling::field::Wrapped::of(&message).unwrap())
                },
                empty: || {
                    let message = $name::default();
                    (message.to_bytes().unwrap(), $crate::marshalling::field::Wrapped::of(&message).unwrap())
                },
            }),*]
        }
    };
}
