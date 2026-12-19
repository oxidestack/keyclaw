//! `ClientData.decodeClientDataFromParameter` (`server-spi-private/.../protocol/ClientData.java:100`): the
//! `client_data` parameter as `Base64Url.decode` and `JsonSerialization.readValue(bytes, ClientData.class)` read it,
//! with the exception message `SessionCodeChecks` puts in the event's `reason` (`SessionCodeChecks.java:184`).
//!
//! The reading is the shared Jackson engine (`admin::json::jackson`) over a model of `ClientData`: its failures are the
//! engine's, the values of a body it accepts come from the engine's lexer (`string_members`).

use crate::json::jackson::{self, Class, Mode, Model};

const CLASS: &str = "org.keycloak.protocol.ClientData";
const STRING: &str = "java.lang.String";

/// `ClientData`: no `@JsonIgnoreProperties`; the known properties in Jackson's order as its messages list them.
static MODEL: Model = Model {
    root: CLASS,
    classes: &[Class {
        fq: CLASS,
        mode: Mode::Strict,
        from_string: false,
        props: &[
            ("st", STRING),
            ("rt", STRING),
            ("ru", STRING),
            ("rm", STRING),
        ],
    }],
    enums: &[],
};

/// The fields of `ClientData` (`ru`, `rt`, `rm`, `st`).
#[derive(Default, Debug, PartialEq)]
pub struct ClientData {
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub response_mode: Option<String>,
    pub state: Option<String>,
}

/// `decodeClientDataFromParameter`: `None` for a blank parameter or a JSON `null`, else the data or the exception's
/// message.
pub fn decode(param: &str) -> Result<Option<ClientData>, String> {
    // `ObjectUtil.isBlank`: `trim()` drops every character up to U+0020.
    if param.chars().all(|c| c <= ' ') {
        return Ok(None);
    }
    let bytes = crate::oidc::client_jws::java_b64url_decode(param).map_err(|e| {
        e.strip_prefix("java.lang.IllegalArgumentException: ")
            .or_else(|| e.strip_prefix("java.lang.ArrayIndexOutOfBoundsException: "))
            .unwrap_or(&e)
            .to_owned()
    })?;
    if let Some(text) = jackson::exception(&bytes, &MODEL) {
        // `toString()` is the class, then the message `getMessage()` returns.
        return Err(text
            .split_once(": ")
            .map_or(text.as_str(), |(_, message)| message)
            .to_owned());
    }
    let text =
        jackson::decoded(&bytes).unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned());
    let Some(members) = jackson::string_members(&text) else {
        return Ok(None);
    };
    let mut data = ClientData::default();
    for (name, value) in members {
        let slot = match name.as_str() {
            "ru" => &mut data.redirect_uri,
            "rt" => &mut data.response_type,
            "rm" => &mut data.response_mode,
            _ => &mut data.state,
        };
        *slot = value;
    }
    Ok(Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str =
        "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled)";

    fn b64(s: &[u8]) -> String {
        crate::crypto::b64url(s)
    }

    fn reason(raw: &str) -> String {
        decode(&b64(raw.as_bytes()))
            .unwrap_err()
            .replace(SOURCE, "@")
    }

    #[test]
    fn values_as_jackson_reads_them() {
        assert_eq!(decode("").unwrap(), None);
        assert_eq!(decode("  ").unwrap(), None);
        assert_eq!(decode(&b64(b"null")).unwrap(), None);
        let d = decode(&b64(
            br#"{"ru":"http://x","rt":"code","st":1,"rm":null} trailing"#,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(d.redirect_uri.as_deref(), Some("http://x"));
        assert_eq!(d.response_type.as_deref(), Some("code"));
        assert_eq!(d.state.as_deref(), Some("1"));
        assert_eq!(d.response_mode, None);
    }

    /// The reasons 26.5.3 gave for these inputs (recorded by hand against the oracle).
    #[test]
    fn reasons_as_the_oracle_words_them() {
        let cases: &[(&str, &str)] = &[
            (
                "abc",
                "Unrecognized token 'abc': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at @; line: 1, column: 4]",
            ),
            (
                "[1]",
                "Cannot deserialize value of type `org.keycloak.protocol.ClientData` from Array value (token `JsonToken.START_ARRAY`)\n at @; line: 1, column: 1]",
            ),
            (
                r#"{"x":1}"#,
                "Unrecognized field \"x\" (class org.keycloak.protocol.ClientData), not marked as ignorable (4 known properties: \"st\", \"rt\", \"ru\", \"rm\"])\n at @; line: 1, column: 7] (through reference chain: org.keycloak.protocol.ClientData[\"x\"])",
            ),
            (
                r#"{"ru":"#,
                "Unexpected end-of-input within/between Object entries\n at @; line: 1, column: 7]",
            ),
            (
                r#"{"ru":[1]}"#,
                "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at @; line: 1, column: 7] (through reference chain: org.keycloak.protocol.ClientData[\"ru\"])",
            ),
            (
                "1",
                "Cannot construct instance of `org.keycloak.protocol.ClientData` (although at least one Creator exists): no int/Int-argument constructor/factory method to deserialize from Number value (1)\n at @; line: 1, column: 1]",
            ),
            (
                r#""s""#,
                "Cannot construct instance of `org.keycloak.protocol.ClientData` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('s')\n at @; line: 1, column: 1]",
            ),
            (
                " ",
                "No content to map due to end-of-input\n at @; line: 1]",
            ),
            (
                "{",
                "Unexpected end-of-input: expected close marker for Object (start marker at @; line: 1, column: 1])\n at @; line: 1, column: 2]",
            ),
            (
                r#"{"ru":"a",}"#,
                "Unexpected character ('}' (code 125)): was expecting double-quote to start field name\n at @; line: 1, column: 11]",
            ),
            (
                "{'ru':1}",
                "Unexpected character (''' (code 39)): was expecting double-quote to start field name\n at @; line: 1, column: 2]",
            ),
            (
                "tru",
                "Unrecognized token 'tru': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at @; line: 1, column: 4]",
            ),
            (
                r#"{"ru""#,
                "Unexpected end-of-input within/between Object entries\n at @; line: 1, column: 6]",
            ),
            (
                r#"{"ru" x"#,
                "Unexpected character ('x' (code 120)): was expecting a colon to separate field name and value\n at @; line: 1, column: 7]",
            ),
            (
                r#"{"ru":"a" x"#,
                "Unexpected character ('x' (code 120)): was expecting comma to separate Object entries\n at @; line: 1, column: 11]",
            ),
            (
                r#"{"ru":"a","#,
                "Unexpected end-of-input within/between Object entries\n at @; line: 1, column: 11]",
            ),
            (
                r#"{"ru":"a""#,
                "Unexpected end-of-input: expected close marker for Object (start marker at @; line: 1, column: 1])\n at @; line: 1, column: 10]",
            ),
            (
                r#"{"ru":"ab"#,
                "Unexpected end-of-input in VALUE_STRING\n at @; line: 1, column: 10] (through reference chain: org.keycloak.protocol.ClientData[\"ru\"])",
            ),
            (
                r#"{"r"#,
                "Unexpected end-of-input in field name\n at @; line: 1, column: 4]",
            ),
            (
                "true",
                "Cannot construct instance of `org.keycloak.protocol.ClientData` (although at least one Creator exists): no boolean/Boolean-argument constructor/factory method to deserialize from boolean value (true)\n at @; line: 1, column: 1]",
            ),
            (
                r#""""#,
                "Cannot coerce empty String (\"\") to `org.keycloak.protocol.ClientData` value (but could if coercion was enabled using `CoercionConfig`)\n at @; line: 1, column: 1]",
            ),
            (
                r#"{"ru":{}}"#,
                "Cannot deserialize value of type `java.lang.String` from Object value (token `JsonToken.START_OBJECT`)\n at @; line: 1, column: 7] (through reference chain: org.keycloak.protocol.ClientData[\"ru\"])",
            ),
            (
                r#"  {"x":"abc"}"#,
                "Unrecognized field \"x\" (class org.keycloak.protocol.ClientData), not marked as ignorable (4 known properties: \"st\", \"rt\", \"ru\", \"rm\"])\n at @; line: 1, column: 9] (through reference chain: org.keycloak.protocol.ClientData[\"x\"])",
            ),
            (
                "{\n\"x\":true}",
                "Unrecognized field \"x\" (class org.keycloak.protocol.ClientData), not marked as ignorable (4 known properties: \"st\", \"rt\", \"ru\", \"rm\"])\n at @; line: 2, column: 9] (through reference chain: org.keycloak.protocol.ClientData[\"x\"])",
            ),
            (
                r#"{"ru":1.50,"x":[1]}"#,
                "Unrecognized field \"x\" (class org.keycloak.protocol.ClientData), not marked as ignorable (4 known properties: \"st\", \"rt\", \"ru\", \"rm\"])\n at @; line: 1, column: 17] (through reference chain: org.keycloak.protocol.ClientData[\"x\"])",
            ),
            (
                r#"{"ru":}"#,
                "Unexpected character ('}' (code 125)): expected a value\n at @; line: 1, column: 7]",
            ),
            (
                r#"{"ru":"a"]"#,
                "Unexpected close marker ']': expected '}' (for Object starting at @; line: 1, column: 1])\n at @; line: 1, column: 10]",
            ),
            (
                "[",
                "Cannot deserialize value of type `org.keycloak.protocol.ClientData` from Array value (token `JsonToken.START_ARRAY`)\n at @; line: 1, column: 1]",
            ),
            (
                "truex",
                "Unrecognized token 'truex': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at @; line: 1, column: 6]",
            ),
            (
                "1x",
                "Unexpected character ('x' (code 120)): Expected space separating root-level values\n at @; line: 1, column: 2]",
            ),
            (
                "01",
                "Invalid numeric value: Leading zeroes not allowed\n at @; line: 1, column: 2]",
            ),
            (
                "{\"ru\":\"a\nb\"}",
                "Illegal unquoted character ((CTRL-CHAR, code 10)): has to be escaped using backslash to be included in string value\n at @; line: 1, column: 9] (through reference chain: org.keycloak.protocol.ClientData[\"ru\"])",
            ),
            (
                r#"{"x":{"a":1}}"#,
                "Unrecognized field \"x\" (class org.keycloak.protocol.ClientData), not marked as ignorable (4 known properties: \"st\", \"rt\", \"ru\", \"rm\"])\n at @; line: 1, column: 7] (through reference chain: org.keycloak.protocol.ClientData[\"x\"])",
            ),
            (
                "12345678901",
                "Cannot construct instance of `org.keycloak.protocol.ClientData` (although at least one Creator exists): no long/Long-argument constructor/factory method to deserialize from Number value (12345678901)\n at @; line: 1, column: 1]",
            ),
            (
                "1.5",
                "Cannot construct instance of `org.keycloak.protocol.ClientData` (although at least one Creator exists): no double/Double-argument constructor/factory method to deserialize from Number value (1.5)\n at @; line: 1, column: 1]",
            ),
            (
                "nul",
                "Unrecognized token 'nul': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at @; line: 1, column: 4]",
            ),
            (
                r#"{"ru":"\q"}"#,
                "Unrecognized character escape 'q' (code 113)\n at @; line: 1, column: 9] (through reference chain: org.keycloak.protocol.ClientData[\"ru\"])",
            ),
            (
                "{\"ru\":\"\u{e9}\",\"x\":1}",
                "Unrecognized field \"x\" (class org.keycloak.protocol.ClientData), not marked as ignorable (4 known properties: \"st\", \"rt\", \"ru\", \"rm\"])\n at @; line: 1, column: 17] (through reference chain: org.keycloak.protocol.ClientData[\"x\"])",
            ),
        ];
        for (raw, want) in cases {
            assert_eq!(&reason(raw), want, "input {raw:?}");
        }
    }

    #[test]
    fn base64_reasons() {
        let r = |p: &str| decode(p).unwrap_err().replace(SOURCE, "@");
        assert_eq!(r("!!!"), "Illegal base64 character 21");
        assert_eq!(r("YW.J"), "Illegal base64 character 2e");
        assert_eq!(
            r("Y"),
            "Input byte[] should at least have 2 bytes for base64 bytes"
        );
        assert_eq!(
            r("YWJ"),
            "Unrecognized token 'ab': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at @; line: 1, column: 3]"
        );
        assert_eq!(
            r("YWJj="),
            "Unrecognized token 'abc': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at @; line: 1, column: 4]"
        );
        assert_eq!(
            r("YW+J"),
            "Invalid UTF-8 start byte 0x89\n at @; line: 1, column: 4]"
        );
    }
}
