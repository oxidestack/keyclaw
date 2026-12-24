//! `RunOnServerRealmResourceProvider` (`keycloak-test-framework-remote-providers` 26.5.3), the realm resource
//! `testing-run-on-server`: the test sends a serialized lambda (`FetchOnServer` / `RunOnServer`, base64 of Java
//! serialization); Keycloak loads its classes from the test's class server, runs it with a `KeycloakSession` and
//! answers 200 with the result as JSON, 204 when there is none, or 200 `EXCEPTION:<base64 of the serialized
//! Throwable>` when anything fails.
//!
//! keyclaw runs no Java. It reads the stream without loading classes ([`crate::java::jser`]) and runs natively the
//! lambdas of upstream's test helpers it recognises (by capturing class and synthetic method name, which are fixed
//! by the tests JAR of 26.5.3); for any other lambda it answers as the provider does when the test's class cannot be
//! loaded: `RuntimeException(ClassNotFoundException(<class>))`, the first class of the stream outside the server's
//! class path. The serialized exceptions are the JVM's own bytes (Temurin 21, `SerializationUtil.encodeException`)
//! with empty stack traces: the server's frames are the only part left out.

use base64::Engine;

use super::boxed;
use super::timeoffset::json;
use crate::http1::{Request, Response};
use crate::java::jser::{self, ReadError, Value};
use crate::realm::Realm;

pub const ID: &str = "testing-run-on-server";

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;

// `SerializationUtil.encodeException` of, in order: `new RuntimeException(new ClassNotFoundException(s))`,
// `new NullPointerException()`, `new RuntimeException(new EOFException())`,
// `new RuntimeException(new StreamCorruptedException(s))`, `new IllegalArgumentException(s)`, every stack trace
// emptied, `s` = "@@0@@" (filled by `jser::fill`), without the "EXCEPTION:" prefix.
pub(super) const CLASS_NOT_FOUND: &str = "rO0ABXNyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAgamF2YS5sYW5nLkNsYXNzTm90Rm91bmRFeGNlcHRpb25/Ws1mPtQgjgMAAUwAAmV4cQB+AAN4cgAmamF2YS5sYW5nLlJlZmxlY3RpdmVPcGVyYXRpb25FeGNlcHRpb24AAAAAB1vNFQIAAHhxAH4AAXB0AAVAQDBAQHVyAB5bTGphdmEubGFuZy5TdGFja1RyYWNlRWxlbWVudDsCRio8PP0iOQIAAHhwAAAAAHNyAB9qYXZhLnV0aWwuQ29sbGVjdGlvbnMkRW1wdHlMaXN0ergXtDynnt4CAAB4cHhweHQAJ2phdmEubGFuZy5DbGFzc05vdEZvdW5kRXhjZXB0aW9uOiBAQDBAQHVxAH4ADAAAAABxAH4AD3g=";
const NULL_POINTER: &str = "rO0ABXNyAB5qYXZhLmxhbmcuTnVsbFBvaW50ZXJFeGNlcHRpb25HpaGO/zHhuAIAAHhyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBxAH4ACHB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4";
pub(super) const EOF: &str = "rO0ABXNyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAUamF2YS5pby5FT0ZFeGNlcHRpb25ZSaf3a1PsQQIAAHhyABNqYXZhLmlvLklPRXhjZXB0aW9ubIBzZGUl8KsCAAB4cQB+AAFxAH4ACnB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4dAAUamF2YS5pby5FT0ZFeGNlcHRpb251cQB+AAsAAAAAcQB+AA54";
pub(super) const STREAM_CORRUPTED: &str = "rO0ABXNyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAgamF2YS5pby5TdHJlYW1Db3JydXB0ZWRFeGNlcHRpb258rAKWhjnzwgIAAHhyAB1qYXZhLmlvLk9iamVjdFN0cmVhbUV4Y2VwdGlvbmTD5GuNOfvfAgAAeHIAE2phdmEuaW8uSU9FeGNlcHRpb25sgHNkZSXwqwIAAHhxAH4AAXEAfgALdAAFQEAwQEB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4dAAnamF2YS5pby5TdHJlYW1Db3JydXB0ZWRFeGNlcHRpb246IEBAMEBAdXEAfgANAAAAAHEAfgAQeA==";
const ILLEGAL_ARGUMENT: &str = "rO0ABXNyACJqYXZhLmxhbmcuSWxsZWdhbEFyZ3VtZW50RXhjZXB0aW9utYlz031mj7wCAAB4cgAaamF2YS5sYW5nLlJ1bnRpbWVFeGNlcHRpb26eXwZHCjSD5QIAAHhyABNqYXZhLmxhbmcuRXhjZXB0aW9u0P0fPho7HMQCAAB4cgATamF2YS5sYW5nLlRocm93YWJsZdXGNSc5d7jLAwAETAAFY2F1c2V0ABVMamF2YS9sYW5nL1Rocm93YWJsZTtMAA1kZXRhaWxNZXNzYWdldAASTGphdmEvbGFuZy9TdHJpbmc7WwAKc3RhY2tUcmFjZXQAHltMamF2YS9sYW5nL1N0YWNrVHJhY2VFbGVtZW50O0wAFHN1cHByZXNzZWRFeGNlcHRpb25zdAAQTGphdmEvdXRpbC9MaXN0O3hwcQB+AAh0AAVAQDBAQHVyAB5bTGphdmEubGFuZy5TdGFja1RyYWNlRWxlbWVudDsCRio8PP0iOQIAAHhwAAAAAHNyAB9qYXZhLnV0aWwuQ29sbGVjdGlvbnMkRW1wdHlMaXN0ergXtDynnt4CAAB4cHg=";

/// One of the templates above, filled with `text`, as the provider's answer body.
pub(super) fn exception(template: &str, text: &str) -> String {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(template)
        .expect("template");
    format!(
        "EXCEPTION:{}",
        base64::engine::general_purpose::STANDARD.encode(jser::fill(&bytes, text))
    )
}

/// A template with several placeholders (`@@0@@`, `@@1@@`, ...), filled with `texts`, as the answer body.
pub(super) fn exception_with(template: &str, texts: &[&str]) -> String {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(template)
        .expect("template");
    format!(
        "EXCEPTION:{}",
        base64::engine::general_purpose::STANDARD.encode(jser::fill_all(&bytes, texts))
    )
}

/// `Base64.getMimeDecoder().decode`: characters outside the alphabet are skipped, decoding stops at padding.
pub(super) fn mime_decode(text: &[u8]) -> Vec<u8> {
    let sextet = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut n) = (0u32, 0);
    for &c in text {
        if c == b'=' {
            break;
        }
        let Some(v) = sextet(c) else { continue };
        bits = (bits << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

/// Classes the provider's class loader finds without the test's class server: the JDK's and Keycloak's own (the
/// test framework's server-side providers included), never the tests' or the framework's client side.
fn on_server_class_path(class: &str) -> bool {
    let element = class.trim_start_matches('[');
    let name = match element.strip_prefix('L') {
        Some(n) if class.starts_with('[') => n.trim_end_matches(';'),
        _ if class.starts_with('[') => return true,
        _ => element,
    };
    ["java.", "javax.", "jdk.", "sun."]
        .iter()
        .any(|p| name.starts_with(p))
        || name.starts_with("org.keycloak.testframework.remote.providers.")
        || (name.starts_with("org.keycloak.")
            && !name.starts_with("org.keycloak.tests.")
            && !name.starts_with("org.keycloak.testframework."))
}

/// What a lambda answers: a JSON result, an exception body, or nothing (a `RunOnServer`, or a `null` result: 204).
pub(super) enum Outcome {
    Result(String),
    Exception(String),
    Nothing,
    /// The outcome of a lambda that also set cookies on the request's response (`HttpResponse.setCookieIfAbsent`):
    /// their `Set-Cookie` values, in order, on the answer the inner outcome makes.
    WithCookies(Vec<String>, Box<Outcome>),
}

impl Outcome {
    pub(super) fn of(answer: Answer) -> Outcome {
        match answer {
            Answer::Nothing => Outcome::Nothing,
            Answer::Json(j) => Outcome::Result(j),
            Answer::Thrown(t) => Outcome::Exception(t.body()),
        }
    }
}

// `SerializationUtil.encodeException` of `new AssertionFailedError(s)` (opentest4j 1.3.0, no expected/actual; every
// constructor passes `cause` through `Throwable(String, Throwable)`, so it is `null`, not the error itself) and
// `new AssertionError(s)`, as above.
const ASSERTION_FAILED: &str = "rO0ABXNyACNvcmcub3BlbnRlc3Q0ai5Bc3NlcnRpb25GYWlsZWRFcnJvcgAAAAAAAAABAgACTAAGYWN0dWFsdAAdTG9yZy9vcGVudGVzdDRqL1ZhbHVlV3JhcHBlcjtMAAhleHBlY3RlZHEAfgABeHIAGGphdmEubGFuZy5Bc3NlcnRpb25FcnJvcrptLqv9QT3mAgAAeHIAD2phdmEubGFuZy5FcnJvckUdNlaLgg5WAgAAeHIAE2phdmEubGFuZy5UaHJvd2FibGXVxjUnOXe4ywMABEwABWNhdXNldAAVTGphdmEvbGFuZy9UaHJvd2FibGU7TAANZGV0YWlsTWVzc2FnZXQAEkxqYXZhL2xhbmcvU3RyaW5nO1sACnN0YWNrVHJhY2V0AB5bTGphdmEvbGFuZy9TdGFja1RyYWNlRWxlbWVudDtMABRzdXBwcmVzc2VkRXhjZXB0aW9uc3QAEExqYXZhL3V0aWwvTGlzdDt4cHB0AAVAQDBAQHVyAB5bTGphdmEubGFuZy5TdGFja1RyYWNlRWxlbWVudDsCRio8PP0iOQIAAHhwAAAAAHNyAB9qYXZhLnV0aWwuQ29sbGVjdGlvbnMkRW1wdHlMaXN0ergXtDynnt4CAAB4cHhwcA==";
// `new ArrayIndexOutOfBoundsException(s)`: `Stream.toList().get(i)` past the end ("Index i out of bounds for length n").
const ARRAY_INDEX: &str = "rO0ABXNyAChqYXZhLmxhbmcuQXJyYXlJbmRleE91dE9mQm91bmRzRXhjZXB0aW9uuP/1IVd+pEQCAAB4cgAjamF2YS5sYW5nLkluZGV4T3V0T2ZCb3VuZHNFeGNlcHRpb24DP8Wf2rQrJwIAAHhyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBxAH4ACXQABUBAMEBAdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweA==";
// `new IndexOutOfBoundsException(s)`: `ArrayList.get(i)` past the end (`Objects.checkIndex`).
const INDEX_OUT_OF_BOUNDS: &str = "rO0ABXNyACNqYXZhLmxhbmcuSW5kZXhPdXRPZkJvdW5kc0V4Y2VwdGlvbgM/xZ/atCsnAgAAeHIAGmphdmEubGFuZy5SdW50aW1lRXhjZXB0aW9unl8GRwo0g+UCAAB4cgATamF2YS5sYW5nLkV4Y2VwdGlvbtD9Hz4aOxzEAgAAeHIAE2phdmEubGFuZy5UaHJvd2FibGXVxjUnOXe4ywMABEwABWNhdXNldAAVTGphdmEvbGFuZy9UaHJvd2FibGU7TAANZGV0YWlsTWVzc2FnZXQAEkxqYXZhL2xhbmcvU3RyaW5nO1sACnN0YWNrVHJhY2V0AB5bTGphdmEvbGFuZy9TdGFja1RyYWNlRWxlbWVudDtMABRzdXBwcmVzc2VkRXhjZXB0aW9uc3QAEExqYXZhL3V0aWwvTGlzdDt4cHEAfgAIdAAFQEAwQEB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4";
// `new NoSuchElementException(s)`: `Optional.get()` on an empty optional ("No value present").
const NO_SUCH_ELEMENT: &str = "rO0ABXNyACBqYXZhLnV0aWwuTm9TdWNoRWxlbWVudEV4Y2VwdGlvbl3zQ9XaaTqoAgAAeHIAGmphdmEubGFuZy5SdW50aW1lRXhjZXB0aW9unl8GRwo0g+UCAAB4cgATamF2YS5sYW5nLkV4Y2VwdGlvbtD9Hz4aOxzEAgAAeHIAE2phdmEubGFuZy5UaHJvd2FibGXVxjUnOXe4ywMABEwABWNhdXNldAAVTGphdmEvbGFuZy9UaHJvd2FibGU7TAANZGV0YWlsTWVzc2FnZXQAEkxqYXZhL2xhbmcvU3RyaW5nO1sACnN0YWNrVHJhY2V0AB5bTGphdmEvbGFuZy9TdGFja1RyYWNlRWxlbWVudDtMABRzdXBwcmVzc2VkRXhjZXB0aW9uc3QAEExqYXZhL3V0aWwvTGlzdDt4cHEAfgAIdAAFQEAwQEB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4";
// `new AssertionError()`: JUnit 4's `Assert.fail(null)` (`assertTrue`, `assertFalse`, `assertNotNull` without a
// message), as above.
const ASSERTION_NO_MESSAGE: &str = "rO0ABXNyABhqYXZhLmxhbmcuQXNzZXJ0aW9uRXJyb3K6bS6r/UE95gIAAHhyAA9qYXZhLmxhbmcuRXJyb3JFHTZWi4IOVgIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBxAH4AB3B1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4";
const ASSERTION: &str = "rO0ABXNyABhqYXZhLmxhbmcuQXNzZXJ0aW9uRXJyb3K6bS6r/UE95gIAAHhyAA9qYXZhLmxhbmcuRXJyb3JFHTZWi4IOVgIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBxAH4AB3QABUBAMEBAdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweA==";

// `SerializationUtil.encodeException` of `new ComponentValidationException(s)` (keycloak-server-spi 26.5.3, no
// parameters: an empty `Object[]`), as above.
const COMPONENT_VALIDATION: &str = "rO0ABXNyADNvcmcua2V5Y2xvYWsuY29tcG9uZW50LkNvbXBvbmVudFZhbGlkYXRpb25FeGNlcHRpb27e46oKopmnAgIAAVsACnBhcmFtZXRlcnN0ABNbTGphdmEvbGFuZy9PYmplY3Q7eHIAGmphdmEubGFuZy5SdW50aW1lRXhjZXB0aW9unl8GRwo0g+UCAAB4cgATamF2YS5sYW5nLkV4Y2VwdGlvbtD9Hz4aOxzEAgAAeHIAE2phdmEubGFuZy5UaHJvd2FibGXVxjUnOXe4ywMABEwABWNhdXNldAAVTGphdmEvbGFuZy9UaHJvd2FibGU7TAANZGV0YWlsTWVzc2FnZXQAEkxqYXZhL2xhbmcvU3RyaW5nO1sACnN0YWNrVHJhY2V0AB5bTGphdmEvbGFuZy9TdGFja1RyYWNlRWxlbWVudDtMABRzdXBwcmVzc2VkRXhjZXB0aW9uc3QAEExqYXZhL3V0aWwvTGlzdDt4cHEAfgAJdAAFQEAwQEB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4dXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAA==";

// `SerializationUtil.encodeException` of `new ModelDuplicateException("@@0@@", "username")` (keycloak-server-spi 26.5.3,
// no parameters: null), stack trace emptied, as above.
const MODEL_DUPLICATE_USERNAME: &str = "rO0ABXNyACtvcmcua2V5Y2xvYWsubW9kZWxzLk1vZGVsRHVwbGljYXRlRXhjZXB0aW9u2JV3v7Wwq1wCAAFMABJkdXBsaWNhdGVGaWVsZE5hbWV0ABJMamF2YS9sYW5nL1N0cmluZzt4cgAib3JnLmtleWNsb2FrLm1vZGVscy5Nb2RlbEV4Y2VwdGlvbkR7L/kBQ7DsAgABWwAKcGFyYW1ldGVyc3QAE1tMamF2YS9sYW5nL09iamVjdDt4cgAaamF2YS5sYW5nLlJ1bnRpbWVFeGNlcHRpb26eXwZHCjSD5QIAAHhyABNqYXZhLmxhbmcuRXhjZXB0aW9u0P0fPho7HMQCAAB4cgATamF2YS5sYW5nLlRocm93YWJsZdXGNSc5d7jLAwAETAAFY2F1c2V0ABVMamF2YS9sYW5nL1Rocm93YWJsZTtMAA1kZXRhaWxNZXNzYWdlcQB+AAFbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBxAH4ACnQABUBAMEBAdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHB0AAh1c2VybmFtZQ==";

// `SerializationUtil.encodeException` of `new StorageUnavailableException("@@0@@", new ModelException("@@1@@",
// ce))` where `ce` is a `javax.naming.CommunicationException("@@2@@")` whose root exception is a
// `java.net.UnknownHostException("@@3@@")` (the chain `LDAPQuery.getResultList` throws for an unresolvable
// directory host), stack traces emptied. Generated from the 26.5.3 jars of the oracle image.
const STORAGE_UNAVAILABLE_UNKNOWN_HOST: &str = "rO0ABXNyADBvcmcua2V5Y2xvYWsuc3RvcmFnZS5TdG9yYWdlVW5hdmFpbGFibGVFeGNlcHRpb25t11ra2tK+pQIAAHhyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAib3JnLmtleWNsb2FrLm1vZGVscy5Nb2RlbEV4Y2VwdGlvbkR7L/kBQ7DsAgABWwAKcGFyYW1ldGVyc3QAE1tMamF2YS9sYW5nL09iamVjdDt4cQB+AAFzcgAjamF2YXgubmFtaW5nLkNvbW11bmljYXRpb25FeGNlcHRpb24yN4WnjcSWswIAAHhyABxqYXZheC5uYW1pbmcuTmFtaW5nRXhjZXB0aW9u7fhg44o+5zcCAARMAA1yZW1haW5pbmdOYW1ldAATTGphdmF4L25hbWluZy9OYW1lO0wADHJlc29sdmVkTmFtZXEAfgAOTAALcmVzb2x2ZWRPYmp0ABJMamF2YS9sYW5nL09iamVjdDtMAA1yb290RXhjZXB0aW9ucQB+AAR4cQB+AAJxAH4AEHQABUBAMkBAdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHBwcHNyAB1qYXZhLm5ldC5Vbmtub3duSG9zdEV4Y2VwdGlvbr+eg2m4ndd1AgAAeHIAE2phdmEuaW8uSU9FeGNlcHRpb25sgHNkZSXwqwIAAHhxAH4AAnEAfgAYdAAFQEAzQEB1cQB+ABIAAAAAcQB+ABV4dAAFQEAxQEB1cQB+ABIAAAAAcQB+ABV4cHQABUBAMEBAdXEAfgASAAAAAHEAfgAVeA==";

/// A `Throwable` a recognised lambda's body ends with.
#[derive(Debug, Clone, PartialEq)]
pub enum Thrown {
    /// `org.opentest4j.AssertionFailedError` (JUnit's `Assertions`) with its message.
    AssertionFailed(String),
    /// `java.lang.AssertionError` (Hamcrest's `MatcherAssert.assertThat`) with its message.
    Assertion(String),
    /// `java.lang.AssertionError` without a message (JUnit 4's `Assert.fail(null)`).
    AssertionNoMessage,
    /// `NullPointerException`: a missing model dereferenced.
    NullPointer,
    /// `ArrayIndexOutOfBoundsException`: `get(index)` on a `Stream.toList()` of `length` elements.
    IndexOutOfBounds { index: usize, length: usize },
    /// `IndexOutOfBoundsException`: `get(index)` on an `ArrayList` (`Collectors.toList()`) of `length` elements.
    ListIndexOutOfBounds { index: usize, length: usize },
    /// `org.keycloak.component.ComponentValidationException` with its message (a factory's `validateConfiguration`
    /// refusing the component, `realm.addComponentModel`), no parameters.
    ComponentValidation(String),
    /// `org.keycloak.models.ModelDuplicateException` with its message and `duplicateFieldName` "username"
    /// (`UserModel.setUsername` onto a taken name).
    ModelDuplicateUsername(String),
    /// `NoSuchElementException`: `Optional.get()` (`findFirst().get()`) on an empty stream.
    NoValuePresent,
    /// `org.keycloak.storage.StorageUnavailableException` for an LDAP provider whose host does not resolve: its
    /// cause is a `ModelException` ("Querying of LDAP failed ...LDAPQuery@<hash>") over a `CommunicationException`
    /// ("host:port") rooted in an `UnknownHostException` ("host").
    LdapUnknownHost {
        provider: String,
        host: String,
        port: Option<u16>,
    },
}

impl Thrown {
    pub(super) fn body(&self) -> String {
        match self {
            Thrown::AssertionFailed(m) => exception(ASSERTION_FAILED, m),
            Thrown::Assertion(m) => exception(ASSERTION, m),
            Thrown::AssertionNoMessage => exception(ASSERTION_NO_MESSAGE, ""),
            Thrown::NullPointer => exception(NULL_POINTER, ""),
            Thrown::IndexOutOfBounds { index, length } => exception(
                ARRAY_INDEX,
                &format!("Index {index} out of bounds for length {length}"),
            ),
            Thrown::ListIndexOutOfBounds { index, length } => exception(
                INDEX_OUT_OF_BOUNDS,
                &format!("Index {index} out of bounds for length {length}"),
            ),
            Thrown::ComponentValidation(m) => exception(COMPONENT_VALIDATION, m),
            Thrown::ModelDuplicateUsername(m) => exception(MODEL_DUPLICATE_USERNAME, m),
            Thrown::NoValuePresent => exception(NO_SUCH_ELEMENT, "No value present"),
            Thrown::LdapUnknownHost {
                provider,
                host,
                port,
            } => {
                let address = port.map_or_else(|| host.clone(), |p| format!("{host}:{p}"));
                // The query's identity hash is not contract (the scenario masks it).
                let texts = [
                    format!("LDAP server is unavailable for provider [{provider}]"),
                    "Querying of LDAP failed org.keycloak.storage.ldap.idm.query.internal.LDAPQuery@1b1e2f13"
                        .to_owned(),
                    address,
                    host.clone(),
                ];
                exception_with(
                    STORAGE_UNAVAILABLE_UNKNOWN_HOST,
                    &texts.each_ref().map(String::as_str),
                )
            }
        }
    }
}

/// How a recognised lambda ends.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// A `RunOnServer`, or a `FetchOnServer` whose result is null: 204.
    Nothing,
    /// A `FetchOnServer`'s result as `JsonSerialization.writeValueAsString` writes it.
    Json(String),
    Thrown(Thrown),
}

impl From<Result<(), Thrown>> for Answer {
    fn from(r: Result<(), Thrown>) -> Answer {
        r.map_or_else(Answer::Thrown, |()| Answer::Nothing)
    }
}

/// The type of a captured argument, as the lambda's synthetic method declares it (`javap -p`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `java.lang.String`.
    Str,
    /// `boolean` (boxed in `capturedArgs` as `java.lang.Boolean`).
    Bool,
    /// `java.lang.Long` (or a boxed `long`).
    Long,
    /// `java.time.Duration` (written through `java.time.Ser`), in seconds.
    Duration,
    /// `java.util.concurrent.atomic.AtomicReference` holding a `String` (decoded as [`Captured::Str`]; a null
    /// reference as the empty string).
    AtomicStr,
    /// A `java.util.List` of `String`s serialized as `java.util.ArrayList` (`Collectors.toList()`).
    StrList,
    /// A `java.util.Map` of `String` keys and `Integer` values serialized as `java.util.LinkedHashMap` (what
    /// `JsonSerialization.readValue(json, Map.class)` answers) or `java.util.HashMap`.
    IntMap,
    /// An object of the named class (an instance lambda's captured `this`), decoded as its named `String` field
    /// ([`Captured::Str`]; a null field as the empty string).
    Field(&'static str, &'static str),
}

/// A captured argument, decoded per its [`Kind`].
#[derive(Debug, Clone, PartialEq)]
pub enum Captured {
    Str(String),
    Bool(bool),
    Long(i64),
    Duration(i64),
    StrList(Vec<String>),
    IntMap(Vec<(String, i64)>),
}

impl Captured {
    fn decode(kind: Kind, v: &Value) -> Option<Captured> {
        let boxed = |class: &str| match v {
            Value::Object { class: c, .. } if c == class => v.field("value"),
            _ => None,
        };
        match kind {
            Kind::Str => v.as_str().map(|s| Captured::Str(s.to_owned())),
            Kind::Bool => match boxed("java.lang.Boolean")? {
                Value::Bool(b) => Some(Captured::Bool(*b)),
                _ => None,
            },
            Kind::Long => match boxed("java.lang.Long")? {
                Value::Int(n) => Some(Captured::Long(*n)),
                _ => None,
            },
            Kind::Duration => duration_seconds(v).map(Captured::Duration),
            Kind::AtomicStr => match boxed("java.util.concurrent.atomic.AtomicReference")? {
                Value::Null => Some(Captured::Str(String::new())),
                held => held.as_str().map(|s| Captured::Str(s.to_owned())),
            },
            Kind::Field(class, field) => match v {
                Value::Object { class: c, .. } if c == class => match v.field(field)? {
                    Value::Null => Some(Captured::Str(String::new())),
                    held => held.as_str().map(|s| Captured::Str(s.to_owned())),
                },
                _ => None,
            },
            Kind::StrList => match v {
                // `ArrayList.writeObject`: the `size` field, then the capacity and each element after it.
                Value::Object {
                    class, annotations, ..
                } if class == "java.util.ArrayList" => annotations
                    .iter()
                    .filter(|a| !matches!(a, Value::Block(_)))
                    .map(|a| a.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
                    .map(Captured::StrList),
                _ => None,
            },
            Kind::IntMap => match v {
                // `HashMap.writeObject`: the capacity and size as block data, then each key and its value.
                Value::Object {
                    class, annotations, ..
                } if class == "java.util.LinkedHashMap" || class == "java.util.HashMap" => {
                    let items: Vec<&Value> = annotations
                        .iter()
                        .filter(|a| !matches!(a, Value::Block(_)))
                        .collect();
                    if items.len() % 2 != 0 {
                        return None;
                    }
                    items
                        .chunks(2)
                        .map(|kv| {
                            let key = kv[0].as_str()?.to_owned();
                            match kv[1] {
                                Value::Object { class, .. } if class == "java.lang.Integer" => {
                                    match kv[1].field("value")? {
                                        Value::Int(n) => Some((key, *n)),
                                        _ => None,
                                    }
                                }
                                _ => None,
                            }
                        })
                        .collect::<Option<Vec<_>>>()
                        .map(Captured::IntMap)
                }
                _ => None,
            },
        }
    }

    /// `map.get(key)` of an [`Kind::IntMap`] argument.
    pub fn int(&self, key: &str) -> Option<i64> {
        match self {
            Captured::IntMap(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| *v),
            _ => None,
        }
    }

    pub fn str(&self) -> &str {
        match self {
            Captured::Str(s) => s,
            _ => "",
        }
    }

    pub fn bool(&self) -> bool {
        matches!(self, Captured::Bool(true))
    }

    pub fn list(&self) -> &[String] {
        match self {
            Captured::StrList(l) => l,
            _ => &[],
        }
    }

    pub fn long(&self) -> i64 {
        match self {
            Captured::Long(n) | Captured::Duration(n) => *n,
            _ => 0,
        }
    }
}

/// A serialized `java.time.Duration` (`java.time.Ser`, type 1: seconds as a long, nanos as an int), in seconds.
fn duration_seconds(v: &Value) -> Option<i64> {
    let Value::Object {
        class, annotations, ..
    } = v
    else {
        return None;
    };
    if class != "java.time.Ser" {
        return None;
    }
    let bytes: Vec<u8> = annotations
        .iter()
        .filter_map(|a| match a {
            Value::Block(b) => Some(b.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    if bytes.len() < 13 || bytes[0] != 1 {
        return None;
    }
    Some(i64::from_be_bytes(bytes[1..9].try_into().ok()?))
}

/// One row of a recognition table: the lambda's capturing class and synthetic method name (fixed by the tests JAR
/// of 26.5.3, read with `javap -p`), the types of its captured arguments, and what keyclaw runs for it.
pub struct Entry<L: 'static> {
    pub class: &'static str,
    pub method: &'static str,
    pub args: &'static [Kind],
    pub lambda: L,
}

/// The entry of `table` for `(class, method)` with `args` decoded, when the arguments have the declared types.
pub fn recognise<'t, L>(
    table: &'t [Entry<L>],
    class: &str,
    method: &str,
    args: &[Value],
) -> Option<(&'t L, Vec<Captured>)> {
    let entry = table
        .iter()
        .find(|e| e.class == class && e.method == method)?;
    if entry.args.len() != args.len() {
        return None;
    }
    let captured = entry
        .args
        .iter()
        .zip(args)
        .map(|(k, v)| Captured::decode(*k, v))
        .collect::<Option<Vec<_>>>()?;
    Some((&entry.lambda, captured))
}

/// The lambdas of upstream's shared test helpers.
#[derive(Debug, Clone, Copy)]
enum Helper {
    /// `RunHelpers$2`'s lambda in `internalComponent(componentId)` (keycloak-tests-utils 26.5.3):
    /// `ModelToRepresentation.toRepresentation(session, realm.getComponent(componentId), true)`.
    InternalComponent,
    /// `InitialAccessTokenResourceTest`'s lambda in `removeExpired(realmUuid)`.
    RemoveExpiredInitialAccess,
}

const INTERNAL_COMPONENT: (&str, &str) = (
    "org.keycloak.tests.utils.runonserver.RunHelpers$2",
    "lambda$getRunOnServer$1d82218$1",
);

const HELPERS: &[Entry<Helper>] = &[
    Entry {
        class: INTERNAL_COMPONENT.0,
        method: INTERNAL_COMPONENT.1,
        args: &[Kind::Str],
        lambda: Helper::InternalComponent,
    },
    Entry {
        class: crate::admin::client_initial_access::REMOVE_EXPIRED_LAMBDA.0,
        method: crate::admin::client_initial_access::REMOVE_EXPIRED_LAMBDA.1,
        args: &[Kind::Str],
        lambda: Helper::RemoveExpiredInitialAccess,
    },
];

/// `RunHelpers.internalComponent(componentId)`'s body, shared by the old suite's copy of the helper.
pub(super) async fn internal_component(realm: &Realm, id: &str) -> Result<Answer, String> {
    crate::admin::components::internal_representation(realm, id)
        .await
        .map(|r| r.map_or(Answer::Thrown(Thrown::NullPointer), Answer::Json))
}

async fn run_helper(
    realm: &Realm,
    helper: Helper,
    captured: &[Captured],
    args: &[Value],
) -> Option<Result<Answer, String>> {
    match helper {
        Helper::InternalComponent => Some(internal_component(realm, captured[0].str()).await),
        Helper::RemoveExpiredInitialAccess => {
            let (class, method) = crate::admin::client_initial_access::REMOVE_EXPIRED_LAMBDA;
            crate::admin::client_initial_access::run_on_server(class, method, args)
                .await
                .map(|r| r.map(|()| Answer::Nothing))
        }
    }
}

/// Runs `lambda` when one of the recognition tables knows it: `None` otherwise.
async fn run_known(realm: &Realm, lambda: &Value) -> Option<Result<Outcome, String>> {
    let capturing = match lambda.field("capturingClass")? {
        Value::Class(c) => c.as_str(),
        _ => return None,
    };
    let method = lambda.field("implMethodName")?.as_str()?;
    let args = match lambda.field("capturedArgs")? {
        Value::Array { items, .. } => items.as_slice(),
        _ => return None,
    };
    let answer = if let Some((helper, captured)) = recognise(HELPERS, capturing, method, args) {
        boxed(|| run_helper(realm, *helper, &captured, args)).await?
    } else if let Some(answer) =
        boxed(|| super::dummy_federation::run_known(realm, capturing, method, args)).await
    {
        answer
    } else if let Some((l, captured)) = recognise(
        crate::workflows::run_on_server::TABLE,
        capturing,
        method,
        args,
    ) {
        boxed(|| crate::workflows::run_on_server::run(realm, *l, &captured)).await?
    } else if let Some((l, captured)) = recognise(super::lambdas::TABLE, capturing, method, args) {
        boxed(|| super::lambdas::run(realm, *l, &captured)).await?
    } else if let Some((l, _)) = recognise(super::java_setup::TABLE, capturing, method, args) {
        boxed(|| super::java_setup::run(*l)).await?
    } else {
        return None;
    };
    Some(answer.map(Outcome::of))
}

/// `runOnServer(String runOnServer, @QueryParam("executionId") String executionId)`.
async fn run(request: &Request, realm: &Realm) -> Result<Outcome, String> {
    if crate::admin::realms::query_param(request, "executionId").is_none() {
        // `getTestClassLoader(null)`: `executionId.equals(...)`.
        return Ok(Outcome::Exception(exception(NULL_POINTER, "")));
    }
    let bytes = mime_decode(&request.body);
    let stream = match jser::read(&bytes) {
        Ok(s) => s,
        Err(ReadError::Eof) => return Ok(Outcome::Exception(exception(EOF, ""))),
        Err(ReadError::InvalidHeader(magic, version)) => {
            let message = format!("invalid stream header: {magic:04X}{version:04X}");
            return Ok(Outcome::Exception(exception(STREAM_CORRUPTED, &message)));
        }
        Err(ReadError::Corrupted(message)) => {
            return Ok(Outcome::Exception(exception(STREAM_CORRUPTED, &message)));
        }
    };
    let lambda = &stream.contents[0];
    // A `@TestOnServer` method (`RunTestOnServer`) whose body keyclaw ports; any other falls through to
    // the class the server cannot load.
    if let Some((class, method)) = super::test_on_server::test_of(lambda)
        && let Some(test) = super::test_on_server::recognise(class, method)
    {
        return boxed(|| super::test_on_server::run(test))
            .await
            .map(|r| r.map_or(Outcome::Nothing, Outcome::Exception));
    }
    if let Some(outcome) = boxed(|| run_known(realm, lambda)).await {
        return outcome;
    }
    // The first class the server cannot load fails the read; a lambda's own capturing class at the latest.
    let missing = stream
        .classes
        .iter()
        .find(|c| !on_server_class_path(c))
        .cloned()
        .or_else(|| match lambda {
            Value::Object { class, .. } if class == "java.lang.invoke.SerializedLambda" => {
                match lambda.field("capturingClass") {
                    Some(Value::Class(c)) => Some(c.clone()),
                    _ => None,
                }
            }
            _ => None,
        });
    Ok(Outcome::Exception(match missing {
        Some(class) => exception(CLASS_NOT_FOUND, &class),
        // A serialized `null`: `o.getClass()` in the provider's last branch.
        None if *lambda == Value::Null => exception(NULL_POINTER, ""),
        None => {
            let class = match lambda {
                Value::Object { class, .. } | Value::Array { class, .. } => class.clone(),
                Value::Str(_) => "java.lang.String".into(),
                Value::Class(_) => "java.lang.Class".into(),
                Value::Enum { class, .. } => class.clone(),
                _ => "java.lang.Object".into(),
            };
            exception(
                ILLEGAL_ARGUMENT,
                &format!("Can't handle serialized class: {class}"),
            )
        }
    }))
}

/// `/realms/{realm}/testing-run-on-server[/{sub}]`.
pub async fn handle(request: &Request, realm: &str, sub: &str) -> Response {
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(realm)) else {
        return json(None, 404, REALM_NOT_FOUND);
    };
    let realm = &*realm;
    if !sub.is_empty() {
        return json(Some(realm), 404, NOT_FOUND);
    }
    match request.method.as_str() {
        "POST" => {}
        "OPTIONS" => {
            return crate::admin::automatic_options(request, Some(realm), "HEAD, POST, OPTIONS");
        }
        _ => return json(Some(realm), 405, METHOD_NOT_ALLOWED),
    }
    // `@Consumes(TEXT_PLAIN + ";charset=utf-8")`: no content type is taken as text; the charset is not compared.
    let text = request.header("Content-Type").is_none_or(|ct| {
        let essence = ct.split(';').next().unwrap_or("").trim();
        essence.is_empty() || essence.eq_ignore_ascii_case("text/plain")
    });
    if !text {
        return json(Some(realm), 415, UNSUPPORTED).reason("Unsupported Media Type");
    }
    respond(request, realm, run(request, realm).await)
}

/// The resource's answer for a lambda's outcome: 200 `text/plain` with the result or exception text, 204 for none,
/// 500 for a server failure.
pub(super) fn respond(
    request: &Request,
    realm: &Realm,
    outcome: Result<Outcome, String>,
) -> Response {
    match outcome {
        Ok(Outcome::WithCookies(cookies, inner)) => {
            let mut response = respond(request, realm, Ok(*inner));
            for cookie in cookies {
                response.headers.push(("Set-Cookie", cookie));
            }
            response
        }
        Ok(Outcome::Result(body) | Outcome::Exception(body)) => {
            let r = Response::new(200)
                .header("content-length", body.len().to_string())
                .header("Content-Type", "text/plain;charset=utf-8");
            crate::admin::security_headers_by_media_type(r, request, Some(realm)).body(body)
        }
        Ok(Outcome::Nothing) => {
            crate::admin::security_headers_by_media_type(Response::new(204), request, Some(realm))
        }
        Err(e) => super::timeoffset::uncaught(realm, &e),
    }
}

/// JUnit 5.13.4's `Assertions` failures (`AssertionFailureBuilder`): the message is `<message> ==> ` (when the
/// message is not blank) followed by the reason.
pub mod junit {
    use super::Thrown;
    use std::fmt::Display;

    fn fail(message: Option<&str>, reason: &str) -> Thrown {
        let prefix = message
            .filter(|m| !m.trim().is_empty())
            .map(|m| format!("{m} ==> "))
            .unwrap_or_default();
        Thrown::AssertionFailed(format!("{prefix}{reason}"))
    }

    pub fn assert_true(condition: bool, message: Option<&str>) -> Result<(), Thrown> {
        if condition {
            Ok(())
        } else {
            Err(fail(message, "expected: <true> but was: <false>"))
        }
    }

    pub fn assert_false(condition: bool, message: Option<&str>) -> Result<(), Thrown> {
        if condition {
            Err(fail(message, "expected: <false> but was: <true>"))
        } else {
            Ok(())
        }
    }

    /// `assertNull(actual)`: `actual` is the value's `toString()`, `None` for null.
    pub fn assert_null(actual: Option<&str>, message: Option<&str>) -> Result<(), Thrown> {
        match actual {
            None => Ok(()),
            Some(a) => Err(fail(message, &format!("expected: <null> but was: <{a}>"))),
        }
    }

    pub fn assert_not_null(present: bool, message: Option<&str>) -> Result<(), Thrown> {
        if present {
            Ok(())
        } else {
            Err(fail(message, "expected: not <null>"))
        }
    }

    /// `assertEquals(expected, actual)` for values of one type whose `toString()` is their `Display`.
    pub fn assert_equals<T: PartialEq + Display>(
        expected: T,
        actual: T,
        message: Option<&str>,
    ) -> Result<(), Thrown> {
        if expected == actual {
            Ok(())
        } else {
            Err(fail(
                message,
                &format!("expected: <{expected}> but was: <{actual}>"),
            ))
        }
    }

    /// `assertNotEquals(unexpected, actual)` for values of one type whose `toString()` is their `Display`.
    pub fn assert_not_equals<T: PartialEq + Display>(
        unexpected: T,
        actual: T,
        message: Option<&str>,
    ) -> Result<(), Thrown> {
        if unexpected != actual {
            Ok(())
        } else {
            Err(fail(
                message,
                &format!("expected: not equal but was: <{actual}>"),
            ))
        }
    }

    /// `assertThrows(expected, executable)` when the executable returns normally.
    pub fn nothing_thrown(expected: &str) -> Thrown {
        Thrown::AssertionFailed(format!(
            "Expected {expected} to be thrown, but nothing was thrown."
        ))
    }

    /// `assertEquals(String expected, String actual)`, either side possibly null.
    pub fn assert_equals_str(
        expected: Option<&str>,
        actual: Option<&str>,
        message: Option<&str>,
    ) -> Result<(), Thrown> {
        if expected == actual {
            Ok(())
        } else {
            let e = expected.unwrap_or("null");
            let a = actual.unwrap_or("null");
            Err(fail(message, &format!("expected: <{e}> but was: <{a}>")))
        }
    }
}

/// Hamcrest 2.2's `MatcherAssert.assertThat(reason, actual, matcher)` failures: `AssertionError` with
/// `<reason>\nExpected: <description>\n     but: <mismatch>`.
pub mod hamcrest {
    use super::Thrown;

    fn fail(reason: &str, description: &str, mismatch: &str) -> Thrown {
        Thrown::Assertion(format!(
            "{reason}\nExpected: {description}\n     but: {mismatch}"
        ))
    }

    /// `BaseDescription.appendValue` of a `String`: Java syntax in double quotes.
    pub fn quoted(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\\' => out.push_str("\\\\"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    /// `List.toString()` of strings.
    pub fn list(items: &[String]) -> String {
        format!("[{}]", items.join(", "))
    }

    /// `hasSize(n)` over a collection of `size` elements.
    pub fn has_size(reason: &str, size: usize, n: usize) -> Result<(), Thrown> {
        if size == n {
            return Ok(());
        }
        Err(fail(
            reason,
            &format!("a collection with size <{n}>"),
            &format!("collection size was <{size}>"),
        ))
    }

    /// `is(expected)` over a string, possibly null.
    pub fn is_str(reason: &str, actual: Option<&str>, expected: &str) -> Result<(), Thrown> {
        if actual == Some(expected) {
            return Ok(());
        }
        let was = actual.map_or_else(|| "null".to_owned(), quoted);
        Err(fail(
            reason,
            &format!("is {}", quoted(expected)),
            &format!("was {was}"),
        ))
    }

    /// `notNullValue()`.
    pub fn not_null_value(reason: &str, present: bool) -> Result<(), Thrown> {
        if present {
            Ok(())
        } else {
            Err(fail(reason, "not null", "was null"))
        }
    }

    /// `is(expected)` over `Long`s.
    pub fn is_long(reason: &str, actual: i64, expected: i64) -> Result<(), Thrown> {
        if actual == expected {
            return Ok(());
        }
        Err(fail(
            reason,
            &format!("is <{expected}L>"),
            &format!("was <{actual}L>"),
        ))
    }

    /// `is(expected)` over `Boolean`s.
    pub fn is_bool(reason: &str, actual: bool, expected: bool) -> Result<(), Thrown> {
        if actual == expected {
            return Ok(());
        }
        Err(fail(
            reason,
            &format!("is <{expected}>"),
            &format!("was <{actual}>"),
        ))
    }

    /// `greaterThan(expected)` over `Long`s.
    pub fn greater_than(reason: &str, actual: i64, expected: i64) -> Result<(), Thrown> {
        if actual > expected {
            return Ok(());
        }
        let relation = if actual == expected {
            "equal to"
        } else {
            "less than"
        };
        Err(fail(
            reason,
            &format!("a value greater than <{expected}L>"),
            &format!("<{actual}L> was {relation} <{expected}L>"),
        ))
    }

    /// `containsInAnyOrder(expected...)` (equality matchers) over a list of strings, possibly null.
    pub fn contains_in_any_order(
        reason: &str,
        actual: Option<&[String]>,
        expected: &[&str],
    ) -> Result<(), Thrown> {
        let description = format!(
            "iterable with items [{}] in any order",
            expected
                .iter()
                .map(|e| quoted(e))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let Some(actual) = actual else {
            return Err(fail(reason, &description, "was null"));
        };
        let mut remaining: Vec<&str> = expected.to_vec();
        for item in actual {
            if remaining.is_empty() {
                return Err(fail(
                    reason,
                    &description,
                    &format!("no match for: {}", quoted(item)),
                ));
            }
            match remaining.iter().position(|e| e == item) {
                Some(i) => {
                    remaining.remove(i);
                }
                None => {
                    return Err(fail(
                        reason,
                        &description,
                        &format!("not matched: {}", quoted(item)),
                    ));
                }
            }
        }
        if remaining.is_empty() {
            return Ok(());
        }
        Err(fail(
            reason,
            &description,
            &format!(
                "no item matches: {} in [{}]",
                remaining
                    .iter()
                    .map(|e| quoted(e))
                    .collect::<Vec<_>>()
                    .join(", "),
                actual
                    .iter()
                    .map(|a| quoted(a))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ))
    }

    /// `contains(expected...)` (equality matchers, in order) over a list of strings.
    pub fn contains(reason: &str, actual: &[String], expected: &[&str]) -> Result<(), Thrown> {
        let description = format!(
            "iterable containing [{}]",
            expected
                .iter()
                .map(|e| quoted(e))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for (i, item) in actual.iter().enumerate() {
            match expected.get(i) {
                None => {
                    return Err(fail(
                        reason,
                        &description,
                        &format!("not matched: {}", quoted(item)),
                    ));
                }
                Some(e) if e != item => {
                    return Err(fail(
                        reason,
                        &description,
                        &format!("item {i}: was {}", quoted(item)),
                    ));
                }
                Some(_) => {}
            }
        }
        match expected.get(actual.len()) {
            None => Ok(()),
            Some(e) => Err(fail(
                reason,
                &description,
                &format!("no item was {}", quoted(e)),
            )),
        }
    }

    /// `nullValue()` over a list of strings, possibly null.
    pub fn null_value(reason: &str, actual: Option<&[String]>) -> Result<(), Thrown> {
        match actual {
            None => Ok(()),
            Some(a) => Err(fail(reason, "null", &format!("was <{}>", list(a)))),
        }
    }

    /// `hasItems(expected...)` (equality matchers) over a collection of strings.
    pub fn has_items(reason: &str, actual: &[String], expected: &[&str]) -> Result<(), Thrown> {
        let description = format!(
            "({})",
            expected
                .iter()
                .map(|e| format!("a collection containing {}", quoted(e)))
                .collect::<Vec<_>>()
                .join(" and ")
        );
        for e in expected {
            if actual.iter().any(|a| a == e) {
                continue;
            }
            let mismatch = if actual.is_empty() {
                "was empty".to_owned()
            } else {
                format!(
                    "mismatches were: [{}]",
                    actual
                        .iter()
                        .map(|a| format!("was {}", quoted(a)))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            return Err(fail(
                reason,
                &description,
                &format!("a collection containing {} {mismatch}", quoted(e)),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(body: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(body.strip_prefix("EXCEPTION:").unwrap())
            .unwrap()
    }

    #[test]
    fn class_not_found_carries_the_class_in_both_messages() {
        let stream =
            jser::read(&decode(&exception(CLASS_NOT_FOUND, "org.example.Test$1"))).unwrap();
        let e = &stream.contents[0];
        assert!(matches!(e, Value::Object { class, .. } if class == "java.lang.RuntimeException"));
        assert_eq!(
            e.field("detailMessage").and_then(Value::as_str),
            Some("java.lang.ClassNotFoundException: org.example.Test$1")
        );
        let cause = e.field("cause").unwrap();
        assert_eq!(
            cause.field("detailMessage").and_then(Value::as_str),
            Some("org.example.Test$1")
        );
    }

    #[test]
    fn mime_decoding_skips_foreign_characters() {
        assert_eq!(mime_decode(b"rO0A\r\nBQ=="), [0xAC, 0xED, 0x00, 0x05]);
        assert_eq!(mime_decode(b"AAAA"), [0, 0, 0]);
    }

    #[test]
    fn class_path_of_the_server() {
        assert!(on_server_class_path("java.lang.invoke.SerializedLambda"));
        assert!(on_server_class_path("[Ljava.lang.Object;"));
        assert!(on_server_class_path("[I"));
        assert!(on_server_class_path(
            "org.keycloak.models.utils.ModelToRepresentation"
        ));
        assert!(on_server_class_path(
            "org.keycloak.testframework.remote.providers.runonserver.FetchOnServer"
        ));
        assert!(!on_server_class_path(
            "org.keycloak.tests.utils.runonserver.RunHelpers$2"
        ));
        assert!(!on_server_class_path(
            "org.keycloak.testframework.realm.ManagedRealm"
        ));
        assert!(!on_server_class_path("[Lorg.keycloak.tests.Foo;"));
    }

    // `SerializedLambda`s as `ObjectOutputStream` writes them (JDK, the 26.5.3 tests JAR's classes): the captured
    // arguments `("nobody", true)` and `(1759700000000L)`.
    const EXPRESSION_LAMBDA: &str = "rO0ABXNyACFqYXZhLmxhbmcuaW52b2tlLlNlcmlhbGl6ZWRMYW1iZGFvYdCULCk2hQIACkkADmltcGxNZXRob2RLaW5kWwAMY2FwdHVyZWRBcmdzdAATW0xqYXZhL2xhbmcvT2JqZWN0O0wADmNhcHR1cmluZ0NsYXNzdAARTGphdmEvbGFuZy9DbGFzcztMABhmdW5jdGlvbmFsSW50ZXJmYWNlQ2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAB1mdW5jdGlvbmFsSW50ZXJmYWNlTWV0aG9kTmFtZXEAfgADTAAiZnVuY3Rpb25hbEludGVyZmFjZU1ldGhvZFNpZ25hdHVyZXEAfgADTAAJaW1wbENsYXNzcQB+AANMAA5pbXBsTWV0aG9kTmFtZXEAfgADTAATaW1wbE1ldGhvZFNpZ25hdHVyZXEAfgADTAAWaW5zdGFudGlhdGVkTWV0aG9kVHlwZXEAfgADeHAAAAAGdXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAnQABm5vYm9keXNyABFqYXZhLmxhbmcuQm9vbGVhbs0gcoDVnPruAgABWgAFdmFsdWV4cAF2cgBFb3JnLmtleWNsb2FrLnRlc3RzLndvcmtmbG93LmNvbmRpdGlvbi5FeHByZXNzaW9uQ29uZGl0aW9uV29ya2Zsb3dUZXN0AAAAAAAAAAAAAAB4cHQAQ29yZy9rZXljbG9hay90ZXN0ZnJhbWV3b3JrL3JlbW90ZS9wcm92aWRlcnMvcnVub25zZXJ2ZXIvUnVuT25TZXJ2ZXJ0AANydW50ACgoTG9yZy9rZXljbG9hay9tb2RlbHMvS2V5Y2xvYWtTZXNzaW9uOylWdABFb3JnL2tleWNsb2FrL3Rlc3RzL3dvcmtmbG93L2NvbmRpdGlvbi9FeHByZXNzaW9uQ29uZGl0aW9uV29ya2Zsb3dUZXN0dAAqbGFtYmRhJGNoZWNrV29ya2Zsb3dSdW5zRm9yVXNlciQ0MTdmYTJjOSQxdAA7KExqYXZhL2xhbmcvU3RyaW5nO1pMb3JnL2tleWNsb2FrL21vZGVscy9LZXljbG9ha1Nlc3Npb247KVZxAH4ADg==";
    const RESTART_LAMBDA: &str = "rO0ABXNyACFqYXZhLmxhbmcuaW52b2tlLlNlcmlhbGl6ZWRMYW1iZGFvYdCULCk2hQIACkkADmltcGxNZXRob2RLaW5kWwAMY2FwdHVyZWRBcmdzdAATW0xqYXZhL2xhbmcvT2JqZWN0O0wADmNhcHR1cmluZ0NsYXNzdAARTGphdmEvbGFuZy9DbGFzcztMABhmdW5jdGlvbmFsSW50ZXJmYWNlQ2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAB1mdW5jdGlvbmFsSW50ZXJmYWNlTWV0aG9kTmFtZXEAfgADTAAiZnVuY3Rpb25hbEludGVyZmFjZU1ldGhvZFNpZ25hdHVyZXEAfgADTAAJaW1wbENsYXNzcQB+AANMAA5pbXBsTWV0aG9kTmFtZXEAfgADTAATaW1wbE1ldGhvZFNpZ25hdHVyZXEAfgADTAAWaW5zdGFudGlhdGVkTWV0aG9kVHlwZXEAfgADeHAAAAAGdXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAXNyAA5qYXZhLmxhbmcuTG9uZzuL5JDMjyPfAgABSgAFdmFsdWV4cgAQamF2YS5sYW5nLk51bWJlcoaslR0LlOCLAgAAeHAAAAGZtksdAHZyADBvcmcua2V5Y2xvYWsudGVzdHMud29ya2Zsb3cuc3RlcC5SZXN0YXJ0U3RlcFRlc3QAAAAAAAAAAAAAAHhwdABDb3JnL2tleWNsb2FrL3Rlc3RmcmFtZXdvcmsvcmVtb3RlL3Byb3ZpZGVycy9ydW5vbnNlcnZlci9SdW5PblNlcnZlcnQAA3J1bnQAKChMb3JnL2tleWNsb2FrL21vZGVscy9LZXljbG9ha1Nlc3Npb247KVZ0ADBvcmcva2V5Y2xvYWsvdGVzdHMvd29ya2Zsb3cvc3RlcC9SZXN0YXJ0U3RlcFRlc3R0AClsYW1iZGEkdGVzdFJlc3RhcnRGcm9tUG9zaXRpb24kYTNkNDg3MzIkMXQAOChMamF2YS9sYW5nL0xvbmc7TG9yZy9rZXljbG9hay9tb2RlbHMvS2V5Y2xvYWtTZXNzaW9uOylWcQB+AA4=";

    fn lambda_of(encoded: &str) -> (String, String, Vec<Value>) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        let stream = jser::read(&bytes).unwrap();
        let l = &stream.contents[0];
        let class = match l.field("capturingClass") {
            Some(Value::Class(c)) => c.clone(),
            _ => String::new(),
        };
        let method = l
            .field("implMethodName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let args = match l.field("capturedArgs") {
            Some(Value::Array { items, .. }) => items.clone(),
            _ => Vec::new(),
        };
        (class, method, args)
    }

    #[test]
    fn captured_arguments_are_decoded_by_their_declared_types() {
        let (class, method, args) = lambda_of(EXPRESSION_LAMBDA);
        let (lambda, captured) = recognise(
            crate::workflows::run_on_server::TABLE,
            &class,
            &method,
            &args,
        )
        .expect("recognised");
        assert_eq!(
            *lambda,
            crate::workflows::run_on_server::Lambda::NotifiedThenLogout
        );
        assert_eq!(
            captured,
            [Captured::Str("nobody".into()), Captured::Bool(true)]
        );

        let (class, method, args) = lambda_of(RESTART_LAMBDA);
        let (_, captured) = recognise(
            crate::workflows::run_on_server::TABLE,
            &class,
            &method,
            &args,
        )
        .expect("recognised");
        assert_eq!(captured, [Captured::Long(1_759_700_000_000)]);
        // The wrong types are not this lambda.
        assert!(
            recognise(
                crate::workflows::run_on_server::TABLE,
                &class,
                &method,
                &[Value::Str("x".into())]
            )
            .is_none()
        );
    }

    #[test]
    fn helpers_keep_their_keys() {
        let (class, method, args) = {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(jser::tests::INTERNAL_COMPONENT)
                .unwrap();
            let stream = jser::read(&bytes).unwrap();
            let l = stream.contents[0].clone();
            let class = match l.field("capturingClass") {
                Some(Value::Class(c)) => c.clone(),
                _ => String::new(),
            };
            let method = l
                .field("implMethodName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let args = match l.field("capturedArgs") {
                Some(Value::Array { items, .. }) => items.clone(),
                _ => Vec::new(),
            };
            (class, method, args)
        };
        let (helper, captured) = recognise(HELPERS, &class, &method, &args).expect("recognised");
        assert!(matches!(helper, Helper::InternalComponent));
        assert_eq!(captured, [Captured::Str("abc-123".into())]);
        let (class, method) = crate::admin::client_initial_access::REMOVE_EXPIRED_LAMBDA;
        assert!(recognise(HELPERS, class, method, &[Value::Str("realm-id".into())]).is_some());
    }

    #[test]
    fn reads_a_serialized_duration() {
        let mut block = vec![1u8];
        block.extend_from_slice(&518_400i64.to_be_bytes());
        block.extend_from_slice(&0i32.to_be_bytes());
        let v = Value::Object {
            class: "java.time.Ser".into(),
            fields: Vec::new(),
            annotations: vec![Value::Block(block)],
        };
        assert_eq!(
            Captured::decode(Kind::Duration, &v),
            Some(Captured::Duration(518_400))
        );
    }

    #[test]
    fn reads_a_string_field_of_a_captured_instance() {
        let this = |id: Value| Value::Object {
            class: "a.Test".into(),
            fields: vec![("other".into(), Value::Null), ("id".into(), id)],
            annotations: Vec::new(),
        };
        let kind = Kind::Field("a.Test", "id");
        assert_eq!(
            Captured::decode(kind, &this(Value::Str("c1".into()))),
            Some(Captured::Str("c1".into()))
        );
        assert_eq!(
            Captured::decode(kind, &this(Value::Null)),
            Some(Captured::Str(String::new()))
        );
        assert_eq!(
            Captured::decode(Kind::Field("b.Other", "id"), &this(Value::Null)),
            None
        );
    }

    #[test]
    fn assertion_failures_carry_class_and_message() {
        let body =
            Thrown::AssertionFailed("nobody not found ==> expected: not <null>".into()).body();
        let stream = jser::read(&decode(&body)).unwrap();
        let e = &stream.contents[0];
        assert!(
            matches!(e, Value::Object { class, .. } if class == "org.opentest4j.AssertionFailedError")
        );
        assert_eq!(
            e.field("detailMessage").and_then(Value::as_str),
            Some("nobody not found ==> expected: not <null>")
        );
        let body = Thrown::Assertion("\nExpected: null\n     but: was <[first]>".into()).body();
        let e = &jser::read(&decode(&body)).unwrap().contents[0];
        assert!(matches!(e, Value::Object { class, .. } if class == "java.lang.AssertionError"));
        let body = Thrown::IndexOutOfBounds {
            index: 0,
            length: 0,
        }
        .body();
        let e = &jser::read(&decode(&body)).unwrap().contents[0];
        assert_eq!(
            e.field("detailMessage").and_then(Value::as_str),
            Some("Index 0 out of bounds for length 0")
        );
    }

    // Messages as JUnit 5.13.4 and Hamcrest 2.2 build them (run on a JDK).
    #[test]
    fn junit_messages() {
        let m = |r: Result<(), Thrown>| match r {
            Err(Thrown::AssertionFailed(m)) => m,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            m(junit::assert_true(false, None)),
            "expected: <true> but was: <false>"
        );
        assert_eq!(
            m(junit::assert_true(false, Some("m"))),
            "m ==> expected: <true> but was: <false>"
        );
        assert_eq!(
            m(junit::assert_false(true, Some("m"))),
            "m ==> expected: <false> but was: <true>"
        );
        assert_eq!(
            m(junit::assert_null(Some("[message]"), None)),
            "expected: <null> but was: <[message]>"
        );
        assert_eq!(
            m(junit::assert_not_null(false, None)),
            "expected: not <null>"
        );
        assert_eq!(
            m(junit::assert_not_null(false, Some("m"))),
            "m ==> expected: not <null>"
        );
        assert_eq!(
            m(junit::assert_equals(1, 2, None)),
            "expected: <1> but was: <2>"
        );
        assert_eq!(
            m(junit::assert_equals_str(Some("a"), Some("b"), Some("m"))),
            "m ==> expected: <a> but was: <b>"
        );
        assert_eq!(
            m(junit::assert_equals_str(Some("a"), None, Some("m"))),
            "m ==> expected: <a> but was: <null>"
        );
        assert!(junit::assert_true(true, None).is_ok());
        assert_eq!(
            m(junit::assert_not_equals("foo", "foo", None)),
            "expected: not equal but was: <foo>"
        );
        assert!(junit::assert_not_equals(1234, 10, None).is_ok());
    }

    #[test]
    fn hamcrest_messages() {
        let m = |r: Result<(), Thrown>| match r {
            Err(Thrown::Assertion(m)) => m,
            other => panic!("{other:?}"),
        };
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            m(hamcrest::has_size("", 3, 10)),
            "\nExpected: a collection with size <10>\n     but: collection size was <3>"
        );
        assert_eq!(
            m(hamcrest::is_str("", Some("x"), "attr1")),
            "\nExpected: is \"attr1\"\n     but: was \"x\""
        );
        assert_eq!(
            m(hamcrest::is_str("", None, "attr1")),
            "\nExpected: is \"attr1\"\n     but: was null"
        );
        assert_eq!(
            m(hamcrest::greater_than("reason", 3, 5)),
            "reason\nExpected: a value greater than <5L>\n     but: <3L> was less than <5L>"
        );
        assert_eq!(
            m(hamcrest::greater_than("reason", 5, 5)),
            "reason\nExpected: a value greater than <5L>\n     but: <5L> was equal to <5L>"
        );
        let cio = "\nExpected: iterable with items [\"first\"] in any order\n     but: ";
        assert_eq!(
            m(hamcrest::contains_in_any_order("", None, &["first"])),
            format!("{cio}was null")
        );
        assert_eq!(
            m(hamcrest::contains_in_any_order(
                "",
                Some(&s(&["x"])),
                &["first"]
            )),
            format!("{cio}not matched: \"x\"")
        );
        assert_eq!(
            m(hamcrest::contains_in_any_order(
                "",
                Some(&s(&["first", "y"])),
                &["first"]
            )),
            format!("{cio}no match for: \"y\"")
        );
        assert_eq!(
            m(hamcrest::contains_in_any_order("", Some(&[]), &["first"])),
            format!("{cio}no item matches: \"first\" in []")
        );
        assert_eq!(
            m(hamcrest::contains_in_any_order(
                "",
                Some(&s(&["a", "b"])),
                &["a", "c", "d"]
            )),
            "\nExpected: iterable with items [\"a\", \"c\", \"d\"] in any order\n     but: not matched: \"b\""
        );
        assert_eq!(
            m(hamcrest::null_value("", Some(&s(&["first"])))),
            "\nExpected: null\n     but: was <[first]>"
        );
        let items = "\nExpected: (a collection containing \"workflowOne\" and a collection containing \"workflowTwo\")\n     but: ";
        assert_eq!(
            m(hamcrest::has_items(
                "",
                &s(&["username", "workflowOne"]),
                &["workflowOne", "workflowTwo"]
            )),
            format!(
                "{items}a collection containing \"workflowTwo\" mismatches were: [was \"username\", was \"workflowOne\"]"
            )
        );
        assert_eq!(
            m(hamcrest::has_items(
                "",
                &[],
                &["workflowOne", "workflowTwo"]
            )),
            format!("{items}a collection containing \"workflowOne\" was empty")
        );
        assert!(hamcrest::contains_in_any_order("", Some(&s(&["b", "a"])), &["a", "b"]).is_ok());
        assert_eq!(
            m(hamcrest::not_null_value("r", false)),
            "r\nExpected: not null\n     but: was null"
        );
        assert_eq!(
            m(hamcrest::is_long("r", 1, 0)),
            "r\nExpected: is <0L>\n     but: was <1L>"
        );
        assert_eq!(
            m(hamcrest::is_bool("r", false, true)),
            "r\nExpected: is <true>\n     but: was <false>"
        );
    }

    #[test]
    fn the_internal_component_lambda_is_recognised() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(jser::tests::INTERNAL_COMPONENT)
            .unwrap();
        let stream = jser::read(&bytes).unwrap();
        let lambda = &stream.contents[0];
        assert_eq!(
            (
                match lambda.field("capturingClass") {
                    Some(Value::Class(c)) => c.as_str(),
                    _ => "",
                },
                lambda
                    .field("implMethodName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ),
            INTERNAL_COMPONENT
        );
    }
}
