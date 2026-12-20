//! The run-on-server lambdas of `cookies.DefaultCookieProviderTest` (`integration-arquillian-tests-base-26.5.3-tests.jar`,
//! synthetic names read with `javap -p`; none captures an argument: the one constant `sessionValue` is inlined),
//! matched by capturing class and method. Each uses `session.getProvider(CookieProvider.class)`
//! (`DefaultCookieProvider`, [`crate::oidc::cookies::Cookies`]) of the request the lambda arrives on: the cookies it
//! sets or expires go out as `Set-Cookie` headers of the run-on-server answer (`runWithResponse` reads them), and the
//! ones it reads are the request's `Cookie` header, which the test's client filter fills in.

use super::super::run_on_server::{Outcome, Thrown};
use crate::http1::Request;
use crate::java::jser::Value;
use crate::oidc::cookies::{Cookies, Scope};
use crate::realm::Realm;

const TEST: &str = "org.keycloak.testsuite.cookies.DefaultCookieProviderTest";

/// `CookieType`s as the lambdas set them: name, scope, and the default max age of `set(type, value)` (`None`:
/// `CookieMaxAge.SESSION`).
const AUTH_SESSION_ID: (&str, Scope, Option<i64>) = ("AUTH_SESSION_ID", Scope::Federation, None);
const AUTH_SESSION_ID_HASH: (&str, Scope, Option<i64>) =
    ("KC_AUTH_SESSION_HASH", Scope::FederationJs, Some(60));
const AUTH_RESTART: (&str, Scope, Option<i64>) = ("KC_RESTART", Scope::Federation, None);
const AUTH_DETACHED: (&str, Scope, Option<i64>) = ("KC_STATE_CHECKER", Scope::Internal, None);
const IDENTITY: (&str, Scope, Option<i64>) = ("KEYCLOAK_IDENTITY", Scope::Federation, None);
const LOCALE: (&str, Scope, Option<i64>) = ("KEYCLOAK_LOCALE", Scope::Federation, None);
const LOGIN_HINT: (&str, Scope, Option<i64>) =
    ("KEYCLOAK_REMEMBER_ME", Scope::Federation, Some(31_536_000));
const SESSION: (&str, Scope, Option<i64>) = ("KEYCLOAK_SESSION", Scope::FederationJs, None);
/// `WELCOME_CSRF`: `CookiePath.REQUEST`, default scope `INTERNAL`, max age 300.
const WELCOME_CSRF: (&str, Scope, Option<i64>) =
    ("WELCOME_STATE_CHECKER", Scope::Internal, Some(300));

const SESSION_VALUE: &str =
    "my-realm/5256327f-049f-4d01-acb9-68c7936bdeb3/c6cd1f10-40ab-44c0-b77b-6028350d8564";

/// `cookies.set(type, value)` and `cookies.set(type, value, maxAge)`.
fn set(
    cookies: &mut Cookies<'_>,
    t: (&str, Scope, Option<i64>),
    value: &str,
    max_age: Option<i64>,
) {
    cookies.set_with(t.0, value, max_age.or(t.2), t.1);
}

/// The nine `set` calls of `testCookieDefaults` and its variants.
fn set_all(cookies: &mut Cookies<'_>) {
    set(cookies, AUTH_SESSION_ID, "my-auth-session-id", None);
    set(cookies, AUTH_SESSION_ID_HASH, "my-kc-auth-session", None);
    set(cookies, AUTH_RESTART, "my-auth-restart", None);
    set(cookies, AUTH_DETACHED, "my-auth-detached", Some(222));
    set(cookies, IDENTITY, "my-identity", Some(333));
    set(cookies, LOCALE, "my-locale", None);
    set(cookies, LOGIN_HINT, "my-username", None);
    set(cookies, SESSION, "my-session", Some(444));
    cookies.set_at_request_path(
        WELCOME_CSRF.0,
        "my-welcome-csrf",
        WELCOME_CSRF.2,
        WELCOME_CSRF.1,
    );
}

/// `Assert.assertEquals(expected, actual)` of strings.
fn assert_equals(expected: &str, actual: Option<&str>) -> Result<(), Thrown> {
    match actual {
        Some(a) if a == expected => Ok(()),
        other => Err(Thrown::Assertion(format!(
            "expected:<{expected}> but was:<{}>",
            other.unwrap_or("null")
        ))),
    }
}

/// `Assert.assertNull(value)`.
fn assert_null(actual: Option<&str>) -> Result<(), Thrown> {
    super::junit4::assert_null(actual)
}

/// The lambda `(capturing, method)` names, run; `None` for any other.
pub(super) fn run(
    request: &Request,
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Outcome> {
    if capturing != TEST || !args.is_empty() {
        return None;
    }
    let mut cookies = Cookies::new(request, realm);
    let result: Result<(), Thrown> = match method {
        "lambda$testCookieDefaults$8250a8d2$1"
        | "lambda$testCookieDefaultsWithInsecureContext$8250a8d2$1"
        | "lambda$testSafariQuirks$26a8868a$1" => {
            set_all(&mut cookies);
            Ok(())
        }
        "lambda$testSessionCookieValue$8250a8d2$1" => {
            set(&mut cookies, SESSION, SESSION_VALUE, Some(444));
            Ok(())
        }
        "lambda$testSessionCookieValue$26a8868a$1" => {
            let value = cookies.get(SESSION.0);
            assert_equals(SESSION_VALUE, value.as_deref())
        }
        "lambda$testExpire$8250a8d2$1" => {
            cookies.expire(AUTH_SESSION_ID.0);
            cookies.expire(LOCALE.0);
            Ok(())
        }
        "lambda$testCookieHeaderWithSpaces$26a8868a$1" => {
            let value = cookies.get(AUTH_SESSION_ID.0);
            assert_equals("55000981-8b5e-4c8d-853f-ee4c582c1d0d4", value.as_deref())
        }
        "lambda$testExpireOldUnused$8250a8d2$1" => [AUTH_SESSION_ID, IDENTITY, SESSION]
            .iter()
            .try_for_each(|t| assert_null(cookies.get(t.0).as_deref())),
        "lambda$testCustomCookie$8250a8d2$1" => {
            let path = format!("{}{}", crate::hostname::root_path(), request.path());
            cookies.set_plain("mycookie", "myvalue", &path, 1232);
            Ok(())
        }
        _ => return None,
    };
    let inner = match result {
        Ok(()) => Outcome::Nothing,
        Err(t) => Outcome::Exception(t.body()),
    };
    Some(Outcome::WithCookies(
        cookies.into_headers(),
        Box::new(inner),
    ))
}
