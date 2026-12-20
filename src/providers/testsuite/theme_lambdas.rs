//! The run-on-server lambdas of `theme.ThemeResourceProviderTest` (`integration-arquillian-tests-base-26.5.3-tests.jar`,
//! synthetic names read with `javap -p -c`), matched by capturing class and method. They run in the request's realm
//! (`master`: internationalization off) over [`crate::theme`], whose theme chain ends in the deployed JARs'
//! `theme-resources/` (`ClasspathThemeResourceProviderFactory`).
//!
//! - `getTheme`, `testThemeFallback`, `getResourceAsStream`, `getMessages`, `getResourceIllegalTraversal`,
//!   `getMessagesLocaleResolving`: `session.theme().getTheme(name, type)` and what the `Theme` answers.
//! - the three `FetchOnServer`s of `Version.RESOURCES_VERSION` (`fetch(session -> Version.RESOURCES_VERSION,
//!   String.class)`).
//! - `gzipEncoding`: the cache file `kc-gzip-cache/<version>/welcome/keycloak/css/welcome.css.gz`. keyclaw keeps the gzip
//!   cache in memory, never a file under `java.io.tmpdir`: the first lambda deletes nothing and answers `true`, the
//!   second finds no file there, and the third finds the cached encoding where Keycloak finds the file in the
//!   platform's tmp directory.

use super::super::run_on_server::{Answer, Thrown};
use crate::java::jser::Value;
use crate::json::json_string;
use crate::theme::messages::{Locale, RealmLocales};
use crate::theme::{self, ThemeType};

const TEST: &str = "org.keycloak.testsuite.theme.ThemeResourceProviderTest";

/// `assertEquals(expected, actual)` of a message.
fn assert_equals(expected: &str, actual: Option<&str>) -> Result<(), Thrown> {
    match actual {
        Some(a) if a == expected => Ok(()),
        other => Err(Thrown::Assertion(format!(
            "expected:<{expected}> but was:<{}>",
            other.unwrap_or("null")
        ))),
    }
}

fn locale(language: &str, country: &str, variant: &str) -> Locale {
    Locale {
        language: language.into(),
        country: country.into(),
        variant: variant.into(),
        ..Locale::default()
    }
}

/// `theme.getMessages("messages", locale).get(key)` of the `base` login theme in the `master` realm.
fn message(locale: &Locale, key: &str) -> Option<String> {
    let t = theme::theme("base", ThemeType::Login);
    t.messages("messages", locale, &RealmLocales::default(), None)
        .get(key)
        .map(str::to_owned)
}

fn resolving() -> Result<(), Thrown> {
    let en = Locale::english();
    let en_us = locale("en", "US", "");
    let en_us_variant = locale("en", "US", "variant");
    let de = locale("de", "", "");
    let de_at = locale("de", "AT", "");
    let de_at_variant = locale("de", "AT", "variant");
    let k = "test.keycloak-12926";
    assert_equals("Test en_US_variant", message(&en_us_variant, k).as_deref())?;
    assert_equals("Test en_US", message(&en_us, k).as_deref())?;
    assert_equals("Test en", message(&en, k).as_deref())?;
    assert_equals("Test en_US", message(&en_us, k).as_deref())?;
    assert_equals("Test en", message(&en, k).as_deref())?;
    let r1 = "test.keycloak-12926-resolving1";
    assert_equals("only de_AT_variant", message(&de_at_variant, r1).as_deref())?;
    super::junit4::assert_null(message(&de_at, r1).as_deref())?;
    let r2 = "test.keycloak-12926-resolving2";
    assert_equals("only de_AT", message(&de_at_variant, r2).as_deref())?;
    super::junit4::assert_null(message(&de, r2).as_deref())?;
    let only_de = "test.keycloak-12926-only_de";
    assert_equals("only de", message(&de_at_variant, only_de).as_deref())?;
    super::junit4::assert_null(message(&en, only_de).as_deref())?;
    let r3 = "test.keycloak-12926-resolving3";
    assert_equals("fallback en", message(&de_at_variant, r3).as_deref())?;
    assert_equals("fallback en", message(&de_at, r3).as_deref())?;
    assert_equals("fallback en", message(&de, r3).as_deref())?;
    super::junit4::assert_null(message(&en, "fallback en").as_deref())?;
    Ok(())
}

/// The lambda `(capturing, method)` names, run; `None` for any other.
pub(super) fn run(capturing: &str, method: &str, args: &[Value]) -> Option<Result<Answer, String>> {
    if capturing != TEST {
        return None;
    }
    let version = || Answer::Json(json_string(&theme::resources_version()));
    let result: Result<Answer, Thrown> = match (method, args.len()) {
        (
            "lambda$fetchResourceWithContentHashShouldReturnContentIfVersionIsUnknown$54bb338f$1"
            | "lambda$fetchStaticResourceShouldRedirectOnUnknownVersion$54bb338f$1"
            | "lambda$notFoundOnInvalidThemeType$54bb338f$1"
            | "lambda$gzipEncoding$54bb338f$1",
            0,
        ) => Ok(version()),
        ("lambda$getTheme$26a8868a$1", 0) => {
            let t = theme::theme("base", ThemeType::Login);
            super::junit4::assert_not_null(t.template("test.ftl").is_some())
                .map(|()| Answer::Nothing)
        }
        ("lambda$testThemeFallback$26a8868a$1", 0) => {
            // Falls back to the default admin theme when the requested one does not exist.
            let t = theme::theme("address", ThemeType::Admin);
            assert_equals("keycloak.v2", Some(t.name())).map(|()| Answer::Nothing)
        }
        ("lambda$getResourceAsStream$26a8868a$1", 0) => {
            let t = theme::theme("base", ThemeType::Login);
            super::junit4::assert_not_null(t.resource("test.js").is_some())
                .map(|()| Answer::Nothing)
        }
        ("lambda$getMessages$26a8868a$1", 0) => {
            let en = Locale::english();
            super::junit4::assert_not_null(message(&en, "test.keycloak-8818").is_some()).and_then(
                |()| {
                    let full_name = message(&en, "fullName");
                    if full_name.as_deref() == Some("Full name (Theme-resources)") {
                        Err(Thrown::Assertion(
                            "Values should be different. Actual: Full name (Theme-resources)"
                                .into(),
                        ))
                    } else {
                        Ok(Answer::Nothing)
                    }
                },
            )
        }
        ("lambda$getResourceIllegalTraversal$26a8868a$1", 0) => {
            let t = theme::theme("base", ThemeType::Login);
            super::junit4::assert_null(
                t.resource("../templates/test.ftl")
                    .map(|_| "java.io.BufferedInputStream")
                    .as_deref(),
            )
            .map(|()| Answer::Nothing)
        }
        ("lambda$getMessagesLocaleResolving$26a8868a$1", 0) => {
            resolving().map(|()| Answer::Nothing)
        }
        // `System.getProperty("java.io.tmpdir")/kc-gzip-cache/...` is never written: the file is "deleted" (true).
        ("lambda$gzipEncoding$afce0641$1", 1) => Ok(Answer::Json("true".into())),
        ("lambda$gzipEncoding$838c758d$1", 1) => Ok(Answer::Nothing),
        ("lambda$gzipEncoding$838c758d$2", 1) => {
            let cached =
                theme::resources::gzip_cached(ThemeType::Welcome, "keycloak", "css/welcome.css");
            super::junit4::assert_true(cached).map(|()| Answer::Nothing)
        }
        _ => return None,
    };
    Some(Ok(result.unwrap_or_else(Answer::Thrown)))
}
