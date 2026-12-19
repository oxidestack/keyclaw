//! The old suite's server-side user profile and validator tests, from
//! `testsuite/integration-arquillian/tests/base/src/test/java/org/keycloak/testsuite/`:
//!
//! - `validation.ValidatorsTest` and `validation.BuiltinValidatorsTest`: `@ModelTest` methods (run through
//!   `testing/run-model-test-on-server`, [`validators_model_test`]) over `org.keycloak.validate` ([`validate`]).
//! - `validation.ValidatorTest`: the method references `ValidatorTest::testLocalDateValidator` /
//!   `testIsoDateValidator` (`javap -v`: `REF_invokeStatic`, so the serialized lambda's `implMethodName` is the
//!   method's own name).
//!
//! Assertions are JUnit 4's (`org.junit.Assert`): a failed `assertTrue` / `assertFalse` / `assertNotNull` is an
//! `AssertionError` without a message, `assertEquals(long, long)` and `assertEquals(Object, Object)` one with
//! `expected:<…> but was:<…>` (for two strings Keycloak's is the `ComparisonFailure` subclass, whose message marks the
//! difference with brackets; the class and the brackets are not reproduced).

use super::validate::{
    self as v, CONFIG_INVALID_NUMBER_VALUE, Config, Context, Error, LENGTH_TOO_SHORT,
    MESSAGE_BLANK, Obj,
};
use crate::http1::Request;
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::{Answer, Thrown};
use crate::realm::Realm;

const VALIDATOR_TEST: &str = "org.keycloak.testsuite.validation.ValidatorTest";
const USER_PROFILE_TEST: &str = "org.keycloak.testsuite.user.profile.UserProfileTest";
const CUSTOM_USER_PROFILE_TEST: &str = "org.keycloak.testsuite.user.profile.CustomUserProfileTest";
const UP_CONFIG_PARSER_TEST: &str = "org.keycloak.testsuite.user.profile.config.UPConfigParserTest";

/// `UPConfigParserTest`'s resource `test-OK.json` (verbatim).
const TEST_OK: &str = include_str!("upconfig-test-OK.json");

fn ok(condition: bool) -> Result<(), Thrown> {
    if condition {
        Ok(())
    } else {
        Err(Thrown::AssertionNoMessage)
    }
}

/// `assertEquals(Object expected, Object actual)`.
fn eq<T: PartialEq + std::fmt::Debug>(expected: T, actual: T) -> Result<(), Thrown> {
    if expected == actual {
        Ok(())
    } else {
        Err(Thrown::Assertion(format!(
            "expected:<{expected:?}> but was:<{actual:?}>"
        )))
    }
}

/// `assertEquals(long expected, long actual)`.
fn eq_n(expected: usize, actual: usize) -> Result<(), Thrown> {
    if expected == actual {
        Ok(())
    } else {
        Err(Thrown::Assertion(format!(
            "expected:<{expected}> but was:<{actual}>"
        )))
    }
}

/// `result.getErrors().toArray(new ValidationError[0])[i]`: past the end, `ArrayIndexOutOfBoundsException`.
fn nth(errors: &[Error], i: usize) -> Result<&Error, Thrown> {
    errors.get(i).ok_or(Thrown::IndexOutOfBounds {
        index: i,
        length: errors.len(),
    })
}

/// `ValidatorsTest.MockAddressValidator.validate(address, inputHint, context)`: `not-blank` over the street, city
/// and country, then (looked up by id) over the zip.
fn mock_address(input: &Obj, hint: &str, context: &mut Context<'_>) {
    let Obj::Address([street, city, zip, country]) = input else {
        context.add_error(Error::new(
            "address",
            hint,
            v::MESSAGE_INVALID_VALUE,
            vec![input.clone()],
        ));
        return;
    };
    let field = |s: &Option<String>| s.as_deref().map_or(Obj::Null, Obj::str);
    for (value, part) in [
        (street, "street"),
        (city, "city"),
        (country, "country"),
        (zip, "zip"),
    ] {
        v::validate(
            "not-blank",
            &field(value),
            &format!("{hint}.{part}"),
            context,
            None,
        );
    }
}

fn address(street: &str, city: &str, zip: Option<&str>, country: &str) -> Obj {
    Obj::Address([
        Some(street.into()),
        Some(city.into()),
        zip.map(str::to_owned),
        Some(country.into()),
    ])
}

fn faulty_address() -> Obj {
    address("", "Saint-Maur-des-Fossés", None, "Germany")
}

/// One `ValidatorsTest` / `BuiltinValidatorsTest` `@ModelTest` method, run with the request's session (realm `master`).
pub(crate) fn validators_model_test(
    name: &str,
    realm: &Realm,
    request: &Request,
) -> Result<(), Thrown> {
    let ctx = || Context::new(realm, request);
    let one = |k: &str, o: Obj| Config::from_map(vec![(k, o)]);
    let config_valid = |id: &str, c: Option<&Config>| v::validate_config(id, c).is_empty();
    // `BuiltinValidators.validatorConfigValidator().validate(config, id, new ValidationContext(session)).toResult()`.
    let check = |id: &str, c: Option<&Config>| {
        let mut context = ctx();
        v::validator_config_validator(c, id, &mut context);
        context.errors().to_vec()
    };
    match name {
        "simpleValidationWithContext" | "simpleValidationFluent" | "simpleValidationLookup" => {
            let mut context = ctx();
            v::validate("length", &Obj::str("a"), "username", &mut context, None);
            ok(context.is_valid())
        }
        "simpleValidationError" => {
            let mut context = ctx();
            v::validate(
                "length",
                &Obj::str("a"),
                "username",
                &mut context,
                Some(&one("min", Obj::str("2"))),
            );
            ok(!context.is_valid())?;
            eq_n(1, context.errors().len())?;
            let error = nth(context.errors(), 0)?;
            eq("length", error.validator_id.as_str())?;
            eq("username", error.input_hint.as_str())?;
            eq(LENGTH_TOO_SHORT, error.message.as_str())?;
            eq(Some(&Obj::Int(2)), error.params.first())?;
            let errors = context.errors();
            ok(errors.iter().any(|e| e.validator_id == "length"))?;
            ok(!errors.iter().any(|e| e.validator_id == "unknown"))?;
            ok(errors.iter().all(|e| e.validator_id == "length"))?;
            ok(errors.iter().all(|e| e.input_hint == "username"))?;
            ok(errors.iter().any(|e| e.input_hint == "username"))?;
            ok(!errors.iter().any(|e| e.input_hint == "email"))
        }
        "forEachError" => {
            let mut context = ctx();
            mock_address(&faulty_address(), "address", &mut context);
            let messages: Vec<&str> = context
                .errors()
                .iter()
                .map(|e| e.message.as_str())
                .collect();
            eq(vec![MESSAGE_BLANK, MESSAGE_BLANK], messages)
        }
        "formatError" => {
            let bundle = [
                ("error-invalid-blank", "{0} is blank: <{1}>"),
                ("error-invalid-value", "{0} is invalid: <{1}>"),
            ];
            let mut context = ctx();
            mock_address(&faulty_address(), "address", &mut context);
            let formatted: Vec<String> = context
                .errors()
                .iter()
                .map(|e| e.format_message(&bundle))
                .collect();
            eq(
                vec![
                    "address.street is blank: <>".to_owned(),
                    "address.zip is blank: <null>".to_owned(),
                ],
                formatted,
            )
        }
        "multipleValidations" => {
            let mut context = ctx();
            v::validate("length", &Obj::str("aaa"), "username", &mut context, None);
            v::validate(
                "not-empty",
                &Obj::str("aaa"),
                "username",
                &mut context,
                None,
            );
            ok(context.is_valid())
        }
        "multipleValidationsError" => {
            let mut context = ctx();
            v::validate(
                "length",
                &Obj::str(" "),
                "username",
                &mut context,
                Some(&one("min", Obj::Int(1))),
            );
            v::validate("not-blank", &Obj::str(" "), "username", &mut context, None);
            ok(!context.is_valid())?;
            eq_n(2, context.errors().len())?;
            let error = nth(context.errors(), 1)?;
            eq("not-blank", error.validator_id.as_str())?;
            eq("username", error.input_hint.as_str())?;
            eq(MESSAGE_BLANK, error.message.as_str())?;
            eq(Some(&Obj::str(" ")), error.params.first())
        }
        "validateValidatorConfigSimple" => {
            ok(!config_valid("length", None))?;
            ok(config_valid("length", Some(&one("min", Obj::Int(1)))))?;
            ok(config_valid("length", Some(&one("max", Obj::Int(100)))))?;
            ok(!config_valid("length", Some(&one("min", Obj::Null))))?;
            ok(!config_valid("length", Some(&one("min", Obj::str("a")))))?;
            ok(config_valid("length", Some(&one("min", Obj::str("123")))))
        }
        "validateEmailValidator" => {
            let key = "max-local-length";
            ok(config_valid("email", None))?;
            ok(config_valid("email", Some(&Config::empty())))?;
            ok(config_valid("email", Some(&one(key, Obj::Int(128)))))?;
            ok(config_valid("email", Some(&one(key, Obj::str("128")))))?;
            ok(!config_valid("email", Some(&one(key, Obj::Null))))?;
            ok(!config_valid("email", Some(&one(key, Obj::str("a")))))?;
            ok(!config_valid("email", Some(&one(key, Obj::str("")))))
        }
        "validateValidatorConfigMultipleOptions" => {
            let c = Config::from_map(vec![("min", Obj::Int(1)), ("max", Obj::Int(10))]);
            ok(config_valid("length", Some(&c)))
        }
        "validateValidatorConfigMultipleOptionsInvalidValues"
        | "validateValidatorConfigViaValidatorFactory" => {
            let c = Config::from_map(vec![("min", Obj::str("a")), ("max", Obj::List(Vec::new()))]);
            let errors = v::validate_config("length", Some(&c));
            if name == "validateValidatorConfigMultipleOptionsInvalidValues" {
                ok(!errors.is_empty())?;
            }
            eq_n(2, errors.len())?;
            let error = nth(&errors, 1)?;
            eq("length", error.validator_id.as_str())?;
            eq("max", error.input_hint.as_str())?;
            eq(CONFIG_INVALID_NUMBER_VALUE, error.message.as_str())?;
            eq(Some(&Obj::List(Vec::new())), error.params.first())
        }
        "nestedValidation" => {
            let mut context = ctx();
            mock_address(
                &address(
                    "4848 Arcu St.",
                    "Saint-Maur-des-Fossés",
                    Some("02206"),
                    "Germany",
                ),
                "address",
                &mut context,
            );
            ok(context.is_valid())?;
            let mut context = ctx();
            mock_address(&faulty_address(), "address", &mut context);
            ok(!context.is_valid())?;
            eq_n(2, context.errors().len())?;
            let e0 = nth(context.errors(), 0)?;
            eq("not-blank", e0.validator_id.as_str())?;
            eq("address.street", e0.input_hint.as_str())?;
            eq(MESSAGE_BLANK, e0.message.as_str())?;
            eq(Some(&Obj::str("")), e0.params.first())?;
            let e1 = nth(context.errors(), 1)?;
            eq("not-blank", e1.validator_id.as_str())?;
            eq("address.zip", e1.input_hint.as_str())?;
            eq(MESSAGE_BLANK, e1.message.as_str())
        }
        // `BuiltinValidatorsTest`'s `validatorConfigValidator` checks of length, double and integer.
        "testLengthValidator_ConfigValidation"
        | "testDoubleValidator_ConfigValidation"
        | "testIntegerValidator_ConfigValidation" => {
            let (id, lo, hi, bad_hi) = match name {
                "testLengthValidator_ConfigValidation" => ("length", "10", "10", "9"),
                "testDoubleValidator_ConfigValidation" => ("double", "10.1", "11", "10.1"),
                _ => ("integer", "10", "11", "10"),
            };
            let errors = check(
                id,
                Some(&Config::new(vec![
                    ("min", Obj::Object),
                    ("max", Obj::str("invalid")),
                ])),
            );
            ok(!errors.is_empty())?;
            let e0 = nth(&errors, 0)?;
            eq(id, e0.validator_id.as_str())?;
            eq("min", e0.input_hint.as_str())?;
            let e1 = nth(&errors, 1)?;
            eq(id, e1.validator_id.as_str())?;
            eq("max", e1.input_hint.as_str())?;
            let empty_errors = if id == "length" { 2 } else { 0 };
            eq_n(empty_errors, check(id, None).len())?;
            eq_n(empty_errors, check(id, Some(&Config::empty())).len())?;
            ok(check(id, Some(&Config::new(vec![("min", Obj::str(lo))]))).is_empty())?;
            ok(check(id, Some(&Config::new(vec![("max", Obj::str(lo))]))).is_empty())?;
            ok(check(
                id,
                Some(&Config::new(vec![
                    ("min", Obj::str(lo)),
                    ("max", Obj::str(hi)),
                ])),
            )
            .is_empty())?;
            ok(!check(
                id,
                Some(&Config::new(vec![
                    ("min", Obj::str(lo)),
                    ("max", Obj::str(bad_hi)),
                ])),
            )
            .is_empty())
        }
        "testOptionsValidator_Config_Validation" => {
            ok(!check("options", Some(&Config::from_map(Vec::new()))).is_empty())?;
            ok(!check("options", Some(&one("options", Obj::str("a")))).is_empty())?;
            ok(check(
                "options",
                Some(&one("options", Obj::List(vec![Obj::str("opt1")]))),
            )
            .is_empty())
        }
        "testMultivaluedValidatorConfiguration" => {
            let errors = check(
                "multivalued",
                Some(&Config::new(vec![
                    ("min", Obj::Object),
                    ("max", Obj::str("invalid")),
                ])),
            );
            ok(!errors.is_empty())?;
            let e0 = nth(&errors, 0)?;
            eq("multivalued", e0.validator_id.as_str())?;
            eq("max", e0.input_hint.as_str())?;
            let e1 = nth(&errors, 1)?;
            eq("multivalued", e1.validator_id.as_str())?;
            eq("min", e1.input_hint.as_str())?;
            eq_n(1, check("multivalued", None).len())?;
            eq_n(1, check("multivalued", Some(&Config::empty())).len())?;
            let c = |pairs: Vec<(&str, &str)>| {
                Config::new(pairs.into_iter().map(|(k, s)| (k, Obj::str(s))).collect())
            };
            ok(check("multivalued", Some(&c(vec![("max", "10")]))).is_empty())?;
            ok(check("multivalued", Some(&c(vec![("min", "10"), ("max", "10")]))).is_empty())?;
            ok(check("multivalued", Some(&c(vec![("min", "10"), ("max", "11")]))).is_empty())?;
            ok(!check("multivalued", Some(&c(vec![("min", "10"), ("max", "9")]))).is_empty())?;
            ok(!check("multivalued", Some(&c(vec![("min", "10")]))).is_empty())
        }
        _ => Ok(()),
    }
}

/// The lambdas of this module's classes: `None` for any other.
pub(super) async fn run(
    request: &Request,
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[crate::java::jser::Value],
) -> Option<Result<Answer, String>> {
    let outcome = match (capturing, method, args.len()) {
        (VALIDATOR_TEST, "testLocalDateValidator", 0) => local_date(request, realm).await,
        (VALIDATOR_TEST, "testIsoDateValidator", 0) => Ok(iso_date(request, realm).into()),
        (CUSTOM_USER_PROFILE_TEST, "testCustomUserProfileProviderIsActive", 0) => {
            custom_provider_is_active(realm).await
        }
        (CUSTOM_USER_PROFILE_TEST, "testInvalidConfiguration", 0) => {
            invalid_configuration(realm).await
        }
        (CUSTOM_USER_PROFILE_TEST, "testDefaultConfig", 0) => match Session::new(realm).await {
            Ok(mut s) => {
                let result = default_config_validates(&mut s).map(|()| Answer::Nothing);
                match s.commit().await {
                    Ok(()) => result,
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        (USER_PROFILE_TEST, "testResetConfiguration", 0) => reset_configuration(realm).await,
        (USER_PROFILE_TEST, "testComponentModelId", 0) => component_model_id(realm).await,
        (USER_PROFILE_TEST, "testInvalidConfiguration", 0) => invalid_configuration(realm).await,
        (USER_PROFILE_TEST, "testConfigurationInvalidScope", 0) => {
            configuration_invalid_scope(realm).await
        }
        (USER_PROFILE_TEST, "testDefaultConfigWhenComponentConfigIsNotSet", 0) => {
            component_config_not_set(realm).await
        }
        (USER_PROFILE_TEST, "testAttributeNormalization", 0) => {
            Ok(attribute_normalization(realm).into())
        }
        (USER_PROFILE_TEST, m, 0) if profile_body(m).is_some() => {
            let body = profile_body(m).expect("checked");
            match Session::new(realm).await {
                Ok(mut s) => {
                    let result = body(&mut s).map(|()| Answer::Nothing);
                    match s.commit().await {
                        Ok(()) => result,
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            }
        }
        (USER_PROFILE_TEST, m, 1) if m.starts_with("lambda$testReadOnlyAllowed$704d859a$") => {
            let Some(user_id) = args[0].as_str() else {
                return None;
            };
            read_only_allowed(realm, m, user_id).await
        }
        (UP_CONFIG_PARSER_TEST, m, 0) if m.starts_with("validateConfiguration_") => {
            match up_config_parser(m, realm) {
                Some(r) => Ok(r.into()),
                None => return None,
            }
        }
        _ => return None,
    };
    Some(match outcome {
        Ok(a) => Ok(a),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

/// `BuiltinValidators.<id>().validate(value, new ValidationContext(session)).isValid()` (input hint `input`).
fn valid(
    id: &str,
    value: Option<&str>,
    realm: &Realm,
    request: &Request,
    user: Option<&crate::users::User>,
) -> bool {
    let mut context = Context::new(realm, request);
    context.user = user;
    let input = value.map_or(Obj::Null, Obj::str);
    v::validate(id, &input, "input", &mut context, None);
    context.is_valid()
}

/// `ValidatorTest.testIsoDateValidator`.
fn iso_date(request: &Request, realm: &Realm) -> Result<(), Thrown> {
    let iso = |s: Option<&str>| valid("iso-date", s, realm, request, None);
    ok(iso(None))?;
    ok(iso(Some("")))?;
    ok(iso(Some("2021-12-13")))?;
    for bad in [
        "13/12/2021",
        "13/12/21",
        "12/13/21",
        "13.12.21",
        "13.12.2021",
        "2021-13-12",
        "21-13-12",
    ] {
        ok(!iso(Some(bad)))?;
    }
    Ok(())
}

/// `ValidatorTest.testLocalDateValidator`: English short dates, then the realm's internationalization on with `fr` as
/// its default locale (written as `RealmAdapter` writes them), then alice's `locale` attribute set to `en` (as
/// `UserAdapter.setAttribute` writes it) and alice in the context.
async fn local_date(request: &Request, realm: &Realm) -> Result<Answer, Stop> {
    let date = |r: &Realm, s: Option<&str>, user: Option<&crate::users::User>| {
        valid("local-date", s, r, request, user)
    };
    ok(date(realm, None, None))?;
    ok(date(realm, Some(""), None))?;
    ok(!date(realm, Some("13/12/2021"), None))?;
    ok(!date(realm, Some("13/12/21"), None))?;
    ok(date(realm, Some("12/13/21"), None))?;
    ok(date(realm, Some("12/13/2021"), None))?;
    use crate::store::{self, Write};
    use serde_json::json;
    store::backend()
        .execute(&[Write::Update {
            table: "realm",
            key: vec![("id", json!(realm.id))],
            set: vec![
                ("internationalization_enabled", json!(true)),
                ("default_locale", json!("fr")),
            ],
        }])
        .await?;
    crate::realm::reload().await?;
    let realm = crate::realm::realm_by_id(&realm.id).ok_or(Thrown::NullPointer)?;
    ok(date(&realm, Some("13/12/21"), None))?;
    ok(date(&realm, Some("13/12/2021"), None))?;
    ok(!date(&realm, Some("12/13/2021"), None))?;
    let mut alice = crate::users::by_username(&realm.id, "alice")
        .await?
        .ok_or(Thrown::NullPointer)?;
    store::backend()
        .execute(&[
            Write::Delete {
                table: "user_attribute",
                key: vec![("user_id", json!(alice.id)), ("name", json!("locale"))],
            },
            Write::Insert {
                table: "user_attribute",
                values: crate::users::attribute_row(&alice.id, "locale", "en"),
            },
        ])
        .await?;
    alice.attributes.retain(|(n, _)| n != "locale");
    alice.attributes.push(("locale".into(), "en".into()));
    ok(!date(&realm, Some("13/12/2021"), Some(&alice)))?;
    Ok(Answer::Nothing)
}

/// `UPConfigParserTest.validateConfiguration_*`: `test-OK.json` read (`UPConfigUtils.readConfig`), changed, and
/// validated against the session's realm (`UPConfigUtils.validate(session, config)`); `None` for another method.
fn up_config_parser(method: &str, realm: &Realm) -> Option<Result<(), Thrown>> {
    use crate::user_profile::{Config as UpConfig, Group, Permissions, Required};
    let mut config = UpConfig::parse(TEST_OK).expect("test-OK.json");
    let errors = |c: &UpConfig| c.validation_errors(realm);
    fn attribute(c: &mut UpConfig, i: usize) -> &mut crate::user_profile::Attribute {
        &mut c.attributes.as_mut().expect("attributes")[i]
    }
    let run = |config: &mut UpConfig| -> Result<(), Thrown> {
        match method {
            "validateConfiguration_OK" => ok(errors(config).is_empty()),
            "validateConfiguration_attributeNameErrors" => {
                for name in [None, Some(" "), Some("lastName"), Some("ema il")] {
                    attribute(config, 2).name = name.map(str::to_owned);
                    eq_n(1, errors(config).len())?;
                }
                Ok(())
            }
            "validateConfiguration_attributePermissionsErrors" => {
                attribute(config, 1).permissions = None;
                eq_n(0, errors(config).len())?;
                // `new UPAttributePermissions()`: both sets empty.
                attribute(config, 1).permissions = Some(Permissions {
                    view: Some(Vec::new()),
                    edit: Some(Vec::new()),
                });
                ok(errors(config).is_empty())?;
                eq_n(0, errors(config).len())?;
                let invalid = Some(vec!["invalid".to_owned()]);
                attribute(config, 1).permissions = Some(Permissions {
                    view: invalid.clone(),
                    edit: Some(Vec::new()),
                });
                eq_n(1, errors(config).len())?;
                attribute(config, 1).permissions = Some(Permissions {
                    view: invalid.clone(),
                    edit: invalid,
                });
                eq_n(2, errors(config).len())
            }
            "validateConfiguration_attributeRequirementsErrors" => {
                let always = |r: &Required| {
                    r.roles.as_ref().is_none_or(Vec::is_empty)
                        && r.scopes.as_ref().is_none_or(Vec::is_empty)
                };
                attribute(config, 1).required = None;
                eq_n(0, errors(config).len())?;
                let mut required = Required::default();
                attribute(config, 1).required = Some(required.clone());
                eq_n(0, errors(config).len())?;
                ok(always(&required))?;
                required.roles = Some(vec!["invalid".to_owned()]);
                attribute(config, 1).required = Some(required.clone());
                eq_n(1, errors(config).len())?;
                ok(!always(&required))
            }
            "validateConfiguration_attributeValidationsErrors" => {
                for a in config.attributes.iter_mut().flatten() {
                    a.validations = None;
                }
                attribute(config, 1).validations = Some(vec![(" ".to_owned(), None)]);
                eq_n(1, errors(config).len())?;
                let length = vec![("min".to_owned(), crate::json::Json::String("aaa".into()))];
                attribute(config, 1).validations = Some(vec![("length".to_owned(), Some(length))]);
                eq_n(1, errors(config).len())
            }
            "validateConfiguration_attributeGroupConfigurationErrors" => {
                config.groups.get_or_insert_with(Vec::new).push(Group {
                    name: None,
                    display_header: None,
                    display_description: None,
                    annotations: None,
                });
                let found = errors(config);
                eq_n(1, found.len())?;
                eq(
                    "Name is mandatory for groups, found 1 group(s) without name.",
                    found[0].as_str(),
                )
            }
            "validateConfiguration_attributeGroupReferenceErrors" => {
                attribute(config, 0).group = Some("non-existing-group".into());
                let found = errors(config);
                eq_n(1, found.len())?;
                eq(
                    "Attribute 'username' references unknown group 'non-existing-group'",
                    found[0].as_str(),
                )
            }
            "validateConfiguration_attributeAnnotationsErrors" => {
                let annotations = attribute(config, 1)
                    .annotations
                    .get_or_insert_with(Vec::new);
                for key in ["inputOptions", "inputOptionLabels"] {
                    annotations.retain(|(k, _)| k != key);
                    annotations.push((key.to_owned(), crate::json::Json::String(String::new())));
                }
                eq_n(2, errors(config).len())
            }
            _ => Ok(()),
        }
    };
    const KNOWN: &[&str] = &[
        "validateConfiguration_OK",
        "validateConfiguration_attributeNameErrors",
        "validateConfiguration_attributePermissionsErrors",
        "validateConfiguration_attributeRequirementsErrors",
        "validateConfiguration_attributeValidationsErrors",
        "validateConfiguration_attributeGroupConfigurationErrors",
        "validateConfiguration_attributeGroupReferenceErrors",
        "validateConfiguration_attributeAnnotationsErrors",
    ];
    if !KNOWN.contains(&method) {
        return None;
    }
    Some(run(&mut config))
}

// ---------------------------------------------------------------------------------------------------------------
// `UserProfileTest`'s configuration lambdas over `DeclarativeUserProfileProvider.setConfiguration`.

use crate::user_profile::{self as up, Config as UpConfig};

/// `realm.getComponentsStream(realm.getId(), UserProfileProvider.class.getName())`: (id, provider id) in store order.
async fn up_components(realm: &Realm) -> Result<Vec<(String, String)>, Stop> {
    use serde_json::json;
    let rows = crate::store::backend()
        .select(
            "component",
            &[
                ("realm_id", json!(realm.id)),
                ("parent_id", json!(realm.id)),
                ("provider_type", json!(up::COMPONENT_TYPE)),
            ],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| (r.str("id").to_owned(), r.str("provider_id").to_owned()))
        .collect())
}

/// `ComponentValidationException`: `setConfiguration` refused the configuration (`UPConfigUtils.validate`'s errors).
struct ComponentValidation;

/// `provider.setConfiguration(config)`: no component and no configuration is nothing; otherwise the component (created
/// with `declarative-user-profile` when missing, as `createComponentModel` adds it) loses its configuration, and is
/// removed for none, or gets the new one once `validateConfiguration` accepts it (`realm.updateComponent`; a refused
/// configuration leaves a created component without configuration, as the session's transaction commits it).
async fn set_configuration(
    realm: &Realm,
    config: Option<&UpConfig>,
) -> Result<Result<(), ComponentValidation>, Stop> {
    use crate::store::Write;
    use serde_json::{Value, json};
    // `getComponentModel` is the provider's own: the components of its provider id.
    let existing = up_components(realm)
        .await?
        .into_iter()
        .find(|(_, provider)| provider == up::active_provider_id())
        .map(|(id, _)| id);
    if existing.is_none() && config.is_none() {
        return Ok(Ok(()));
    }
    let mut writes = Vec::new();
    let id = match existing {
        Some(id) => id,
        None => {
            let id = crate::crypto::uuid_v4();
            writes.push(Write::Insert {
                table: "component",
                values: vec![
                    ("id", json!(id)),
                    ("name", Value::Null),
                    ("parent_id", json!(realm.id)),
                    ("provider_id", json!(up::active_provider_id())),
                    ("provider_type", json!(up::COMPONENT_TYPE)),
                    ("realm_id", json!(realm.id)),
                    ("sub_type", Value::Null),
                ],
            });
            id
        }
    };
    writes.push(Write::Delete {
        table: "component_config",
        key: vec![("component_id", json!(id))],
    });
    let refused = match config {
        None => {
            writes.push(Write::Delete {
                table: "component",
                key: vec![("id", json!(id))],
            });
            false
        }
        Some(c) if !c.validate(realm).is_empty() => true,
        Some(c) => {
            writes.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(up::CONFIG_KEY)),
                    ("value", json!(c.to_json(false))),
                ],
            });
            false
        }
    };
    crate::store::backend().execute(&writes).await?;
    crate::realm::reload_realms(&[&realm.id]).await?;
    Ok(if refused {
        Err(ComponentValidation)
    } else {
        Ok(())
    })
}

/// `CustomUserProfileTest.testCustomUserProfileProviderIsActive`: the provider is the testsuite's
/// `CustomUserProfileProvider` (the server runs with `--spi-user-profile--provider=custom-user-profile`), and after
/// `setConfiguration(default)` its component has provider id `custom-user-profile`.
async fn custom_provider_is_active(realm: &Realm) -> Result<Answer, Stop> {
    // `assertEquals(CustomUserProfileProvider.class.getName(), provider.getClass().getName())`.
    eq(up::CUSTOM_PROVIDER_ID, up::active_provider_id())?;
    let _ = set_configuration(realm, Some(&UpConfig::default_config())).await?;
    let components = up_components(realm).await?;
    // `assertTrue(component.isPresent())`, `assertEquals("custom-user-profile", component.get().getProviderId())`.
    let (_, provider) = components.first().ok_or(Thrown::AssertionNoMessage)?;
    eq(up::CUSTOM_PROVIDER_ID, provider.as_str())?;
    Ok(Answer::Nothing)
}

/// `CustomUserProfileTest.testDefaultConfig`: the configuration reset, a complete `UPDATE_PROFILE` attribute map validates.
fn default_config_validates(s: &mut Session) -> Result<(), Stop> {
    s.set(None)?;
    let a = attrs(&[
        (up::USERNAME, "jdoeusername"),
        (up::FIRST_NAME, "John"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, "jdoe@acme.org"),
    ]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

/// `testResetConfiguration`: `setConfiguration(session, null)`, then no component.
async fn reset_configuration(realm: &Realm) -> Result<Answer, Stop> {
    let _ = set_configuration(realm, None).await?;
    ok(up_components(realm).await?.is_empty())?;
    Ok(Answer::Nothing)
}

/// `testComponentModelId`: the system default configuration set, then the component is `declarative-user-profile`.
async fn component_model_id(realm: &Realm) -> Result<Answer, Stop> {
    let _ = set_configuration(realm, Some(&UpConfig::default_config())).await?;
    let components = up_components(realm).await?;
    ok(!components.is_empty())?;
    eq(up::PROVIDER_ID, components[0].1.as_str())?;
    Ok(Answer::Nothing)
}

/// `testInvalidConfiguration`: `{"validateConfigAttribute": true}` fails to bind (`IOException`, rethrown as a
/// `RuntimeException`) or to validate (`ComponentValidationException`): either is the expected `RuntimeException`.
async fn invalid_configuration(realm: &Realm) -> Result<Answer, Stop> {
    let refused = match UpConfig::bind(br#"{"validateConfigAttribute": true}"#) {
        Err(_) => true,
        Ok(c) => set_configuration(realm, Some(&c)).await?.is_err(),
    };
    if !refused {
        // `fail("Should fail validation")`.
        return Err(Thrown::Assertion("Should fail validation".into()).into());
    }
    Ok(Answer::Nothing)
}

/// `testConfigurationInvalidScope`: `address` required and selected by the unknown scope `invalid` is refused.
async fn configuration_invalid_scope(realm: &Realm) -> Result<Answer, Stop> {
    let mut config = UpConfig::default_config();
    // `new UPAttribute(ATT_ADDRESS, permissions(view {}, edit {user}), new UPAttributeRequired({}, {invalid}),
    // new UPAttributeSelector({invalid}))`.
    let address = up::Attribute {
        name: Some("address".into()),
        display_name: None,
        validations: None,
        annotations: None,
        required: Some(up::Required {
            roles: Some(Vec::new()),
            scopes: Some(vec!["invalid".into()]),
        }),
        permissions: Some(up::Permissions {
            view: Some(Vec::new()),
            edit: Some(vec!["user".into()]),
        }),
        selector: Some(Some(vec!["invalid".into()])),
        group: None,
        multivalued: false,
        default_value: None,
        null_sets: Vec::new(),
    };
    config.attributes.get_or_insert_with(Vec::new).push(address);
    if set_configuration(realm, Some(&config)).await?.is_ok() {
        return Err(
            Thrown::Assertion("Expected to fail due to invalid client scope".into()).into(),
        );
    }
    Ok(Answer::Nothing)
}

/// `testDefaultConfigWhenComponentConfigIsNotSet`: the default configuration set, the component's configuration then
/// emptied (`component.setConfig(new MultivaluedHashMap<>())`), and `create(USER_API, Map.of())` still builds.
async fn component_config_not_set(realm: &Realm) -> Result<Answer, Stop> {
    use serde_json::json;
    let _ = set_configuration(realm, Some(&UpConfig::default_config())).await?;
    let components = up_components(realm).await?;
    // `findAny().get()`.
    let (id, _) = components.first().ok_or(Thrown::NoValuePresent)?;
    crate::store::backend()
        .execute(&[crate::store::Write::Delete {
            table: "component_config",
            key: vec![("component_id", json!(id))],
        }])
        .await?;
    crate::realm::reload_realms(&[&realm.id]).await?;
    let realm = crate::realm::realm_by_id(&realm.id).ok_or(Thrown::NullPointer)?;
    let _ = up::Profile::new(&realm, None, Vec::new());
    Ok(Answer::Nothing)
}

/// `testAttributeNormalization`: `create(USER_API, {username: TesT, email: TesT@TesT.org})` lower-cases both.
fn attribute_normalization(realm: &Realm) -> Result<(), Thrown> {
    let attributes = vec![
        ("username".to_owned(), vec![Some("TesT".to_owned())]),
        ("email".to_owned(), vec![Some("TesT@TesT.org".to_owned())]),
    ];
    let profile = up::Profile::new(realm, None, attributes);
    eq(
        Some("test"),
        profile.get("username").first().map(String::as_str),
    )?;
    eq(
        Some("test@test.org"),
        profile.get("email").first().map(String::as_str),
    )
}

// ---------------------------------------------------------------------------------------------------------------
// `UserProfileTest`'s profile lambdas: `UserProfileProvider.create` in every context, `validate`,
// `create()` and `update(removeAttributes, listeners)` over an in-memory session.
//
// A lambda runs over [`Session`]: a copy of the request's realm (the configuration `setConfiguration` sets is its
// `user_profile_config`, `setRegistrationEmailAsUsername` / `setEditUsernameAllowed` its columns, required actions its
// providers), the users it adds or reads, and the authentication session `configureAuthenticationSession` sets. The
// profiles are production `user_profile::Profile`s. Boundary: the session's writes are not committed to the store
// (the class's realm is re-imported for every test and no test reads them back over REST).

use crate::user_profile::{Change, Context as Ctx, Profile, ValidationError as Ve};
use crate::users::User;

const MISSING_USERNAME: &str = "missingUsernameMessage";
const READ_ONLY_USERNAME: &str = "readOnlyUsernameMessage";
const INVALID_EMAIL: &str = "error-invalid-email";
const NON_ASCII_LOCAL_PART_EMAIL: &str = "error-non-ascii-local-part-email";
const INVALID_LENGTH: &str = "error-invalid-length";
const INVALID_LENGTH_TOO_SHORT: &str = "error-invalid-length-too-short";
const HOMOGRAPH_NO_MATCH: &str = "error-username-invalid-character";
const PERSON_NAME_NO_MATCH: &str = "error-person-name-invalid-character";
const INVALID_MULTIVALUED_SIZE: &str = "error-invalid-multivalued-size";
const INVALID_URI: &str = "error-invalid-uri";
const INVALID_URI_SCHEME: &str = "error-invalid-uri-scheme";
const INVALID_URI_FRAGMENT: &str = "error-invalid-uri-fragment";
const EMAIL_PENDING: &str = "kc.email.pending";
const TERMS: &str = "terms_and_conditions";
const ADDRESS: &str = "address";

/// A `Map<String, ?>` of submitted attributes, in insertion order.
type Attrs = Vec<(String, Vec<Option<String>>)>;

/// `map.put(name, value)` with a `String` (one value) or a `List<String>`.
fn put(attrs: &mut Attrs, name: &str, values: &[&str]) {
    let values: Vec<Option<String>> = values.iter().map(|v| Some((*v).to_owned())).collect();
    match attrs.iter_mut().find(|(n, _)| n == name) {
        Some((_, v)) => *v = values,
        None => attrs.push((name.to_owned(), values)),
    }
}

fn del(attrs: &mut Attrs, name: &str) {
    attrs.retain(|(n, _)| n != name);
}

fn attrs(pairs: &[(&str, &str)]) -> Attrs {
    let mut a = Attrs::new();
    for (n, v) in pairs {
        put(&mut a, n, &[v]);
    }
    a
}

/// `KeycloakModelUtils.generateId()`.
fn generate_id() -> String {
    crate::crypto::uuid_v4()
}

/// `Assert.fail(message)`.
fn fail(message: &str) -> Thrown {
    Thrown::Assertion(message.to_owned())
}

/// A `ValidationException` the lambda does not catch: Keycloak serializes it; keyclaw answers 500 with its errors.
fn uncaught(errors: &[Ve]) -> Stop {
    let shown: Vec<String> = errors
        .iter()
        .map(|e| format!("{}:{}", e.attribute, e.message))
        .collect();
    Stop::Server(format!(
        "org.keycloak.userprofile.ValidationException: [{}]",
        shown.join(", ")
    ))
}

/// `try { …; fail(message); } catch (ValidationException ve)`: the errors, or the `fail`.
fn caught<T>(result: Result<T, Vec<Ve>>, message: &str) -> Result<Vec<Ve>, Thrown> {
    match result {
        Ok(_) => Err(fail(message)),
        Err(errors) => Ok(errors),
    }
}

/// A call the lambda expects to succeed: a `ValidationException` propagates.
fn passes<T>(result: Result<T, Vec<Ve>>) -> Result<T, Stop> {
    result.map_err(|e| uncaught(&e))
}

/// `ValidationException.isAttributeOnError(name)`.
fn on_error(errors: &[Ve], name: &str) -> bool {
    errors.iter().any(|e| e.attribute == name)
}

/// `ValidationException.hasError(message)`.
fn has_error(errors: &[Ve], message: &str) -> bool {
    errors.iter().any(|e| e.message == message)
}

/// `assertThat(actual, containsInAnyOrder(expected))`.
fn same_set(expected: &[&str], actual: &[String]) -> Result<(), Thrown> {
    let mut e: Vec<&str> = expected.to_vec();
    let mut a: Vec<&str> = actual.iter().map(String::as_str).collect();
    e.sort_unstable();
    a.sort_unstable();
    if e == a {
        Ok(())
    } else {
        Err(Thrown::Assertion(format!(
            "\nExpected: iterable with items {expected:?} in any order\n     but: {actual:?}"
        )))
    }
}

/// `new UPAttribute(name, permissions, required)`; `None` arguments are the constructors without them.
fn up_attribute(
    name: &str,
    view_edit: Option<(&[&str], &[&str])>,
    required: Option<(Option<&[&str]>, Option<&[&str]>)>,
) -> up::Attribute {
    let set = |s: &[&str]| s.iter().map(|r| (*r).to_owned()).collect::<Vec<_>>();
    up::Attribute {
        name: Some(name.to_owned()),
        display_name: None,
        validations: None,
        annotations: None,
        required: required.map(|(roles, scopes)| up::Required {
            roles: roles.map(set),
            scopes: scopes.map(set),
        }),
        permissions: view_edit.map(|(view, edit)| up::Permissions {
            view: Some(set(view)),
            edit: Some(set(edit)),
        }),
        selector: None,
        group: None,
        multivalued: false,
        default_value: None,
        null_sets: Vec::new(),
    }
}

/// `UPConfig.addOrReplaceAttribute`: the attribute of that name removed, the new one appended.
fn add_or_replace(config: &mut UpConfig, attribute: up::Attribute) {
    let list = config.attributes.get_or_insert_with(Vec::new);
    list.retain(|a| a.name != attribute.name);
    list.push(attribute);
}

/// `UPConfig.removeAttribute`.
fn remove_attribute(config: &mut UpConfig, name: &str) {
    if let Some(list) = &mut config.attributes {
        list.retain(|a| a.name.as_deref() != Some(name));
    }
}

/// `UPConfig.getAttribute(name)`.
fn attribute_mut<'c>(
    config: &'c mut UpConfig,
    name: &str,
) -> Result<&'c mut up::Attribute, Thrown> {
    config
        .attributes
        .iter_mut()
        .flatten()
        .find(|a| a.name.as_deref() == Some(name))
        .ok_or(Thrown::NullPointer)
}

/// A validator configuration of string values (`Map.of("min", "5", …)`), or numbers.
fn vconf(entries: &[(&str, crate::json::Json)]) -> Option<Vec<(String, crate::json::Json)>> {
    Some(
        entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    )
}

fn jstr(s: &str) -> crate::json::Json {
    crate::json::Json::String(s.to_owned())
}

fn jnum(n: i64) -> crate::json::Json {
    crate::json::Json::Number(n.to_string())
}

/// `UPAttribute.addValidation(id, config)`: `validations.put` (an existing id keeps its place).
fn add_validation(
    a: &mut up::Attribute,
    id: &str,
    config: Option<Vec<(String, crate::json::Json)>>,
) {
    let list = a.validations.get_or_insert_with(Vec::new);
    match list.iter_mut().find(|(i, _)| i == id) {
        Some((_, c)) => *c = config,
        None => list.push((id.to_owned(), config)),
    }
}

fn remove_validation(a: &mut up::Attribute, id: &str) {
    if let Some(list) = &mut a.validations {
        list.retain(|(i, _)| i != id);
    }
}

/// One run-on-server (or `@ModelTest`) session over the test realm.
struct Session {
    /// The realm as the session found it, for [`Session::commit`].
    original: Realm,
    realm: Realm,
    /// The realm's stored users (id, username, email) as the duplicate validators look them up.
    stored: Vec<(String, String, Option<String>)>,
    users: Vec<User>,
    /// `configureAuthenticationSession`: the requested scope names of its client and `scope` note.
    auth: Option<Vec<String>>,
}

type UserRef = usize;

impl Session {
    async fn new(realm: &Realm) -> Result<Session, Stop> {
        use serde_json::json;
        let rows = crate::store::backend()
            .select("user_entity", &[("realm_id", json!(realm.id))])
            .await?;
        let stored = rows
            .iter()
            .map(|r| {
                (
                    r.str("id").to_owned(),
                    r.str("username").to_owned(),
                    r.opt("email").map(str::to_owned),
                )
            })
            .collect();
        Ok(Session {
            original: realm.clone(),
            realm: realm.clone(),
            stored,
            users: Vec::new(),
            auth: None,
        })
    }

    /// The session's transaction commits (run-on-server answers even a thrown exception after committing): the user
    /// profile configuration the lambda set, the required actions it enabled or disabled and the realm flags it
    /// changed are stored, as later lambdas and tests of the class see them (the class's realm is imported once).
    /// The users it added or changed are not (see the module note).
    async fn commit(&self) -> Result<(), Stop> {
        use crate::store::Write;
        use serde_json::json;
        if self.realm.user_profile_config != self.original.user_profile_config {
            let config = self
                .realm
                .user_profile_config
                .as_deref()
                .and_then(UpConfig::parse);
            let _ = set_configuration(&self.original, config.as_ref()).await?;
        }
        let mut writes = Vec::new();
        for a in &self.realm.required_actions {
            let before = self
                .original
                .required_actions
                .iter()
                .find(|o| o.alias == a.alias);
            if before.is_some_and(|o| o.enabled != a.enabled) {
                writes.push(Write::Update {
                    table: "required_action_provider",
                    key: vec![
                        ("realm_id", json!(self.realm.id)),
                        ("alias", json!(a.alias)),
                    ],
                    set: vec![("enabled", json!(a.enabled))],
                });
            }
        }
        let mut set = Vec::new();
        for column in ["reg_email_as_username", "edit_username_allowed"] {
            if self.realm.columns.get(column) != self.original.columns.get(column) {
                set.push((column, json!(self.realm.column_bool(column))));
            }
        }
        if !set.is_empty() {
            writes.push(Write::Update {
                table: "realm",
                key: vec![("id", json!(self.realm.id))],
                set,
            });
        }
        if !writes.is_empty() {
            crate::store::backend().execute(&writes).await?;
            crate::realm::reload_realms(&[&self.realm.id]).await?;
        }
        Ok(())
    }

    /// `provider.getConfiguration()`.
    fn config(&self) -> UpConfig {
        UpConfig::of(&self.realm)
    }

    /// `provider.setConfiguration(config)`: `Err` is the `ComponentValidationException` of a refused configuration,
    /// which leaves the configuration as it was.
    fn set_config(&mut self, config: Option<&UpConfig>) -> Result<(), ComponentValidation> {
        match config {
            None => self.realm.user_profile_config = None,
            Some(c) => {
                if !c.validate(&self.realm).is_empty() {
                    return Err(ComponentValidation);
                }
                self.realm.user_profile_config = Some(c.to_json(false));
            }
        }
        Ok(())
    }

    /// `provider.setConfiguration(config)` the lambda does not expect to fail.
    fn set(&mut self, config: Option<&UpConfig>) -> Result<(), Stop> {
        self.set_config(config)
            .map_err(|_| Stop::Server("org.keycloak.component.ComponentValidationException".into()))
    }

    fn set_flag(&mut self, column: &str, value: bool) {
        self.realm
            .columns
            .insert(column.to_owned(), serde_json::Value::Bool(value));
    }

    /// `realm.setRegistrationEmailAsUsername(value)`.
    fn email_as_username(&mut self, value: bool) {
        self.set_flag("reg_email_as_username", value);
    }

    /// `realm.setEditUsernameAllowed(value)`.
    fn edit_username(&mut self, value: bool) {
        self.set_flag("edit_username_allowed", value);
    }

    /// `realm.getRequiredActionProviderByAlias(alias).setEnabled(value)`, `updateRequiredActionProvider`.
    fn enable_required_action(&mut self, alias: &str, value: bool) {
        for a in &mut self.realm.required_actions {
            if a.alias == alias {
                a.enabled = value;
            }
        }
    }

    /// `configureAuthenticationSession(session, clientId, requestedScopes)`.
    fn configure_auth(&mut self, client_id: &str, scopes: Option<&[&str]>) -> Result<(), Thrown> {
        let client = self
            .realm
            .client_by_client_id(client_id)
            .ok_or(Thrown::NullPointer)?;
        let param = scopes.filter(|s| !s.is_empty()).map(|s| s.join(" "));
        self.auth = Some(up::form::requested_scope_names(
            &self.realm,
            client,
            param.as_deref(),
        ));
        Ok(())
    }

    fn profile(&self, context: Ctx, user: Option<UserRef>, attributes: Attrs) -> Profile<'_> {
        Profile::create(
            &self.realm,
            context,
            user.map(|u| &self.users[u]),
            attributes,
            self.auth.clone().unwrap_or_default(),
        )
    }

    /// `provider.create(context, user)`: the user's own attributes (`UserModel.getAttributes()`).
    fn of_user(&self, context: Ctx, user: UserRef) -> Profile<'_> {
        let attributes = up::user_attributes(&self.users[user])
            .into_iter()
            .map(|(n, v)| (n, v.into_iter().map(Some).collect()))
            .collect();
        self.profile(context, Some(user), attributes)
    }

    fn lookup(&self) -> up::Lookup {
        let mut l = up::Lookup {
            by_username: Default::default(),
            by_email: Default::default(),
            user_storage_failure: None,
            thrown: Default::default(),
            organization: None,
        };
        let session_ids: Vec<&str> = self.users.iter().map(|u| u.id.as_str()).collect();
        let stored = self
            .stored
            .iter()
            .filter(|(id, _, _)| !session_ids.contains(&id.as_str()))
            .map(|(id, u, e)| (id.clone(), u.clone(), e.clone()));
        let own = self
            .users
            .iter()
            .map(|u| (u.id.clone(), u.username.clone(), u.email.clone()));
        for (id, username, email) in stored.chain(own) {
            l.by_username.insert(username.to_lowercase(), id.clone());
            if let Some(e) = email {
                l.by_email.entry(e.to_lowercase()).or_default().push(id);
            }
        }
        l
    }

    /// `profile.validate()`.
    fn validate(&self, profile: &Profile<'_>) -> Result<(), Vec<Ve>> {
        let errors = profile.validate(&self.lookup());
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// `provider.create(context, attributes).validate()`.
    fn check(
        &self,
        context: Ctx,
        user: Option<UserRef>,
        attributes: &Attrs,
    ) -> Result<(), Vec<Ve>> {
        self.validate(&self.profile(context, user, attributes.clone()))
    }

    /// `profile.getAttributes().validate(name, errors::add)`: the errors.
    fn check_attribute(&self, context: Ctx, attributes: &Attrs, name: &str) -> Vec<Ve> {
        self.profile(context, None, attributes.clone())
            .validate_attribute(name, &self.lookup())
    }

    /// `provider.create(context, attributes).create()`: validated, then the user added and updated.
    fn create(&mut self, context: Ctx, attributes: &Attrs) -> Result<UserRef, Vec<Ve>> {
        let auth = self.auth.is_some();
        let user = {
            let profile = self.profile(context, None, attributes.clone());
            self.validate(&profile)?;
            let mut user = profile.new_user();
            profile.update_user(&mut user, false, auth);
            user
        };
        self.users.push(user);
        Ok(self.users.len() - 1)
    }

    /// `provider.create(context, attributes, user).update(removeAttributes, listener)`: the listener's calls.
    fn update(
        &mut self,
        context: Ctx,
        attributes: &Attrs,
        user: UserRef,
        remove: bool,
    ) -> Result<Vec<Change>, Vec<Ve>> {
        let auth = self.auth.is_some();
        let (updated, changes) = {
            let profile = self.profile(context, Some(user), attributes.clone());
            self.validate(&profile)?;
            let mut updated = self.users[user].clone();
            let changes = profile.update_user(&mut updated, remove, auth);
            (updated, changes)
        };
        self.users[user] = updated;
        Ok(changes)
    }

    /// `session.users().addUser(realm, username)`.
    fn add_user(&mut self, username: &str) -> UserRef {
        let user = Profile::create(
            &self.realm,
            Ctx::UserApi,
            None,
            attrs(&[(up::USERNAME, username)]),
            Vec::new(),
        )
        .new_user();
        self.users.push(user);
        self.users.len() - 1
    }

    /// `session.users().getUserById(realm, id)`.
    async fn user_by_id(&mut self, id: &str) -> Result<UserRef, Stop> {
        if let Some(i) = self.users.iter().position(|u| u.id == id) {
            return Ok(i);
        }
        let user = crate::users::by_id_in(&self.realm.id, id)
            .await?
            .ok_or(Thrown::NullPointer)?;
        self.users.push(user);
        Ok(self.users.len() - 1)
    }

    fn user(&self, u: UserRef) -> &User {
        &self.users[u]
    }

    /// `user.setSingleAttribute(name, value)` / `user.setAttribute(name, values)` / the root setters.
    fn set_attribute(&mut self, u: UserRef, name: &str, values: &[&str]) {
        up::set_user_attribute(
            &mut self.users[u],
            name,
            values.iter().map(|v| (*v).to_owned()).collect(),
        );
    }

    /// `user.setEmail(null)`.
    fn clear_email(&mut self, u: UserRef) {
        self.users[u].email = None;
    }
}

/// `user.getFirstAttribute(name)`.
fn first_attr(user: &User, name: &str) -> Option<String> {
    user.first_attribute(name)
}

/// `user.getAttributes().containsKey(name)`.
fn has_attr(user: &User, name: &str) -> bool {
    up::user_attributes(user).iter().any(|(n, _)| n == name)
}

/// The changed names of an `update` (`attributesUpdated`, each `add` asserted true).
fn changed(changes: &[Change]) -> Result<Vec<String>, Thrown> {
    let mut names: Vec<String> = Vec::new();
    for c in changes {
        if names.contains(&c.name) {
            return Err(Thrown::AssertionNoMessage);
        }
        names.push(c.name.clone());
    }
    Ok(names)
}

/// `DefaultUserProfile.toRepresentation()`: (firstName, lastName, attributes) — the readable non-blank values, the
/// root attributes on their fields when managed and out of the attributes, which are null when empty.
fn representation(
    profile: &Profile<'_>,
    user: &User,
) -> (Option<String>, Option<String>, Option<Vec<String>>) {
    let (mut first, mut last) = (None, None);
    let mut names: Vec<String> = Vec::new();
    for (name, values) in profile.readable() {
        let values: Vec<String> = values
            .into_iter()
            .filter(|v| !v.trim().is_empty())
            .collect();
        if values.is_empty() {
            continue;
        }
        if up::is_root(&name) {
            if name == up::LOCALE {
                names.push(name);
                continue;
            }
            let value = profile
                .has_metadata(&name)
                .then(|| values.first().cloned())
                .flatten();
            match name.as_str() {
                up::FIRST_NAME => first = value,
                up::LAST_NAME => last = value,
                _ => {}
            }
            continue;
        }
        names.push(name);
    }
    for extra in ["disabledReason", "is_temporary_admin"] {
        if has_attr(user, extra) && !names.iter().any(|n| n == extra) {
            names.push(extra.to_owned());
        }
    }
    (first, last, (!names.is_empty()).then_some(names))
}

type Body = fn(&mut Session) -> Result<(), Stop>;

/// The `UserProfileTest` method references run over a [`Session`]: `None` for another method.
fn profile_body(method: &str) -> Option<Body> {
    let body: Body = match method {
        "testIdempotentProfile" => idempotent_profile,
        "testCustomAttributeInAnyContext" => custom_attribute_in_any_context,
        "testEmptyAttributeRemoved" => empty_attribute_removed,
        "testResolveProfile" => resolve_profile,
        "failValidationWhenEmptyAttributes" => fail_validation_when_empty_attributes,
        "testAttributeValidation" => attribute_validation,
        "testEmailAsUsernameValidation" => email_as_username_validation,
        "testValidateComplianceWithUserProfile" => validate_compliance,
        "testGetProfileAttributes" => get_profile_attributes,
        "testGetProfileAttributeGroups" => get_profile_attribute_groups,
        "testCreateAndUpdateUser" => create_and_update_user,
        "testReadonlyUpdates" => readonly_updates,
        "testReadonlyEmailCannotBeUpdated" => readonly_email_cannot_be_updated,
        "testUpdateEmail" => update_email,
        "testDoNotUpdateUndefinedAttributes" => do_not_update_undefined_attributes,
        "testDefaultConfig" => default_config,
        "testCustomValidationForUsername" => custom_validation_for_username,
        "testRemoveDefaultValidationFromUsername" => remove_default_validation_from_username,
        "testHomographValidator" => homograph_validator,
        "testOptionalAttributes" => optional_attributes,
        "testCustomAttributeRequired" => custom_attribute_required,
        "testNullAttributesInConfig" => null_attributes_in_config,
        "testCustomAttributeOptional" => custom_attribute_optional,
        "testRequiredIfUser" => required_if_user,
        "testRequiredIfAdmin" => required_if_admin,
        "testNoValidationsIfUserReadOnly" => no_validations_if_user_read_only,
        "testNoValidationsIfAdminReadOnly" => no_validations_if_admin_read_only,
        "testIgnoreReadOnlyAttribute" => ignore_read_only_attribute,
        "testReadOnlyInternalAttributeValidation" => read_only_internal_attribute_validation,
        "testUsernameAndEmailPermissionNotSetIfEmpty" => {
            username_and_email_permission_not_set_if_empty
        }
        "testDoNotRemoveAttributes" => do_not_remove_attributes,
        "testRemoveEmptyRootAttribute" => remove_empty_root_attribute,
        "testRemoveOptionalAttributesFromDefaultConfigIfNotSet" => {
            remove_optional_attributes_if_not_set
        }
        "testUnmanagedPolicy" => unmanaged_policy,
        "testOptionalRootAttributesAsUnmanagedAttribute" => optional_root_attributes_as_unmanaged,
        "testEmailAttributeInUpdateEmailContext" => email_attribute_in_update_email_context,
        "testEmailAnnotationsInAccountContext" => email_annotations_in_account_context,
        "testEmailFieldHiddenWhenEmptyAndReadOnlyWithUpdateEmailEnabled" => {
            email_field_hidden_when_empty
        }
        "testInvalidConfigDefaultValue" => invalid_config_default_value,
        "testDefaultValue" => default_value,
        "testNoDefaultValueForRootAttributes" => no_default_value_for_root_attributes,
        "testMultivalued" => multivalued,
        // `testValidation`'s lambdas: `testNonAsciiEmailValidator(session, false)` and `(session, true)`.
        "lambda$testValidation$26a8868a$1" => |s| non_ascii_email(s, false),
        "lambda$testValidation$26a8868a$2" => |s| non_ascii_email(s, true),
        _ => return None,
    };
    Some(body)
}

/// The four root attributes of a fresh user (`generateId()` username and email).
fn john_doe() -> Attrs {
    attrs(&[
        (up::USERNAME, &generate_id()),
        (up::FIRST_NAME, "John"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, &format!("{}@keycloak.org", generate_id())),
    ])
}

/// The default configuration with `attribute` added or replaced, set.
fn with_attribute(s: &mut Session, attribute: up::Attribute) -> Result<UpConfig, Stop> {
    let mut config = UpConfig::default_config();
    add_or_replace(&mut config, attribute);
    s.set(Some(&config))?;
    Ok(config)
}

const NONE: &[&str] = &[];
const USER: &[&str] = &["user"];
const ADMIN: &[&str] = &["admin"];
const BOTH: &[&str] = &["user", "admin"];

fn idempotent_profile(s: &mut Session) -> Result<(), Stop> {
    let profile = s.profile(Ctx::UpdateProfile, None, Attrs::new());
    ok(profile.contains(up::USERNAME))?;
    ok(profile.first(up::USERNAME).is_none())?;
    Ok(())
}

fn custom_attribute_in_any_context(s: &mut Session) -> Result<(), Stop> {
    let mut a = john_doe();
    with_attribute(
        s,
        up_attribute(ADDRESS, Some((NONE, USER)), Some((None, None))),
    )?;
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, ADDRESS))?;
    passes(s.check(Ctx::UserApi, None, &a))?;
    put(&mut a, ADDRESS, &["myaddress"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

fn empty_attribute_removed(s: &mut Session) -> Result<(), Stop> {
    let mut a = john_doe();
    put(&mut a, ADDRESS, &["foo"]);
    with_attribute(s, up_attribute(ADDRESS, Some((NONE, USER)), None))?;
    let user = passes(s.create(Ctx::UserApi, &a))?;
    put(&mut a, ADDRESS, &[""]);
    passes(s.update(Ctx::UpdateProfile, &a, user, false))?;
    ok(first_attr(s.user(user), ADDRESS).is_none())?;
    put(&mut a, ADDRESS, &["bar"]);
    passes(s.update(Ctx::UpdateProfile, &a, user, true))?;
    eq(Some("bar".to_owned()), first_attr(s.user(user), ADDRESS))?;
    del(&mut a, ADDRESS);
    passes(s.update(Ctx::UpdateProfile, &a, user, false))?;
    ok(first_attr(s.user(user), ADDRESS).is_some())?;
    Ok(())
}

fn resolve_profile(s: &mut Session) -> Result<(), Stop> {
    s.configure_auth("client-a", Some(&["customer"]))?;
    let mut a = john_doe();
    put(
        &mut a,
        up::USERNAME,
        &[&format!("{}@keycloak.org", generate_id())],
    );
    with_attribute(
        s,
        up_attribute(
            "business.address",
            Some((NONE, USER)),
            Some((Some(NONE), Some(&["customer"]))),
        ),
    )?;
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, "business.address"))?;
    put(&mut a, "business.address", &["valid-address"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    passes(s.check(Ctx::Account, None, &a))?;
    Ok(())
}

fn fail_validation_when_empty_attributes(s: &mut Session) -> Result<(), Stop> {
    s.set(None)?;
    let mut a = Attrs::new();
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, up::USERNAME))?;
    a = attrs(&[(up::EMAIL, "profile-user@keycloak.org")]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, up::USERNAME))?;
    s.email_as_username(true);
    a = attrs(&[
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, "profile-user@keycloak.org"),
    ]);
    let r = s.check(Ctx::UpdateProfile, None, &a);
    s.email_as_username(false);
    if r.is_err() {
        return Err(fail("Should be OK email as username").into());
    }
    let mut config = s.config();
    attribute_mut(&mut config, up::EMAIL)?.required = None;
    s.set(Some(&config))?;
    a = attrs(&[
        (up::USERNAME, "profile-user"),
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
    ]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

fn attribute_validation(s: &mut Session) -> Result<(), Stop> {
    let errors = s.check_attribute(Ctx::UpdateProfile, &Attrs::new(), up::USERNAME);
    ok(!errors.is_empty())?;
    ok(has_error(&errors, MISSING_USERNAME))?;
    let a = attrs(&[(up::EMAIL, "invalid")]);
    let errors = s.check_attribute(Ctx::UpdateProfile, &a, up::EMAIL);
    ok(!errors.is_empty())?;
    ok(has_error(&errors, INVALID_EMAIL))?;
    Ok(())
}

fn email_as_username_validation(s: &mut Session) -> Result<(), Stop> {
    s.set(None)?;
    s.email_as_username(true);
    let a = attrs(&[
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, "foo%bar@example.com"),
    ]);
    let r = s.check(Ctx::UpdateProfile, None, &a);
    s.email_as_username(false);
    if r.is_err() {
        return Err(fail("Should be OK email as username").into());
    }
    Ok(())
}

fn non_ascii_email(s: &mut Session, success: bool) -> Result<(), Stop> {
    let a = attrs(&[(up::USERNAME, "diego"), (up::EMAIL, "diegø@foo.com")]);
    let errors = s.check_attribute(Ctx::UpdateProfile, &a, up::EMAIL);
    if success {
        ok(errors.is_empty())?;
    } else {
        ok(!errors.is_empty())?;
        ok(has_error(&errors, NON_ASCII_LOCAL_PART_EMAIL))?;
    }
    Ok(())
}

fn validate_compliance(s: &mut Session) -> Result<(), Stop> {
    let user = s.add_user("profiled-user");
    with_attribute(
        s,
        up_attribute(ADDRESS, Some((NONE, USER)), Some((None, None))),
    )?;
    let errors = caught(
        s.validate(&s.of_user(Ctx::Account, user)),
        "Should fail validation",
    )?;
    ok(on_error(&errors, ADDRESS))?;
    s.set_attribute(user, up::FIRST_NAME, &["john"]);
    s.set_attribute(user, up::LAST_NAME, &["doe"]);
    s.set_attribute(user, up::EMAIL, &["jd@keycloak.org"]);
    s.set_attribute(user, ADDRESS, &["fixed-address"]);
    passes(s.validate(&s.of_user(Ctx::Account, user)))?;
    Ok(())
}

fn get_profile_attributes(s: &mut Session) -> Result<(), Stop> {
    let user = s.add_user(&generate_id());
    s.set_attribute(user, up::FIRST_NAME, &["John"]);
    s.set_attribute(user, up::LAST_NAME, &["John"]);
    s.set_attribute(
        user,
        up::EMAIL,
        &[&format!("{}@keycloak.org", generate_id())],
    );
    with_attribute(
        s,
        up_attribute(ADDRESS, Some((NONE, USER)), Some((None, None))),
    )?;
    let profile = s.of_user(Ctx::Account, user);
    same_set(
        &[
            up::USERNAME,
            up::EMAIL,
            up::FIRST_NAME,
            up::LAST_NAME,
            up::LOCALE,
            ADDRESS,
        ],
        &profile.attribute_names(),
    )?;
    let errors = caught(s.validate(&profile), "Should fail validation")?;
    ok(on_error(&errors, ADDRESS))?;
    for name in [up::USERNAME, up::EMAIL, up::FIRST_NAME, up::LAST_NAME] {
        ok(profile.first(name).is_some())?;
    }
    ok(profile.first(ADDRESS).is_none())?;
    drop(profile);
    s.set_attribute(user, ADDRESS, &["fixed-address"]);
    let profile = s.of_user(Ctx::Account, user);
    passes(s.validate(&profile))?;
    ok(profile.first(ADDRESS).is_some())?;
    Ok(())
}

fn get_profile_attribute_groups(s: &mut Session) -> Result<(), Stop> {
    use crate::json::Json;
    let user = s.add_user(&generate_id());
    let mut config = UpConfig::default_config();
    let groups = config.groups.get_or_insert_with(Vec::new);
    groups.push(up::Group {
        name: Some("companyaddress".into()),
        display_header: Some("header".into()),
        display_description: Some("description".into()),
        annotations: None,
    });
    let mut address = up_attribute(ADDRESS, None, None);
    address.group = Some("companyaddress".into());
    add_or_replace(&mut config, address);
    config.groups.get_or_insert_with(Vec::new).push(up::Group {
        name: Some("groupwithanno".into()),
        display_header: None,
        display_description: None,
        annotations: Some(vec![
            ("anno1".into(), Json::String("value1".into())),
            ("anno2".into(), Json::String("value2".into())),
        ]),
    });
    let mut second = up_attribute("second", None, None);
    second.group = Some("groupwithanno".into());
    add_or_replace(&mut config, second);
    s.set(Some(&config))?;
    let profile = s.of_user(Ctx::Account, user);
    same_set(
        &[
            up::USERNAME,
            up::EMAIL,
            up::FIRST_NAME,
            up::LAST_NAME,
            up::LOCALE,
            ADDRESS,
            "second",
        ],
        &profile.attribute_names(),
    )?;
    let g = profile.group_of(ADDRESS).ok_or(Thrown::NullPointer)?;
    eq("companyaddress", g.name.as_str())?;
    eq(Some("header"), g.display_header.as_deref())?;
    eq(Some("description"), g.display_description.as_deref())?;
    ok(g.annotations.is_none())?;
    let g = profile.group_of("second").ok_or(Thrown::NullPointer)?;
    eq("groupwithanno", g.name.as_str())?;
    ok(g.display_header.is_none())?;
    ok(g.display_description.is_none())?;
    let annotations = g.annotations.ok_or(Thrown::NullPointer)?;
    eq_n(2, annotations.len())?;
    let get = |k: &str| {
        annotations
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    };
    eq(Some(Json::String("value1".into())), get("anno1"))?;
    eq(Some(Json::String("value2".into())), get("anno2"))?;
    Ok(())
}

fn create_and_update_user(s: &mut Session) -> Result<(), Stop> {
    let mut config = s.config();
    add_or_replace(&mut config, up_attribute(ADDRESS, Some((NONE, BOTH)), None));
    add_or_replace(
        &mut config,
        up_attribute("business.address", Some((NONE, BOTH)), None),
    );
    s.set(Some(&config))?;
    let username = generate_id();
    let mut a = attrs(&[
        (up::USERNAME, &username),
        (up::EMAIL, "user@keycloak.org"),
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
        (ADDRESS, "fixed-address"),
    ]);
    let user = passes(s.create(Ctx::Account, &a))?;
    eq(username.as_str(), s.user(user).username.as_str())?;
    eq(
        Some("fixed-address".to_owned()),
        first_attr(s.user(user), ADDRESS),
    )?;
    put(&mut a, up::FIRST_NAME, &["Alice"]);
    put(&mut a, up::LAST_NAME, &["In Chains"]);
    put(&mut a, up::EMAIL, &["alice@keycloak.org"]);
    let changes = passes(s.update(Ctx::Account, &a, user, true))?;
    let old = [
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, "user@keycloak.org"),
    ];
    for c in &changes {
        let expected = old
            .iter()
            .find(|(n, _)| *n == c.name)
            .map(|(_, v)| (*v).to_owned());
        eq(expected, c.previous.first().cloned())?;
        let submitted = a
            .iter()
            .find(|(n, _)| *n == c.name)
            .and_then(|(_, v)| v.first().cloned().flatten());
        eq(submitted, first_attr(s.user(user), &c.name))?;
    }
    same_set(
        &[up::FIRST_NAME, up::LAST_NAME, up::EMAIL],
        &changed(&changes)?,
    )?;
    s.configure_auth("client-a", Some(&["customer"]))?;
    put(&mut a, "business.address", &["fixed-business-address"]);
    let changes = passes(s.update(Ctx::Account, &a, user, true))?;
    same_set(&["business.address"], &changed(&changes)?)?;
    eq(
        Some("fixed-business-address".to_owned()),
        first_attr(s.user(user), "business.address"),
    )?;
    Ok(())
}

fn readonly_updates(s: &mut Session) -> Result<(), Stop> {
    let mut a = john_doe();
    put(&mut a, ADDRESS, &["fixed-address"]);
    put(&mut a, "department", &["sales"]);
    with_attribute(s, up_attribute("department", Some((NONE, ADMIN)), None))?;
    let user = passes(s.create(Ctx::Account, &a))?;
    let names = s.profile(Ctx::Account, None, a.clone()).attribute_names();
    same_set(
        &[
            up::USERNAME,
            up::EMAIL,
            up::FIRST_NAME,
            up::LAST_NAME,
            up::LOCALE,
            "department",
        ],
        &names,
    )?;
    ok(first_attr(s.user(user), "department").is_none())?;
    let changes = passes(s.update(Ctx::UserApi, &a, user, true))?;
    same_set(&["department"], &changed(&changes)?)?;
    eq(
        Some("sales".to_owned()),
        first_attr(s.user(user), "department"),
    )?;
    put(&mut a, "department", &["cannot-change"]);
    let errors = caught(
        s.update(Ctx::Account, &a, user, true),
        "Should fail due to read only attribute",
    )?;
    ok(on_error(&errors, "department"))?;
    eq(
        Some("sales".to_owned()),
        first_attr(s.user(user), "department"),
    )?;
    ok(s.profile(Ctx::Account, Some(user), a.clone())
        .is_read_only("department"))?;
    Ok(())
}

fn readonly_email_cannot_be_updated(s: &mut Session) -> Result<(), Stop> {
    let mut a = john_doe();
    put(&mut a, up::EMAIL, &["readonly@foo.bar"]);
    with_attribute(s, up_attribute(up::EMAIL, Some((NONE, ADMIN)), None))?;
    let user = passes(s.create(Ctx::Account, &a))?;
    let names = s.profile(Ctx::Account, None, a.clone()).attribute_names();
    same_set(
        &[
            up::USERNAME,
            up::EMAIL,
            up::FIRST_NAME,
            up::LAST_NAME,
            up::LOCALE,
        ],
        &names,
    )?;
    changed(&passes(s.update(Ctx::UserApi, &a, user, true))?)?;
    put(&mut a, up::EMAIL, &["cannot-change@foo.bar"]);
    let errors = caught(
        s.update(Ctx::Account, &a, user, true),
        "Should fail since email is read only",
    )?;
    ok(on_error(&errors, up::EMAIL))?;
    if s.user(user).email.as_deref() != Some("readonly@foo.bar") {
        return Err(Thrown::Assertion(format!(
            "E-Mail address shouldn't be changed expected:<readonly@foo.bar> but was:<{:?}>",
            s.user(user).email
        ))
        .into());
    }
    put(&mut a, up::EMAIL, &["admin-can-change@foo.bar"]);
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    eq(
        Some("admin-can-change@foo.bar"),
        s.user(user).email.as_deref(),
    )?;
    Ok(())
}

fn update_email(s: &mut Session) -> Result<(), Stop> {
    s.enable_required_action("UPDATE_EMAIL", true);
    let mut config = UpConfig::default_config();
    set_edit(&mut config, up::EMAIL, BOTH)?;
    s.set(Some(&config))?;
    let mut a = attrs(&[
        (up::USERNAME, &generate_id()),
        (up::FIRST_NAME, "John"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, "myemail@foo.bar"),
    ]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    eq(Some("myemail@foo.bar"), s.user(user).email.as_deref())?;
    ok(first_attr(s.user(user), EMAIL_PENDING).is_none())?;
    let names = s.profile(Ctx::UserApi, None, a.clone()).attribute_names();
    same_set(
        &[
            up::USERNAME,
            up::EMAIL,
            up::FIRST_NAME,
            up::LAST_NAME,
            up::LOCALE,
            TERMS,
            EMAIL_PENDING,
        ],
        &names,
    )?;
    put(&mut a, up::EMAIL, &["changed@foo.bar"]);
    let errors = caught(s.update(Ctx::Account, &a, user, true), "Should fail")?;
    ok(on_error(&errors, up::EMAIL))?;
    let errors = caught(s.update(Ctx::UpdateProfile, &a, user, true), "Should fail")?;
    ok(on_error(&errors, up::EMAIL))?;
    del(&mut a, up::EMAIL);
    put(&mut a, EMAIL_PENDING, &["pending@foo.bar"]);
    passes(s.update(Ctx::Account, &a, user, true))?;
    ok(first_attr(s.user(user), EMAIL_PENDING).is_none())?;
    passes(s.update(Ctx::UpdateProfile, &a, user, true))?;
    ok(first_attr(s.user(user), EMAIL_PENDING).is_none())?;
    set_edit(&mut config, up::EMAIL, ADMIN)?;
    s.set(Some(&config))?;
    passes(s.update(Ctx::UpdateProfile, &a, user, true))?;
    eq(
        Some("myemail@foo.bar".to_owned()),
        first_attr(s.user(user), up::EMAIL),
    )?;
    ok(first_attr(s.user(user), EMAIL_PENDING).is_none())?;
    let writable = s
        .profile(Ctx::UpdateProfile, Some(user), a.clone())
        .writable();
    ok(!writable.iter().any(|(n, _)| n == up::EMAIL))?;
    s.clear_email(user);
    passes(s.update(Ctx::UpdateProfile, &a, user, true))?;
    ok(first_attr(s.user(user), up::EMAIL).is_none())?;
    let writable = s
        .profile(Ctx::UpdateProfile, Some(user), a.clone())
        .writable();
    ok(!writable.iter().any(|(n, _)| n == up::EMAIL))?;
    set_edit(&mut config, up::EMAIL, BOTH)?;
    s.set(Some(&config))?;
    s.set_attribute(user, up::EMAIL, &["myemail@foo.bar"]);
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    ok(first_attr(s.user(user), EMAIL_PENDING).is_some())?;
    put(&mut a, EMAIL_PENDING, &[""]);
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    ok(first_attr(s.user(user), EMAIL_PENDING).is_none())?;
    Ok(())
}

/// `config.getAttribute(name).getPermissions().setEdit(roles)`.
fn set_edit(config: &mut UpConfig, name: &str, roles: &[&str]) -> Result<(), Thrown> {
    let p = attribute_mut(config, name)?
        .permissions
        .as_mut()
        .ok_or(Thrown::NullPointer)?;
    p.edit = Some(roles.iter().map(|r| (*r).to_owned()).collect());
    Ok(())
}

fn do_not_update_undefined_attributes(s: &mut Session) -> Result<(), Stop> {
    let mut a = john_doe();
    put(&mut a, ADDRESS, &["fixed-address"]);
    put(&mut a, "department", &["sales"]);
    put(&mut a, "phone", &["fixed-phone"]);
    let mut config = UpConfig::default_config();
    for name in ["department", "phone", ADDRESS] {
        add_or_replace(&mut config, up_attribute(name, Some((NONE, ADMIN)), None));
    }
    s.set(Some(&config))?;
    let user = passes(s.create(Ctx::Account, &a))?;
    let names = s.profile(Ctx::Account, None, a.clone()).attribute_names();
    same_set(
        &[
            up::USERNAME,
            up::EMAIL,
            up::FIRST_NAME,
            up::LAST_NAME,
            up::LOCALE,
            ADDRESS,
            "department",
            "phone",
        ],
        &names,
    )?;
    put(&mut a, ADDRESS, &["change-address"]);
    put(&mut a, "department", &["changed-sales"]);
    put(&mut a, "phone", &["changed-phone"]);
    let changes = passes(s.update(Ctx::UserApi, &a, user, true))?;
    same_set(&["department", ADDRESS, "phone"], &changed(&changes)?)?;
    remove_attribute(&mut config, ADDRESS);
    s.set(Some(&config))?;
    del(&mut a, ADDRESS);
    put(&mut a, "department", &["foo"]);
    put(&mut a, "phone", &["foo"]);
    let changes = passes(s.update(Ctx::UserApi, &a, user, true))?;
    same_set(&["department", "phone"], &changed(&changes)?)?;
    ok(has_attr(s.user(user), ADDRESS))?;
    add_or_replace(
        &mut config,
        up_attribute(ADDRESS, Some((NONE, ADMIN)), None),
    );
    s.set(Some(&config))?;
    put(&mut a, "department", &["foo"]);
    put(&mut a, "phone", &["foo"]);
    put(&mut a, ADDRESS, &["bar"]);
    let changes = passes(s.update(Ctx::UserApi, &a, user, true))?;
    same_set(&[ADDRESS], &changed(&changes)?)?;
    eq(Some("bar".to_owned()), first_attr(s.user(user), ADDRESS))?;
    eq(Some("foo".to_owned()), first_attr(s.user(user), "phone"))?;
    eq(
        Some("foo".to_owned()),
        first_attr(s.user(user), "department"),
    )?;
    del(&mut a, ADDRESS);
    let changes = passes(s.update(Ctx::UserApi, &a, user, true))?;
    same_set(&[ADDRESS], &changed(&changes)?)?;
    ok(!has_attr(s.user(user), ADDRESS))?;
    ok(has_attr(s.user(user), "phone"))?;
    ok(has_attr(s.user(user), "department"))?;
    put(&mut a, "user.attributes.prefixed", &["foo"]);
    let changes = passes(s.update(Ctx::UserApi, &a, user, true))?;
    ok(changes.is_empty())?;
    ok(!has_attr(s.user(user), "prefixedAttributeName"))?;
    Ok(())
}

fn default_config(s: &mut Session) -> Result<(), Stop> {
    s.set(None)?;
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &Attrs::new()),
        "Should fail validation",
    )?;
    ok(on_error(&errors, up::USERNAME))?;
    let mut a = attrs(&[(up::FIRST_NAME, ""), (up::LAST_NAME, " "), (up::EMAIL, "")]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    for name in [up::USERNAME, up::FIRST_NAME, up::LAST_NAME, up::EMAIL] {
        ok(on_error(&errors, name))?;
    }
    put(&mut a, up::USERNAME, &["jdoeusername"]);
    put(&mut a, up::FIRST_NAME, &["John"]);
    put(&mut a, up::LAST_NAME, &["Doe"]);
    put(&mut a, up::EMAIL, &["jdoe@acme.org"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

fn custom_validation_for_username(s: &mut Session) -> Result<(), Stop> {
    let mut username = up_attribute(up::USERNAME, None, None);
    add_validation(&mut username, "length", vconf(&[("min", jnum(4))]));
    with_attribute(s, username)?;
    let mut a = john_doe();
    put(&mut a, up::USERNAME, &["us"]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, up::USERNAME))?;
    ok(has_error(&errors, INVALID_LENGTH_TOO_SHORT))?;
    put(&mut a, up::USERNAME, &["user"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    s.set(None)?;
    put(&mut a, up::USERNAME, &["user"]);
    put(&mut a, up::EMAIL, &["user@keycloak.org"]);
    put(&mut a, up::FIRST_NAME, &["Joe"]);
    put(&mut a, up::LAST_NAME, &["Doe"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

fn remove_default_validation_from_username(s: &mut Session) -> Result<(), Stop> {
    s.set(None)?;
    let a = attrs(&[
        (up::USERNAME, "你好世界"),
        (up::EMAIL, "test@keycloak.org"),
        (up::FIRST_NAME, "Foo"),
        (up::LAST_NAME, "Bar"),
    ]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(has_error(&errors, HOMOGRAPH_NO_MATCH))?;
    let mut config = s.config();
    remove_validation(
        attribute_mut(&mut config, up::USERNAME)?,
        "up-username-not-idn-homograph",
    );
    s.set(Some(&config))?;
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

fn homograph_validator(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    add_validation(
        attribute_mut(&mut config, up::LAST_NAME)?,
        "up-username-not-idn-homograph",
        vconf(&[("error-message", jstr("error-something"))]),
    );
    s.set(Some(&config))?;
    let a = attrs(&[
        (up::USERNAME, "abc"),
        (up::EMAIL, "test@keycloak.org"),
        (up::FIRST_NAME, "Foo"),
        (up::LAST_NAME, "你好世界"),
    ]);
    let result = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )
    .and_then(|errors| ok(has_error(&errors, "error-something")));
    remove_validation(
        attribute_mut(&mut config, up::LAST_NAME)?,
        "up-username-not-idn-homograph",
    );
    s.set(Some(&config))?;
    result?;
    Ok(())
}

fn optional_attributes(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    for name in [up::FIRST_NAME, up::LAST_NAME] {
        let mut a = up_attribute(name, None, None);
        add_validation(&mut a, "length", vconf(&[("max", jnum(4))]));
        add_or_replace(&mut config, a);
    }
    s.set(Some(&config))?;
    let mut a = attrs(&[
        (up::USERNAME, "user"),
        (up::FIRST_NAME, "John"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, &format!("{}@keycloak.org", generate_id())),
    ]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    put(&mut a, up::FIRST_NAME, &[""]);
    put(&mut a, up::LAST_NAME, &[""]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    put(&mut a, up::FIRST_NAME, &["John"]);
    put(&mut a, up::LAST_NAME, &["Doe"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    put(&mut a, up::FIRST_NAME, &["JohnTooLong"]);
    put(&mut a, up::LAST_NAME, &["DoeTooLong"]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, up::FIRST_NAME))?;
    ok(on_error(&errors, up::LAST_NAME))?;
    Ok(())
}

fn user_john_doe() -> Attrs {
    attrs(&[
        (up::USERNAME, "user"),
        (up::FIRST_NAME, "John"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, &format!("{}@keycloak.org", generate_id())),
    ])
}

fn custom_attribute_required(s: &mut Session) -> Result<(), Stop> {
    let mut address = up_attribute(ADDRESS, None, Some((None, None)));
    add_validation(&mut address, "length", vconf(&[("min", jnum(4))]));
    // `new UPAttributePermissions()` then `setEdit({user})`: view stays the empty set.
    address.permissions = Some(up::Permissions {
        view: Some(Vec::new()),
        edit: Some(vec!["user".into()]),
    });
    with_attribute(s, address)?;
    let mut a = user_john_doe();
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, ADDRESS))?;
    put(&mut a, ADDRESS, &["adr"]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, ADDRESS))?;
    put(&mut a, ADDRESS, &["adress ok"]);
    put(&mut a, up::FIRST_NAME, &["Joe"]);
    put(&mut a, up::LAST_NAME, &["Doe"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

fn null_attributes_in_config(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    config.attributes = None;
    config.unmanaged = Some(up::Unmanaged::Enabled);
    s.set(Some(&config))?;
    passes(s.check(Ctx::UserApi, None, &user_john_doe()))?;
    config.attributes = Some(Vec::new());
    if s.set_config(Some(&config)).is_ok() {
        return Err(fail(
            "Expected to fail as we are trying to remove required attributes email and username",
        )
        .into());
    }
    Ok(())
}

fn custom_attribute_optional(s: &mut Session) -> Result<(), Stop> {
    let mut address = up_attribute(ADDRESS, None, None);
    add_validation(&mut address, "length", vconf(&[("min", jnum(4))]));
    with_attribute(s, address)?;
    let mut a = user_john_doe();
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    put(&mut a, ADDRESS, &[""]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    put(&mut a, ADDRESS, &["adr"]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, ADDRESS))?;
    put(&mut a, ADDRESS, &["adress ok"]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    Ok(())
}

fn required_if_user(s: &mut Session) -> Result<(), Stop> {
    with_attribute(
        s,
        up_attribute(ADDRESS, Some((NONE, USER)), Some((Some(USER), Some(NONE)))),
    )?;
    let mut a = attrs(&[(up::USERNAME, "user")]);
    for ctx in [Ctx::UpdateProfile, Ctx::Account, Ctx::Registration] {
        let errors = caught(s.check(ctx, None, &a), "Should fail validation")?;
        ok(on_error(&errors, ADDRESS))?;
    }
    put(&mut a, up::FIRST_NAME, &["Joe"]);
    put(&mut a, up::LAST_NAME, &["Doe"]);
    passes(s.check(Ctx::UserApi, None, &a))?;
    Ok(())
}

fn required_if_admin(s: &mut Session) -> Result<(), Stop> {
    with_attribute(
        s,
        up_attribute(
            ADDRESS,
            Some((NONE, ADMIN)),
            Some((Some(ADMIN), Some(NONE))),
        ),
    )?;
    let a = user_john_doe();
    for ctx in [Ctx::UpdateProfile, Ctx::Account, Ctx::Registration] {
        passes(s.check(ctx, None, &a))?;
    }
    let errors = caught(s.check(Ctx::UserApi, None, &a), "Should fail validation")?;
    ok(on_error(&errors, ADDRESS))?;
    Ok(())
}

fn no_validations_if_user_read_only(s: &mut Session) -> Result<(), Stop> {
    with_attribute(
        s,
        up_attribute(ADDRESS, Some((NONE, ADMIN)), Some((None, None))),
    )?;
    let a = attrs(&[
        (up::USERNAME, "user"),
        (up::FIRST_NAME, "user"),
        (up::LAST_NAME, "user"),
        (up::EMAIL, &format!("{}@keycloak.org", generate_id())),
    ]);
    passes(s.check(Ctx::UpdateProfile, None, &a))?;
    let errors = caught(s.check(Ctx::UserApi, None, &a), "Should fail validation")?;
    ok(on_error(&errors, ADDRESS))?;
    Ok(())
}

fn no_validations_if_admin_read_only(s: &mut Session) -> Result<(), Stop> {
    with_attribute(
        s,
        up_attribute(ADDRESS, Some((NONE, USER)), Some((None, None))),
    )?;
    let a = attrs(&[(up::USERNAME, "user")]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, ADDRESS))?;
    passes(s.check(Ctx::UserApi, None, &a))?;
    Ok(())
}

fn ignore_read_only_attribute(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    for name in [ADDRESS, up::FIRST_NAME] {
        add_or_replace(
            &mut config,
            up_attribute(name, Some((ADMIN, USER)), Some((Some(USER), Some(NONE)))),
        );
    }
    s.set(Some(&config))?;
    let mut a = attrs(&[(up::USERNAME, &generate_id())]);
    let errors = caught(
        s.check(Ctx::UpdateProfile, None, &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, ADDRESS))?;
    passes(s.check(Ctx::UserApi, None, &a))?;
    put(&mut a, ADDRESS, &[""]);
    put(&mut a, up::FIRST_NAME, &[""]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    passes(s.check(Ctx::UserApi, Some(user), &a))?;
    s.set_attribute(user, up::FIRST_NAME, &["alice"]);
    let errors = caught(
        s.check(Ctx::UserApi, Some(user), &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, up::FIRST_NAME))?;
    Ok(())
}

fn read_only_internal_attribute_validation(s: &mut Session) -> Result<(), Stop> {
    let maria = s.add_user("maria");
    s.set_attribute(maria, "LDAP_ID", &["1"]);
    let a = attrs(&[("LDAP_ID", "2")]);
    let errors = caught(
        s.check(Ctx::UserApi, Some(maria), &a),
        "Should fail validation",
    )?;
    ok(on_error(&errors, "LDAP_ID"))?;
    Ok(())
}

fn username_and_email_permission_not_set_if_empty(s: &mut Session) -> Result<(), Stop> {
    let mut config = s.config();
    for a in config.attributes.iter_mut().flatten() {
        if matches!(a.name.as_deref(), Some(up::USERNAME | up::EMAIL)) {
            a.permissions = Some(up::Permissions {
                view: Some(Vec::new()),
                edit: Some(Vec::new()),
            });
        }
    }
    s.set(Some(&config))?;
    let user = s.add_user("profiled-user-profile");
    let username = s.user(user).username.clone();
    let a = attrs(&[(up::USERNAME, &username), (up::EMAIL, "test@keycloak.com")]);
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    eq(Some("test@keycloak.com"), s.user(user).email.as_deref())?;
    Ok(())
}

fn do_not_remove_attributes(s: &mut Session) -> Result<(), Stop> {
    let mut a = attrs(&[
        (up::USERNAME, &generate_id()),
        (up::EMAIL, "test@test.com"),
        ("test-attribute", "Test Value"),
        ("foo", "foo"),
    ]);
    let mut config = UpConfig::default_config();
    remove_attribute(&mut config, up::FIRST_NAME);
    remove_attribute(&mut config, up::LAST_NAME);
    for name in ["test-attribute", "foo", up::EMAIL] {
        add_or_replace(&mut config, up_attribute(name, Some((NONE, BOTH)), None));
    }
    s.set(Some(&config))?;
    let user = passes(s.create(Ctx::UserApi, &a))?;
    a = attrs(&[(up::EMAIL, "new-email@test.com"), ("foo", "changed")]);
    let errors = caught(
        s.update(Ctx::UserApi, &a, user, false),
        "Should fail validation",
    )?;
    ok(on_error(&errors, up::USERNAME))?;
    ok(has_error(&errors, MISSING_USERNAME))?;
    let username = s.user(user).username.clone();
    put(&mut a, up::USERNAME, &[&username]);
    passes(s.update(Ctx::UserApi, &a, user, false))?;
    let p = s.of_user(Ctx::UserApi, user);
    eq(Some("new-email@test.com"), p.first(up::EMAIL))?;
    eq(Some("Test Value"), p.first("test-attribute"))?;
    eq(Some("changed"), p.first("foo"))?;
    let test_value = p.first("test-attribute").map(str::to_owned);
    drop(p);
    del(&mut a, "foo");
    if let Some(v) = &test_value {
        put(&mut a, "test-attribute", &[v]);
    }
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    let p = s.of_user(Ctx::UserApi, user);
    eq(Some("new-email@test.com"), p.first(up::EMAIL))?;
    eq(Some("Test Value"), p.first("test-attribute"))?;
    ok(p.first("foo").is_none())?;
    drop(p);
    add_or_replace(
        &mut config,
        up_attribute("test-attribute", Some((NONE, USER)), None),
    );
    s.set(Some(&config))?;
    del(&mut a, "test-attribute");
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    let p = s.of_user(Ctx::UserApi, user);
    eq(Some("new-email@test.com"), p.first(up::EMAIL))?;
    eq(Some("Test Value"), p.first("test-attribute"))?;
    drop(p);
    add_or_replace(
        &mut config,
        up_attribute("test-attribute", Some((NONE, BOTH)), None),
    );
    s.set(Some(&config))?;
    del(&mut a, "test-attribute");
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    let p = s.of_user(Ctx::UserApi, user);
    eq(Some("new-email@test.com"), p.first(up::EMAIL))?;
    ok(p.first("test-attribute").is_none())?;
    Ok(())
}

fn remove_empty_root_attribute(s: &mut Session) -> Result<(), Stop> {
    let mut a = attrs(&[
        (up::USERNAME, &generate_id()),
        (up::EMAIL, ""),
        (up::FIRST_NAME, ""),
        ("test-attribute", ""),
    ]);
    let mut config = UpConfig::default_config();
    for name in ["test-attribute", up::FIRST_NAME, up::LAST_NAME, up::EMAIL] {
        add_or_replace(&mut config, up_attribute(name, Some((NONE, BOTH)), None));
    }
    s.set(Some(&config))?;
    let user = passes(s.create(Ctx::UserApi, &a))?;
    ok(s.user(user).email.is_none())?;
    ok(s.user(user).first_name.is_none())?;
    ok(s.user(user).last_name.is_none())?;
    del(&mut a, up::EMAIL);
    put(&mut a, up::FIRST_NAME, &["myfname"]);
    let assert_removed = |s: &Session, p: &Profile<'_>| -> Result<(), Thrown> {
        ok(p.first(up::LAST_NAME).is_none())?;
        ok(s.user(user).last_name.is_none())?;
        ok(p.first(up::EMAIL).is_none())?;
        ok(s.user(user).email.is_none())?;
        eq(p.first(up::FIRST_NAME), Some("myfname"))
    };
    assert_removed(s, &s.profile(Ctx::UserApi, None, a.clone()))?;
    passes(s.update(Ctx::UserApi, &a, user, false))?;
    assert_removed(s, &s.profile(Ctx::UserApi, Some(user), a.clone()))?;
    Ok(())
}

fn remove_optional_attributes_if_not_set(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    add_or_replace(&mut config, up_attribute("foo", None, None));
    remove_attribute(&mut config, up::FIRST_NAME);
    remove_attribute(&mut config, up::LAST_NAME);
    s.set(Some(&config))?;
    let a = attrs(&[
        (up::USERNAME, &format!("{}@keycloak.org", generate_id())),
        (up::EMAIL, &format!("{}@keycloak.org", generate_id())),
        ("foo", "foo"),
    ]);
    let user = passes(s.create(Ctx::UpdateProfile, &a))?;
    let p = s.profile(Ctx::UpdateProfile, None, a.clone());
    ok(!p.contains(up::FIRST_NAME))?;
    ok(!p.contains(up::LAST_NAME))?;
    drop(p);
    add_or_replace(&mut config, up_attribute(up::FIRST_NAME, None, None));
    add_or_replace(&mut config, up_attribute(up::LAST_NAME, None, None));
    s.set(Some(&config))?;
    let p = s.profile(Ctx::UpdateProfile, Some(user), a.clone());
    ok(p.contains(up::FIRST_NAME))?;
    ok(p.contains(up::LAST_NAME))?;
    Ok(())
}

fn unmanaged_policy(s: &mut Session) -> Result<(), Stop> {
    let mut config = with_attribute(s, up_attribute("bar", Some((NONE, BOTH)), None))?;
    let mut a = attrs(&[
        (up::USERNAME, &format!("{}@keycloak.org", generate_id())),
        (up::EMAIL, &format!("{}@keycloak.org", generate_id())),
    ]);
    put(&mut a, "foo", &["foo"]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    ok(!has_attr(s.user(user), "foo"))?;
    s.set_attribute(user, "foo", &["foo"]);
    ok(!s
        .profile(Ctx::UserApi, Some(user), a.clone())
        .contains("foo"))?;
    for (policy, ctx, contains, read_only) in [
        (up::Unmanaged::AdminEdit, Ctx::UserApi, true, Some(false)),
        (up::Unmanaged::AdminView, Ctx::UserApi, true, Some(true)),
        (up::Unmanaged::AdminView, Ctx::UpdateProfile, false, None),
        (
            up::Unmanaged::Enabled,
            Ctx::UpdateProfile,
            true,
            Some(false),
        ),
        (up::Unmanaged::Enabled, Ctx::UserApi, true, Some(false)),
    ] {
        config.unmanaged = Some(policy);
        s.set(Some(&config))?;
        let p = s.profile(ctx, Some(user), a.clone());
        ok(p.contains("foo") == contains)?;
        if let Some(r) = read_only {
            ok(p.is_read_only("foo") == r)?;
        }
    }
    Ok(())
}

fn optional_root_attributes_as_unmanaged(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    s.set(Some(&config))?;
    let mut raw = attrs(&[
        (up::USERNAME, &format!("{}@keycloak.org", generate_id())),
        (up::EMAIL, &format!("{}@keycloak.org", generate_id())),
        (up::FIRST_NAME, "firstName"),
        (up::LAST_NAME, "lastName"),
    ]);
    let user = passes(s.create(Ctx::UserApi, &raw))?;
    eq(Some("firstName"), s.user(user).first_name.as_deref())?;
    eq(Some("lastName"), s.user(user).last_name.as_deref())?;
    let rep = representation(
        &s.profile(Ctx::UserApi, Some(user), raw.clone()),
        s.user(user),
    );
    eq(Some("firstName".to_owned()), rep.0)?;
    eq(Some("lastName".to_owned()), rep.1)?;
    ok(rep.2.is_none())?;
    let nulls = |rep: (Option<String>, Option<String>, Option<Vec<String>>)| -> Result<(), Thrown> {
        ok(rep.0.is_none())?;
        ok(rep.1.is_none())?;
        ok(rep.2.is_none())
    };
    remove_attribute(&mut config, up::FIRST_NAME);
    remove_attribute(&mut config, up::LAST_NAME);
    s.set(Some(&config))?;
    let p = s.of_user(Ctx::UserApi, user);
    ok(p.first(up::FIRST_NAME).is_none())?;
    ok(p.first(up::LAST_NAME).is_none())?;
    nulls(representation(&p, s.user(user)))?;
    drop(p);
    put(&mut raw, up::FIRST_NAME, &["firstName"]);
    put(&mut raw, up::LAST_NAME, &["lastName"]);
    config.unmanaged = Some(up::Unmanaged::AdminEdit);
    s.set(Some(&config))?;
    let p = s.of_user(Ctx::UserApi, user);
    eq(Some("firstName"), p.first(up::FIRST_NAME))?;
    eq(Some("lastName"), p.first(up::LAST_NAME))?;
    nulls(representation(&p, s.user(user)))?;
    drop(p);
    del(&mut raw, up::LAST_NAME);
    put(&mut raw, up::FIRST_NAME, &["firstName"]);
    let p = s.profile(Ctx::UserApi, Some(user), raw.clone());
    eq(Some("firstName"), p.first(up::FIRST_NAME))?;
    ok(p.first(up::LAST_NAME).is_none())?;
    nulls(representation(&p, s.user(user)))?;
    drop(p);
    put(&mut raw, up::LAST_NAME, &["lastNameChanged"]);
    put(&mut raw, up::FIRST_NAME, &["firstNameChanged"]);
    let p = s.profile(Ctx::UserApi, Some(user), raw.clone());
    eq(Some("firstNameChanged"), p.first(up::FIRST_NAME))?;
    eq(Some("lastNameChanged"), p.first(up::LAST_NAME))?;
    nulls(representation(&p, s.user(user)))?;
    Ok(())
}

fn email_attribute_in_update_email_context(s: &mut Session) -> Result<(), Stop> {
    let username = generate_id();
    let mut a = attrs(&[
        (up::USERNAME, &username),
        (up::EMAIL, &format!("{username}@keycloak.org")),
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
    ]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    let mut config = s.config();
    add_or_replace(
        &mut config,
        up_attribute("foo", Some((NONE, USER)), Some((Some(USER), Some(NONE)))),
    );
    s.set(Some(&config))?;
    passes(s.update(Ctx::UpdateEmail, &a, user, true))?;
    let mut config = s.config();
    let email = attribute_mut(&mut config, up::EMAIL)?;
    add_validation(
        email,
        "length",
        vconf(&[("min", jstr("1")), ("max", jstr("2"))]),
    );
    s.set(Some(&config))?;
    if let Err(errors) = s.update(Ctx::UpdateEmail, &a, user, true) {
        ok(on_error(&errors, up::EMAIL))?;
        ok(has_error(&errors, INVALID_LENGTH))?;
    }
    let mut config = UpConfig::default_config();
    config.unmanaged = Some(up::Unmanaged::Enabled);
    s.set(Some(&config))?;
    s.email_as_username(true);
    put(&mut a, up::EMAIL, &["new@email.com"]);
    let r = s
        .update(Ctx::UpdateEmail, &a, user, true)
        .map_err(|e| uncaught(&e))
        .and_then(|_| {
            let p = s.profile(Ctx::UpdateEmail, Some(user), a.clone());
            eq(Some("new@email.com"), p.first(up::EMAIL))?;
            eq(Some("new@email.com"), p.first(up::USERNAME))?;
            Ok(())
        });
    s.email_as_username(false);
    r?;
    s.edit_username(false);
    put(&mut a, up::EMAIL, &["other@email.com"]);
    let r = match s.update(Ctx::UpdateEmail, &a, user, true) {
        Ok(_) => {
            let p = s.profile(Ctx::UpdateEmail, Some(user), a.clone());
            eq(Some("other@email.com"), p.first(up::EMAIL))
                .and_then(|()| eq(Some("new@email.com"), p.first(up::USERNAME)))
        }
        Err(errors) => ok(on_error(&errors, up::USERNAME))
            .and_then(|()| ok(has_error(&errors, READ_ONLY_USERNAME))),
    };
    s.edit_username(true);
    r?;
    s.set(Some(&config))?;
    s.edit_username(false);
    s.email_as_username(true);
    put(&mut a, up::EMAIL, &["other@email.com"]);
    let r = s
        .update(Ctx::UpdateEmail, &a, user, true)
        .map_err(|e| uncaught(&e))
        .and_then(|_| {
            let p = s.profile(Ctx::UpdateEmail, Some(user), a.clone());
            eq(Some("other@email.com"), p.first(up::EMAIL))?;
            eq(Some("other@email.com"), p.first(up::USERNAME))?;
            Ok(())
        });
    s.edit_username(true);
    s.email_as_username(false);
    r
}

fn email_annotations_in_account_context(s: &mut Session) -> Result<(), Stop> {
    let username = generate_id();
    let a = attrs(&[
        (up::USERNAME, &username),
        (up::EMAIL, &format!("{username}@keycloak.org")),
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
        (ADDRESS, "some address"),
    ]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    let supported = |s: &Session| -> Option<crate::json::Json> {
        s.profile(Ctx::Account, Some(user), a.clone())
            .annotations_of(up::EMAIL)
            .unwrap_or_default()
            .into_iter()
            .find(|(k, _)| k == "kc.required.action.supported")
            .map(|(_, v)| v)
    };
    let cases: [(bool, bool, Option<&[&str]>, bool); 4] = [
        (false, true, None, false),
        (true, true, None, true),
        (false, false, Some(ADMIN), false),
        (false, false, Some(BOTH), true),
    ];
    for (edit, email_username, email_edit, expected) in cases {
        s.edit_username(edit);
        s.email_as_username(email_username);
        if let Some(roles) = email_edit {
            let mut config = s.config();
            attribute_mut(&mut config, up::EMAIL)?.permissions = Some(up::Permissions {
                view: Some(vec!["user".into()]),
                edit: Some(roles.iter().map(|r| (*r).to_owned()).collect()),
            });
            s.set(Some(&config))?;
        }
        let found = supported(s);
        s.edit_username(true);
        s.email_as_username(false);
        if expected {
            eq(Some(crate::json::Json::Bool(true)), found)?;
        } else {
            ok(found.is_none())?;
        }
    }
    Ok(())
}

fn email_field_hidden_when_empty(s: &mut Session) -> Result<(), Stop> {
    // `realm.getRequiredActionProviderByAlias(UPDATE_EMAIL).setEnabled(true)` changes a detached model (no
    // `updateRequiredActionProvider`): nothing; the test enabled the action over REST before.
    let a = attrs(&[
        (up::USERNAME, &generate_id()),
        (up::FIRST_NAME, "John"),
        (up::LAST_NAME, "Doe"),
    ]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    let mut config = s.config();
    if config.attribute(up::EMAIL).is_none() {
        add_or_replace(&mut config, up_attribute(up::EMAIL, None, None));
    }
    attribute_mut(&mut config, up::EMAIL)?.permissions = Some(up::Permissions {
        view: Some(Vec::new()),
        edit: Some(vec!["admin".into()]),
    });
    s.set(Some(&config))?;
    let readable = s.of_user(Ctx::UpdateProfile, user).readable();
    if readable.iter().any(|(n, _)| n == up::EMAIL) {
        return Err(Thrown::Assertion(
            "Email field should be hidden when empty, read-only, and UPDATE_EMAIL is enabled"
                .into(),
        )
        .into());
    }
    Ok(())
}

fn foo_admin() -> up::Attribute {
    up_attribute("foo", Some((NONE, ADMIN)), None)
}

fn invalid_config_default_value(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    s.set(Some(&config))?;
    let mut foo = foo_admin();
    foo.default_value = Some("def".into());
    foo.validations = Some(vec![(
        "length".into(),
        vconf(&[("min", jstr("5")), ("max", jstr("15"))]),
    )]);
    add_or_replace(&mut config, foo);
    if s.set_config(Some(&config)).is_ok() {
        return Err(fail("Should fail because default value is not reach min length").into());
    }
    Ok(())
}

fn default_value(s: &mut Session) -> Result<(), Stop> {
    let mut foo = foo_admin();
    foo.default_value = Some("def".into());
    with_attribute(s, foo)?;
    let a = attrs(&[(up::USERNAME, &generate_id())]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    let values: Vec<String> = s
        .user(user)
        .attribute_values("foo")
        .into_iter()
        .flatten()
        .collect();
    eq(vec!["def".to_owned()], values)?;
    Ok(())
}

fn no_default_value_for_root_attributes(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    for name in [up::USERNAME, up::EMAIL, up::FIRST_NAME, up::LAST_NAME] {
        attribute_mut(&mut config, name)?.default_value = Some("def".into());
    }
    let errors = config.validate(&s.realm);
    if errors.is_empty() {
        return Err(fail("Should fail validation for default value").into());
    }
    // `ComponentValidationException.getMessage()`: the errors joined.
    let message = errors.join(", ");
    for name in [up::USERNAME, up::EMAIL, up::FIRST_NAME, up::LAST_NAME] {
        let expected = format!("Default value not supported for attribute '{name}'");
        if !message.contains(&expected) {
            return Err(Thrown::Assertion(format!(
                "\nExpected: a string containing \"{expected}\"\n     but: was \"{message}\""
            ))
            .into());
        }
    }
    Ok(())
}

fn multivalued(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    s.set(Some(&config))?;
    let username = generate_id();
    let mut a = attrs(&[
        (up::USERNAME, &username),
        (up::EMAIL, &format!("{username}@keycloak.org")),
        (up::FIRST_NAME, "Joe"),
        (up::LAST_NAME, "Doe"),
    ]);
    let user = passes(s.create(Ctx::UserApi, &a))?;
    let mut foo = foo_admin();
    add_or_replace(&mut config, foo.clone());
    s.set(Some(&config))?;
    put(&mut a, "foo", &["a", "b"]);
    let errors = caught(
        s.update(Ctx::UserApi, &a, user, true),
        "Should fail because foo attribute is single-valued by default",
    )?;
    ok(has_error(&errors, INVALID_MULTIVALUED_SIZE))?;
    foo.multivalued = true;
    add_or_replace(&mut config, foo.clone());
    s.set(Some(&config))?;
    passes(s.update(Ctx::UserApi, &a, user, true))?;
    let mut values: Vec<String> = s
        .user(user)
        .attribute_values("foo")
        .into_iter()
        .flatten()
        .collect();
    values.sort();
    eq(vec!["a".to_owned(), "b".to_owned()], values)?;
    // `foo.addValidation(…)` after `addOrReplaceAttribute(foo)`: the configuration holds the same object.
    for (values, cfg, message) in [
        (
            &["a", "b", "c"][..],
            vec![("max", jnum(2))],
            Some("Should fail because foo attribute expects 2 values"),
        ),
        (
            &["a"][..],
            vec![("min", jnum(2)), ("max", jnum(2))],
            Some("Should fail because foo attribute expects at least 2 values"),
        ),
        (
            &["a", "b"][..],
            vec![("min", jnum(2)), ("max", jnum(2))],
            None,
        ),
    ] {
        put(&mut a, "foo", values);
        add_validation(
            attribute_mut(&mut config, "foo")?,
            "multivalued",
            vconf(&cfg),
        );
        s.set(Some(&config))?;
        let r = s.update(Ctx::UserApi, &a, user, true);
        match message {
            Some(m) => {
                let errors = caught(r, m)?;
                ok(has_error(&errors, INVALID_MULTIVALUED_SIZE))?;
            }
            None => {
                passes(r)?;
            }
        }
    }
    Ok(())
}

/// `testReadOnlyAllowed`'s three lambdas over the user the test created (captured id): `foo` (admin-editable,
/// stored `123`) gets a 5..15 length check and stays valid while read-only in UPDATE_PROFILE (`$1`) and ACCOUNT with a
/// blank email (`$2`), then fails once users may edit it (`$3`).
async fn read_only_allowed(realm: &Realm, method: &str, user_id: &str) -> Result<Answer, Stop> {
    let mut s = Session::new(realm).await?;
    let user = s.user_by_id(user_id).await?;
    let length = || {
        vec![(
            "length".to_owned(),
            vconf(&[("min", jstr("5")), ("max", jstr("15"))]),
        )]
    };
    let own = |s: &Session| -> Attrs {
        up::user_attributes(s.user(user))
            .into_iter()
            .map(|(n, v)| (n, v.into_iter().map(Some).collect()))
            .collect()
    };
    match method.rsplit('$').next() {
        Some("1") => {
            let mut config = s.config();
            attribute_mut(&mut config, "foo")?.validations = Some(length());
            s.set(Some(&config))?;
            passes(s.check(Ctx::UpdateProfile, Some(user), &own(&s)))?;
        }
        Some("2") => {
            s.clear_email(user);
            let mut a = own(&s);
            put(&mut a, up::EMAIL, &[""]);
            passes(s.check(Ctx::Account, Some(user), &a))?;
        }
        Some("3") => {
            let mut config = s.config();
            let foo = attribute_mut(&mut config, "foo")?;
            foo.permissions = Some(up::Permissions {
                view: Some(Vec::new()),
                edit: Some(vec!["user".into(), "admin".into()]),
            });
            foo.validations = Some(length());
            s.set(Some(&config))?;
            let errors = caught(
                s.check(Ctx::UpdateProfile, Some(user), &own(&s)),
                "Should fail validation on foo minimum length",
            )?;
            ok(on_error(&errors, "foo"))?;
            ok(has_error(&errors, INVALID_LENGTH))?;
        }
        _ => return Err(Stop::Server(format!("unknown lambda {method}"))),
    }
    s.commit().await?;
    Ok(Answer::Nothing)
}

/// One `UserProfileTest` `@ModelTest` method (realm `test`), by name.
pub(crate) async fn user_profile_model_test(name: &str, realm: &Realm) -> Result<(), Stop> {
    // `@ModelTest` runs on `master`; the two `required.scopes` methods switch to `test`
    // (`session.getContext().setRealm(session.realms().getRealmByName("test"))`).
    let test;
    let realm = if matches!(
        name,
        "testRequiredByClientScope" | "testRequiredByOptionalClientScope"
    ) {
        test = crate::realm::realm("test").ok_or(Stop::Thrown(Thrown::NullPointer))?;
        &*test
    } else {
        realm
    };
    let mut s = Session::new(realm).await?;
    let result = match name {
        "testPersonNameProhibitedCharsValidator" => person_name_prohibited_chars(&mut s),
        "testUriValidator" => uri_validator(&mut s),
        "testEmailRequired" => email_required(&mut s),
        "testRequiredByClientScope" => required_by_client_scope(&mut s),
        "testRequiredByOptionalClientScope" => required_by_optional_client_scope(&mut s),
        _ => Err(Stop::Server(format!("unknown model test {name}"))),
    };
    s.commit().await?;
    result
}

fn person_name_prohibited_chars(s: &mut Session) -> Result<(), Stop> {
    const ID: &str = "person-name-prohibited-characters";
    let mut config = UpConfig::default_config();
    let original = attribute_mut(&mut config, up::LAST_NAME)?
        .validations
        .iter()
        .flatten()
        .find(|(i, _)| i == ID)
        .and_then(|(_, c)| c.clone());
    let a = attrs(&[
        (up::USERNAME, "abc"),
        (up::EMAIL, "test@keycloak.org"),
        (up::FIRST_NAME, "Foo"),
        (up::LAST_NAME, "Jo&hn"),
    ]);
    let body = |s: &mut Session, config: &mut UpConfig| -> Result<(), Stop> {
        let errors = caught(
            s.check(Ctx::UpdateProfile, None, &a),
            "Should fail validation",
        )?;
        ok(has_error(&errors, PERSON_NAME_NO_MATCH))?;
        for (message, expected) in [
            ("error-something", "error-something"),
            ("", PERSON_NAME_NO_MATCH),
        ] {
            add_validation(
                attribute_mut(config, up::LAST_NAME)?,
                ID,
                vconf(&[("error-message", jstr(message))]),
            );
            s.set(Some(config))?;
            let errors = caught(
                s.check(Ctx::UpdateProfile, None, &a),
                "Should fail validation",
            )?;
            ok(has_error(&errors, expected))?;
        }
        Ok(())
    };
    let result = body(s, &mut config);
    add_validation(attribute_mut(&mut config, up::LAST_NAME)?, ID, original);
    s.set(Some(&config))?;
    result
}

fn uri_validator(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    let mut picture = up_attribute("picture-url", None, None);
    add_validation(&mut picture, "uri", Some(Vec::new()));
    add_or_replace(&mut config, picture);
    s.set(Some(&config))?;
    let body = |s: &mut Session, config: &mut UpConfig| -> Result<(), Stop> {
        let mut a = attrs(&[(up::USERNAME, "abc"), ("picture-url", "some-invalid-url")]);
        let errors = caught(s.check(Ctx::UserApi, None, &a), "Should fail validation")?;
        ok(has_error(&errors, INVALID_URI))?;
        put(
            &mut a,
            "picture-url",
            &["https://somehost/somepath?param=foo#frg=bar"],
        );
        passes(s.check(Ctx::UserApi, None, &a))?;
        add_validation(
            attribute_mut(config, "picture-url")?,
            "uri",
            vconf(&[("allowFragment", crate::json::Json::Bool(false))]),
        );
        s.set(Some(config))?;
        let errors = caught(s.check(Ctx::UserApi, None, &a), "Should fail validation")?;
        ok(has_error(&errors, INVALID_URI_FRAGMENT))?;
        put(&mut a, "picture-url", &["file:///somefile.txt"]);
        let errors = caught(s.check(Ctx::UserApi, None, &a), "Should fail validation")?;
        ok(has_error(&errors, INVALID_URI_SCHEME))?;
        let schemes = crate::json::Json::Array(vec![jstr("https"), jstr("http"), jstr("file")]);
        add_validation(
            attribute_mut(config, "picture-url")?,
            "uri",
            vconf(&[("allowedSchemes", schemes)]),
        );
        s.set(Some(config))?;
        passes(s.check(Ctx::UserApi, None, &a))?;
        Ok(())
    };
    let result = body(s, &mut config);
    remove_attribute(&mut config, "picture-url");
    s.set(Some(&config))?;
    result
}

fn email_required(s: &mut Session) -> Result<(), Stop> {
    let a = attrs(&[
        (up::USERNAME, "james"),
        (up::FIRST_NAME, "James"),
        (up::LAST_NAME, "Doe"),
    ]);
    let mut config = UpConfig::default_config();
    s.set(Some(&config))?;
    let roles = config
        .attribute(up::EMAIL)
        .and_then(|e| e.required.as_ref())
        .and_then(|r| r.roles.clone());
    eq(Some(vec!["user".to_owned()]), roles)?;
    let users = "Should not be here as email is required for users";
    let admins = "Should not be here as email is required for administrators";
    let check = |s: &Session, user_fails: bool, admin_fails: bool| -> Result<(), Thrown> {
        let u = s.check(Ctx::UpdateProfile, None, &a);
        if u.is_ok() == user_fails {
            return Err(fail(users));
        }
        let ad = s.check(Ctx::UserApi, None, &a);
        if ad.is_ok() == admin_fails {
            return Err(fail(if admin_fails {
                admins
            } else {
                "Should not be here as email is NOT required for administrators"
            }));
        }
        Ok(())
    };
    check(s, true, false)?;
    add_or_replace(
        &mut config,
        up_attribute(
            up::EMAIL,
            Some((NONE, BOTH)),
            Some((Some(BOTH), Some(NONE))),
        ),
    );
    s.set(Some(&config))?;
    check(s, true, true)?;
    s.email_as_username(true);
    let r = check(s, true, true);
    s.email_as_username(false);
    r?;
    add_or_replace(
        &mut config,
        up_attribute(up::EMAIL, Some((NONE, BOTH)), None),
    );
    s.set(Some(&config))?;
    s.email_as_username(true);
    let r = check(s, true, true);
    s.email_as_username(false);
    r?;
    let u = s.check(Ctx::UpdateProfile, None, &a);
    if u.is_err() {
        return Err(fail(users).into());
    }
    if s.check(Ctx::UserApi, None, &a).is_err() {
        return Err(fail(admins).into());
    }
    Ok(())
}

/// The `UserProfileTest` attributes of the two `required.scopes` model tests.
fn scoped_john_doe() -> Attrs {
    attrs(&[
        (up::USERNAME, "user"),
        (up::FIRST_NAME, "John"),
        (up::LAST_NAME, "Doe"),
        (up::EMAIL, "user@email.test"),
    ])
}

/// `try { provider.create(context, attributes).validate(); fail("Should fail validation"); } catch
/// (ValidationException ve) { assertTrue(ve.isAttributeOnError(ATT_ADDRESS)); }`.
fn address_required(s: &Session, context: Ctx, a: &Attrs) -> Result<(), Thrown> {
    let errors = caught(s.check(context, None, a), "Should fail validation")?;
    ok(on_error(&errors, ADDRESS))
}

fn required_by_client_scope(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    add_or_replace(
        &mut config,
        up_attribute(
            ADDRESS,
            Some((NONE, USER)),
            Some((Some(NONE), Some(&["client-a"]))),
        ),
    );
    s.set(Some(&config))?;
    let a = scoped_john_doe();
    s.configure_auth("client-a", None)?;
    passes(s.check(Ctx::UserApi, None, &a))?;
    for context in [
        Ctx::Account,
        Ctx::UpdateProfile,
        Ctx::Registration,
        Ctx::IdpReview,
    ] {
        address_required(s, context, &a)?;
    }
    Ok(())
}

fn required_by_optional_client_scope(s: &mut Session) -> Result<(), Stop> {
    let mut config = UpConfig::default_config();
    add_or_replace(
        &mut config,
        up_attribute(
            ADDRESS,
            Some((NONE, BOTH)),
            Some((Some(BOTH), Some(&["some-optional-scope"]))),
        ),
    );
    s.set(Some(&config))?;
    let a = scoped_john_doe();
    s.configure_auth("client-a", None)?;
    for context in [
        Ctx::UserApi,
        Ctx::Account,
        Ctx::Registration,
        Ctx::UpdateProfile,
        Ctx::IdpReview,
    ] {
        passes(s.check(context, None, &a))?;
    }
    s.configure_auth("client-a", Some(&["some-optional-scope"]))?;
    passes(s.check(Ctx::UserApi, None, &a))?;
    for context in [
        Ctx::Account,
        Ctx::UpdateProfile,
        Ctx::Registration,
        Ctx::IdpReview,
    ] {
        address_required(s, context, &a)?;
    }
    Ok(())
}
