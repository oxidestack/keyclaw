//! `org.keycloak.validate` (26.5.3) as the old suite's validator tests call it on the server:
//! `ValidationContext`, `ValidationError`, `ValidationResult`, `ValidatorConfig` and the built-in validators those
//! tests name, over a small model of the Java objects they pass ([`Obj`]). keyclaw's user profile validates attribute
//! values with its own code (`crate::user_profile`); the value checks here reuse it (email, ISO date, short date,
//! Java number parsing) and add what the library does around them: inputs of any type, collections, the error's
//! validator id and input hint, and each validator's `validateConfig`.
//!
//! Sources: `server-spi/src/main/java/org/keycloak/validate/*.java`,
//! `server-spi-private/src/main/java/org/keycloak/validate/validators/*.java`,
//! `services/src/main/java/org/keycloak/userprofile/validator/MultiValueValidator.java`.

use crate::http1::Request;
use crate::realm::Realm;
use crate::user_profile::{
    self, CfgVal, Param, iso_local_date, java_parse_double, java_parse_long, local_date_valid,
    valid_email,
};
use crate::users::User;

/// `ValidationError.MESSAGE_INVALID_VALUE`.
pub const MESSAGE_INVALID_VALUE: &str = "error-invalid-value";
/// `ValidatorConfigValidator`'s messages.
pub const CONFIG_MISSING_VALUE: &str = "error-validator-config-missing-value";
pub const CONFIG_INVALID_VALUE: &str = "error-validator-config-invalid-value";
pub const CONFIG_INVALID_NUMBER_VALUE: &str = "error-validator-config-invalid-number-value";
pub const CONFIG_INVALID_BOOLEAN_VALUE: &str = "error-validator-config-invalid-boolean-value";
/// `NotBlankValidator.MESSAGE_BLANK`, `NotEmptyValidator.MESSAGE_ERROR_EMPTY`.
pub const MESSAGE_BLANK: &str = "error-invalid-blank";
pub const MESSAGE_EMPTY: &str = "error-empty";
/// `LengthValidator`'s messages.
pub const LENGTH_INVALID: &str = "error-invalid-length";
pub const LENGTH_TOO_SHORT: &str = "error-invalid-length-too-short";
pub const LENGTH_TOO_LONG: &str = "error-invalid-length-too-long";

/// A Java object a test passes as an input, a configuration value or a message parameter (the types the ported tests
/// pass: no `Long`, `Double`, `Boolean` or `Map` among them).
#[derive(Debug, Clone, PartialEq)]
pub enum Obj {
    Null,
    Str(String),
    /// `java.lang.Integer`.
    Int(i32),
    /// A `java.util.List` (`ArrayList`, `Arrays.asList`).
    List(Vec<Obj>),
    /// `new Object()`: neither a number, a string, a boolean nor a collection.
    Object,
    /// `ValidatorsTest.MockAddress` (street, city, zip, country).
    Address([Option<String>; 4]),
}

impl Obj {
    pub fn str(s: &str) -> Obj {
        Obj::Str(s.to_owned())
    }

    /// `String.valueOf(object)`, as `MessageFormat` and `Arrays.toString` print it.
    pub fn java_string(&self) -> String {
        match self {
            Obj::Null => "null".into(),
            Obj::Str(s) => s.clone(),
            Obj::Int(n) => n.to_string(),
            Obj::List(items) => format!(
                "[{}]",
                items
                    .iter()
                    .map(Obj::java_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Obj::Object => "java.lang.Object".into(),
            Obj::Address(_) => {
                "org.keycloak.testsuite.validation.ValidatorsTest$MockAddress".into()
            }
        }
    }

    /// `Object.hashCode()` where the tests depend on it (a `HashSet`'s iteration order): strings and null.
    fn java_hash(&self) -> i32 {
        match self {
            Obj::Null => 0,
            Obj::Str(s) => java_string_hash(s),
            Obj::Int(n) => *n,
            _ => 0,
        }
    }
}

/// `String.hashCode()`.
pub fn java_string_hash(s: &str) -> i32 {
    s.encode_utf16()
        .fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(i32::from(c)))
}

/// `ValidationError`: equal when the validator id, input hint, message and parameters are.
#[derive(Debug, Clone, PartialEq)]
pub struct Error {
    pub validator_id: String,
    pub input_hint: String,
    pub message: String,
    pub params: Vec<Obj>,
}

impl Error {
    pub fn new(validator_id: &str, input_hint: &str, message: &str, params: Vec<Obj>) -> Error {
        Error {
            validator_id: validator_id.into(),
            input_hint: input_hint.into(),
            message: message.into(),
            params,
        }
    }

    /// `hashCode()`: `Objects.hash(validatorId, inputHint, message)`, then `31 * h + Arrays.hashCode(params)`.
    fn java_hash(&self) -> i32 {
        let mut h = 1i32;
        for s in [&self.validator_id, &self.input_hint, &self.message] {
            h = h.wrapping_mul(31).wrapping_add(java_string_hash(s));
        }
        let params = self
            .params
            .iter()
            .fold(1i32, |a, p| a.wrapping_mul(31).wrapping_add(p.java_hash()));
        h.wrapping_mul(31).wrapping_add(params)
    }

    /// `formatMessage((message, args) -> MessageFormat.format(bundle.getOrDefault(message, message), args))`: the
    /// arguments are the input hint, then the parameters; each `{n}` is the argument's `String.valueOf` (the tests'
    /// patterns carry no quotes and their arguments are strings or null).
    pub fn format_message(&self, bundle: &[(&str, &str)]) -> String {
        let pattern = bundle
            .iter()
            .find(|(k, _)| *k == self.message)
            .map_or(self.message.as_str(), |(_, v)| v);
        let mut args = vec![Obj::str(&self.input_hint)];
        args.extend(self.params.iter().cloned());
        let mut out = String::new();
        let mut rest = pattern;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let after = &rest[open + 1..];
            match after
                .find('}')
                .and_then(|close| after[..close].parse::<usize>().ok().map(|i| (close, i)))
            {
                Some((close, i)) => {
                    // `MessageFormat` prints an argument past the end as the placeholder itself.
                    out.push_str(
                        &args
                            .get(i)
                            .map_or_else(|| format!("{{{i}}}"), Obj::java_string),
                    );
                    rest = &after[close + 1..];
                }
                None => {
                    out.push('{');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

/// `ValidatorConfig`: `None` is a null configuration; `empty_constant` marks `ValidatorConfig.EMPTY` (what
/// `configFromMap` and the builder answer for an empty map), which some validators test by identity.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub entries: Vec<(String, Obj)>,
    pub empty_constant: bool,
}

impl Config {
    /// `ValidatorConfig.EMPTY`.
    pub fn empty() -> Config {
        Config {
            entries: Vec::new(),
            empty_constant: true,
        }
    }

    /// `ValidatorConfig.configFromMap(map)` / `ValidatorConfig.builder()…build()`.
    pub fn from_map(entries: Vec<(&str, Obj)>) -> Config {
        let empty_constant = entries.is_empty();
        Config {
            entries: entries
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            empty_constant,
        }
    }

    /// `new ValidatorConfig(map)`: never the `EMPTY` constant.
    pub fn new(entries: Vec<(&str, Obj)>) -> Config {
        Config {
            entries: entries
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            empty_constant: false,
        }
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.iter().any(|(k, _)| k == key)
    }

    pub fn get(&self, key: &str) -> Obj {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map_or(Obj::Null, |(_, v)| v.clone())
    }

    /// `getInt`: an `Integer`, any other `Number` through `intValue()`, a `String` through `Integer.valueOf`.
    pub fn get_int(&self, key: &str) -> Option<i32> {
        match self.get(key) {
            Obj::Int(n) => Some(n),
            Obj::Str(s) => java_parse_long(&s).and_then(|n| i32::try_from(n).ok()),
            _ => None,
        }
    }

    /// `getLong`: a `Number` through `longValue()`, a `String` through `Long.valueOf`.
    pub fn get_long(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Obj::Int(n) => Some(i64::from(n)),
            Obj::Str(s) => java_parse_long(&s),
            _ => None,
        }
    }

    /// `getDouble`: a `Number` through `doubleValue()`, a `String` through `Double.parseDouble`.
    pub fn get_double(&self, key: &str) -> Option<f64> {
        match self.get(key) {
            Obj::Int(n) => Some(f64::from(n)),
            Obj::Str(s) => java_parse_double(&s),
            _ => None,
        }
    }

    /// `getBoolean`: a `Boolean`, or a `String` through `Boolean.parseBoolean`.
    pub fn get_boolean(&self, key: &str) -> Option<bool> {
        match self.get(key) {
            Obj::Str(s) => Some(s.eq_ignore_ascii_case("true")),
            _ => None,
        }
    }
}

/// `ValidatorConfig.isEmpty(config)`: null or the `EMPTY` constant (`equals` is identity).
fn is_empty(config: Option<&Config>) -> bool {
    config.is_none_or(|c| c.empty_constant)
}

/// What `ValidationContext` carries beyond its errors: the session's realm and request (`LocalDateValidator`'s
/// locale) and the `UserModel` attribute.
pub struct Context<'a> {
    pub realm: Option<&'a Realm>,
    pub request: Option<&'a Request>,
    pub user: Option<&'a User>,
    errors: Vec<Error>,
}

impl<'a> Context<'a> {
    /// `new ValidationContext(session)`.
    pub fn new(realm: &'a Realm, request: &'a Request) -> Context<'a> {
        Context {
            realm: Some(realm),
            request: Some(request),
            user: None,
            errors: Vec::new(),
        }
    }

    /// `addError`: the errors are a `LinkedHashSet`.
    pub fn add_error(&mut self, e: Error) {
        if !self.errors.contains(&e) {
            self.errors.push(e);
        }
    }

    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }

    /// `toResult().getErrors()`, in iteration order.
    pub fn errors(&self) -> &[Error] {
        &self.errors
    }
}

/// `validator.validate(input, inputHint, context, config)` of the built-in validator `id`
/// (`Validators.validator(session, id)`); `None` config is `ValidatorConfig.EMPTY` (the defaults' overloads).
pub fn validate(
    id: &str,
    input: &Obj,
    hint: &str,
    context: &mut Context<'_>,
    config: Option<&Config>,
) {
    let empty = Config::empty();
    let config = config.unwrap_or(&empty);
    match id {
        "not-blank" => not_blank(input, hint, context),
        "not-empty" => not_empty(input, hint, context),
        "length" | "email" | "iso-date" | "local-date" => {
            string_validator(id, input, hint, context, config)
        }
        _ => {}
    }
}

/// `NotBlankValidator.validate`.
fn not_blank(input: &Obj, hint: &str, context: &mut Context<'_>) {
    let blank = |s: &str| s.trim_matches(|c: char| c <= ' ').is_empty();
    match input {
        Obj::Null => context.add_error(Error::new(
            "not-blank",
            hint,
            MESSAGE_BLANK,
            vec![Obj::Null],
        )),
        Obj::Str(s) => {
            if blank(s) {
                context.add_error(Error::new(
                    "not-blank",
                    hint,
                    MESSAGE_BLANK,
                    vec![input.clone()],
                ));
            }
        }
        Obj::List(items) if items.is_empty() => context.add_error(Error::new(
            "not-blank",
            hint,
            MESSAGE_BLANK,
            vec![input.clone()],
        )),
        Obj::List(items) => {
            for item in items {
                match item {
                    Obj::Str(s) if blank(s) => {
                        context.add_error(Error::new(
                            "not-blank",
                            hint,
                            MESSAGE_BLANK,
                            vec![item.clone()],
                        ));
                        return;
                    }
                    Obj::Str(_) => {}
                    _ => {
                        context.add_error(Error::new(
                            "not-blank",
                            hint,
                            MESSAGE_INVALID_VALUE,
                            vec![input.clone()],
                        ));
                        return;
                    }
                }
            }
        }
        _ => context.add_error(Error::new(
            "not-blank",
            hint,
            MESSAGE_INVALID_VALUE,
            vec![input.clone()],
        )),
    }
}

/// `NotEmptyValidator.validate`.
fn not_empty(input: &Obj, hint: &str, context: &mut Context<'_>) {
    let message = match input {
        Obj::Null => Some(MESSAGE_EMPTY),
        Obj::Str(s) => s.is_empty().then_some(MESSAGE_EMPTY),
        Obj::List(items) => items.is_empty().then_some(MESSAGE_EMPTY),
        _ => Some(MESSAGE_INVALID_VALUE),
    };
    if let Some(message) = message {
        context.add_error(Error::new("not-empty", hint, message, vec![input.clone()]));
    }
}

/// `AbstractSimpleValidator.validate` with `AbstractStringValidator`'s `skipValidation` / `doValidate(Object)`.
fn string_validator(id: &str, input: &Obj, hint: &str, context: &mut Context<'_>, config: &Config) {
    if let Obj::List(items) = input {
        for item in items {
            string_validator(id, item, hint, context, config);
        }
        return;
    }
    // `LocalDateValidator` and `IsoDateValidator` always ignore empty values.
    let ignore_empty = matches!(id, "local-date" | "iso-date")
        || config.get_boolean("ignore.empty.value") == Some(true);
    if ignore_empty && (matches!(input, Obj::Null) || input == &Obj::str("")) {
        return;
    }
    let Obj::Str(value) = input else {
        context.add_error(Error::new(
            id,
            hint,
            MESSAGE_INVALID_VALUE,
            vec![input.clone()],
        ));
        return;
    };
    match id {
        "length" => length(value, hint, context, config),
        "email" => email(value, hint, context, config),
        "iso-date" => {
            if !iso_local_date(value) {
                context.add_error(Error::new(
                    id,
                    hint,
                    "error-invalid-date",
                    vec![input.clone()],
                ));
            }
        }
        "local-date" => {
            let (Some(realm), Some(request)) = (context.realm, context.request) else {
                return;
            };
            if !local_date_valid(realm, context.user, request, value) {
                context.add_error(Error::new(id, hint, "error-invalid-date", vec![]));
            }
        }
        _ => {}
    }
}

/// `LengthValidator.doValidate(String)`.
fn length(value: &str, hint: &str, context: &mut Context<'_>, config: &Config) {
    let (min, max) = (config.get_int("min"), config.get_int("max"));
    let value = if config.get_boolean("trim-disabled") == Some(true) {
        value
    } else {
        value.trim_matches(|c: char| c <= ' ')
    };
    let len = value.encode_utf16().count() as i64;
    let message = if !config.contains_key("max") {
        LENGTH_TOO_SHORT
    } else if !config.contains_key("min") {
        LENGTH_TOO_LONG
    } else {
        LENGTH_INVALID
    };
    let param = |n: Option<i32>| n.map_or(Obj::Null, Obj::Int);
    let short = config.contains_key("min") && min.is_some_and(|m| len < i64::from(m));
    let long = config.contains_key("max") && max.is_some_and(|m| len > i64::from(m));
    if short || long {
        context.add_error(Error::new(
            "length",
            hint,
            message,
            vec![param(min), param(max)],
        ));
    }
}

/// `EmailValidator.doValidate(String)`: the format (`max-local-length` or 64), then, when the realm has an SMTP
/// configuration without `allowutf8`, an ASCII local part.
fn email(value: &str, hint: &str, context: &mut Context<'_>, config: &Config) {
    let max = config
        .get_int("max-local-length")
        .map_or(64, |n| n.max(0) as usize);
    if !valid_email(value, max) {
        context.add_error(Error::new(
            "email",
            hint,
            "error-invalid-email",
            vec![Obj::str(value)],
        ));
        return;
    }
    let Some(realm) = context.realm else {
        return;
    };
    let smtp = &realm.rows.smtp;
    if smtp.is_empty()
        || smtp
            .iter()
            .any(|(k, v)| k == "allowutf8" && v.as_deref() == Some("true"))
    {
        return;
    }
    if let Some(at) = value.rfind('@')
        && !value[..at].is_ascii()
    {
        context.add_error(Error::new(
            "email",
            hint,
            "error-non-ascii-local-part-email",
            vec![],
        ));
    }
}

/// `Validators.validateConfig(session, id, config)`: the validator factory's `validateConfig`, `OK` for an unknown id.
/// The checks are the production ones (`user_profile::validate_config`); the result's errors in iteration order,
/// which for `multivalued` (a `HashSet`) the tests read.
pub fn validate_config(id: &str, config: Option<&Config>) -> Vec<Error> {
    let get = |key: &str| {
        let c = config.filter(|c| c.contains_key(key))?;
        Some(match c.get(key) {
            Obj::Null => CfgVal::Null,
            Obj::Str(s) => CfgVal::Str(s),
            Obj::Int(n) => CfgVal::Number(n.to_string()),
            o @ Obj::List(_) => CfgVal::List(o.java_string()),
            o => CfgVal::Other(o.java_string()),
        })
    };
    let errors: Vec<Error> = user_profile::validate_config(id, &get)
        .into_iter()
        .map(|e| {
            let params = e
                .params
                .into_iter()
                .map(|p| match p {
                    Param::Config(key) => config.map_or(Obj::Null, |c| c.get(key)),
                    Param::Text(t) => Obj::Str(t),
                })
                .collect();
            Error::new(id, e.hint, e.message, params)
        })
        .collect();
    if id == "multivalued" {
        hash_set_order(errors)
    } else {
        errors
    }
}

/// A `HashSet<ValidationError>`'s iteration order (default capacity 16, at most 12 elements): by bucket
/// (`(h ^ h >>> 16) & 15`), insertion order within a bucket.
fn hash_set_order(items: Vec<Error>) -> Vec<Error> {
    let mut unique: Vec<Error> = Vec::new();
    for e in items {
        if !unique.contains(&e) {
            unique.push(e);
        }
    }
    let bucket = |e: &Error| {
        let h = e.java_hash() as u32;
        ((h ^ (h >> 16)) & 15) as usize
    };
    let mut indexed: Vec<(usize, usize, Error)> = unique
        .into_iter()
        .enumerate()
        .map(|(i, e)| (bucket(&e), i, e))
        .collect();
    indexed.sort_by_key(|(b, i, _)| (*b, *i));
    indexed.into_iter().map(|(_, _, e)| e).collect()
}

/// `BuiltinValidators.validatorConfigValidator().validate(config, validatorId, context)`.
pub fn validator_config_validator(
    config: Option<&Config>,
    validator_id: &str,
    context: &mut Context<'_>,
) {
    for e in validate_config(validator_id, config) {
        context.add_error(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multivalued_config_errors_iterate_as_the_hash_set_does() {
        // `BuiltinValidatorsTest.testMultivaluedValidatorConfiguration`: max first, then min.
        let c = Config::new(vec![("min", Obj::Object), ("max", Obj::str("invalid"))]);
        let errors = validate_config("multivalued", Some(&c));
        let hints: Vec<&str> = errors.iter().map(|e| e.input_hint.as_str()).collect();
        assert_eq!(hints, ["max", "min"]);
    }

    #[test]
    fn length_config_follows_length_validator() {
        let c = Config::new(vec![("min", Obj::Object), ("max", Obj::str("invalid"))]);
        let hints: Vec<String> = validate_config("length", Some(&c))
            .into_iter()
            .map(|e| e.input_hint)
            .collect();
        assert_eq!(hints, ["min", "max"]);
        assert_eq!(validate_config("length", None).len(), 2);
        assert!(
            validate_config("length", Some(&Config::new(vec![("min", Obj::str("10"))]))).is_empty()
        );
        assert_eq!(
            validate_config(
                "length",
                Some(&Config::new(vec![
                    ("min", Obj::str("10")),
                    ("max", Obj::str("9"))
                ]))
            )
            .len(),
            1
        );
    }

    #[test]
    fn message_format_prints_hint_and_parameters() {
        let e = Error::new("not-blank", "address.zip", MESSAGE_BLANK, vec![Obj::Null]);
        assert_eq!(
            e.format_message(&[("error-invalid-blank", "{0} is blank: <{1}>")]),
            "address.zip is blank: <null>"
        );
    }
}
