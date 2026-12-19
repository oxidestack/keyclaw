//! `WorkflowRepresentation` and `WorkflowStepRepresentation` (core, 26.5.3) as Jackson reads and writes them, in JSON
//! and in YAML (`JacksonYAMLProvider`).
//!
//! Reading: known members bind to their setters, which write into the configuration map; any other member goes to the
//! `@JsonAnySetter` (`setConfig(key, List<String>)`, single values accepted as lists). A step's `with` is read by
//! `MultivaluedHashMapValueDeserializer` (each value's `asText()`); its `id` and `priority` are ignored properties of
//! the bean, so they land in the configuration too. `with` on a workflow is ignored.
//!
//! Writing: the properties in `@JsonPropertyOrder`, `NON_NULL`; a step's `with` through
//! `MultivaluedHashMapValueSerializer`: single values as strings (or booleans for `true`/`false` in any case), several
//! as arrays, the keys of the bean's getters (`after`, `priority`, `uses`, `id`, ...) left out, and nothing when no key
//! is left.

use super::{Config, Step, Workflow};
use crate::json::json_string;
use crate::json::{BindError, Json};

/// A step as read from a request.
#[derive(Debug, Clone, Default)]
pub struct StepRep {
    pub uses: Option<String>,
    pub config: Config,
}

impl StepRep {
    pub fn after(&self) -> Option<&str> {
        self.config.first("after")
    }
}

/// A workflow as read from a request.
#[derive(Debug, Clone, Default)]
pub struct WorkflowRep {
    pub id: Option<String>,
    pub config: Config,
    pub steps: Option<Vec<StepRep>>,
}

impl WorkflowRep {
    pub fn name(&self) -> Option<&str> {
        self.config.first("name")
    }
    pub fn on(&self) -> Option<&str> {
        self.config.first("on")
    }
    pub fn conditions(&self) -> Option<&str> {
        self.config.first("conditions")
    }
    pub fn cancel_in_progress(&self) -> Option<&str> {
        self.config.first("cancel-in-progress")
    }
    pub fn restart_in_progress(&self) -> Option<&str> {
        self.config.first("restart-in-progress")
    }
}

/// Jackson's text of a scalar bound to a `String`; `None` for arrays and objects (a mapping failure).
fn scalar_text(v: &Json) -> Option<Option<String>> {
    match v {
        Json::Null => Some(None),
        Json::Bool(b) => Some(Some(b.to_string())),
        Json::Number(n) => Some(Some(n.clone())),
        Json::String(s) => Some(Some(s.clone())),
        Json::Array(_) | Json::Object(_) => None,
    }
}

/// `JsonNode.asText()`.
fn as_text(v: &Json) -> String {
    match v {
        Json::Null => "null".into(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => n.clone(),
        Json::String(s) => s.clone(),
        Json::Array(_) | Json::Object(_) => String::new(),
    }
}

/// The `@JsonAnySetter` (`setConfig(String, List<String>)` with `ACCEPT_SINGLE_VALUE_AS_ARRAY`).
fn any_setter(config: &mut Config, key: &str, v: &Json) -> Result<(), BindError> {
    match v {
        // `put(key, null)`: a key without values, which stores nothing.
        Json::Null => config.put(key, Vec::new()),
        Json::Array(items) => {
            let mut values = Vec::new();
            for item in items {
                values.push(scalar_text(item).ok_or(BindError::Mapping)?);
            }
            config.put(key, values);
        }
        Json::Object(_) => return Err(BindError::Mapping),
        scalar => config.put(key, vec![scalar_text(scalar).flatten()]),
    }
    Ok(())
}

/// `setConfigValue(key, value)` with a `String` value: `put(key, [value])`, an empty list for null.
fn set_value(config: &mut Config, key: &str, v: &Json) -> Result<(), BindError> {
    let value = scalar_text(v).ok_or(BindError::Mapping)?;
    config.put(key, value.into_iter().map(Some).collect());
    Ok(())
}

/// A `Boolean` property: Jackson's coercions of booleans, ints and the strings `true` / `false`.
fn boolean(v: &Json) -> Result<Option<bool>, BindError> {
    match v {
        Json::Null => Ok(None),
        Json::Bool(b) => Ok(Some(*b)),
        Json::Number(n) if !n.contains(['.', 'e', 'E']) => {
            Ok(Some(n.trim_start_matches('-') != "0"))
        }
        Json::String(s) => match s.trim() {
            "" => Ok(None),
            "true" | "True" | "TRUE" => Ok(Some(true)),
            "false" | "False" | "FALSE" => Ok(Some(false)),
            _ => Err(BindError::Mapping),
        },
        _ => Err(BindError::Mapping),
    }
}

/// An `Integer` property.
fn integer(v: &Json) -> Result<Option<String>, BindError> {
    match v {
        Json::Null => Ok(None),
        Json::Number(n) => {
            let f: f64 = n.parse().map_err(|_| BindError::Mapping)?;
            if f < f64::from(i32::MIN) || f > f64::from(i32::MAX) {
                return Err(BindError::Mapping);
            }
            Ok(Some((f.trunc() as i64).to_string()))
        }
        Json::String(s) if s.trim().is_empty() => Ok(None),
        Json::String(s) => s
            .trim()
            .parse::<i32>()
            .map(|i| Some(i.to_string()))
            .map_err(|_| BindError::Mapping),
        _ => Err(BindError::Mapping),
    }
}

fn object(v: &Json) -> Result<Option<&[(String, Json)]>, BindError> {
    match v {
        Json::Null => Ok(None),
        Json::Object(m) => Ok(Some(m)),
        _ => Err(BindError::Mapping),
    }
}

fn bind_step(v: &Json) -> Result<Option<StepRep>, BindError> {
    let Some(members) = object(v)? else {
        return Ok(None);
    };
    let mut step = StepRep::default();
    for (key, value) in members {
        match key.as_str() {
            "uses" => step.uses = scalar_text(value).ok_or(BindError::Mapping)?,
            // `setAfter(after)`: `setConfig("after", singletonList(after))`.
            "after" => {
                let v = scalar_text(value).ok_or(BindError::Mapping)?;
                step.config.put("after", vec![v]);
            }
            "with" => {
                if let Json::Object(m) = value {
                    for (k, v) in m {
                        match v {
                            Json::Array(items) => {
                                for item in items {
                                    step.config.add(k, Some(as_text(item)));
                                }
                            }
                            other => step.config.add(k, Some(as_text(other))),
                        }
                    }
                }
            }
            "scheduled-at" => match value {
                Json::Null | Json::Number(_) => {}
                Json::String(s) if s.trim().is_empty() || s.trim().parse::<i64>().is_ok() => {}
                _ => return Err(BindError::Mapping),
            },
            _ => any_setter(&mut step.config, key, value)?,
        }
    }
    Ok(Some(step))
}

/// Binds a request body (already parsed into a document-ordered tree) to a `WorkflowRepresentation`.
pub fn bind(doc: &Json) -> Result<WorkflowRep, BindError> {
    let members = match doc {
        Json::Null => return Err(BindError::Null),
        Json::Object(m) => m,
        _ => return Err(BindError::Mapping),
    };
    let mut rep = WorkflowRep::default();
    for (key, value) in members {
        match key.as_str() {
            "id" => rep.id = scalar_text(value).ok_or(BindError::Mapping)?,
            "name" | "on" => set_value(&mut rep.config, key, value)?,
            "if" => set_value(&mut rep.config, "conditions", value)?,
            "enabled" => {
                let b = boolean(value)?;
                rep.config.put(
                    "enabled",
                    b.map(|b| Some(b.to_string())).into_iter().collect(),
                );
            }
            "schedule" => {
                if let Some(m) = object(value)? {
                    let mut after = None;
                    let mut batch = None;
                    for (k, v) in m {
                        match k.as_str() {
                            "after" => after = scalar_text(v).ok_or(BindError::Mapping)?,
                            "batch-size" => batch = integer(v)?,
                            _ => return Err(BindError::Mapping),
                        }
                    }
                    rep.config
                        .put("schedule.after", after.into_iter().map(Some).collect());
                    rep.config
                        .put("schedule.batch-size", batch.into_iter().map(Some).collect());
                }
            }
            "concurrency" => {
                if let Some(m) = object(value)? {
                    let mut cancel = None;
                    let mut restart = None;
                    for (k, v) in m {
                        match k.as_str() {
                            "cancel-in-progress" => {
                                cancel = scalar_text(v).ok_or(BindError::Mapping)?
                            }
                            "restart-in-progress" => {
                                restart = scalar_text(v).ok_or(BindError::Mapping)?
                            }
                            _ => return Err(BindError::Mapping),
                        }
                    }
                    rep.config
                        .put("cancel-in-progress", cancel.into_iter().map(Some).collect());
                    rep.config.put(
                        "restart-in-progress",
                        restart.into_iter().map(Some).collect(),
                    );
                }
            }
            "steps" => match value {
                Json::Null => rep.steps = None,
                Json::Array(items) => {
                    let mut steps = Vec::new();
                    for item in items {
                        // A null element stays a null step, which `validateStep` dereferences (a server error).
                        steps.push(bind_step(item)?.ok_or(BindError::Null)?);
                    }
                    rep.steps = Some(steps);
                }
                _ => return Err(BindError::Mapping),
            },
            // `state` (`WorkflowStateRepresentation`) and `with` (`@JsonIgnoreProperties`) never reach the model.
            "state" | "with" => {}
            _ => any_setter(&mut rep.config, key, value)?,
        }
    }
    Ok(rep)
}

/// A YAML document as the tree [`bind`] reads; `None` when it is not YAML.
pub fn yaml(body: &[u8]) -> Option<Json> {
    let text = std::str::from_utf8(body).ok()?;
    let value: serde_yaml::Value = serde_yaml::from_str(text).ok()?;
    Some(from_yaml(&value))
}

fn from_yaml(v: &serde_yaml::Value) -> Json {
    use serde_yaml::Value as Y;
    match v {
        Y::Null => Json::Null,
        Y::Bool(b) => Json::Bool(*b),
        Y::Number(n) => Json::Number(n.to_string()),
        Y::String(s) => Json::String(s.clone()),
        Y::Sequence(items) => Json::Array(items.iter().map(from_yaml).collect()),
        Y::Mapping(m) => Json::Object(
            m.iter()
                .map(|(k, v)| {
                    let key = match k {
                        Y::String(s) => s.clone(),
                        Y::Null => "null".into(),
                        Y::Bool(b) => b.to_string(),
                        Y::Number(n) => n.to_string(),
                        other => serde_yaml::to_string(other)
                            .unwrap_or_default()
                            .trim()
                            .to_owned(),
                    };
                    (key, from_yaml(v))
                })
                .collect(),
        ),
        Y::Tagged(t) => from_yaml(&t.value),
    }
}

/// What the writers write: Jackson's tree of a representation.
#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<Out>),
    Map(Vec<(String, Out)>),
}

/// Keys a step's `with` leaves out: the bean's getters (`getIgnoredProperties`), lower-cased after `get`.
const STEP_GETTERS: [&str; 6] = ["id", "uses", "config", "after", "priority", "scheduledat"];

fn step_out(step: &Step, scheduled_at: Option<i64>) -> Out {
    let mut m = vec![("uses".to_owned(), Out::Str(step.provider_id.clone()))];
    if let Some(after) = step.after() {
        m.push(("after".into(), Out::Str(after.to_owned())));
    }
    let with: Vec<(String, Out)> = step
        .config
        .0
        .iter()
        .filter(|(k, _)| !STEP_GETTERS.contains(&k.as_str()))
        .map(|(k, values)| {
            let v = if values.len() == 1 {
                match values[0].as_deref() {
                    None => Out::Null,
                    Some(v) if v.eq_ignore_ascii_case("true") => Out::Bool(true),
                    Some(v) if v.eq_ignore_ascii_case("false") => Out::Bool(false),
                    Some(v) => Out::Str(v.to_owned()),
                }
            } else {
                Out::List(
                    values
                        .iter()
                        .map(|v| v.clone().map_or(Out::Null, Out::Str))
                        .collect(),
                )
            };
            (k.clone(), v)
        })
        .collect();
    if !with.is_empty() {
        m.push(("with".into(), Out::Map(with)));
    }
    if let Some(at) = scheduled_at {
        m.push(("scheduled-at".into(), Out::Int(at)));
    }
    Out::Map(m)
}

/// `new WorkflowRepresentation(id, name, config, steps)` as written: `steps` pairs each step with its `scheduledAt`.
pub fn workflow_out(workflow: &Workflow, id: Option<&str>, steps: &[(Step, Option<i64>)]) -> Out {
    let c = &workflow.config;
    let mut m = Vec::new();
    if let Some(id) = id {
        m.push(("id".to_owned(), Out::Str(id.to_owned())));
    }
    if let Some(name) = c.first("name") {
        m.push(("name".into(), Out::Str(name.to_owned())));
    }
    // `Reflections.convertValueToType(first, Boolean.class)`: `Boolean.valueOf`.
    if let Some(enabled) = c.first("enabled") {
        m.push((
            "enabled".into(),
            Out::Bool(enabled.eq_ignore_ascii_case("true")),
        ));
    }
    if let Some(on) = c.first("on") {
        m.push(("on".into(), Out::Str(on.to_owned())));
    }
    let after = c.first("schedule.after");
    let batch = c.first("schedule.batch-size");
    if after.is_some() || batch.is_some() {
        let mut s = Vec::new();
        if let Some(a) = after {
            s.push(("after".to_owned(), Out::Str(a.to_owned())));
        }
        if let Some(b) = batch.and_then(|b| b.parse::<i64>().ok()) {
            s.push(("batch-size".to_owned(), Out::Int(b)));
        }
        m.push(("schedule".into(), Out::Map(s)));
    }
    let cancel = c.first("cancel-in-progress");
    let restart = c.first("restart-in-progress");
    if cancel.is_some() || restart.is_some() {
        let mut s = Vec::new();
        if let Some(v) = cancel {
            s.push(("cancel-in-progress".to_owned(), Out::Str(v.to_owned())));
        }
        if let Some(v) = restart {
            s.push(("restart-in-progress".to_owned(), Out::Str(v.to_owned())));
        }
        m.push(("concurrency".into(), Out::Map(s)));
    }
    if let Some(conditions) = c.first("conditions") {
        m.push(("if".into(), Out::Str(conditions.to_owned())));
    }
    m.push((
        "steps".into(),
        Out::List(steps.iter().map(|(s, at)| step_out(s, *at)).collect()),
    ));
    let errors: Vec<Out> = c
        .get("error")
        .map(|v| {
            v.iter()
                .map(|e| e.clone().map_or(Out::Null, Out::Str))
                .collect()
        })
        .unwrap_or_default();
    if !errors.is_empty() {
        m.push((
            "state".into(),
            Out::Map(vec![("errors".into(), Out::List(errors))]),
        ));
    }
    Out::Map(m)
}

impl Out {
    /// Compact JSON.
    pub fn json(&self) -> String {
        let mut s = String::new();
        self.write_json(&mut s);
        s
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Out::Null => out.push_str("null"),
            Out::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Out::Int(i) => out.push_str(&i.to_string()),
            Out::Str(s) => out.push_str(&json_string(s)),
            Out::List(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_json(out);
                }
                out.push(']');
            }
            Out::Map(members) => {
                out.push('{');
                for (i, (k, v)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_string(k));
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }

    /// `YAMLGenerator` with Jackson's defaults: a `---` document start, block style with indentless sequences,
    /// strings double-quoted, keys quoted only where YAML would read them as something else.
    pub fn yaml(&self) -> String {
        let mut s = String::from("---");
        match self {
            Out::List(items) if items.is_empty() => s.push_str(" []\n"),
            Out::Map(m) if m.is_empty() => s.push_str(" {}\n"),
            Out::List(_) | Out::Map(_) => {
                s.push('\n');
                self.write_block(&mut s, 0);
            }
            scalar => {
                s.push(' ');
                s.push_str(&scalar.yaml_scalar());
                s.push('\n');
            }
        }
        s
    }

    fn yaml_scalar(&self) -> String {
        match self {
            Out::Null => "null".into(),
            Out::Bool(b) => b.to_string(),
            Out::Int(i) => i.to_string(),
            Out::Str(s) => yaml_string(s),
            Out::List(items) if items.is_empty() => "[]".into(),
            Out::Map(m) if m.is_empty() => "{}".into(),
            _ => String::new(),
        }
    }

    fn is_block(&self) -> bool {
        matches!(self, Out::List(i) if !i.is_empty())
            || matches!(self, Out::Map(m) if !m.is_empty())
    }

    /// A non-empty collection in block style at `indent`.
    fn write_block(&self, out: &mut String, indent: usize) {
        let pad = " ".repeat(indent);
        match self {
            Out::Map(members) => {
                for (k, v) in members {
                    out.push_str(&pad);
                    write_entry(out, k, v, indent);
                }
            }
            Out::List(items) => {
                for item in items {
                    out.push_str(&pad);
                    out.push_str("- ");
                    match item {
                        Out::Map(members) if !members.is_empty() => {
                            for (i, (k, v)) in members.iter().enumerate() {
                                if i > 0 {
                                    out.push_str(&" ".repeat(indent + 2));
                                }
                                write_entry(out, k, v, indent + 2);
                            }
                        }
                        Out::List(_) if item.is_block() => {
                            out.push('\n');
                            item.write_block(out, indent + 2);
                        }
                        scalar => {
                            out.push_str(&scalar.yaml_scalar());
                            out.push('\n');
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// `key: value` of a mapping whose entries sit at `indent`.
fn write_entry(out: &mut String, key: &str, value: &Out, indent: usize) {
    out.push_str(&yaml_key(key));
    out.push(':');
    match value {
        Out::Map(_) if value.is_block() => {
            out.push('\n');
            value.write_block(out, indent + 2);
        }
        Out::List(_) if value.is_block() => {
            out.push('\n');
            value.write_block(out, indent);
        }
        scalar => {
            out.push(' ');
            out.push_str(&scalar.yaml_scalar());
            out.push('\n');
        }
    }
}

/// `StringQuotingChecker.Default.needToQuoteName`: reserved words (booleans, null and their YAML 1.1 forms), numbers
/// and names with characters a plain scalar cannot start with or hold.
fn yaml_key(key: &str) -> String {
    const RESERVED: [&str; 28] = [
        "true", "True", "TRUE", "false", "False", "FALSE", "yes", "Yes", "YES", "no", "No", "NO",
        "on", "On", "ON", "off", "Off", "OFF", "null", "Null", "NULL", "y", "Y", "n", "N", "~", "",
        "-",
    ];
    let numeric = !key.is_empty()
        && key
            .trim_start_matches(['-', '+'])
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '.');
    let special = key.chars().enumerate().any(|(i, c)| {
        matches!(c, ':' | '#' | '"' | '\'' | '\n' | '\r' | '\t' | '\\')
            || c.is_control()
            || (i == 0
                && matches!(
                    c,
                    '-' | '?'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | '&'
                        | '*'
                        | '!'
                        | '|'
                        | '>'
                        | '%'
                        | '@'
                        | '`'
                        | ' '
                ))
            || (c == ' ' && i + 1 == key.chars().count())
    });
    if RESERVED.contains(&key) || numeric || special {
        yaml_string(key)
    } else {
        key.to_owned()
    }
}

/// A double-quoted YAML scalar (SnakeYAML's escapes).
fn yaml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02X}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(provider: &str, config: &[(&str, &[&str])]) -> Step {
        let mut c = Config::default();
        for (k, vs) in config {
            for v in *vs {
                c.add(k, Some((*v).to_owned()));
            }
        }
        Step {
            id: "s".into(),
            provider_id: provider.into(),
            config: c,
        }
    }

    #[test]
    fn writes_the_oracle_yaml() {
        let mut config = Config::default();
        config.put_single("name", "full");
        config.put_single("enabled", "false");
        config.put_single("on", "user-created or USER_AUTHENTICATED(app)");
        config.put_single("schedule.after", "10s");
        config.put_single("schedule.batch-size", "5");
        config.put_single("cancel-in-progress", "true");
        config.put_single("restart-in-progress", "user-authenticated");
        config.put_single("conditions", "has-role(admin) AND not is-member-of(g)");
        let w = Workflow {
            id: "58fafca5".into(),
            config,
            not_before: None,
        };
        let s = step(
            "set-user-attribute",
            &[
                ("after", &["10"]),
                ("priority", &["1"]),
                ("t", &["TRUE"]),
                ("extra", &["x"]),
                ("id", &["abc"]),
                ("n", &["5"]),
                ("multi", &["a", "b"]),
            ],
        );
        let out = Out::List(vec![workflow_out(&w, Some(&w.id), &[(s, None)])]);
        assert_eq!(
            out.yaml(),
            "---\n- id: \"58fafca5\"\n  name: \"full\"\n  enabled: false\n  \"on\": \"user-created or USER_AUTHENTICATED(app)\"\n  schedule:\n    after: \"10s\"\n    batch-size: 5\n  concurrency:\n    cancel-in-progress: \"true\"\n    restart-in-progress: \"user-authenticated\"\n  if: \"has-role(admin) AND not is-member-of(g)\"\n  steps:\n  - uses: \"set-user-attribute\"\n    after: \"10\"\n    with:\n      t: true\n      extra: \"x\"\n      \"n\": \"5\"\n      multi:\n      - \"a\"\n      - \"b\"\n"
        );
        assert_eq!(
            out.json(),
            r#"[{"id":"58fafca5","name":"full","enabled":false,"on":"user-created or USER_AUTHENTICATED(app)","schedule":{"after":"10s","batch-size":5},"concurrency":{"cancel-in-progress":"true","restart-in-progress":"user-authenticated"},"if":"has-role(admin) AND not is-member-of(g)","steps":[{"uses":"set-user-attribute","after":"10","with":{"t":true,"extra":"x","n":"5","multi":["a","b"]}}]}]"#
        );
        assert_eq!(Out::List(vec![]).yaml(), "--- []\n");
    }

    #[test]
    fn binds_like_jackson() {
        let doc = crate::json::parse(
            r#"{"name":"full","uses":"x","enabled":false,"num":3,"foo":["a","b"],"with":{"w":"1"},"if":"c","steps":[{"uses":"set-user-attribute","after":"10","priority":"9","with":{"k":"v","multi":["a","b"],"n":5},"id":"abc","scheduled-at":7}]}"#,
        )
        .unwrap();
        let rep = bind(&doc).unwrap();
        assert_eq!(rep.config.first("uses"), Some("x"));
        assert_eq!(rep.config.first("num"), Some("3"));
        assert_eq!(rep.config.get("foo").unwrap().len(), 2);
        assert_eq!(rep.config.first("conditions"), Some("c"));
        assert!(rep.config.get("with").is_none());
        let s = &rep.steps.as_ref().unwrap()[0];
        assert_eq!(s.uses.as_deref(), Some("set-user-attribute"));
        assert_eq!(s.config.first("priority"), Some("9"));
        assert_eq!(s.config.first("n"), Some("5"));
        assert_eq!(s.config.first("id"), Some("abc"));
        assert!(bind(&crate::json::parse(r#"{"enabled":"maybe"}"#).unwrap()).is_err());
        assert!(bind(&crate::json::parse(r#"{"steps":{"a":1}}"#).unwrap()).is_err());
        let y = yaml(b"---\nname: \"ytest\"\n\"on\": \"USER_CREATED\"\nsteps:\n- uses: \"set-user-attribute\"\n  after: \"10\"\n  with:\n    k: \"v\"\n").unwrap();
        let rep = bind(&y).unwrap();
        assert_eq!(rep.on(), Some("USER_CREATED"));
        assert_eq!(rep.steps.unwrap()[0].config.first("k"), Some("v"));
    }
}
