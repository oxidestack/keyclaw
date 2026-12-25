//! The JavaScript runtime of the `scripts` feature: `ScriptingProvider`'s compile and
//! evaluate steps over QuickJS, with the model objects scripts use (`user`, `realm`, ...) exposed as snapshots that
//! answer Nashorn's bean-style calls (`user.getUsername()`, and the property sugar `user.username`).
//!
//! Scope: the OIDC script mapper's bindings. Deployed authenticators and policies, the SAML mapper and the live
//! `keycloakSession` are not bridged (see `docs/divergences.md`, deployed-scripts row).

use std::collections::HashMap;

use rquickjs::{Context, Ctx, Function, Object, Runtime, Value as Js};

/// A value crossing the bridge: a script's result, or a constant a model object returns.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Str(String),
    Bool(bool),
    Num(f64),
    /// A `java.util.ArrayList` or `List`: a `Collection` to the mapper helpers.
    List(Vec<Value>),
    /// A script object or plain array (a `ScriptObjectMirror`, not a `Collection`): its JSON, and the name
    /// `Object.prototype.toString` gives it (`String.valueOf` of the mirror is `[object <class>]`).
    Object {
        json: String,
        class: &'static str,
    },
}

/// The Java classes scripts reach by `java.util.ArrayList` and the like, the ones the testsuite's scripts use.
const PRELUDE: &str = r#"
var java = { util: { ArrayList: function (init) {
  var list = Array.prototype.slice.call(init || []);
  Object.defineProperty(list, '__javaList', { value: true });
  Object.defineProperty(list, 'add', { value: function (v) { this.push(v); return true; } });
  Object.defineProperty(list, 'size', { value: function () { return this.length; } });
  Object.defineProperty(list, 'get', { value: function (i) { return this[i]; } });
  Object.defineProperty(list, 'isEmpty', { value: function () { return this.length === 0; } });
  return list;
} } };
"#;

/// How one member of a model object answers.
#[derive(Debug, Clone)]
pub enum Member {
    /// `getX()` returning a constant (also readable as the property `x`).
    Const(Value),
    /// `getFirstAttribute(name)` / `getAttributeStream(name)`-style lookups over the user's attributes.
    Attributes(HashMap<String, Vec<String>>),
    /// `getX()` returning another model object (`authenticationSession.getRealm().getName()`).
    Nested(Model),
}

/// A model object snapshot: a name per member, in Nashorn's bean naming (`getUsername` is `username`).
#[derive(Debug, Clone, Default)]
pub struct Model {
    pub members: Vec<(String, Member)>,
}

impl Model {
    pub fn new() -> Self {
        Self::default()
    }

    /// `getX()`, and the property `x` Nashorn derives from it.
    pub fn getter(mut self, name: &str, value: Value) -> Self {
        self.members.push((name.to_owned(), Member::Const(value)));
        self
    }

    pub fn string(self, name: &str, value: Option<&str>) -> Self {
        self.getter(
            name,
            value.map_or(Value::Null, |v| Value::Str(v.to_owned())),
        )
    }

    /// `getX()` returning a model object.
    pub fn nested(mut self, name: &str, model: Model) -> Self {
        self.members.push((name.to_owned(), Member::Nested(model)));
        self
    }

    pub fn attributes(mut self, attributes: HashMap<String, Vec<String>>) -> Self {
        self.members
            .push(("attributes".to_owned(), Member::Attributes(attributes)));
        self
    }
}

/// The failure of [`compile`] or [`eval`], with the text `ScriptCompilationException` / the logged exception carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptError(pub String);

impl std::fmt::Display for ScriptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `DefaultScriptingProvider.getEngine`: the first script of the process creates the engine, which logs
/// `KC-SERVICES0106` once (`@Once`) from whichever thread asked.
fn new_runtime() -> Result<Runtime, ScriptError> {
    static CREATED: std::sync::Once = std::sync::Once::new();
    CREATED.call_once(|| {
        crate::logging::request_record(
            crate::logging::Level::Info,
            "org.keycloak.services",
            "KC-SERVICES0106: Created script engine 'OpenJDK Nashorn', version '15.4' for the mime type 'text/javascript'",
        );
    });
    Runtime::new().map_err(|e| ScriptError(e.to_string()))
}

/// `bean name -> getter name`: `username` is `getUsername`.
fn getter_name(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) => format!("get{}{}", c.to_ascii_uppercase(), chars.as_str()),
        None => "get".to_owned(),
    }
}

fn to_js<'js>(ctx: &Ctx<'js>, value: &Value) -> rquickjs::Result<Js<'js>> {
    use rquickjs::IntoJs;
    Ok(match value {
        Value::Null => Js::new_null(ctx.clone()),
        Value::Str(s) => s.as_str().into_js(ctx)?,
        Value::Bool(b) => (*b).into_js(ctx)?,
        Value::Num(n) => (*n).into_js(ctx)?,
        Value::Object { json, .. } => ctx.json_parse(json.as_str())?,
        Value::List(items) => {
            let array = rquickjs::Array::new(ctx.clone())?;
            for (i, item) in items.iter().enumerate() {
                array.set(i, to_js(ctx, item)?)?;
            }
            array.into_value()
        }
    })
}

fn build<'js>(ctx: &Ctx<'js>, model: &Model) -> rquickjs::Result<Object<'js>> {
    let object = Object::new(ctx.clone())?;
    for (member, kind) in &model.members {
        match kind {
            Member::Const(value) => {
                let constant = value.clone();
                // The closure takes the context as an argument: capturing one would keep the context alive from
                // inside its own object graph and abort `JS_FreeRuntime`.
                let function =
                    Function::new(ctx.clone(), move |ctx: Ctx<'js>| to_js(&ctx, &constant))?;
                object.set(getter_name(member), function)?;
                object.set(member.as_str(), to_js(ctx, value)?)?;
            }
            Member::Nested(inner) => {
                let child = build(ctx, inner)?;
                // The getter is made in JavaScript: a Rust closure holding the child would hide the reference from
                // the engine's collector and abort `JS_FreeRuntime`.
                let attach: Function = ctx.eval(
                    "(function (o, getter, name, child) { o[getter] = function () { return child; }; o[name] = child; })",
                )?;
                attach.call::<_, ()>((
                    object.clone(),
                    getter_name(member),
                    member.as_str(),
                    child,
                ))?;
            }
            Member::Attributes(attributes) => {
                let first = attributes.clone();
                let function = Function::new(ctx.clone(), move |key: String| -> Option<String> {
                    first.get(&key).and_then(|v| v.first().cloned())
                })?;
                object.set("getFirstAttribute", function)?;
            }
        }
    }
    Ok(object)
}

fn install<'js>(ctx: &Ctx<'js>, name: &str, model: &Model) -> rquickjs::Result<()> {
    ctx.globals().set(name, build(ctx, model)?)
}

fn describe(ctx: &Ctx<'_>, error: rquickjs::Error, code: Option<&str>) -> ScriptError {
    if let rquickjs::Error::Exception = error {
        let thrown = ctx.catch();
        if let Some(object) = thrown.as_object() {
            let name: String = object.get("name").unwrap_or_default();
            let message: String = object.get("message").unwrap_or_default();
            if let (Some(code), "SyntaxError") = (code, name.as_str()) {
                let stack: String = object.get("stack").unwrap_or_default();
                return ScriptError(nashorn_syntax_error(code, &message, &stack));
            }
            return ScriptError(format!("{name}: {message}"));
        }
        return ScriptError(format!("{thrown:?}"));
    }
    ScriptError(error.to_string())
}

fn from_js<'js>(ctx: &Ctx<'js>, value: &Js<'js>) -> Value {
    if value.is_null() || value.is_undefined() {
        Value::Null
    } else if let Some(b) = value.as_bool() {
        Value::Bool(b)
    } else if let Some(n) = value.as_int() {
        Value::Num(f64::from(n))
    } else if let Some(n) = value.as_float() {
        Value::Num(n)
    } else if let Some(s) = value.as_string() {
        Value::Str(s.to_string().unwrap_or_default())
    } else if let Some(array) = value.as_array() {
        let java_list = array
            .as_object()
            .get::<_, bool>("__javaList")
            .unwrap_or(false);
        if java_list {
            Value::List(
                array
                    .iter::<Js>()
                    .filter_map(Result::ok)
                    .map(|v| from_js(ctx, &v))
                    .collect(),
            )
        } else {
            Value::Object {
                json: json(ctx, value),
                class: "Array",
            }
        }
    } else if value.is_object() {
        Value::Object {
            json: json(ctx, value),
            class: "Object",
        }
    } else {
        Value::Null
    }
}

fn json<'js>(ctx: &Ctx<'js>, value: &Js<'js>) -> String {
    ctx.json_stringify(value.clone())
        .ok()
        .flatten()
        .and_then(|s| s.to_string().ok())
        .unwrap_or_else(|| "null".to_owned())
}

/// The bindings of `ScriptBasedOIDCProtocolMapper.evaluateScript`'s token case: `user` and `realm` (`token`,
/// `userSession` and `keycloakSession` are not bridged, a script naming one fails with a `ReferenceError`).
pub fn oidc_bindings(
    user: &crate::users::User,
    realm: &crate::realm::Realm,
) -> Vec<(&'static str, Model)> {
    let mut attributes: HashMap<String, Vec<String>> = HashMap::new();
    for (name, value) in &user.attributes {
        attributes
            .entry(name.clone())
            .or_default()
            .push(value.clone());
    }
    let user = Model::new()
        .string("id", Some(&user.id))
        .string("username", Some(&user.username))
        .string("email", user.email.as_deref())
        .string("firstName", user.first_name.as_deref())
        .string("lastName", user.last_name.as_deref())
        .getter("enabled", Value::Bool(user.enabled))
        .getter("emailVerified", Value::Bool(user.email_verified))
        .attributes(attributes);
    let realm = Model::new()
        .string("id", Some(&realm.id))
        .string("name", Some(&realm.name));
    vec![("user", user), ("realm", realm)]
}

/// How a script authenticator's `authenticate(context)` ended (`AuthenticationFlowContext`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowOutcome {
    /// `context.success()`.
    Success,
    /// `context.failure(AuthenticationFlowError.<name>)`.
    Failure(String),
    /// The function returned without calling either (a challenge in Keycloak), or is not defined.
    Undecided,
}

/// What a script authenticator's globals need beyond the models: `Java.type`, `LOG` and the `context` whose calls
/// record the outcome in `__outcome`.
const AUTHENTICATOR_PRELUDE: &str = r#"
var Java = { type: function (name) {
  if (name === 'org.keycloak.models.utils.FormMessage') {
    return function FormMessage(field, message) { this.field = field; this.message = message; };
  }
  return new Proxy({}, { get: function (t, key) { return typeof key === 'string' ? key : undefined; } });
} };
var LOG = { info: function () {}, debug: function () {}, warn: function () {}, error: function () {}, trace: function () {} };
var __outcome = null;
var __context = {
  success: function () { __outcome = { success: true }; },
  failure: function (error) { __outcome = { failure: String(error) }; },
  attempted: function () { __outcome = { attempted: true }; },
  forkWithErrorMessage: function (m) { __outcome = { fork: { field: m.field, message: m.message } }; },
  forkWithSuccessMessage: function (m) { __outcome = { fork: { field: m.field, message: m.message, success: true } }; }
};
"#;

/// `ScriptBasedAuthenticator.tryInvoke`: evaluates `code`, then calls its `function` (`authenticate` or `action`)
/// with the flow context, `bindings` being the script's globals. An undefined function is `Undecided`
/// (`InvocableScriptAdapter.isDefined`).
pub fn invoke_authenticator(
    code: &str,
    function: &str,
    bindings: &[(&str, Model)],
) -> Result<FlowOutcome, ScriptError> {
    compile(code)?;
    let runtime = new_runtime()?;
    let context = Context::full(&runtime).map_err(|e| ScriptError(e.to_string()))?;
    context.with(|ctx| {
        let fail = |e| describe(&ctx, e, None);
        ctx.eval::<(), _>(PRELUDE).map_err(fail)?;
        ctx.eval::<(), _>(AUTHENTICATOR_PRELUDE).map_err(fail)?;
        // `user` is bound to null until a preceding step identified the user.
        ctx.globals()
            .set("user", Js::new_null(ctx.clone()))
            .map_err(fail)?;
        for (name, model) in bindings {
            install(&ctx, name, model).map_err(fail)?;
        }
        // Nashorn runs sloppy mode: `AuthenticationFlowError = Java.type(...)` assigns an undeclared global.
        let mut options = rquickjs::context::EvalOptions::default();
        options.strict = false;
        ctx.eval_with_options::<(), _>(code, options)
            .map_err(fail)?;
        let defined: bool = ctx
            .eval(format!("typeof {function} === 'function'"))
            .map_err(fail)?;
        if !defined {
            return Ok(FlowOutcome::Undecided);
        }
        ctx.eval::<(), _>(format!("{function}(__context)"))
            .map_err(fail)?;
        let outcome: Js = ctx.eval("__outcome").map_err(fail)?;
        let Some(outcome) = outcome.as_object() else {
            return Ok(FlowOutcome::Undecided);
        };
        // `context.attempted()` is not a result of the flows this entry point serves (the direct grant).
        if outcome.get::<_, Option<bool>>("attempted").ok().flatten() == Some(true) {
            return Ok(FlowOutcome::Undecided);
        }
        Ok(
            match outcome.get::<_, Option<String>>("failure").ok().flatten() {
                Some(error) => FlowOutcome::Failure(error),
                None => FlowOutcome::Success,
            },
        )
    })
}

/// `DefaultScriptingProvider.prepareEvaluatableScript`: blank code is `IllegalArgumentException`, a syntax error is
/// `ScriptCompilationException`.
pub fn compile(code: &str) -> Result<(), ScriptError> {
    if code.trim().is_empty() {
        return Err(ScriptError("script must not be null or empty".into()));
    }
    run(code, &[], true).map(|_| ())
}

/// Nashorn's `ScriptException` text for a syntax error (`<eval>:<line>:<column> <message>`, the source line, a caret
/// under the column, and the position again), from QuickJS's: its position is the `new Function` wrapper's (two lines
/// of header, columns from 1). The messages and columns are Nashorn's for the classes the oracle was asked about
/// (scenario `script_syntax_errors`); any other error keeps QuickJS's message
/// (docs/divergences.md, deployed-scripts row).
fn nashorn_syntax_error(code: &str, quickjs_message: &str, stack: &str) -> String {
    let position = stack
        .lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("at <input>:"));
    let Some((line, column)) = position.and_then(|p| p.split_once(':')) else {
        return format!("<eval>:1:0 {quickjs_message}");
    };
    let mut line: usize = line.parse::<usize>().unwrap_or(3).saturating_sub(2).max(1);
    let mut column: usize = column
        .trim()
        .parse::<usize>()
        .unwrap_or(1)
        .saturating_sub(1);
    let lines: Vec<&str> = code.lines().collect();
    // QuickJS reports the wrapper's own closing lines for an error at the end of the source: Nashorn's `eof` sits at the
    // end of the last line.
    let at_eof = line > lines.len();
    if at_eof {
        line = lines.len().max(1);
        column = lines.get(line - 1).map_or(0, |l| l.chars().count());
    }
    let source = lines.get(line - 1).copied().unwrap_or("");
    let token = |column: usize| -> String {
        let rest: String = source.chars().skip(column).collect();
        let word: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
            .collect();
        if word.is_empty() {
            rest.chars().take(1).collect()
        } else {
            word
        }
    };
    let found = |column: usize| {
        if at_eof {
            "eof".to_owned()
        } else {
            token(column)
        }
    };
    let mut message = quickjs_message.to_owned();
    if let Some((l, c)) = stray_closing_brace(&lines) {
        // The wrapper's own `}` ends the function early and the error lands past the source.
        (line, column, message) = (l, c, "Expected eof but found }".to_owned());
    } else if let Some(opener) =
        innermost_open(&lines, line, column).filter(|_| message.starts_with("Unexpected token"))
    {
        let expected = match opener {
            '(' => Some("Expected ) but found"),
            '[' => Some("Expected comma but found"),
            _ => None,
        };
        if let Some(expected) = expected {
            message = format!("{expected} {}", found(column));
        }
    } else {
        match quickjs_message {
            "expecting ';'" => message = format!("Expected ; but found {}", found(column)),
            "variable name expected" => {
                message = format!("Expected ident but found {}", found(column))
            }
            "unexpected end of string" => {
                message = "Missing close quote".into();
                column = source.chars().count();
            }
            "invalid property name" => {
                message = format!("Expected property id but found {}", found(column))
            }
            "invalid assignment left-hand side" => {
                message = "Invalid left hand side for assignment".into();
                let before: Vec<char> = source.chars().take(column).collect();
                let start = before
                    .iter()
                    .rposition(|c| matches!(c, ';' | '{' | '}'))
                    .map_or(0, |i| i + 1);
                column = start
                    + before[start..]
                        .iter()
                        .take_while(|c| c.is_whitespace())
                        .count();
            }
            "unexpected line terminator in regexp" => {
                message = format!("Expected an operand but found {}", found(column))
            }
            "invalid number literal" => {
                message = "Missing space after numeric literal".into();
                column += source
                    .chars()
                    .skip(column)
                    .take_while(char::is_ascii_digit)
                    .count();
            }
            other => {
                if let Some(t) = other
                    .strip_prefix("unexpected token in expression: '")
                    .and_then(|t| t.strip_suffix('\''))
                {
                    message = format!("Expected an operand but found {t}");
                }
            }
        }
    }
    let source = lines.get(line - 1).copied().unwrap_or("");
    format!(
        "<eval>:{line}:{column} {message}\n{source}\n{}^ in <eval> at line number {line} at column number {column}",
        " ".repeat(column)
    )
}

/// The first `}` that closes nothing, outside string literals: (line, column), both from 1 and 0.
fn stray_closing_brace(lines: &[&str]) -> Option<(usize, usize)> {
    let mut depth = Vec::new();
    for (n, text) in lines.iter().enumerate() {
        let mut quote = None;
        let mut escaped = false;
        for (i, c) in text.chars().enumerate() {
            if let Some(q) = quote {
                match c {
                    _ if escaped => escaped = false,
                    '\\' => escaped = true,
                    c if c == q => quote = None,
                    _ => {}
                }
                continue;
            }
            match c {
                '"' | '\'' => quote = Some(c),
                '(' | '[' | '{' => depth.push(c),
                ')' | ']' => {
                    depth.pop();
                }
                '}' => {
                    if depth.pop().is_none() {
                        return Some((n + 1, i));
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// The innermost bracket still open before (`line`, `column`): `(`, `[` or `{`.
fn innermost_open(lines: &[&str], line: usize, column: usize) -> Option<char> {
    let mut depth = Vec::new();
    let mut quote = None;
    for (n, text) in lines.iter().enumerate().take(line) {
        quote = None;
        for (i, c) in text.chars().enumerate() {
            if n + 1 == line && i >= column {
                break;
            }
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '"' | '\'' => quote = Some(c),
                '(' | '[' | '{' => depth.push(c),
                ')' | ']' | '}' => {
                    depth.pop();
                }
                _ => {}
            }
        }
    }
    let _ = quote;
    depth.last().copied()
}

/// How [`eval_named`] failed, as the exception `toString()` the log record carries (`Caused by:` lines included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `ScriptCompilationException` from `prepareEvaluatableScript`.
    Compile(String),
    /// `ScriptExecutionException` from `EvaluatableScriptAdapter.eval`.
    Execution(String),
}

/// `DefaultScriptingProvider.createScript(.., name, ..)` + `prepareEvaluatableScript` + `eval`: [`eval`] for script
/// `name`, with the failure as Nashorn's exception chain. A syntax error is `ScriptCompilationException` (Nashorn's
/// `ParserException` inside a `ScriptException`); a run-time error `ScriptExecutionException` over the
/// `ScriptException` and the `ECMAException`, with QuickJS's message put in Nashorn's words for a property read of
/// null or undefined and for an undefined name (docs/divergences.md, deployed-scripts row).
pub fn eval_named(name: &str, code: &str, bindings: &[(&str, Model)]) -> Result<Value, Failure> {
    if let Err(ScriptError(e)) = compile(code) {
        let parser = e
            .rfind(" in <eval> at line number ")
            .map_or(e.as_str(), |i| &e[..i]);
        return Err(Failure::Compile(format!(
            "org.keycloak.scripting.ScriptCompilationException: Could not compile '{name}' problem was: {e}\nCaused by: javax.script.ScriptException: {e}\nCaused by: org.openjdk.nashorn.internal.runtime.ParserException: {parser}"
        )));
    }
    run_detailed(code, bindings).map_err(|(error, message, line)| {
        let message = nashorn_message(&message);
        let line = line.unwrap_or(1);
        let detail = format!("{error}: {message}");
        Failure::Execution(format!(
            "org.keycloak.scripting.ScriptExecutionException: Could not execute script '{name}' problem was: {detail} in <eval> at line number {line}\nCaused by: javax.script.ScriptException: {detail} in <eval> at line number {line}\nCaused by: <eval>:{line} {detail}"
        ))
    })
}

/// QuickJS's message for a run-time error in Nashorn's words, for the classes the oracle was asked about.
fn nashorn_message(message: &str) -> String {
    for (quickjs, nashorn) in [
        ("cannot read property", "Cannot get property"),
        ("cannot set property", "Cannot set property"),
    ] {
        if let Some(rest) = message.strip_prefix(quickjs) {
            if let Some((property, target)) = rest.trim_start().rsplit_once(" of ") {
                return format!("{nashorn} \"{}\" of {target}", property.trim_matches('\''));
            }
        }
    }
    if let Some(name) = message.strip_suffix(" is not defined") {
        return format!("\"{name}\" is not defined");
    }
    message.to_owned()
}

/// `EvaluatableScriptAdapter.eval`: the script's last expression value, with `bindings` as globals.
pub fn eval(code: &str, bindings: &[(&str, Model)]) -> Result<Value, ScriptError> {
    compile(code)?;
    run(code, bindings, false)
}

/// [`run`] without the check: a failure as (error name, message, line of the script).
fn run_detailed(
    code: &str,
    bindings: &[(&str, Model)],
) -> Result<Value, (String, String, Option<usize>)> {
    let runtime = new_runtime().map_err(|e| ("Error".to_owned(), e.0, None))?;
    let context = Context::full(&runtime).map_err(|e| ("Error".to_owned(), e.to_string(), None))?;
    context.with(|ctx| {
        let plain = |e: rquickjs::Error| ("Error".to_owned(), describe(&ctx, e, None).0, None);
        ctx.eval::<(), _>(PRELUDE).map_err(plain)?;
        for (name, model) in bindings {
            install(&ctx, name, model).map_err(plain)?;
        }
        match ctx.eval::<Js, _>(code) {
            Ok(value) => Ok(from_js(&ctx, &value)),
            Err(rquickjs::Error::Exception) => {
                let thrown = ctx.catch();
                let Some(object) = thrown.as_object() else {
                    return Err(("Error".to_owned(), format!("{thrown:?}"), None));
                };
                let name: String = object.get("name").unwrap_or_default();
                let message: String = object.get("message").unwrap_or_default();
                let stack: String = object.get("stack").unwrap_or_default();
                Err((name, message, stack_line(&stack)))
            }
            Err(e) => Err(plain(e)),
        }
    })
}

/// The script line QuickJS's first stack frame names (`    at <eval> (eval_script:2:14)`).
fn stack_line(stack: &str) -> Option<usize> {
    let frame = stack.lines().next()?;
    let mut parts = frame.trim_end_matches(')').rsplit(':');
    let _column = parts.next()?;
    parts.next()?.trim().parse().ok()
}

fn run(code: &str, bindings: &[(&str, Model)], check_only: bool) -> Result<Value, ScriptError> {
    let runtime = new_runtime()?;
    let context = Context::full(&runtime).map_err(|e| ScriptError(e.to_string()))?;
    context.with(|ctx| {
        if check_only {
            // `new Function(code)` compiles without running.
            ctx.globals()
                .set("__src", code)
                .map_err(|e| describe(&ctx, e, None))?;
            ctx.eval::<Js, _>("new Function(__src)")
                .map_err(|e| describe(&ctx, e, Some(code)))?;
            return Ok(Value::Null);
        }
        ctx.eval::<(), _>(PRELUDE)
            .map_err(|e| describe(&ctx, e, None))?;
        for (name, model) in bindings {
            install(&ctx, name, model).map_err(|e| describe(&ctx, e, None))?;
        }
        let value: Js = ctx.eval(code).map_err(|e| describe(&ctx, e, None))?;
        Ok(from_js(&ctx, &value))
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Script authenticators in the browser flow (`ScriptBasedAuthenticator`): `authenticate` and `action`
// with `httpRequest`, `session` and the `context.challenge` of a JAX-RS `Response`.
// ---------------------------------------------------------------------------------------------------------------

/// The `jakarta.ws.rs.core.Response` a script passes to `context.challenge(..)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptResponse {
    pub status: u16,
    /// `ResponseBuilder.type(..)`; `None`: the resource's default (`application/json;charset=UTF-8`).
    pub content_type: Option<String>,
    pub body: String,
    pub headers: Vec<(String, String)>,
    /// The script called `context.generateAccessCode()`: the tab's active code is the request's `code`.
    pub code_generated: bool,
}

/// How a browser-flow script authenticator's function ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserOutcome {
    Success,
    Failure(String),
    /// `context.attempted()`: the execution neither succeeded nor failed the flow (`AuthenticationExecutionModel`
    /// status `ATTEMPTED`).
    Attempted,
    /// `context.challenge(response)`: the flow answers with `response` and waits for the post.
    Challenge(ScriptResponse),
    /// `context.forkWithErrorMessage(new FormMessage(field, message))`: the flow starts over, its first form showing
    /// the message on `field`.
    /// `success` for `context.forkWithSuccessMessage(...)`: the message is informational.
    Fork {
        field: String,
        message: String,
        success: bool,
    },
    /// The function returned without a result, or is not defined.
    Undecided,
}

/// The request a script sees as `httpRequest` and `session.getContext()`.
#[derive(Debug, Clone, Default)]
pub struct BrowserRequest {
    pub method: String,
    /// `UriInfo.getPath()`: the path below the server's base, without the leading slash.
    pub path: String,
    pub query: Vec<(String, String)>,
    pub form: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub realm_id: String,
    pub realm_name: String,
    pub client_id: String,
    /// What `context.generateAccessCode()` answers.
    pub code: String,
    /// `context.getActionUrl(code)`: this URL with `action_placeholder` replaced by the code.
    pub action_url: String,
    pub action_placeholder: String,
}

/// `ws.rs` `Response` and the model objects of the browser flow.
const BROWSER_PRELUDE: &str = r#"
(function (input, call) {
  function multi(pairs) {
    var map = {
      getFirst: function (k) { for (var i = 0; i < pairs.length; i++) { if (pairs[i][0] === k) return pairs[i][1]; } return null; },
      get: function (k) { var out = []; for (var i = 0; i < pairs.length; i++) { if (pairs[i][0] === k) out.push(pairs[i][1]); } return out.length ? out : null; },
      containsKey: function (k) { return map.getFirst(k) !== null; },
      size: function () { var seen = {}, n = 0; pairs.forEach(function (p) { if (!seen[p[0]]) { seen[p[0]] = 1; n++; } }); return n; },
      isEmpty: function () { return pairs.length === 0; }
    };
    return map;
  }
  function userObject(d) {
    if (!d) return null;
    var attrs = d.attributes || {};
    return {
      username: d.username, getUsername: function () { return d.username; },
      id: d.id, getId: function () { return d.id; },
      email: d.email, getEmail: function () { return d.email; },
      firstName: d.firstName, getFirstName: function () { return d.firstName; },
      lastName: d.lastName, getLastName: function () { return d.lastName; },
      enabled: d.enabled, isEnabled: function () { return d.enabled; },
      getFirstAttribute: function (k) { return attrs[k] && attrs[k].length ? attrs[k][0] : null; }
    };
  }
  var realm = { name: input.realmName, getName: function () { return input.realmName; }, id: input.realmId, getId: function () { return input.realmId; } };
  var client = { clientId: input.clientId, getClientId: function () { return input.clientId; } };
  var uri = {
    getPath: function () { return input.path; },
    getQueryParameters: function () { return multi(input.query); }
  };
  var headers = multi(input.headers.map(function (h) { return [h[0].toLowerCase(), h[1]]; }));
  var httpRequest = {
    getHttpMethod: function () { return input.method; },
    getUri: function () { return uri; },
    getDecodedFormParameters: function () { return multi(input.form); },
    getHttpHeaders: function () {
      return {
        getHeaderString: function (n) { return headers.getFirst(String(n).toLowerCase()); },
        getRequestHeader: function (n) { return headers.get(String(n).toLowerCase()); }
      };
    }
  };
  var users = {
    getUserByUsername: function (r, name) { return userObject(JSON.parse(call('username', String(name)))); },
    getUserByEmail: function (r, email) { return userObject(JSON.parse(call('email', String(email)))); }
  };
  var contextObject = { getRealm: function () { return realm; }, getClient: function () { return client; } };
  var session = {
    getContext: function () { return contextObject; },
    users: function () { return users; }
  };
  return { httpRequest: httpRequest, session: session,
    generateAccessCode: function () { __codeUsed = true; return input.code; },
    getActionUrl: function (code) { var u = input.actionUrl.split(input.placeholder).join(String(code)); return { toString: function () { return u; } }; } };
})
"#;

/// `Response.status(..)`, `Response.ok(..)` and the builder calls scripts chain; `Java.type` answers it for the
/// `jakarta`/`javax.ws.rs.core.Response` class names.
const RESPONSE_PRELUDE: &str = r#"
var __Response = (function () {
  function builder(status) {
    var b = { status: status, entity: null, type: null, headers: [] };
    var self = {
      entity: function (e) { b.entity = e; return self; },
      type: function (t) { b.type = String(t); return self; },
      header: function (n, v) { b.headers.push([String(n), String(v)]); return self; },
      build: function () {
        return { status: b.status, entity: b.entity === null ? null : String(b.entity), type: b.type, headers: b.headers,
                 getStatus: function () { return b.status; } };
      }
    };
    return self;
  }
  return {
    status: function (s) { return builder(Number(s)); },
    ok: function (e) { var b = builder(200); if (e !== undefined) b.entity(e); return b; }
  };
})();
var __javaType = Java.type;
Java = { type: function (name) {
  return /^(jakarta|javax)\.ws\.rs\.core\.Response$/.test(String(name)) ? __Response : __javaType(name);
} };
var __codeUsed = false;
__context.challenge = function (response) { __outcome = { challenge: response }; };
__context.getUser = function () { return user; };
__context.getRealm = function () { return realm; };
__context.getSession = function () { return session; };
__context.getHttpRequest = function () { return httpRequest; };
__context.getAuthenticationSession = function () { return authenticationSession; };
"#;

/// [`invoke_authenticator`] for the browser flow: `httpRequest` and `session` besides the models in `bindings`, and
/// `context.challenge`.
pub fn invoke_browser_authenticator(
    code: &str,
    function: &str,
    bindings: &[(&str, Model)],
    request: &BrowserRequest,
) -> Result<BrowserOutcome, ScriptError> {
    compile(code)?;
    let runtime = new_runtime()?;
    let context = Context::full(&runtime).map_err(|e| ScriptError(e.to_string()))?;
    let pairs = |p: &[(String, String)]| {
        p.iter()
            .map(|(k, v)| serde_json::json!([k, v]))
            .collect::<Vec<_>>()
    };
    let input = serde_json::json!({
        "method": request.method, "path": request.path, "query": pairs(&request.query),
        "form": pairs(&request.form), "headers": pairs(&request.headers),
        "realmId": request.realm_id, "realmName": request.realm_name, "clientId": request.client_id,
        "code": request.code, "actionUrl": request.action_url, "placeholder": request.action_placeholder,
    })
    .to_string();
    let realm_id = request.realm_id.clone();
    context.with(|ctx| {
        let fail = |e| describe(&ctx, e, None);
        ctx.eval::<(), _>(PRELUDE).map_err(fail)?;
        ctx.eval::<(), _>(AUTHENTICATOR_PRELUDE).map_err(fail)?;
        ctx.eval::<(), _>(RESPONSE_PRELUDE).map_err(fail)?;
        ctx.globals().set("user", Js::new_null(ctx.clone())).map_err(fail)?;
        let call = Function::new(ctx.clone(), move |op: String, arg: String| directory_lookup(&realm_id, &op, &arg))
            .map_err(fail)?;
        let build: Function = ctx.eval(BROWSER_PRELUDE).map_err(fail)?;
        let parsed = ctx.json_parse(input.as_str()).map_err(fail)?;
        let made: Object = build.call((parsed, call)).map_err(fail)?;
        for name in ["httpRequest", "session"] {
            let value: Js = made.get(name).map_err(fail)?;
            ctx.globals().set(name, value).map_err(fail)?;
        }
        for name in ["generateAccessCode", "getActionUrl"] {
            let value: Js = made.get(name).map_err(fail)?;
            ctx.globals().set(format!("__{name}"), value).map_err(fail)?;
        }
        ctx.eval::<(), _>("__context.generateAccessCode = __generateAccessCode; __context.getActionUrl = __getActionUrl;")
            .map_err(fail)?;
        for (name, model) in bindings {
            install(&ctx, name, model).map_err(fail)?;
        }
        let mut options = rquickjs::context::EvalOptions::default();
        options.strict = false;
        ctx.eval_with_options::<(), _>(code, options).map_err(fail)?;
        let defined: bool = ctx.eval(format!("typeof {function} === 'function'")).map_err(fail)?;
        if !defined {
            return Ok(BrowserOutcome::Undecided);
        }
        ctx.eval::<(), _>(format!("{function}(__context)")).map_err(fail)?;
        let outcome: Js = ctx.eval("__outcome").map_err(fail)?;
        let Some(outcome) = outcome.as_object() else {
            return Ok(BrowserOutcome::Undecided);
        };
        if let Some(error) = outcome.get::<_, Option<String>>("failure").ok().flatten() {
            return Ok(BrowserOutcome::Failure(error));
        }
        if outcome.get::<_, Option<bool>>("attempted").ok().flatten() == Some(true) {
            return Ok(BrowserOutcome::Attempted);
        }
        let fork: Js = outcome.get("fork").map_err(fail)?;
        if fork.is_object() {
            let text = json(&ctx, &fork);
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            return Ok(BrowserOutcome::Fork {
                field: v["field"].as_str().unwrap_or_default().to_owned(),
                message: v["message"].as_str().unwrap_or_default().to_owned(),
                success: v["success"].as_bool().unwrap_or(false),
            });
        }
        let challenge: Js = outcome.get("challenge").map_err(fail)?;
        if challenge.is_object() {
            let text = json(&ctx, &challenge);
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            return Ok(BrowserOutcome::Challenge(ScriptResponse {
                status: v["status"].as_u64().unwrap_or(200) as u16,
                content_type: v["type"].as_str().map(str::to_owned),
                body: v["entity"].as_str().unwrap_or("").to_owned(),
                headers: v["headers"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|h| Some((h[0].as_str()?.to_owned(), h[1].as_str()?.to_owned())))
                            .collect()
                    })
                    .unwrap_or_default(),
                code_generated: ctx.eval::<bool, _>("__codeUsed").unwrap_or(false),
            }));
        }
        Ok(BrowserOutcome::Success)
    })
}

/// `session.users().getUserByUsername/getUserByEmail`: the user as JSON, or `null`.
fn directory_lookup(realm_id: &str, op: &str, arg: &str) -> String {
    let user = block_on(async {
        match op {
            "username" => crate::users::by_username(realm_id, arg)
                .await
                .ok()
                .flatten(),
            _ => match crate::users::by_email(realm_id, arg).await {
                Ok(Ok(found)) => found,
                _ => None,
            },
        }
    })
    .flatten();
    match user {
        None => "null".to_owned(),
        Some(u) => serde_json::json!({
            "id": u.id, "username": u.username, "email": u.email, "firstName": u.first_name,
            "lastName": u.last_name, "enabled": u.enabled,
        })
        .to_string(),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Authorization policies (`JSPolicyProvider`)
// ---------------------------------------------------------------------------------------------------------------

/// The effect a policy script left on its `Evaluation` (`denyIfNoEffect` turns `None` into a deny).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyEffect {
    Permit,
    Deny,
    None,
}

/// The resource a permission names (`$evaluation.getPermission().getResource()`).
#[derive(Debug, Clone, Default)]
pub struct PolicyResource {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub attributes: Vec<(String, Vec<String>)>,
    /// A stored resource evaluated by a `PermissionEvaluator`, whose store is read-only for the evaluation
    /// (`AbstractAuthorizationModel.throwExceptionIfReadonly`); a `ResourceWrapper`'s setters do nothing.
    pub read_only: bool,
}

/// What a policy script sees besides the resource: the realm's directory (`$evaluation.getRealm()`).
#[derive(Clone)]
pub struct PolicyRealm {
    pub id: String,
    pub roles: crate::realm::model::Roles,
    /// The realm's groups as (path, id) (`KeycloakModelUtils.findGroupByPath`).
    pub group_paths: Vec<(String, String)>,
    /// The realm's clients as (internal id, `clientId`), for the owners of client roles.
    pub clients: Vec<(String, String)>,
}

/// Everything one `JSPolicyProvider.evaluate` call binds.
pub struct PolicyRequest<'a> {
    pub name: &'a str,
    /// `Logic.NEGATIVE`: `grant()` denies and `deny()` grants.
    pub negative: bool,
    /// `Identity.getId()`.
    pub identity_id: &'a str,
    pub resource: Option<&'a PolicyResource>,
    /// `EvaluationContext.getAttributes()`.
    pub attributes: &'a [(String, Vec<String>)],
    pub realm: PolicyRealm,
    /// `Identity.hasRealmRole`: the identity's realm roles.
    pub identity_roles: &'a [String],
    /// `Identity.getAttributes()`: the claims of the identity's token.
    pub identity_attributes: &'a [(String, Vec<String>)],
}

/// Java collections and strings as Nashorn lets scripts call them.
const POLICY_PRELUDE: &str = r#"
String.prototype.equals = function (other) { return other !== null && other !== undefined && String(this) === String(other); };
function __list(items) {
  var list = Array.prototype.slice.call(items || []);
  Object.defineProperty(list, 'size', { value: function () { return this.length; } });
  Object.defineProperty(list, 'get', { value: function (i) { return this[i]; } });
  Object.defineProperty(list, 'contains', { value: function (v) { return this.indexOf(v) >= 0; } });
  Object.defineProperty(list, 'isEmpty', { value: function () { return this.length === 0; } });
  return list;
}
function __map(object) {
  var map = {};
  Object.keys(object).forEach(function (k) { map[k] = __list(object[k]); });
  Object.defineProperty(map, 'size', { value: function () { return Object.keys(this).length; } });
  Object.defineProperty(map, 'get', { value: function (k) { return Object.prototype.hasOwnProperty.call(this, k) ? this[k] : null; } });
  Object.defineProperty(map, 'containsKey', { value: function (k) { return Object.prototype.hasOwnProperty.call(this, k); } });
  Object.defineProperty(map, 'isEmpty', { value: function () { return Object.keys(this).length === 0; } });
  return map;
}
function __entry(values) {
  return {
    asString: function (i) { return values[i === undefined ? 0 : i]; },
    asDouble: function (i, d) { var v = parseFloat(values[i]); return isNaN(v) ? d : v; },
    asInt: function (i, d) { var v = parseInt(values[i], 10); return isNaN(v) ? d : v; },
    asBoolean: function (i, d) { var v = values[i]; return v === undefined ? d : String(v).toLowerCase() === 'true'; },
    size: function () { return values.length; },
    isEmpty: function () { return values.length === 0; }
  };
}
function __attributes(object) {
  return {
    exists: function (k) { return Object.prototype.hasOwnProperty.call(object, k); },
    containsValue: function (k, v) { return Object.prototype.hasOwnProperty.call(object, k) && object[k].indexOf(v) >= 0; },
    getValue: function (k) { return Object.prototype.hasOwnProperty.call(object, k) ? __entry(object[k]) : null; },
    toMap: function () { return __map(object); }
  };
}
function __realm(call) {
  function ask(op, args) {
    var answer = JSON.parse(call(op, JSON.stringify(args)));
    if (answer.error) { throw new Error(answer.error); }
    return answer.list ? __list(answer.list) : answer.map ? __map(answer.map) : answer.value;
  }
  return {
    isUserInGroup: function (id, group, parents) { return ask('isUserInGroup', [id, group, parents === undefined ? true : parents]); },
    isUserInRealmRole: function (id, role) { return ask('isUserInRealmRole', [id, role]); },
    isUserInClientRole: function (id, client, role) { return ask('isUserInClientRole', [id, client, role]); },
    isGroupInRole: function (group, role) { return ask('isGroupInRole', [group, role]); },
    getUserRealmRoles: function (id) { return ask('getUserRealmRoles', [id]); },
    getUserClientRoles: function (id, client) { return ask('getUserClientRoles', [id, client]); },
    getUserGroups: function (id) { return ask('getUserGroups', [id]); },
    getUserAttributes: function (id) { return ask('getUserAttributes', [id]); }
  };
}
var __effect = null;
var __claims = [];
"#;

/// `DefaultEvaluation`'s `$evaluation`, built over the request's data (`__input`).
const POLICY_EVALUATION: &str = r#"
(function (input, realmCall) {
  var attributes = __attributes(input.attributes);
  var resource = null;
  if (input.resource) {
    var r = input.resource;
    resource = {
      getId: function () { return r.id; },
      getName: function () { return r.name; },
      getOwner: function () { return r.owner; },
      getAttributes: function () { return __map(r.attributes); },
      getAttribute: function (k) { return Object.prototype.hasOwnProperty.call(r.attributes, k) ? __list(r.attributes[k]) : null; },
      getSingleAttribute: function (k) { return Object.prototype.hasOwnProperty.call(r.attributes, k) ? r.attributes[k][0] : null; },
      // A stored resource under a `PermissionEvaluator` refuses changes; a `ResourceWrapper`'s setter does nothing.
      setName: function () { if (r.readOnly) { throw new Error('java.lang.IllegalStateException: Instance marked as read-only'); } },
      getScopes: function () { return __list([]); }
    };
  }
  var identityAttributes = __attributes(input.identityAttributes);
  var identity = {
    getId: function () { return input.identity; },
    getAttributes: function () { return identityAttributes; },
    hasRealmRole: function (name) { return input.identityRoles.indexOf(name) >= 0; }
  };
  var context = { getIdentity: function () { return identity; }, getAttributes: function () { return attributes; } };
  var permission = {
    getResource: function () { return resource; },
    addClaim: function (k, v) { __claims.push([k, v]); }
  };
  var realm = __realm(realmCall);
  var grant = input.negative ? 'DENY' : 'PERMIT';
  var deny = input.negative ? 'PERMIT' : 'DENY';
  return {
    grant: function () { __effect = grant; },
    deny: function () { __effect = deny; },
    getPermission: function () { return permission; },
    getContext: function () { return context; },
    getRealm: function () { return realm; },
    getEffect: function () { return __effect; }
  };
})
"#;

fn block_on<F: std::future::Future>(f: F) -> Option<F::Output> {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            Some(tokio::task::block_in_place(|| h.block_on(f)))
        }
        _ => None,
    }
}

/// `DefaultEvaluation.getUser`: by id, username, then email.
fn directory_user(realm_id: &str, id: &str) -> Option<crate::users::User> {
    block_on(async {
        if let Ok(Some(u)) = crate::users::by_id_in(realm_id, id).await {
            return Some(u);
        }
        if let Ok(Some(u)) = crate::users::by_username(realm_id, id).await {
            return Some(u);
        }
        match crate::users::by_email(realm_id, id).await {
            Ok(Ok(Some(u))) => Some(u),
            _ => None,
        }
    })
    .flatten()
}

/// `RoleUtils.hasRole(roles, target)`: `target` is one of `mappings` or reachable through their composites.
fn has_role(realm: &PolicyRealm, mappings: impl Iterator<Item = String>, target: &str) -> bool {
    let mut queue: Vec<String> = mappings.collect();
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = queue.pop() {
        if id == target {
            return true;
        }
        if seen.insert(id.clone())
            && let Some(r) = realm.roles.get(&id)
        {
            queue.extend(r.composites.iter().cloned());
        }
    }
    false
}

const NPE: &str = "java.lang.NullPointerException";

/// `KeycloakModelUtils.findGroupByPath`: the path of the realm's group `path` names, a leading and a trailing `/`
/// optional (`splitPath`); `None` when there is none.
fn group_by_path(realm: &PolicyRealm, path: &str) -> Option<String> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return None;
    }
    let full = format!("/{trimmed}");
    realm
        .group_paths
        .iter()
        .any(|(p, _)| *p == full)
        .then_some(full)
}

/// One `$evaluation.getRealm()` call: `args` and the answer are JSON (`{"value"|"list"|"map"|"error": ...}`).
fn realm_call(realm: &PolicyRealm, op: &str, args: &str) -> String {
    use serde_json::{Value as J, json};
    let args: Vec<J> = serde_json::from_str(args).unwrap_or_default();
    let text = |i: usize| args.get(i).and_then(J::as_str).unwrap_or("").to_owned();
    let user = || directory_user(&realm.id, &text(0));
    let realm_roles = |u: &crate::users::User| -> Vec<String> {
        u.role_ids
            .iter()
            .filter_map(|id| realm.roles.get(id))
            .filter(|r| r.client.is_none())
            .map(|r| r.name.clone())
            .collect()
    };
    let null = |what: &str| json!({ "error": format!("{NPE}: {what}") });
    let answer = match op {
        // `checkParent` or not, the answer is the same: `UserModel.isMemberOf` is `RoleUtils.isMember` too, which
        // looks through the parents of the user's groups.
        "isUserInGroup" => match user() {
            None => json!({ "value": false }),
            Some(u) => match group_by_path(realm, &text(1)) {
                None => json!({ "value": false }),
                Some(group) => {
                    let member = u
                        .groups
                        .iter()
                        .any(|g| g.path == group || g.path.starts_with(&format!("{group}/")));
                    json!({ "value": member })
                }
            },
        },
        "isUserInRealmRole" => match user() {
            None => json!({ "value": false }),
            Some(u) => {
                let wanted = text(1);
                let mut queue: Vec<String> = u
                    .role_ids
                    .iter()
                    .filter(|id| realm.roles.get(*id).is_some_and(|r| r.client.is_none()))
                    .cloned()
                    .collect();
                let mut seen = std::collections::HashSet::new();
                let mut found = false;
                while let Some(id) = queue.pop() {
                    if !seen.insert(id.clone()) {
                        continue;
                    }
                    if let Some(r) = realm.roles.get(&id) {
                        found |= r.name == wanted && r.client.is_none();
                        queue.extend(r.composites.iter().cloned());
                    }
                }
                json!({ "value": found })
            }
        },
        // `RoleUtils.hasRole` over the user's client role mappings of that client: the first one's container
        // names the client whose role `roleName` is, the mappings or their composites having it.
        "isUserInClientRole" => match user() {
            None => json!({ "value": false }),
            Some(u) => {
                let client_id = text(1);
                let mappings: Vec<&crate::realm::model::Role> = u
                    .role_ids
                    .iter()
                    .filter_map(|id| realm.roles.get(id))
                    .filter(|r| {
                        r.client.as_ref().is_some_and(|c| {
                            realm
                                .clients
                                .iter()
                                .any(|(id, cid)| id == c && *cid == client_id)
                        })
                    })
                    .collect();
                let wanted = mappings.first().and_then(|m| {
                    realm
                        .roles
                        .values()
                        .find(|r| r.client == m.client && r.name == text(2))
                });
                match wanted {
                    None => json!({ "value": false }),
                    Some(w) => {
                        json!({ "value": has_role(realm, mappings.iter().map(|r| r.id.clone()), &w.id) })
                    }
                }
            }
        },
        // `RoleUtils.hasRoleFromGroup(group, role, false)`: `GroupAdapter.hasRole` reads the group's own mappings,
        // composites and the parent groups' mappings.
        "isGroupInRole" => match group_by_path(realm, &text(0))
            .and_then(|path| realm.group_paths.iter().find(|(p, _)| *p == path))
        {
            // `hasRoleFromGroup(null, ...)` dereferences the group.
            None => null(
                "Cannot invoke \"org.keycloak.models.GroupModel.getRoleMappingsStream()\" because \"group\" is null",
            ),
            Some((_, gid)) => {
                let wanted = realm
                    .roles
                    .values()
                    .find(|r| r.client.is_none() && r.name == text(1))
                    .map(|r| r.id.clone());
                let ids = block_on(async {
                    let (g, _) = crate::users::group_with_lineage(gid).await.ok().flatten()?;
                    crate::users::group_role_ids_with_parents(&g).await.ok()
                })
                .flatten()
                .unwrap_or_default();
                json!({ "value": wanted.is_some_and(|w| has_role(realm, ids.into_iter(), &w)) })
            }
        },
        "getUserRealmRoles" => match user() {
            Some(u) => json!({ "list": realm_roles(&u) }),
            None => null(
                "Cannot invoke \"org.keycloak.models.UserModel.getRoleMappingsStream()\" because the return value of \"getUser\" is null",
            ),
        },
        "getUserClientRoles" => match user() {
            // Every client role mapping of the user, whatever the client: `clientId` is not read.
            Some(u) => json!({
                "list": u.role_ids.iter().filter_map(|id| realm.roles.get(id))
                    .filter(|r| r.client.is_some()).map(|r| r.name.clone()).collect::<Vec<_>>()
            }),
            None => null(
                "Cannot invoke \"org.keycloak.models.UserModel.getRoleMappingsStream()\" because the return value of \"getUser\" is null",
            ),
        },
        "getUserGroups" => match user() {
            Some(u) => {
                json!({ "list": u.groups.iter().map(|g| g.path.clone()).collect::<Vec<_>>() })
            }
            None => null(
                "Cannot invoke \"org.keycloak.models.UserModel.getGroupsStream()\" because the return value of \"getUser\" is null",
            ),
        },
        "getUserAttributes" => match user() {
            Some(u) => {
                let mut map = serde_json::Map::new();
                for (name, value) in &u.attributes {
                    map.entry(name.clone())
                        .or_insert_with(|| json!([]))
                        .as_array_mut()
                        .unwrap()
                        .push(json!(value));
                }
                // `UserModel.getAttributes`: the root attributes join the custom ones, each present even without a
                // value (`MultivaluedHashMap.add(name, null)`: a list holding `null`).
                map.insert("username".into(), json!([u.username]));
                map.insert("email".into(), json!([u.email]));
                map.insert("firstName".into(), json!([u.first_name]));
                map.insert("lastName".into(), json!([u.last_name]));
                json!({ "map": map })
            }
            None => null(
                "Cannot invoke \"org.keycloak.models.UserModel.getAttributes()\" because the return value of \"getUser\" is null",
            ),
        },
        _ => json!({ "error": format!("{NPE}: unknown realm call {op}") }),
    };
    answer.to_string()
}

/// `JSPolicyProvider.evaluate`: runs the policy's script with `$evaluation`; a script that throws is
/// `RuntimeException("Error evaluating JS Policy [<name>].")` (the evaluation fails as a whole).
pub fn evaluate_policy(
    code: &str,
    request: &PolicyRequest,
) -> Result<(PolicyEffect, Vec<(String, String)>), ScriptError> {
    use serde_json::json;
    compile(code)?;
    let runtime = new_runtime()?;
    let context = Context::full(&runtime).map_err(|e| ScriptError(e.to_string()))?;
    let object = |pairs: &[(String, Vec<String>)]| {
        let mut m = serde_json::Map::new();
        for (k, v) in pairs {
            m.insert(k.clone(), json!(v));
        }
        serde_json::Value::Object(m)
    };
    let input = json!({
        "negative": request.negative,
        "identity": request.identity_id,
        "identityRoles": request.identity_roles,
        "identityAttributes": object(request.identity_attributes),
        "attributes": object(request.attributes),
        "resource": request.resource.map(|r| json!({
            "id": r.id, "name": r.name, "owner": r.owner, "attributes": object(&r.attributes), "readOnly": r.read_only,
        })),
    })
    .to_string();
    let realm = request.realm.clone();
    context.with(|ctx| {
        let fail = |e| describe(&ctx, e, None);
        ctx.eval::<(), _>(POLICY_PRELUDE).map_err(fail)?;
        let call = Function::new(ctx.clone(), move |op: String, args: String| {
            realm_call(&realm, &op, &args)
        })
        .map_err(fail)?;
        let build: Function = ctx.eval(POLICY_EVALUATION).map_err(fail)?;
        let parsed = ctx.json_parse(input.as_str()).map_err(fail)?;
        let evaluation: Js = build.call((parsed, call)).map_err(fail)?;
        ctx.globals().set("$evaluation", evaluation).map_err(fail)?;
        let mut options = rquickjs::context::EvalOptions::default();
        options.strict = false;
        ctx.eval_with_options::<(), _>(code, options).map_err(|e| {
            let cause = describe(&ctx, e, None);
            ScriptError(format!(
                "java.lang.RuntimeException: Error evaluating JS Policy [{}].\nCaused by: {}",
                request.name, cause.0
            ))
        })?;
        let effect: Js = ctx.eval("__effect").map_err(fail)?;
        let effect = match effect
            .as_string()
            .and_then(|s| s.to_string().ok())
            .as_deref()
        {
            Some("PERMIT") => PolicyEffect::Permit,
            Some("DENY") => PolicyEffect::Deny,
            _ => PolicyEffect::None,
        };
        // `ResourcePermission.addClaim` calls, in order.
        let claims: String = ctx.eval("JSON.stringify(__claims)").map_err(fail)?;
        let claims: Vec<(String, String)> = serde_json::from_str(&claims).unwrap_or_default();
        Ok((effect, claims))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_failing_script_is_nashorns_exception_chain() {
        let Err(Failure::Execution(text)) =
            eval_named("m", "var missing = null;\nmissing.property;\n", &[])
        else {
            panic!("expected an execution failure");
        };
        let message = "TypeError: Cannot get property \"property\" of null";
        assert_eq!(
            text,
            format!(
                "org.keycloak.scripting.ScriptExecutionException: Could not execute script 'm' problem was: {message} in <eval> at line number 2\nCaused by: javax.script.ScriptException: {message} in <eval> at line number 2\nCaused by: <eval>:2 {message}"
            )
        );
    }

    #[test]
    fn a_script_that_does_not_compile_is_a_compilation_failure() {
        let Err(Failure::Compile(text)) = eval_named("m", "var = 5;", &[]) else {
            panic!("expected a compilation failure");
        };
        assert!(text.starts_with(
            "org.keycloak.scripting.ScriptCompilationException: Could not compile 'm' problem was: <eval>:1:4 Expected ident but found ="
        ));
        assert!(text.contains("\nCaused by: org.openjdk.nashorn.internal.runtime.ParserException: <eval>:1:4 Expected ident but found =\nvar = 5;\n    ^"));
    }

    #[test]
    fn quickjs_messages_are_put_in_nashorns_words() {
        assert_eq!(
            nashorn_message("cannot read property 'x' of undefined"),
            "Cannot get property \"x\" of undefined"
        );
        assert_eq!(
            nashorn_message("foo is not defined"),
            "\"foo\" is not defined"
        );
        assert_eq!(nashorn_message("boom"), "boom");
    }

    use super::*;

    #[test]
    fn an_authenticator_reports_its_outcome() {
        let code = r#"AuthenticationFlowError = Java.type("org.keycloak.authentication.AuthenticationFlowError");
function authenticate(context) {
  if (user.username === "fail") { context.failure(AuthenticationFlowError.INVALID_USER); return; }
  context.success();
}"#;
        let with = |name: &str| {
            let user = Model::new().string("username", Some(name));
            invoke_authenticator(code, "authenticate", &[("user", user)]).unwrap()
        };
        assert_eq!(with("alice"), FlowOutcome::Success);
        assert_eq!(with("fail"), FlowOutcome::Failure("INVALID_USER".into()));
        assert_eq!(
            invoke_authenticator(code, "action", &[]).unwrap(),
            FlowOutcome::Undecided
        );
    }

    #[test]
    fn a_browser_authenticator_reads_the_request_and_challenges() {
        let code = r#"AuthenticationFlowError = Java.type("org.keycloak.authentication.AuthenticationFlowError");
Response = Java.type("jakarta.ws.rs.core.Response");
function authenticate(context) {
  if (httpRequest.getHttpMethod() == "POST" && httpRequest.getUri().getQueryParameters().getFirst("a") == "1"
      && httpRequest.getDecodedFormParameters().getFirst("x") == "y"
      && session.getContext().getRealm().getName() == "r") {
    context.challenge(Response.ok(context.getActionUrl(context.generateAccessCode()).toString()).build());
    return;
  }
  context.failure(AuthenticationFlowError.INVALID_USER);
}
function action(context) { context.success(); }"#;
        let request = BrowserRequest {
            method: "POST".into(),
            path: "/realms/r/login-actions/authenticate".into(),
            query: vec![("a".into(), "1".into())],
            form: vec![("x".into(), "y".into())],
            realm_name: "r".into(),
            code: "C0DE".into(),
            action_url: "http://h/x?session_code=PH&execution=e".into(),
            action_placeholder: "PH".into(),
            ..BrowserRequest::default()
        };
        let Ok(BrowserOutcome::Challenge(r)) =
            invoke_browser_authenticator(code, "authenticate", &[], &request)
        else {
            panic!("a challenge");
        };
        assert_eq!(
            (r.status, r.body.as_str(), r.content_type),
            (200, "http://h/x?session_code=C0DE&execution=e", None)
        );
        assert!(r.code_generated);
        let other = BrowserRequest {
            method: "GET".into(),
            ..request.clone()
        };
        assert_eq!(
            invoke_browser_authenticator(code, "authenticate", &[], &other),
            Ok(BrowserOutcome::Failure("INVALID_USER".into()))
        );
        assert_eq!(
            invoke_browser_authenticator(code, "action", &[], &request),
            Ok(BrowserOutcome::Success)
        );
        assert_eq!(
            invoke_browser_authenticator(
                "function authenticate(c) { c.attempted(); }",
                "authenticate",
                &[],
                &request
            ),
            Ok(BrowserOutcome::Attempted)
        );
        assert_eq!(
            invoke_browser_authenticator(
                "function authenticate(c) {}",
                "authenticate",
                &[],
                &request
            ),
            Ok(BrowserOutcome::Undecided)
        );
        // `forkWithErrorMessage(new FormMessage(field, message))`.
        let fork = "FormMessage = Java.type('org.keycloak.models.utils.FormMessage');\
            function authenticate(c) { c.forkWithErrorMessage(new FormMessage('username', 'invalidUserMessage')); }";
        assert_eq!(
            invoke_browser_authenticator(fork, "authenticate", &[], &request),
            Ok(BrowserOutcome::Fork {
                field: "username".into(),
                message: "invalidUserMessage".into(),
                success: false
            })
        );
    }

    fn policy(
        code: &str,
        negative: bool,
        resource: Option<&PolicyResource>,
    ) -> Result<PolicyEffect, ScriptError> {
        let request = PolicyRequest {
            name: "p",
            negative,
            identity_id: "admin-id",
            resource,
            attributes: &[("kc.realm.name".to_owned(), vec!["r".to_owned()])],
            realm: PolicyRealm {
                id: "r".into(),
                roles: Default::default(),
                group_paths: Vec::new(),
                clients: Vec::new(),
            },
            identity_roles: &["admin".to_owned()],
            identity_attributes: &[("email".to_owned(), vec!["a@keycloak.org".to_owned()])],
        };
        evaluate_policy(code, &request).map(|(effect, _)| effect)
    }

    #[test]
    fn a_policy_script_adds_claims_to_the_permission() {
        let request = PolicyRequest {
            name: "p",
            negative: false,
            identity_id: "i",
            resource: None,
            attributes: &[],
            realm: PolicyRealm {
                id: "r".into(),
                roles: Default::default(),
                group_paths: Vec::new(),
                clients: Vec::new(),
            },
            identity_roles: &[],
            identity_attributes: &[],
        };
        let code = "$evaluation.getPermission().addClaim('a', 'x'); $evaluation.getPermission().addClaim('a', 'y'); $evaluation.deny();";
        let (effect, claims) = evaluate_policy(code, &request).unwrap();
        assert_eq!(effect, PolicyEffect::Deny);
        assert_eq!(
            claims,
            vec![
                ("a".to_owned(), "x".to_owned()),
                ("a".to_owned(), "y".to_owned())
            ]
        );
    }

    #[test]
    fn a_policy_script_grants_denies_or_leaves_no_effect() {
        assert_eq!(
            policy("$evaluation.grant();", false, None),
            Ok(PolicyEffect::Permit)
        );
        assert_eq!(
            policy("$evaluation.deny();", false, None),
            Ok(PolicyEffect::Deny)
        );
        // `Logic.NEGATIVE` flips both calls.
        assert_eq!(
            policy("$evaluation.grant();", true, None),
            Ok(PolicyEffect::Deny)
        );
        assert_eq!(
            policy("$evaluation.deny();", true, None),
            Ok(PolicyEffect::Permit)
        );
        assert_eq!(policy("var x = 1;", false, None), Ok(PolicyEffect::None));
    }

    #[test]
    fn a_policy_script_reads_the_resource_and_the_context() {
        let resource = PolicyResource {
            id: "1".into(),
            name: "alice".into(),
            owner: "admin-id".into(),
            attributes: vec![("visibility".into(), vec!["private".into()])],
            read_only: false,
        };
        let owner = "var r = $evaluation.getPermission().getResource();\
            if (r.getOwner().equals($evaluation.getContext().getIdentity().getId())) { $evaluation.grant(); }";
        assert_eq!(
            policy(owner, false, Some(&resource)),
            Ok(PolicyEffect::Permit)
        );
        let private = "var v = $evaluation.getPermission().getResource().getAttributes().get('visibility');\
            if (v && 'private'.equals(v.get(0))) { $evaluation.deny(); } else { $evaluation.grant(); }";
        assert_eq!(
            policy(private, false, Some(&resource)),
            Ok(PolicyEffect::Deny)
        );
        let amount = "var a = $evaluation.getContext().getAttributes().getValue('withdrawal.amount');\
            if (a && a.asDouble(0) <= 100) { $evaluation.grant(); }";
        assert_eq!(policy(amount, false, None), Ok(PolicyEffect::None));
        let realm = "if ($evaluation.getContext().getAttributes().containsValue('kc.realm.name', 'r')) { $evaluation.grant(); }";
        assert_eq!(policy(realm, false, None), Ok(PolicyEffect::Permit));
    }

    #[test]
    fn a_read_only_resource_refuses_set_name() {
        let mut resource = PolicyResource {
            id: "i".into(),
            name: "n".into(),
            owner: "o".into(),
            attributes: Vec::new(),
            read_only: false,
        };
        let rename = "$evaluation.getPermission().getResource().setName('test');";
        assert_eq!(
            policy(rename, false, Some(&resource)),
            Ok(PolicyEffect::None)
        );
        resource.read_only = true;
        assert!(policy(rename, false, Some(&resource)).is_err());
    }

    #[test]
    fn group_paths_are_found_with_or_without_slashes() {
        let realm = PolicyRealm {
            id: "r".into(),
            roles: Default::default(),
            group_paths: vec![
                ("/Group A".into(), "a".into()),
                ("/Group A/Group B".into(), "b".into()),
            ],
            clients: Vec::new(),
        };
        assert_eq!(
            group_by_path(&realm, "Group A").as_deref(),
            Some("/Group A")
        );
        assert_eq!(
            group_by_path(&realm, "/Group A/Group B/").as_deref(),
            Some("/Group A/Group B")
        );
        assert_eq!(group_by_path(&realm, "Group B"), None);
        assert_eq!(group_by_path(&realm, "/"), None);
    }

    #[test]
    fn a_policy_script_reads_stored_attributes_the_identity_and_the_time() {
        let resource = PolicyResource {
            id: "i".into(),
            name: "n".into(),
            owner: "o".into(),
            attributes: vec![
                ("a1".into(), vec!["1".into(), "2".into()]),
                ("a2".into(), vec!["3".into()]),
            ],
            read_only: false,
        };
        let attributes = "var a = $evaluation.getPermission().getResource(); if (a.getAttributes().size() == 2 && a.getAttribute('a1').size() == 2 && a.getSingleAttribute('a2').equals('3') && a.getAttribute('zz') === null) { $evaluation.grant(); }";
        assert_eq!(
            policy(attributes, false, Some(&resource)),
            Ok(PolicyEffect::Permit)
        );
        let identity = "var i = $evaluation.getContext().getIdentity(); if (i.hasRealmRole('admin') && i.getAttributes().getValue('email').asString(0).endsWith('@keycloak.org') && !i.hasRealmRole('other')) { $evaluation.grant(); }";
        assert_eq!(policy(identity, false, None), Ok(PolicyEffect::Permit));
    }

    #[test]
    fn a_policy_script_that_throws_fails_the_evaluation() {
        let err = policy("null.x;", false, None).unwrap_err();
        assert!(
            err.0
                .starts_with("java.lang.RuntimeException: Error evaluating JS Policy [p]."),
            "{err}"
        );
    }

    #[test]
    fn nested_models_answer_chained_bean_calls() {
        let session = Model::new().nested("realm", Model::new().string("name", Some("test")));
        let v = eval("s.getRealm().getName() + s.realm.name", &[("s", session)]).unwrap();
        assert_eq!(v, Value::Str("testtest".into()));
    }

    #[test]
    fn evaluates_the_last_expression_with_bean_calls() {
        let user = Model::new().string("username", Some("alice"));
        let v = eval(
            "'hi ' + user.getUsername() + user.username",
            &[("user", user)],
        )
        .unwrap();
        assert_eq!(v, Value::Str("hi alicealice".into()));
    }

    /// The oracle's answers of scenario `script_syntax_errors` (26.5.3, Nashorn): the first line of each error text.
    #[test]
    fn syntax_errors_read_as_nashorn_says_them() {
        for (code, expected) in [
            ("var = 5;", "<eval>:1:4 Expected ident but found ="),
            ("if (x { y(); }", "<eval>:1:6 Expected ) but found {"),
            ("var s = \"abc;", "<eval>:1:13 Missing close quote"),
            ("foo(1,;", "<eval>:1:6 Expected an operand but found ;"),
            (
                "var o = {a:1,,};",
                "<eval>:1:13 Expected property id but found ,",
            ),
            ("}", "<eval>:1:0 Expected eof but found }"),
            (
                "var x = 1 +;",
                "<eval>:1:11 Expected an operand but found ;",
            ),
            ("1 = 2;", "<eval>:1:0 Invalid left hand side for assignment"),
            (
                "var r = /abc;",
                "<eval>:1:8 Expected an operand but found /",
            ),
            ("var a = [1,2;", "<eval>:1:12 Expected comma but found ;"),
            (
                "else { x(); }",
                "<eval>:1:0 Expected an operand but found else",
            ),
            ("for (;; { }", "<eval>:1:11 Expected ) but found eof"),
            (
                "var 1a = 3;",
                "<eval>:1:5 Missing space after numeric literal",
            ),
            ("x = y z;", "<eval>:1:6 Expected ; but found z"),
        ] {
            let text = compile(code).unwrap_err().0;
            assert_eq!(text.lines().next(), Some(expected), "{code}");
        }
    }

    #[test]
    fn syntax_and_blank_scripts_fail_to_compile() {
        assert!(compile("var = ;").is_err());
        // The oracle's text for the testsuite's bad script (Nashorn's, 26.5.3).
        assert_eq!(
            compile("func_tion foo(){ return 'fail';} foo();")
                .unwrap_err()
                .0,
            "<eval>:1:10 Expected ; but found foo\nfunc_tion foo(){ return 'fail';} foo();\n          ^ in <eval> at line number 1 at column number 10"
        );
        assert_eq!(
            compile("  ").unwrap_err().0,
            "script must not be null or empty"
        );
        assert!(compile("1 + 2").is_ok());
    }

    #[test]
    fn java_lists_and_objects_keep_their_kind() {
        let list = eval("new java.util.ArrayList(['A','B'])", &[]).unwrap();
        assert_eq!(
            list,
            Value::List(vec![Value::Str("A".into()), Value::Str("B".into())])
        );
        let object = eval("var x = {'int':42, 'bool': true, 'string': 'test'}; x", &[]).unwrap();
        assert_eq!(
            object,
            Value::Object {
                json: r#"{"int":42,"bool":true,"string":"test"}"#.into(),
                class: "Object"
            }
        );
    }

    #[test]
    fn a_runtime_failure_is_an_error() {
        assert!(eval("user.nope()", &[("user", Model::new())]).is_err());
    }
}
