//! `WorkflowsResource` and `WorkflowResource` (services, 26.5.3): `/admin/realms/{realm}/workflows`.
//!
//! With the feature off the resource's constructor throws `NotFoundException`. Every method requires `manage-realm`
//! (the `{id}` locator checks it before loading the workflow, so its sub-resources inherit it). No admin events are
//! sent. Lists and single workflows are written as YAML unless the request accepts JSON (`@Produces({yaml, json})`
//! picks YAML for `*/*`); requests may be JSON or YAML.

use serde_json::json;

use super::engine;
use super::expression;
use super::representation::{self, Out, StepRep, WorkflowRep};
use super::store;
use super::{Config, Step, Workflow, duration};
use crate::admin::auth::AdminAuth;
use crate::admin::consumes;
use crate::json::{BindError, Shape};
use crate::admin::{METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, error, error_message_in};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::percent_decode;

/// Every value of a query parameter, decoded.
fn query_param(request: &Request, name: &str) -> Option<String> {
    let (_, query) = request.target.split_once('?')?;
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .find_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k) == name).then(|| percent_decode(&v.replace('+', " ")))
        })
}

/// An uncaught exception out of the workflow resource: `KeycloakErrorHandler`'s line and 500 `unknown_error`.
fn server_error(message: &str) -> Response {
    crate::admin::uncaught(message)
}

/// A `BadRequestException(message)`: `{"error": message}`.
fn bad_request(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        400,
        format!(r#"{{"error":{}}}"#, crate::json::json_string(message)),
    )
}

/// `ErrorResponse.error(message, BAD_REQUEST)` for a `ModelException`.
fn model_error(target: &Realm, message: &str) -> Response {
    error_message_in(Some(target), 400, message)
}

/// Whether the client prefers JSON over YAML (`@Produces({APPLICATION_JACKSON_YAML, APPLICATION_JSON})`).
fn wants_json(request: &Request) -> bool {
    let Some(accept) = request.header("Accept") else {
        return false;
    };
    let mut json_q: f32 = -1.0;
    let mut yaml_q: f32 = -1.0;
    for part in accept.split(',') {
        let mut items = part.split(';');
        let media = items.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = items
            .find_map(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .and_then(|q| q.trim().parse::<f32>().ok())
            })
            .unwrap_or(1.0);
        match media.as_str() {
            "application/json" => json_q = json_q.max(q),
            "application/yaml" | "application/*" | "*/*" => yaml_q = yaml_q.max(q),
            _ => {}
        }
    }
    json_q > 0.0 && json_q > yaml_q
}

/// A `@Produces({yaml, json})` entity: JSON as other admin entities (without `@NoCache`), YAML streamed chunked
/// with the non-REST security headers (`application/yaml` is not a REST media type).
fn entity(request: &Request, target: &Realm, out: &Out) -> Response {
    if wants_json(request) {
        return crate::admin::entity_with(Some(target), out.json(), false);
    }
    let body = out.yaml();
    let mut chunked = Vec::with_capacity(body.len() + 16);
    if !body.is_empty() {
        chunked.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        chunked.extend_from_slice(body.as_bytes());
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let r = Response::new(200)
        .header("transfer-encoding", "chunked")
        .header("Content-Type", "application/yaml;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(target), false).body(chunked)
}

/// The media type of the request body, lower-cased without parameters.
fn media_type(request: &Request) -> Option<String> {
    request.header("Content-Type").map(|t| {
        t.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    })
}

/// Reads a `WorkflowRepresentation` body (`@Consumes({yaml, json})`, enforced by [`consumes::refused`]): YAML for
/// `application/yaml`, JSON for anything else the table let through (none, `application/json`, wildcards).
fn read_body(request: &Request) -> Result<WorkflowRep, Response> {
    let yaml = media_type(request).as_deref() == Some("application/yaml");
    let doc = if yaml {
        if request.body.iter().all(u8::is_ascii_whitespace) {
            return Err(error(None, 500, SERVER_ERROR));
        }
        representation::yaml(&request.body)
            .ok_or_else(|| BindError::Mapping.response("WorkflowRepresentation"))?
    } else {
        crate::json::bind_shape(&request.body, Shape::Any, "WorkflowRepresentation")
            .map_err(|(e, class)| e.response(class))?
    };
    match representation::bind(&doc) {
        Ok(rep) => Ok(rep),
        Err(BindError::Null) => Err(error(None, 500, SERVER_ERROR)),
        Err(e) => Err(e.response("WorkflowRepresentation")),
    }
}

/// Everything under `/admin/realms/{realm}/workflows`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !super::enabled() {
        return error(Some(target), 404, NOT_FOUND);
    }
    engine::ensure_started();
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/').map(percent_decode).collect()
    };
    let method = if request.method == "HEAD" {
        "GET"
    } else {
        request.method.as_str()
    };
    let p = auth.on(target);
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    if let Some(r) = consumes::refused(request, Some(target), consumes::Scope::Workflows, &segs) {
        return r;
    }
    match segs.as_slice() {
        [] => match method {
            "GET" => match p.require(p.can_manage_realm()) {
                Ok(()) => list(request, target).await,
                Err(r) => r,
            },
            "POST" => match p.require(p.can_manage_realm()) {
                Ok(()) => create(request, target).await,
                Err(r) => r,
            },
            _ => error(Some(target), 405, METHOD_NOT_ALLOWED),
        },
        ["scheduled", resource_id] => match method {
            "GET" => match p.require(p.can_manage_realm()) {
                Ok(()) => scheduled(target, resource_id).await,
                Err(r) => r,
            },
            _ => error(Some(target), 405, METHOD_NOT_ALLOWED),
        },
        [id, tail @ ..] => {
            if let Err(r) = p.require(p.can_manage_realm()) {
                return r;
            }
            let workflow = match store::workflow(&target.id, id).await {
                Ok(Some(w)) => w,
                Ok(None) => {
                    return bad_request(target, &format!("Not a valid resource workflow: {id}"));
                }
                Err(e) => return server_error(&e),
            };
            if let Some(r) =
                consumes::refused(request, Some(target), consumes::Scope::Workflow, tail)
            {
                return r;
            }
            match (tail, method) {
                ([], "GET") => get(request, target, &workflow).await,
                ([], "PUT") => update(request, target, workflow).await,
                ([], "DELETE") => delete(request, target, &workflow).await,
                ([], _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
                (["activate" | "deactivate", kind, resource_id], "POST") => {
                    let activate = tail[0] == "activate";
                    resource_action(request, target, workflow, kind, resource_id, activate).await
                }
                (["activate" | "deactivate", _, _], _) => {
                    error(Some(target), 405, METHOD_NOT_ALLOWED)
                }
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
    }
}

async fn steps_of(workflow: &Workflow) -> Result<Vec<(Step, Option<i64>)>, String> {
    Ok(store::steps(&workflow.id)
        .await?
        .into_iter()
        .map(|s| (s, None))
        .collect())
}

/// `list(search, exact, first, max)`: by name (`String.compareTo`), filtered, paged.
async fn list(request: &Request, target: &Realm) -> Response {
    let int = |name: &str, default: i64| -> Result<i64, ()> {
        match query_param(request, name) {
            None => Ok(default),
            Some(v) => v.trim().parse::<i32>().map(i64::from).map_err(|_| ()),
        }
    };
    let (Ok(first), Ok(max)) = (int("first", 0), int("max", 10)) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    if first < 0 || max < 0 {
        return server_error(&format!(
            "IllegalArgumentException: {}",
            if first < 0 { first } else { max }
        ));
    }
    let search = query_param(request, "search");
    let exact = query_param(request, "exact").is_some_and(|e| e.eq_ignore_ascii_case("true"));
    let mut workflows = match store::workflows(&target.id).await {
        Ok(w) => w,
        Err(e) => return server_error(&e),
    };
    workflows.sort_by(|a, b| {
        a.name()
            .unwrap_or("")
            .encode_utf16()
            .cmp(b.name().unwrap_or("").encode_utf16())
    });
    let mut out = Vec::new();
    for w in workflows
        .iter()
        .filter(
            |w| match search.as_deref().filter(|s| !s.trim().is_empty()) {
                None => true,
                Some(s) if exact => w.name() == Some(s),
                Some(s) => w
                    .name()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&s.to_lowercase()),
            },
        )
        .skip(first as usize)
        .take(max as usize)
    {
        let steps = match steps_of(w).await {
            Ok(s) => s,
            Err(e) => return server_error(&e),
        };
        out.push(representation::workflow_out(w, Some(&w.id), &steps));
    }
    entity(request, target, &Out::List(out))
}

async fn get(request: &Request, target: &Realm, workflow: &Workflow) -> Response {
    let steps = match steps_of(workflow).await {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    // `Boolean.FALSE.equals(includeId)`: any value but `true` converts to false.
    let include_id =
        query_param(request, "includeId").is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let id = include_id.then_some(workflow.id.as_str());
    entity(
        request,
        target,
        &representation::workflow_out(workflow, id, &steps),
    )
}

async fn scheduled(target: &Realm, resource_id: &str) -> Response {
    let found = match engine::scheduled_for(target, resource_id).await {
        Ok(f) => f,
        Err(e) => return server_error(&e),
    };
    let out: Vec<Out> = found
        .iter()
        .map(|(w, steps)| representation::workflow_out(w, Some(&w.id), steps))
        .collect();
    crate::admin::entity_with(Some(target), Out::List(out).json(), false)
}

// ---------------------------------------------------------------------------------------------------------------
// Validation (`WorkflowValidator`)
// ---------------------------------------------------------------------------------------------------------------

fn validate_expression(expression: &str, field: &str) -> Result<(), String> {
    if expression.eq_ignore_ascii_case("true") {
        return Ok(());
    }
    let parsed = expression::parse(expression).map_err(|e| e.message(expression))?;
    for name in parsed.names() {
        if field == "if" {
            if !super::CONDITION_PROVIDERS.contains(&name.as_str()) {
                return Err(format!("Could not find condition provider: {name}"));
            }
        } else if engine::Operation::parse(&name).is_none() {
            return Err(format!("Could not find event: {name}"));
        }
    }
    Ok(())
}

fn validate_step(step: &StepRep) -> Result<(), String> {
    let uses = step.uses.as_deref().filter(|u| !u.trim().is_empty());
    let Some(uses) = uses else {
        return Err("Step 'uses' cannot be null or empty.".into());
    };
    match duration::parse(step.after()) {
        Err(()) => {
            return Err(format!(
                "Step 'after' configuration is not valid: {}",
                step.after().unwrap_or("null")
            ));
        }
        Ok(Some(ms)) if ms < 0 => {
            return Err("Step 'after' configuration cannot be negative.".into());
        }
        Ok(_) => {}
    }
    if !super::STEP_PROVIDERS.contains(&uses) {
        return Err(format!("Could not find step provider: {uses}"));
    }
    Ok(())
}

/// `WorkflowValidator.validateWorkflow`.
fn validate(rep: &WorkflowRep, existing: &[Workflow]) -> Result<(), String> {
    let name = rep
        .name()
        .filter(|n| !n.trim().is_empty())
        .ok_or("Workflow name cannot be null or empty.")?;
    if existing
        .iter()
        .any(|w| w.name() == Some(name) && Some(w.id.as_str()) != rep.id.as_deref())
    {
        return Err(format!(
            "Workflow name must be unique. A workflow with name '{name}' already exists."
        ));
    }
    let checks = [
        (rep.on(), "on"),
        (rep.conditions(), "if"),
        (rep.cancel_in_progress(), "cancel-in-progress"),
        (rep.restart_in_progress(), "restart-in-progress"),
    ];
    for (value, field) in checks {
        if let Some(v) = value.filter(|v| !v.trim().is_empty()) {
            validate_expression(v, field)?;
        }
    }
    let steps = rep.steps.as_deref().unwrap_or_default();
    if steps.is_empty() {
        return Ok(());
    }
    for s in steps {
        validate_step(s)?;
    }
    let restarts: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| s.uses.as_deref() == Some("restart"))
        .map(|(i, _)| i)
        .collect();
    if let Some(&index) = restarts.first() {
        if restarts.len() > 1 {
            return Err("Workflow can have only one restart step.".into());
        }
        if index != steps.len() - 1 {
            return Err("Workflow restart step must be the last step.".into());
        }
        let raw = steps[index].config.first("position").unwrap_or("0");
        let position: i64 = raw
            .parse()
            .map_err(|_| format!("For input string: \"{raw}\""))?;
        if position < 0 || position >= steps.len() as i64 {
            return Err(format!(
                "Workflow restart step has invalid position: {position}"
            ));
        }
        if !steps
            .iter()
            .skip(position as usize)
            .any(|s| duration::is_positive(s.after()))
        {
            return Err(format!(
                "No scheduled step found if restarting at position {position}"
            ));
        }
    }
    Ok(())
}

/// `toModel(rep)`'s rows: the workflow with `id` and its steps, `priority` the 1-based index.
fn model(rep: &WorkflowRep, id: &str) -> (Workflow, Vec<Step>) {
    let workflow = Workflow {
        id: id.to_owned(),
        config: rep.config.clone(),
        not_before: None,
    };
    let steps = rep
        .steps
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mut config: Config = s.config.clone();
            config.put_single("priority", &(i + 1).to_string());
            Step {
                id: crate::crypto::uuid_v4(),
                provider_id: s.uses.clone().unwrap_or_default(),
                config,
            }
        })
        .collect();
    (workflow, steps)
}

async fn commit(writes: &[crate::store::Write]) -> Result<(), Response> {
    crate::store::backend()
        .execute(writes)
        .await
        .map_err(|e| server_error(&e))?;
    crate::realm::reload().await.map_err(|e| server_error(&e))
}

/// `WorkflowsResource.create`.
async fn create(request: &Request, target: &Realm) -> Response {
    let rep = match read_body(request) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let existing = match store::workflows(&target.id).await {
        Ok(w) => w,
        Err(e) => return server_error(&e),
    };
    if let Err(m) = validate(&rep, &existing) {
        return model_error(target, &m);
    }
    let id = rep.id.clone().unwrap_or_else(crate::crypto::uuid_v4);
    match crate::store::backend()
        .select("component", &[("id", json!(id))])
        .await
    {
        Ok(rows) if !rows.is_empty() => {
            return server_error(&format!("Duplicate component id {id}"));
        }
        Ok(_) => {}
        Err(e) => return server_error(&e),
    }
    let (workflow, steps) = model(&rep, &id);
    if let Err(r) = commit(&store::create_writes(&target.id, &workflow, &steps)).await {
        return r;
    }
    engine::reschedule(&target.id, &workflow);
    // `getRequestUriBuilder().path(id)`: the request URI, its query kept.
    let mut location =
        crate::admin::location::below(request, &crate::realm::http::path_segment(&id));
    if let Some((_, query)) = request.target.split_once('?') {
        location.push('?');
        location.push_str(query);
    }
    // `DefaultSecurityHeadersProvider.isRest` falls back to the request's media type: a YAML request, or one
    // without `Content-Type`, gets the generic set.
    crate::admin::security_headers_only(Response::new(201).header("Location", location), request)
}

/// `WorkflowResource.update` (`DefaultWorkflowProvider.updateWorkflow`).
async fn update(request: &Request, target: &Realm, workflow: Workflow) -> Response {
    let mut rep = match read_body(request) {
        Ok(r) => r,
        Err(r) => return r,
    };
    rep.id = Some(workflow.id.clone());
    let existing = match store::workflows(&target.id).await {
        Ok(w) => w,
        Err(e) => return server_error(&e),
    };
    if let Err(m) = validate(&rep, &existing) {
        return model_error(target, &m);
    }
    let current_steps = match store::steps(&workflow.id).await {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    let has_state = match store::by_workflow(&workflow.id).await {
        Ok(s) => !s.is_empty(),
        Err(e) => return server_error(&e),
    };
    let writes = if !has_state {
        let mut writes = store::remove_writes(&workflow.id, &current_steps);
        let (new_workflow, steps) = model(&rep, &workflow.id);
        writes.extend(store::create_writes(&target.id, &new_workflow, &steps));
        writes
    } else {
        if workflow.config.first("on") != rep.on() {
            return model_error(
                target,
                "Cannot update 'on' configuration when there are scheduled resources for the workflow.",
            );
        }
        let new_steps = rep.steps.as_deref().unwrap_or_default();
        if current_steps.len() != new_steps.len()
            || current_steps
                .iter()
                .zip(new_steps)
                .any(|(c, n)| Some(c.provider_id.as_str()) != n.uses.as_deref())
        {
            return model_error(
                target,
                "Cannot change the number or order of steps when there are scheduled resources for the workflow.",
            );
        }
        let mut writes = store::config_writes(&workflow.id, &rep.config);
        for (current, new) in current_steps.iter().zip(new_steps) {
            let mut config = new.config.clone();
            config.put_single("priority", &current.priority().to_string());
            writes.extend(store::config_writes(&current.id, &config));
        }
        writes
    };
    if let Err(r) = commit(&writes).await {
        return r;
    }
    let updated = Workflow {
        id: workflow.id.clone(),
        config: rep.config.clone(),
        not_before: None,
    };
    engine::reschedule(&target.id, &updated);
    crate::admin::no_content(request, Some(target))
}

/// `WorkflowResource.delete` (`removeWorkflow`).
async fn delete(request: &Request, target: &Realm, workflow: &Workflow) -> Response {
    let steps = match store::steps(&workflow.id).await {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    if let Err(r) = commit(&store::remove_writes(&workflow.id, &steps)).await {
        return r;
    }
    engine::cancel(&workflow.id);
    crate::admin::no_content(request, Some(target))
}

/// `activate/{type}/{resourceId}` and `deactivate/{type}/{resourceId}`.
async fn resource_action(
    request: &Request,
    target: &Realm,
    mut workflow: Workflow,
    kind: &str,
    resource_id: &str,
    activate: bool,
) -> Response {
    // `ResourceType.valueOf`: only `USERS`; a failed conversion of a path parameter is a 404.
    if kind != "USERS" {
        return error(Some(target), 404, NOT_FOUND);
    }
    let user = match crate::users::by_id_in(&target.id, resource_id).await {
        Ok(u) => u,
        Err(e) => return server_error(&e),
    };
    if user.is_none() {
        return bad_request(target, &format!("Resource with id {resource_id} not found"));
    }
    if activate {
        if let Some(not_before) = query_param(request, "notBefore") {
            workflow.not_before = Some(not_before);
        }
        if let Err(e) = engine::activate(target, workflow, resource_id).await {
            return server_error(&e);
        }
    } else if let Err(e) = crate::store::backend()
        .execute(&[store::remove_by_workflow_and_resource(
            &workflow.id,
            resource_id,
        )])
        .await
    {
        return server_error(&e);
    }
    crate::admin::no_content(request, Some(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rep(json: &str) -> WorkflowRep {
        representation::bind(&crate::json::parse(json).unwrap()).unwrap()
    }

    #[test]
    fn validator_messages() {
        let check = |j: &str| validate(&rep(j), &[]).err();
        assert_eq!(
            check(r#"{"steps":[]}"#).as_deref(),
            Some("Workflow name cannot be null or empty.")
        );
        assert_eq!(
            check(r#"{"name":"n","steps":[{"uses":"set-user-attribute","after":"-432000"}]}"#)
                .as_deref(),
            Some("Step 'after' configuration cannot be negative.")
        );
        assert_eq!(
            check(r#"{"name":"n","steps":[{"uses":"nope"}]}"#).as_deref(),
            Some("Could not find step provider: nope")
        );
        assert_eq!(
            check(r#"{"name":"n","steps":[{"after":"5"}]}"#).as_deref(),
            Some("Step 'uses' cannot be null or empty.")
        );
        assert_eq!(
            check(r#"{"name":"n","steps":[{"uses":"disable-user","after":"abc"}]}"#).as_deref(),
            Some("Step 'after' configuration is not valid: abc")
        );
        assert_eq!(
            check(r#"{"name":"n","on":"user-foo"}"#).as_deref(),
            Some("Could not find event: user-foo")
        );
        assert_eq!(
            check(r#"{"name":"n","if":"has-nothing(x)"}"#).as_deref(),
            Some("Could not find condition provider: has-nothing")
        );
        assert_eq!(
            check(r#"{"name":"n","steps":[{"uses":"restart"},{"uses":"disable-user"}]}"#)
                .as_deref(),
            Some("Workflow restart step must be the last step.")
        );
        assert_eq!(
            check(r#"{"name":"n","steps":[{"uses":"disable-user"},{"uses":"restart"}]}"#)
                .as_deref(),
            Some("No scheduled step found if restarting at position 0")
        );
        assert_eq!(
            check(r#"{"name":"n","steps":[{"uses":"disable-user","after":"5"},{"uses":"restart","with":{"position":"7"}}]}"#).as_deref(),
            Some("Workflow restart step has invalid position: 7")
        );
        assert_eq!(check(r#"{"name":"n","if":"TRUE","on":" "}"#), None);
        let existing = [Workflow {
            id: "a".into(),
            config: rep(r#"{"name":"n"}"#).config,
            not_before: None,
        }];
        assert_eq!(
            validate(&rep(r#"{"name":"n"}"#), &existing)
                .err()
                .as_deref(),
            Some("Workflow name must be unique. A workflow with name 'n' already exists.")
        );
        assert_eq!(
            validate(&rep(r#"{"name":"n","id":"a"}"#), &existing),
            Ok(())
        );
    }

    #[test]
    fn accept_negotiation() {
        let req = |accept: Option<&str>| Request {
            method: "GET".into(),
            target: "/".into(),
            headers: accept
                .map(|a| vec![("Accept".to_owned(), a.to_owned())])
                .unwrap_or_default(),
            body: Vec::new(),
            peer: None,
            forwarded_for: None,
        };
        assert!(!wants_json(&req(None)));
        assert!(!wants_json(&req(Some("*/*"))));
        assert!(!wants_json(&req(Some("application/xml"))));
        assert!(wants_json(&req(Some("application/json"))));
        assert!(wants_json(&req(Some(
            "application/json, application/yaml;q=0.5"
        ))));
    }
}
