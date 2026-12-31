//! `OrganizationsResource`, `OrganizationResource` and `OrganizationMemberResource`
//! (`services/.../organization/admin/resource/`) over `JpaOrganizationProvider` and `OrganizationAdapter`
//! (`model/jpa/.../organization/jpa/`): the realm's organizations (create, search, count, read, update, delete) and
//! their members (add an existing user, list, count, read, remove), with the `ORGANIZATION` and
//! `ORGANIZATION_MEMBERSHIP` admin events.
//!
//! An organization is an `ORG` row, its `ORG_DOMAIN` rows, and an internal group (`KEYCLOAK_GROUP.TYPE = 1`, named
//! after the organization's id, top level) that holds its attributes (`GROUP_ATTRIBUTE`) and its members
//! (`USER_GROUP_MEMBERSHIP` with `MEMBERSHIP_TYPE`). Realm groups (type 0) never show it.
//!
//! Lists are ordered by name (members by username) as the JPA queries order them, with Java's `String.compareTo`,
//! which is what the oracle's dev database (H2) does. The organization's `domains` is a `HashSet`: keyclaw writes
//! it ordered by domain name (Java hash order is not contract).
//!
//! The organization's identity providers (`OrganizationIdentityProvidersResource`) are the realm's brokers whose
//! `IDENTITY_PROVIDER.ORGANIZATION_ID` names it; linking and unlinking write no admin event.
//!
//! Invitations (`members/invite-user`, `members/invite-existing-user`, `invitations`) are
//! [`super::organization_invitations`].

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::roles::{java_cmp, like, paginate};
use super::users::{int_param, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{Class, Json, Shape};
use crate::realm::Realm;
use crate::store::{self, Write};
use crate::users::User;

static STRINGS: Shape = Shape::Str;
static STRING_LIST: Shape = Shape::List(&STRINGS);
static DOMAIN: Shape = Shape::Class(&DOMAIN_REP);

/// `OrganizationDomainRepresentation`.
static DOMAIN_REP: Class = Class {
    name: "OrganizationDomainRepresentation",
    properties: &[("name", Shape::Str), ("verified", Shape::Bool)],
};

/// `OrganizationRepresentation`, properties in declaration order. `members` and `identityProviders` are bound
/// loosely: this slice reads neither.
pub(crate) static ORGANIZATION_REP: Class = Class {
    name: "OrganizationRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("alias", Shape::Str),
        ("enabled", Shape::Bool),
        ("description", Shape::Str),
        ("redirectUrl", Shape::Str),
        ("attributes", Shape::Map(&STRING_LIST)),
        ("domains", Shape::List(&DOMAIN)),
        ("members", Shape::Any),
        ("identityProviders", Shape::Any),
    ],
};

/// `MembershipType`.
const UNMANAGED: &str = "UNMANAGED";
const MANAGED: &str = "MANAGED";

/// `GroupModel.Type.ORGANIZATION`.
const ORGANIZATION_GROUP: i64 = 1;

/// One stored organization (`OrganizationEntity`).
#[derive(Debug, Clone)]
pub(super) struct Org {
    pub(super) id: String,
    group_id: String,
    pub(super) name: String,
    alias: String,
    enabled: bool,
    description: Option<String>,
    pub(super) redirect_url: Option<String>,
}

fn row_to_org(r: crate::realm::Row<'_>) -> Org {
    Org {
        id: r.str("id").to_owned(),
        group_id: r.str("group_id").to_owned(),
        name: r.str("name").to_owned(),
        alias: r.str("alias").to_owned(),
        enabled: match r.value("enabled") {
            Value::Bool(b) => *b,
            Value::String(s) => s.eq_ignore_ascii_case("true"),
            _ => false,
        },
        description: r.opt("description").map(str::to_owned),
        redirect_url: r.opt("redirect_url").map(str::to_owned),
    }
}

/// `OrganizationProvider.isEnabled`: the realm's `organizationsEnabled`.
fn enabled(target: &Realm) -> bool {
    target
        .attribute("organizationsEnabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `Organizations.checkEnabled`.
fn check_enabled(target: &Realm) -> Result<(), Response> {
    if enabled(target) {
        Ok(())
    } else {
        Err(error_message_in(
            Some(target),
            404,
            "Organizations not enabled for this realm.",
        ))
    }
}

/// The realm's organizations, ordered by name in the store's collation (`ORDER BY name`).
async fn load_all(target: &Realm) -> Result<Vec<Org>, String> {
    let rows = store::backend()
        .select("org", &[("realm_id", json!(target.id))])
        .await?;
    let mut orgs: Vec<Org> = rows.iter().map(row_to_org).collect();
    crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut orgs, |o| o.name.as_str())
    })
    .await?;
    Ok(orgs)
}

/// `getById`: `None` for an id of no organization of the realm.
async fn load(target: &Realm, id: &str) -> Result<Option<Org>, String> {
    let rows = store::backend()
        .select("org", &[("id", json!(id)), ("realm_id", json!(target.id))])
        .await?;
    Ok(rows.first().map(row_to_org))
}

/// The domains of `orgs` as (organization id, name, verified), by organization, each one's in physical order: read by
/// organization rather than the whole table; the callers only ask whether one matches.
async fn domains_of_orgs(orgs: &[Org]) -> Result<Vec<(String, String, bool)>, String> {
    let mut out = Vec::new();
    for o in orgs {
        out.extend(
            crate::stack::debug_boxed(|| domains_of(&o.id))
                .await?
                .into_iter()
                .map(|(n, v)| (o.id.clone(), n, v)),
        );
    }
    Ok(out)
}

/// The domains of one organization as (name, verified).
async fn domains_of(org_id: &str) -> Result<Vec<(String, bool)>, String> {
    let rows = store::backend()
        .select("org_domain", &[("org_id", json!(org_id))])
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.str("name").to_owned(),
                r.value("verified").as_bool().unwrap_or(false),
            )
        })
        .collect())
}

/// The internal group's attributes (`GroupAdapter.getAttributes`), names in first-stored order, values in stored
/// order.
async fn attributes_of(group_id: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    let rows = store::backend()
        .select("group_attribute", &[("group_id", json!(group_id))])
        .await?;
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for r in rows.iter() {
        let (name, value) = (
            r.str("name").to_owned(),
            r.opt("value").unwrap_or("").to_owned(),
        );
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some((_, vs)) => vs.push(value),
            None => out.push((name, vec![value])),
        }
    }
    Ok(out)
}

/// `ModelToRepresentation.toRepresentation(OrganizationModel, brief)` as `JsonSerialization` writes it: `attributes`
/// only in the full form, `domains` only when there are some (ordered by name).
fn org_json(
    org: &Org,
    domains: &[(String, bool)],
    attributes: Option<&[(String, Vec<String>)]>,
) -> String {
    let mut parts = vec![
        format!("\"id\":{}", json_string(&org.id)),
        format!("\"name\":{}", json_string(&org.name)),
        format!("\"alias\":{}", json_string(&org.alias)),
        // `isEnabled`: `provider.isEnabled() && entity.isEnabled()`; the provider is enabled wherever this is reached.
        format!("\"enabled\":{}", org.enabled),
    ];
    if let Some(d) = &org.description {
        parts.push(format!("\"description\":{}", json_string(d)));
    }
    if let Some(u) = &org.redirect_url {
        parts.push(format!("\"redirectUrl\":{}", json_string(u)));
    }
    if let Some(attrs) = attributes {
        let items: Vec<String> = attrs
            .iter()
            .map(|(k, vs)| {
                let vs: Vec<String> = vs.iter().map(|v| json_string(v)).collect();
                format!("{}:[{}]", json_string(k), vs.join(","))
            })
            .collect();
        parts.push(format!("\"attributes\":{{{}}}", items.join(",")));
    }
    if !domains.is_empty() {
        let mut sorted: Vec<&(String, bool)> = domains.iter().collect();
        sorted.sort_by(|a, b| java_cmp(&a.0, &b.0));
        let items: Vec<String> = sorted
            .iter()
            .map(|(n, v)| format!("{{\"name\":{},\"verified\":{v}}}", json_string(n)))
            .collect();
        parts.push(format!("\"domains\":[{}]", items.join(",")));
    }
    format!("{{{}}}", parts.join(","))
}

/// The representation of a stored organization, brief or full.
async fn representation(org: &Org, brief: bool) -> Result<String, String> {
    let domains = crate::stack::debug_boxed(|| domains_of(&org.id)).await?;
    let attributes = if brief {
        None
    } else {
        Some(crate::stack::debug_boxed(|| attributes_of(&org.group_id)).await?)
    };
    Ok(org_json(org, &domains, attributes.as_deref()))
}

/// The realm's organizations as `ExportUtils.exportRealm` writes them (a full export, the `organization` feature on):
/// each `toRepresentation(model, false)`, then its members by username (`getMembersStream`, `ORDER BY username`) as
/// `MemberRepresentation`s holding only `username` and `membershipType`, then its brokers (`getIdentityProviders`)
/// as `IdentityProviderRepresentation`s holding only the alias (Jackson adds the class's `enabled` and `config`
/// defaults). `OrganizationAdapter.isEnabled` is the realm's `organizationsEnabled` and the organization's own.
pub(crate) async fn export_representations(target: &Realm) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for org in crate::stack::debug_boxed(|| load_all(target)).await? {
        let mut shown = org.clone();
        shown.enabled = org.enabled && enabled(target);
        let text = crate::stack::debug_boxed(|| representation(&shown, false)).await?;
        let Ok(Value::Object(mut rep)) = serde_json::from_str::<Value>(&text) else {
            return Err(format!("organization {} has no representation", org.id));
        };
        let mut members: Vec<(String, String)> = Vec::new();
        for (user, kind) in crate::stack::debug_boxed(|| member_users(target, &org)).await? {
            members.push((user.username, kind));
        }
        crate::stack::debug_boxed(|| {
            crate::storage::collation::sort_by_key(&mut members, |(name, _)| name.as_str())
        })
        .await?;
        if !members.is_empty() {
            let list = members
                .into_iter()
                .map(|(username, kind)| json!({"username": username, "membershipType": kind}))
                .collect();
            rep.insert("members".into(), Value::Array(list));
        }
        let brokers: Vec<Value> = brokers(target, &org)
            .map(|i| json!({"alias": i.alias, "enabled": true, "config": {}}))
            .collect();
        if !brokers.is_empty() {
            rep.insert("identityProviders".into(), Value::Array(brokers));
        }
        out.push(Value::Object(rep));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// The bound body
// ---------------------------------------------------------------------------------------------------------------

/// A bound `OrganizationRepresentation`, as its setters leave it.
struct Body {
    id: Option<String>,
    name: Option<String>,
    alias: Option<String>,
    /// A primitive `boolean` initialised to `true`; a JSON `null` leaves `false`.
    enabled: bool,
    description: Option<String>,
    redirect_url: Option<String>,
    /// `null` when absent.
    attributes: Option<Vec<(String, Vec<String>)>>,
    /// `Set<OrganizationDomainRepresentation>` (equal by name, first kept), `None` when absent or `null`.
    domains: Option<Vec<(Option<String>, bool)>>,
    /// The other members as bound, for the event representation.
    members: Option<Json>,
    identity_providers: Option<Json>,
}

fn text(v: &Json) -> Option<String> {
    match v {
        Json::Null => None,
        Json::String(s) => Some(s.clone()),
        Json::Bool(b) => Some(b.to_string()),
        Json::Number(n) => Some(n.clone()),
        other => Some(other.to_text()),
    }
}

/// Jackson's coercion into a primitive `boolean`.
fn boolean(v: &Json) -> bool {
    match v {
        Json::Bool(b) => *b,
        Json::Number(n) => n.parse::<f64>().is_ok_and(|f| f != 0.0),
        Json::String(s) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    }
}

impl Body {
    fn from(root: &Json) -> Body {
        let members = root.members().unwrap_or_default();
        // Setters run in document order: the last occurrence of a property wins.
        let last = |name: &str| {
            members
                .iter()
                .rev()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
        };
        let string = |name: &str| last(name).and_then(text);
        let attributes = match last("attributes") {
            Some(Json::Object(entries)) => {
                let mut out: Vec<(String, Vec<String>)> = Vec::new();
                for (k, v) in entries {
                    let values: Vec<String> = match v {
                        Json::Array(items) => items
                            .iter()
                            .map(|i| text(i).unwrap_or_else(|| "null".into()))
                            .collect(),
                        _ => Vec::new(),
                    };
                    match out.iter_mut().find(|(x, _)| x == k) {
                        Some((_, vs)) => *vs = values,
                        None => out.push((k.clone(), values)),
                    }
                }
                Some(out)
            }
            _ => None,
        };
        let domains = match last("domains") {
            Some(Json::Array(items)) => {
                let mut out: Vec<(Option<String>, bool)> = Vec::new();
                for item in items {
                    let Some(m) = item.members() else { continue };
                    let field = |n: &str| m.iter().rev().find(|(k, _)| k == n).map(|(_, v)| v);
                    let name = field("name").and_then(text);
                    let verified = field("verified").is_some_and(boolean);
                    if name.is_some() && out.iter().any(|(n, _)| *n == name) {
                        continue;
                    }
                    out.push((name, verified));
                }
                Some(out)
            }
            _ => None,
        };
        Body {
            id: string("id"),
            name: string("name"),
            alias: string("alias"),
            enabled: last("enabled").is_none_or(boolean),
            description: string("description"),
            redirect_url: string("redirectUrl"),
            attributes,
            domains,
            members: last("members")
                .filter(|v| !matches!(v, Json::Null))
                .cloned(),
            identity_providers: last("identityProviders")
                .filter(|v| !matches!(v, Json::Null))
                .cloned(),
        }
    }

    /// `JsonSerialization.writeValueAsString(rep)` for the admin event (`NON_NULL`; `enabled` always).
    fn event_json(&self) -> String {
        let mut parts = Vec::new();
        let mut put = |name: &str, value: Option<String>| {
            if let Some(v) = value {
                parts.push(format!("\"{name}\":{v}"));
            }
        };
        put("id", self.id.as_deref().map(json_string));
        put("name", self.name.as_deref().map(json_string));
        put("alias", self.alias.as_deref().map(json_string));
        put("enabled", Some(self.enabled.to_string()));
        put("description", self.description.as_deref().map(json_string));
        put("redirectUrl", self.redirect_url.as_deref().map(json_string));
        put(
            "attributes",
            self.attributes.as_ref().map(|attrs| {
                let items: Vec<String> = attrs
                    .iter()
                    .map(|(k, vs)| {
                        let vs: Vec<String> = vs.iter().map(|v| json_string(v)).collect();
                        format!("{}:[{}]", json_string(k), vs.join(","))
                    })
                    .collect();
                format!("{{{}}}", items.join(","))
            }),
        );
        put(
            "domains",
            self.domains.as_ref().map(|ds| {
                let mut sorted: Vec<&(Option<String>, bool)> = ds.iter().collect();
                sorted.sort_by(|a, b| {
                    java_cmp(a.0.as_deref().unwrap_or(""), b.0.as_deref().unwrap_or(""))
                });
                let items: Vec<String> = sorted
                    .iter()
                    .map(|(n, v)| match n {
                        Some(n) => format!("{{\"name\":{},\"verified\":{v}}}", json_string(n)),
                        None => format!("{{\"verified\":{v}}}"),
                    })
                    .collect();
                format!("[{}]", items.join(","))
            }),
        );
        put("members", self.members.as_ref().map(Json::to_text));
        put(
            "identityProviders",
            self.identity_providers.as_ref().map(Json::to_text),
        );
        format!("{{{}}}", parts.join(","))
    }

    /// The domains `RepresentationToModel.toModel` sets: non-blank names.
    fn model_domains(&self) -> Vec<(String, bool)> {
        self.domains
            .iter()
            .flatten()
            .filter_map(|(n, v)| {
                n.as_ref()
                    .filter(|n| !n.trim().is_empty())
                    .map(|n| (n.clone(), *v))
            })
            .collect()
    }
}

/// The bound body, `Ok(None)` for no content or `null`.
fn bind(request: &Request) -> Result<Option<Body>, Response> {
    Ok(super::clients::bind(request, &ORGANIZATION_REP)?.map(|root| Body::from(&root)))
}

// ---------------------------------------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------------------------------------

/// `ReservedCharValidator.validateNoSpace`: the message of the first failure, logged at WARN.
fn reserved_char(s: &str) -> Option<String> {
    let message = if s
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
    {
        "Empty Space not allowed.".to_owned()
    } else {
        super::realm_input::reserved_char(s)?
    };
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.utils.ReservedCharValidator",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &message,
    });
    Some(message)
}

/// `OrganizationEntity.setRedirectUrl`: an empty URL is stored as null (on create and update alike); the admin
/// event keeps the bound representation.
fn stored_redirect_url(url: Option<&str>) -> Option<String> {
    url.filter(|u| !u.is_empty()).map(str::to_owned)
}

/// `OrganizationsValidation.validateUrl`: `BuiltinValidators.uriValidator()` with its defaults (http and https,
/// fragments allowed, a valid URL required); null and empty pass.
fn valid_url(url: Option<&str>) -> bool {
    let Some(url) = url.filter(|u| !u.is_empty()) else {
        return true;
    };
    use crate::java::uri as java_uri;
    match java_uri::parse(url) {
        Err(_) => false,
        Ok(uri) => {
            if uri
                .scheme
                .as_deref()
                .is_some_and(|s| s != "http" && s != "https")
            {
                return false;
            }
            java_uri::to_url_problem(url, &uri).is_none()
        }
    }
}

/// `OrganizationAdapter.validateDomain`: a valid e-mail domain not linked to another organization of the realm.
fn domain_problem(
    target: &Realm,
    org_id: &str,
    name: &str,
    linked: &[(String, String)],
) -> Option<String> {
    if name.trim().is_empty() || !crate::user_profile::valid_email(&format!("nouser@{name}"), 64) {
        return Some(format!("The specified domain is invalid: {name}"));
    }
    let lower = name.to_lowercase();
    if linked.iter().any(|(o, d)| *d == lower && o != org_id) {
        return Some(format!(
            "Domain {name} is already linked to another organization in realm {}",
            target.name
        ));
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------------------------------------------

fn attribute_insert(group: &str, name: &str, value: &str) -> Write {
    Write::Insert {
        table: "group_attribute",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("name", json!(name)),
            ("value", json!(value)),
            ("group_id", json!(group)),
        ],
    }
}

/// `OrganizationAdapter.setAttributes`: names no longer given removed, every given one set (`GroupAdapter.setAttribute`
/// removes its rows and adds one per value).
fn attribute_writes(
    group: &str,
    current: &[(String, Vec<String>)],
    given: &[(String, Vec<String>)],
) -> Vec<Write> {
    let mut writes = Vec::new();
    let delete = |name: &str| Write::Delete {
        table: "group_attribute",
        key: vec![("group_id", json!(group)), ("name", json!(name))],
    };
    for (k, _) in current
        .iter()
        .filter(|(k, _)| !given.iter().any(|(g, _)| g == k))
    {
        writes.push(delete(k));
    }
    for (k, vs) in given {
        writes.push(delete(k));
        for v in vs {
            writes.push(attribute_insert(group, k, v));
        }
    }
    writes
}

/// `OrganizationAdapter.setDomains`: existing domains kept (their `verified` updated), missing ones removed, new ones
/// added; each given domain validated first. `Err` is the 400 message.
fn domain_writes(
    target: &Realm,
    org_id: &str,
    current: &[(String, bool)],
    given: &[(String, bool)],
    linked: &[(String, String)],
) -> Result<Vec<Write>, String> {
    for (name, _) in given {
        if let Some(problem) = domain_problem(target, org_id, name, linked) {
            return Err(problem);
        }
    }
    let mut writes = Vec::new();
    for (name, verified) in current {
        match given.iter().find(|(n, _)| n == name) {
            Some((_, v)) if v != verified => writes.push(Write::Update {
                table: "org_domain",
                key: vec![("org_id", json!(org_id)), ("name", json!(name))],
                set: vec![("verified", json!(v))],
            }),
            Some(_) => {}
            None => writes.push(Write::Delete {
                table: "org_domain",
                key: vec![("org_id", json!(org_id)), ("name", json!(name))],
            }),
        }
    }
    for (name, verified) in given
        .iter()
        .filter(|(n, _)| !current.iter().any(|(c, _)| c == n))
    {
        writes.push(Write::Insert {
            table: "org_domain",
            values: vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("name", json!(name)),
                ("verified", json!(verified)),
                ("org_id", json!(org_id)),
            ],
        });
    }
    Ok(writes)
}

/// The realm's stored domains as (organization id, lower-cased name), for `getByDomainName`.
async fn linked_domains(target: &Realm) -> Result<Vec<(String, String)>, String> {
    let orgs = crate::stack::debug_boxed(|| load_all(target)).await?;
    Ok(crate::stack::debug_boxed(|| domains_of_orgs(&orgs))
        .await?
        .into_iter()
        .map(|(o, n, _)| (o, n))
        .collect())
}

// ---------------------------------------------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------------------------------------------

/// A method the matched resource does not have.
fn unmatched(target: &Realm, _method: &str) -> Response {
    error(Some(target), 405, METHOD_NOT_ALLOWED)
}

/// Everything under `/admin/realms/{realm}/organizations`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.trim_end_matches('/')
            .split('/')
            .map(crate::realm::http::percent_decode)
            .collect()
    };
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    match (segs.as_slice(), method) {
        ([], "GET") => crate::stack::debug_boxed(|| search(request, auth, target)).await,
        ([], "POST") => crate::stack::debug_boxed(|| create(request, auth, target)).await,
        ([], _) => unmatched(target, method),
        (["count"], "GET") => crate::stack::debug_boxed(|| count(request, auth, target)).await,
        // `OrganizationsResource.getOrganizations`: no permission or feature check of its own.
        (["members", member, "organizations"], "GET") => {
            crate::stack::debug_boxed(|| organizations_of(request, target, member)).await
        }
        ([id, tail @ ..], _) => {
            // `OrganizationsResource.get` (the `{org-id}` locator): what it throws keeps its metrics template.
            let thrown = |r: Response| r.thrown_by("OrganizationsResource", "{org-id}");
            let p = auth.on(target);
            if let Err(r) = p.require(p.can_manage_realm()) {
                return thrown(r);
            }
            if let Err(r) = check_enabled(target) {
                return thrown(r);
            }
            if id.trim().is_empty() {
                return thrown(error_message_in(Some(target), 400, "Id cannot be null."));
            }
            let org = match crate::stack::debug_boxed(|| load(target, id)).await {
                Ok(Some(o)) => o,
                Ok(None) => {
                    return thrown(error_message_in(
                        Some(target),
                        404,
                        "Organization not found.",
                    ));
                }
                Err(e) => return thrown(server_error(&e)),
            };
            // `session.getContext().setOrganization(organizationModel)`: the MDC's `org` is the alias
            // (`OrganizationsResource.java:186`).
            crate::logging::mdc_request_put("org", Some(&org.alias));
            if let Some(r) = super::consumes::refused(
                request,
                Some(target),
                super::consumes::Scope::Organization,
                tail,
            ) {
                return r;
            }
            match (tail, method) {
                ([], "GET") => {
                    match crate::stack::debug_boxed(|| representation(&org, false)).await {
                        Ok(j) => entity(Some(target), j),
                        Err(e) => server_error(&e),
                    }
                }
                ([], "PUT") => {
                    crate::stack::debug_boxed(|| update(request, auth, target, &org)).await
                }
                ([], "DELETE") => {
                    crate::stack::debug_boxed(|| delete(request, auth, target, &org)).await
                }
                ([], _) => unmatched(target, method),
                (["members", rest @ ..], _) => {
                    crate::stack::debug_boxed(|| members(request, auth, target, &org, rest, method))
                        .await
                }
                (["invitations", rest @ ..], _) => {
                    crate::stack::debug_boxed(|| {
                        super::organization_invitations::handle(
                            request, auth, target, &org, rest, method,
                        )
                    })
                    .await
                }
                (["identity-providers", rest @ ..], _) => {
                    crate::stack::debug_boxed(|| {
                        identity_providers(request, target, &org, rest, method)
                    })
                    .await
                }
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
    }
}

/// `briefRepresentation` (`@DefaultValue("true") boolean`): only `true` (any case) is true once given.
fn brief_param(request: &Request) -> bool {
    super::realms::query_param(request, "briefRepresentation")
        .is_none_or(|v| v.eq_ignore_ascii_case("true"))
}

/// What a search selects: `q` attributes when non-blank, otherwise `search` (name or domain) and `exact`.
enum Filter {
    Attributes(Vec<(String, String)>),
    Text(Option<String>, bool),
}

fn filter(request: &Request) -> Filter {
    let q = super::realms::query_param(request, "q");
    match q.filter(|q| !q.trim().is_empty()) {
        Some(q) => Filter::Attributes(super::users::query_fields(&q)),
        None => Filter::Text(
            super::realms::query_param(request, "search"),
            super::realms::query_param(request, "exact")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        ),
    }
}

/// The organizations `filter` selects, ordered by name.
async fn matching(target: &Realm, filter: &Filter) -> Result<Vec<Org>, String> {
    let orgs = crate::stack::debug_boxed(|| load_all(target)).await?;
    match filter {
        Filter::Text(search, exact) => {
            let Some(search) = search.as_deref().filter(|s| !s.trim().is_empty()) else {
                return Ok(orgs);
            };
            let domains = crate::stack::debug_boxed(|| domains_of_orgs(&orgs)).await?;
            let lower = search.to_lowercase();
            let pattern = format!("%{lower}%");
            Ok(orgs
                .into_iter()
                .filter(|o| {
                    let mut names = domains
                        .iter()
                        .filter(|(id, _, _)| *id == o.id)
                        .map(|(_, n, _)| n);
                    if *exact {
                        o.name == search || names.any(|n| n == search)
                    } else {
                        like(&o.name.to_lowercase(), &pattern) || names.any(|n| like(n, &pattern))
                    }
                })
                .collect())
        }
        Filter::Attributes(fields) => {
            // `SearchQueryUtils.getFields` builds a `HashMap`: the last value of a repeated key counts.
            let mut wanted: Vec<(String, String)> = Vec::new();
            for (k, v) in fields {
                wanted.retain(|(x, _)| x != k);
                wanted.push((k.clone(), v.clone()));
            }
            let mut out = Vec::new();
            for o in orgs {
                let attrs = crate::stack::debug_boxed(|| attributes_of(&o.group_id)).await?;
                let all = wanted
                    .iter()
                    .filter(|(k, _)| !k.trim().is_empty())
                    .all(|(k, v)| {
                        if k == "alias" {
                            o.alias == *v
                        } else {
                            attrs.iter().any(|(n, vs)| n == k && vs.contains(v))
                        }
                    });
                if all {
                    out.push(o);
                }
            }
            Ok(out)
        }
    }
}

/// `GET organizations`.
async fn search(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    if let Err(r) = check_enabled(target) {
        return r;
    }
    let brief = brief_param(request);
    let orgs = match matching(target, &filter(request)).await {
        Ok(o) => o,
        Err(e) => return server_error(&e),
    };
    let orgs = paginate(orgs, Some(first.unwrap_or(0)), Some(max.unwrap_or(10)));
    let mut items = Vec::new();
    for o in &orgs {
        match crate::stack::debug_boxed(|| representation(o, brief)).await {
            Ok(j) => items.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET organizations/count`.
async fn count(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    if let Err(r) = check_enabled(target) {
        return r;
    }
    match matching(target, &filter(request)).await {
        Ok(o) => entity(Some(target), o.len().to_string()),
        Err(e) => server_error(&e),
    }
}

/// `POST organizations`.
async fn create(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match bind(request) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    if let Err(r) = check_enabled(target) {
        return r;
    }
    let Some(mut body) = body else {
        return error_message_in(Some(target), 400, "Organization cannot be null.");
    };
    if let Some(m) = body.alias.as_deref().and_then(reserved_char) {
        return error(
            Some(target),
            400,
            format!(r#"{{"error":{}}}"#, json_string(&m)),
        );
    }
    if !valid_url(body.redirect_url.as_deref()) {
        return error_message_in(Some(target), 400, "Organization redirect URL is not valid.");
    }
    // `JpaOrganizationProvider.create(name, alias)`.
    let name = match body.name.as_deref() {
        Some(n) if !n.trim().is_empty() => n.to_owned(),
        _ => return error_message_in(Some(target), 400, "Name can not be null"),
    };
    let alias = match body.alias.as_deref() {
        Some(a) if !a.trim().is_empty() => a.to_owned(),
        _ => {
            if reserved_char(&name).is_some() {
                return error_message_in(
                    Some(target),
                    400,
                    "Name contains a reserved character and cannot be used as alias",
                );
            }
            name.clone()
        }
    };
    let orgs = match crate::stack::debug_boxed(|| load_all(target)).await {
        Ok(o) => o,
        Err(e) => return server_error(&e),
    };
    if orgs.iter().any(|o| o.name == name) {
        return error_message_in(
            Some(target),
            409,
            "A organization with the same name already exists.",
        );
    }
    if orgs.iter().any(|o| o.alias == alias) {
        return error_message_in(
            Some(target),
            409,
            "A organization with the same alias already exists",
        );
    }
    let id = crate::crypto::uuid_v4();
    let group_id = crate::crypto::uuid_v4();
    let mut writes = vec![Write::Insert {
        table: "keycloak_group",
        values: vec![
            ("id", json!(group_id)),
            ("name", json!(id)),
            ("parent_group", json!(super::groups::TOP_PARENT)),
            ("realm_id", json!(target.id)),
            ("type", json!(ORGANIZATION_GROUP)),
            ("description", Value::Null),
        ],
    }];
    // `RepresentationToModel.toModel(rep, model)` on the new organization: name and alias are already the given ones.
    let org = Org {
        id: id.clone(),
        group_id: group_id.clone(),
        name,
        alias,
        enabled: body.enabled,
        description: body.description.clone(),
        redirect_url: stored_redirect_url(body.redirect_url.as_deref()),
    };
    writes.push(Write::Insert {
        table: "org",
        values: vec![
            ("id", json!(org.id)),
            ("enabled", json!(org.enabled)),
            ("realm_id", json!(target.id)),
            ("group_id", json!(org.group_id)),
            ("name", json!(org.name)),
            (
                "description",
                org.description.clone().map_or(Value::Null, Value::String),
            ),
            ("alias", json!(org.alias)),
            (
                "redirect_url",
                org.redirect_url.clone().map_or(Value::Null, Value::String),
            ),
        ],
    });
    if let Some(attrs) = &body.attributes {
        writes.extend(attribute_writes(&group_id, &[], attrs));
    }
    let linked = match crate::stack::debug_boxed(|| linked_domains(target)).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    match domain_writes(target, &id, &[], &body.model_domains(), &linked) {
        Ok(w) => writes.extend(w),
        Err(m) => return error_message_in(Some(target), 400, &m),
    }
    body.id = Some(id.clone());
    let path = format!("{}/{id}", relative_path(request, target));
    let ev = event(
        request,
        auth,
        target,
        "ORGANIZATION",
        Operation::Create,
        &path,
    )
    .representation(body.event_json());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::security_headers_only(
        Response::new(201).header("Location", super::location::below(request, &id)),
        request,
    )
}

/// `PUT organizations/{id}`.
async fn update(request: &Request, auth: &AdminAuth, target: &Realm, org: &Org) -> Response {
    let body = match bind(request) {
        Ok(Some(b)) => b,
        // `organizationRep.getName()` on a null representation.
        Ok(None) => return server_error("java.lang.NullPointerException"),
        Err(r) => return r,
    };
    let orgs = match crate::stack::debug_boxed(|| load_all(target)).await {
        Ok(o) => o,
        Err(e) => return server_error(&e),
    };
    // `provider.getAllStream(name, true, -1, -1)`: a blank name matches every organization.
    if body.name.as_deref() != Some(org.name.as_str()) {
        let taken = match body.name.as_deref().filter(|n| !n.trim().is_empty()) {
            None => !orgs.is_empty(),
            Some(n) => match matching(target, &Filter::Text(Some(n.to_owned()), true)).await {
                Ok(m) => !m.is_empty(),
                Err(e) => return server_error(&e),
            },
        };
        if taken {
            return error_message_in(
                Some(target),
                409,
                "A organization with the same name already exists.",
            );
        }
    }
    if !valid_url(body.redirect_url.as_deref()) {
        return error_message_in(Some(target), 400, "Organization redirect URL is not valid.");
    }
    // `toModel`: the name first, then `setAlias` (blank means the new name), which refuses any change.
    let name = body.name.clone().unwrap_or_default();
    let alias = match body.alias.as_deref() {
        Some(a) if !a.trim().is_empty() => a.to_owned(),
        _ => name.clone(),
    };
    if alias != org.alias && !org.alias.trim().is_empty() {
        return error_message_in(Some(target), 400, "Cannot change the alias");
    }
    let mut writes = vec![Write::Update {
        table: "org",
        key: vec![("id", json!(org.id))],
        set: vec![
            ("name", json!(name)),
            ("enabled", json!(body.enabled)),
            (
                "redirect_url",
                stored_redirect_url(body.redirect_url.as_deref())
                    .map_or(Value::Null, Value::String),
            ),
            (
                "description",
                body.description.clone().map_or(Value::Null, Value::String),
            ),
        ],
    }];
    if let Some(attrs) = &body.attributes {
        let current = match crate::stack::debug_boxed(|| attributes_of(&org.group_id)).await {
            Ok(a) => a,
            Err(e) => return server_error(&e),
        };
        writes.extend(attribute_writes(&org.group_id, &current, attrs));
    }
    let (current, linked) = match (
        crate::stack::debug_boxed(|| domains_of(&org.id)).await,
        crate::stack::debug_boxed(|| linked_domains(target)).await,
    ) {
        (Ok(c), Ok(l)) => (c, l),
        (Err(e), _) | (_, Err(e)) => return server_error(&e),
    };
    let given = body.model_domains();
    match domain_writes(target, &org.id, &current, &given, &linked) {
        Ok(w) => writes.extend(w),
        Err(m) => return error_message_in(Some(target), 400, &m),
    }
    // `setDomains`: a broker of the organization assigned to a removed domain loses its `kc.org.domain`.
    for (name, _) in current
        .iter()
        .filter(|(c, _)| !given.iter().any(|(n, _)| n == c))
    {
        for idp in
            brokers(target, org).filter(|i| i.config(DOMAIN_ATTRIBUTE) == Some(name.as_str()))
        {
            writes.push(domain_config_delete(&idp.internal_id));
        }
    }
    let ev = event(
        request,
        auth,
        target,
        "ORGANIZATION",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(body.event_json());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// The membership rows of an organization's group as (user id, membership type), in physical order.
pub(super) async fn memberships(org: &Org) -> Result<Vec<(String, String)>, String> {
    crate::stack::debug_boxed(|| group_memberships(&org.group_id)).await
}

/// The membership rows of the group `group_id` as (user id, membership type), in physical order.
async fn group_memberships(group_id: &str) -> Result<Vec<(String, String)>, String> {
    let rows = store::backend()
        .select("user_group_membership", &[("group_id", json!(group_id))])
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.str("user_id").to_owned(),
                r.str("membership_type").to_owned(),
            )
        })
        .collect())
}

/// `JpaOrganizationProvider.removeMember` for one member: a managed member is removed as a user, an unmanaged one
/// leaves the group.
async fn member_removal_writes(
    group_id: &str,
    user_id: &str,
    kind: &str,
) -> Result<Vec<Write>, String> {
    if kind == MANAGED {
        return crate::stack::debug_boxed(|| super::users::removal_writes(user_id)).await;
    }
    Ok(vec![Write::Delete {
        table: "user_group_membership",
        key: vec![("group_id", json!(group_id)), ("user_id", json!(user_id))],
    }])
}

/// `JpaOrganizationProvider.remove(organization)` for the organization `org_id` whose internal group is `group_id`:
/// each member removed (a managed one as a user, an unmanaged one from the group), the internal group, the identity
/// providers unlinked, then the invitations, domains and the organization.
///
/// A managed member goes through `session.users().removeUser`, not `UserManager.removeUser`, so no
/// `UserRemovedEvent` is published: its login failures and its authorization objects stay (oracle-checked, 0609).
pub(crate) async fn removal_writes(org_id: &str, group_id: &str) -> Result<Vec<Write>, String> {
    let mut writes = Vec::new();
    for (user, kind) in crate::stack::debug_boxed(|| group_memberships(group_id)).await? {
        writes.extend(
            crate::stack::debug_boxed(|| member_removal_writes(group_id, &user, &kind)).await?,
        );
    }
    // `groupProvider.removeGroup` of the internal group.
    let by_group = |table: &'static str| Write::Delete {
        table,
        key: vec![("group_id", json!(group_id))],
    };
    writes.push(by_group("user_group_membership"));
    writes.push(by_group("fed_user_group_membership"));
    writes.push(by_group("realm_default_groups"));
    writes.push(by_group("group_role_mapping"));
    writes.push(by_group("group_attribute"));
    writes.push(Write::Delete {
        table: "keycloak_group",
        key: vec![("id", json!(group_id))],
    });
    // `removeIdentityProvider` for each linked provider: the link and its domain cleared.
    let idps = store::backend()
        .select("identity_provider", &[("organization_id", json!(org_id))])
        .await?;
    for idp in idps.iter() {
        writes.extend(unlink_writes(idp.str("internal_id")));
    }
    writes.push(Write::Delete {
        table: "org_invitation",
        key: vec![("organization_id", json!(org_id))],
    });
    writes.push(Write::Delete {
        table: "org_domain",
        key: vec![("org_id", json!(org_id))],
    });
    writes.push(Write::Delete {
        table: "org",
        key: vec![("id", json!(org_id))],
    });
    Ok(writes)
}

/// `DELETE organizations/{id}`: `JpaOrganizationProvider.remove`.
async fn delete(request: &Request, auth: &AdminAuth, target: &Realm, org: &Org) -> Response {
    let writes = match crate::stack::debug_boxed(|| removal_writes(&org.id, &org.group_id)).await {
        Ok(w) => w,
        Err(e) => return server_error(&e),
    };
    let ev = event(
        request,
        auth,
        target,
        "ORGANIZATION",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

// ---------------------------------------------------------------------------------------------------------------
// Members
// ---------------------------------------------------------------------------------------------------------------

/// `MemberRepresentation`: `ModelToRepresentation.toRepresentation(session, realm, user)` and the membership type.
fn member_json(target: &Realm, user: &User, kind: &str) -> String {
    let base = super::users::basic_representation(target, user);
    let head = base.strip_suffix('}').unwrap_or(&base);
    format!("{head},\"membershipType\":{}}}", json_string(kind))
}

/// `session.users().getUserById(realm, id)`.
async fn user_in(target: &Realm, id: &str) -> Result<Option<User>, String> {
    Ok(crate::stack::debug_boxed(|| crate::users::by_id_in(&target.id, id)).await?)
}

/// The organization's members with their membership type.
async fn member_users(target: &Realm, org: &Org) -> Result<Vec<(User, String)>, String> {
    let mut out = Vec::new();
    for (id, kind) in crate::stack::debug_boxed(|| memberships(org)).await? {
        if let Some(mut u) = crate::stack::debug_boxed(|| user_in(target, &id)).await? {
            // `ReadOnlyUserModelDelegate(user, false)`: a managed member of a disabled organization.
            if crate::stack::debug_boxed(|| super::users::read_only(target, &u)).await? {
                u.enabled = false;
            }
            out.push((u, kind));
        }
    }
    Ok(out)
}

/// `OrganizationMemberResource` under `organizations/{id}/members`.
async fn members(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
    rest: &[&str],
    method: &str,
) -> Response {
    match (rest, method) {
        ([], "GET") => crate::stack::debug_boxed(|| member_search(request, target, org)).await,
        ([], "POST") => crate::stack::debug_boxed(|| add_member(request, auth, target, org)).await,
        ([], _) => unmatched(target, method),
        (["invite-user"], "POST") => {
            crate::stack::debug_boxed(|| {
                super::organization_invitations::invite_user_request(request, auth, target, org)
            })
            .await
        }
        (["invite-existing-user"], "POST") => {
            crate::stack::debug_boxed(|| {
                super::organization_invitations::invite_existing_user(request, auth, target, org)
            })
            .await
        }
        (["count"], "GET") => match crate::stack::debug_boxed(|| member_users(target, org)).await {
            Ok(m) => entity(Some(target), m.len().to_string()),
            Err(e) => server_error(&e),
        },
        ([member], "GET" | "DELETE") => {
            if member.trim().is_empty() {
                return error_message_in(Some(target), 400, "id cannot be null");
            }
            // `getMember`: a user of the realm that is a member of this organization, else `NotFoundException`.
            let found = match crate::stack::debug_boxed(|| member_users(target, org)).await {
                Ok(m) => m.into_iter().find(|(u, _)| u.id == *member),
                Err(e) => return server_error(&e),
            };
            let Some((user, kind)) = found else {
                return error(Some(target), 404, NOT_FOUND);
            };
            if method == "GET" {
                return entity(Some(target), member_json(target, &user, &kind));
            }
            crate::stack::debug_boxed(|| remove_member(request, auth, target, org, &user, &kind))
                .await
        }
        ([_], _) => unmatched(target, method),
        ([member, "organizations"], "GET") => {
            crate::stack::debug_boxed(|| organizations_of(request, target, member)).await
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// `GET organizations/{id}/members`: `getMembersStream(organization, filters, exact, first, max)`.
async fn member_search(request: &Request, target: &Realm, org: &Org) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let search = super::realms::query_param(request, "search");
    let exact = super::realms::query_param(request, "exact")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let membership = match super::realms::query_param(request, "membershipType") {
        None => None,
        Some(t) => match t.to_uppercase().as_str() {
            k @ (MANAGED | UNMANAGED) => Some(k.to_owned()),
            // `MembershipType.valueOf` throws `IllegalArgumentException`.
            _ => {
                return server_error(&format!(
                    "java.lang.IllegalArgumentException: No enum constant \
                     org.keycloak.models.light.MembershipType.{}",
                    t.to_uppercase()
                ));
            }
        },
    };
    let mut users = match crate::stack::debug_boxed(|| member_users(target, org)).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    if let Some(s) = &search {
        let v = s.to_lowercase();
        let lower = |o: &Option<String>| o.as_deref().map(str::to_lowercase);
        users.retain(|(u, _)| {
            let email = u.email.clone();
            let (first_name, last_name) = (lower(&u.first_name), lower(&u.last_name));
            if exact {
                u.username == v
                    || email.as_deref() == Some(v.as_str())
                    || first_name.as_deref() == Some(v.as_str())
                    || last_name.as_deref() == Some(v.as_str())
            } else {
                let pattern = format!("%{v}%");
                like(&u.username, &pattern)
                    || email.as_deref().is_some_and(|e| like(e, &pattern))
                    || first_name.as_deref().is_some_and(|f| like(f, &pattern))
                    || last_name.as_deref().is_some_and(|l| like(l, &pattern))
            }
        });
    }
    if let Some(k) = &membership {
        users.retain(|(_, kind)| kind == k);
    }
    // `ORDER BY username`, in the store's collation.
    if let Err(e) = crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut users, |u| u.0.username.as_str())
    })
    .await
    {
        return server_error(&e);
    }
    let users = paginate(users, Some(first.unwrap_or(0)), Some(max.unwrap_or(10)));
    let items: Vec<String> = users
        .iter()
        .map(|(u, k)| member_json(target, u, k))
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `POST organizations/{id}/members`: the body is the user id, trimmed, one surrounding pair of quotes dropped.
async fn add_member(request: &Request, auth: &AdminAuth, target: &Realm, org: &Org) -> Response {
    let raw = String::from_utf8_lossy(&request.body);
    let trimmed = raw.trim();
    let id = trimmed.strip_prefix('"').unwrap_or(trimmed);
    let id = id.strip_suffix('"').unwrap_or(id);
    let user = match crate::stack::debug_boxed(|| user_in(target, id)).await {
        Ok(Some(u)) => u,
        Ok(None) => return error_message_in(Some(target), 400, "User does not exist"),
        Err(e) => return server_error(&e),
    };
    let current = match crate::stack::debug_boxed(|| memberships(org)).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    if current.iter().any(|(u, _)| *u == user.id) {
        return error_message_in(
            Some(target),
            409,
            "User is already a member of the organization.",
        );
    }
    let writes = vec![Write::Insert {
        table: "user_group_membership",
        values: vec![
            ("group_id", json!(org.group_id)),
            ("user_id", json!(user.id)),
            ("membership_type", json!(UNMANAGED)),
        ],
    }];
    let rep = match crate::stack::debug_boxed(|| representation(org, true)).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let ev = event(
        request,
        auth,
        target,
        "ORGANIZATION_MEMBERSHIP",
        Operation::Create,
        &relative_path(request, target),
    )
    .representation(rep)
    .detail("username", Some(&user.username))
    .detail("email", user.email.as_deref());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::security_headers_only(
        Response::new(201).header("Location", super::location::below(request, &user.id)),
        request,
    )
}

/// `DELETE organizations/{id}/members/{member-id}`.
async fn remove_member(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
    user: &User,
    kind: &str,
) -> Response {
    let writes =
        match crate::stack::debug_boxed(|| member_removal_writes(&org.group_id, &user.id, kind))
            .await
        {
            Ok(w) => w,
            Err(e) => return server_error(&e),
        };
    let rep = match crate::stack::debug_boxed(|| representation(org, true)).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let ev = event(
        request,
        auth,
        target,
        "ORGANIZATION_MEMBERSHIP",
        Operation::Delete,
        &relative_path(request, target),
    )
    .representation(rep)
    .detail("username", Some(&user.username))
    .detail("email", user.email.as_deref());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `GET .../members/{member-id}/organizations`: the organizations the user is a member of
/// (`JpaOrganizationProvider.getByMember`, membership order).
async fn organizations_of(request: &Request, target: &Realm, member: &str) -> Response {
    if member.trim().is_empty() {
        return error_message_in(Some(target), 400, "id cannot be null");
    }
    let user = match crate::stack::debug_boxed(|| user_in(target, member)).await {
        Ok(Some(u)) => u,
        Ok(None) => return error(Some(target), 404, NOT_FOUND),
        Err(e) => return server_error(&e),
    };
    let brief = brief_param(request);
    let rows = match store::backend()
        .select("user_group_membership", &[("user_id", json!(user.id))])
        .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let orgs = match crate::stack::debug_boxed(|| load_all(target)).await {
        Ok(o) => o,
        Err(e) => return server_error(&e),
    };
    let mut items = Vec::new();
    for m in rows.iter() {
        let Some(org) = orgs.iter().find(|o| o.group_id == m.str("group_id")) else {
            continue;
        };
        match crate::stack::debug_boxed(|| representation(org, brief)).await {
            Ok(j) => items.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_urls_validate_as_the_uri_validator_does() {
        assert!(valid_url(None));
        assert!(valid_url(Some("")));
        assert!(valid_url(Some("https://acme.com/r")));
        assert!(!valid_url(Some("not a url")));
        assert!(!valid_url(Some("ftp://acme.com")));
        assert!(!valid_url(Some("/relative")));
    }

    #[test]
    fn the_event_representation_keeps_the_given_properties() {
        let root = crate::json::bind(
            br#"{"name":"Acme","domains":[{"name":"b.org"},{"name":"a.org","verified":true},{"name":"b.org"}]}"#,
            &ORGANIZATION_REP,
        )
        .unwrap();
        let mut body = Body::from(&root);
        body.id = Some("x".into());
        assert_eq!(
            body.event_json(),
            r#"{"id":"x","name":"Acme","enabled":true,"domains":[{"name":"a.org","verified":true},{"name":"b.org","verified":false}]}"#
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Identity providers
// ---------------------------------------------------------------------------------------------------------------

/// `OrganizationModel.ORGANIZATION_DOMAIN_ATTRIBUTE`.
const DOMAIN_ATTRIBUTE: &str = "kc.org.domain";

/// `getByOrganization(orgId)`: the realm's user-authentication brokers linked to the organization, by alias.
fn brokers<'a>(
    target: &'a Realm,
    org: &'a Org,
) -> impl Iterator<Item = &'a crate::realm::idps::IdentityProvider> {
    use crate::realm::idps;
    let mut linked: Vec<&idps::IdentityProvider> = target
        .identity_providers
        .iter()
        .filter(|i| i.organization_id.as_deref() == Some(org.id.as_str()))
        .filter(|i| {
            // `IdentityProviderQuery.userAuthentication()`; social factories are user-authentication brokers.
            let types = idps::types(&i.provider_id);
            types.contains(&"USER_AUTHENTICATION")
                || (types.is_empty() && idps::known_provider(&i.provider_id))
        })
        .collect();
    linked.sort_by(|a, b| {
        java_cmp(
            a.alias.as_deref().unwrap_or(""),
            b.alias.as_deref().unwrap_or(""),
        )
    });
    linked.into_iter()
}

/// The `kc.org.domain` entry of a broker's configuration removed.
fn domain_config_delete(internal_id: &str) -> Write {
    Write::Delete {
        table: "identity_provider_config",
        key: vec![
            ("identity_provider_id", json!(internal_id)),
            ("name", json!(DOMAIN_ATTRIBUTE)),
        ],
    }
}

/// `JpaOrganizationProvider.removeIdentityProvider`: the link and the broker's domain cleared.
fn unlink_writes(internal_id: &str) -> Vec<Write> {
    vec![
        domain_config_delete(internal_id),
        Write::Update {
            table: "identity_provider",
            key: vec![("internal_id", json!(internal_id))],
            set: vec![("organization_id", Value::Null)],
        },
    ]
}

/// `OrganizationProvider.getById` as `RepresentationToModel.updateOrganizationBroker` uses it: the organization's
/// domain names, `Ok(None)` for no organization, `Err` for the `ModelException` of another realm's organization.
pub(super) async fn broker_organization_domains(
    target: &Realm,
    id: &str,
) -> Result<Option<Vec<String>>, String> {
    let rows = store::backend().select("org", &[("id", json!(id))]).await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    if row.str("realm_id") != target.id {
        return Err(format!(
            "Organization [{id}] does not belong to realm [{}]",
            target.id
        ));
    }
    Ok(Some(
        crate::stack::debug_boxed(|| domains_of(id))
            .await?
            .into_iter()
            .map(|(n, _)| n)
            .collect(),
    ))
}

/// `OrganizationIdentityProvidersResource` under `organizations/{id}/identity-providers`.
async fn identity_providers(
    request: &Request,
    target: &Realm,
    org: &Org,
    rest: &[&str],
    method: &str,
) -> Response {
    let flows = |id: &str| target.rows.flow_aliases.get(id).cloned();
    match (rest, method) {
        ([], "GET") => {
            let items: Result<Vec<String>, String> = brokers(target, org)
                .map(|i| crate::realm::idps::representation(i, &flows))
                .collect();
            match items {
                Ok(items) => entity(Some(target), format!("[{}]", items.join(","))),
                Err(e) => server_error(&e),
            }
        }
        ([], "POST") => crate::stack::debug_boxed(|| link(request, target, org)).await,
        ([], "DELETE") => error(Some(target), 404, NOT_FOUND),
        ([], _) => unmatched(target, method),
        ([alias], "GET") => {
            match target
                .identity_provider(alias)
                .filter(|i| i.organization_id.as_deref() == Some(org.id.as_str()))
            {
                Some(idp) => match crate::realm::idps::representation(idp, &flows) {
                    Ok(body) => entity(Some(target), body),
                    Err(e) => server_error(&e),
                },
                None => error_message_in(
                    Some(target),
                    404,
                    "Identity provider not associated with the organization",
                ),
            }
        }
        ([alias], "DELETE") => {
            let Some(idp) = target
                .identity_provider(alias)
                .filter(|i| i.organization_id.as_deref() == Some(org.id.as_str()))
            else {
                return error_message_in(
                    Some(target),
                    404,
                    "Identity provider not found with the given alias",
                );
            };
            if let Err(r) =
                crate::stack::debug_boxed(|| commit(target, unlink_writes(&idp.internal_id), None))
                    .await
            {
                return r;
            }
            super::no_content(request, Some(target))
        }
        ([_], "POST") => error(Some(target), 404, NOT_FOUND),
        ([_], _) => unmatched(target, method),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// `POST organizations/{id}/identity-providers`: the body is a broker's internal id or alias, trimmed, a leading and
/// a trailing quote dropped (`addIdentityProvider`, then `JpaOrganizationProvider.addIdentityProvider`).
async fn link(request: &Request, target: &Realm, org: &Org) -> Response {
    // `@Consumes(APPLICATION_JSON)`: refused by `consumes` before the request gets here.
    let raw = String::from_utf8_lossy(&request.body);
    let trimmed = raw.trim();
    let key = trimmed.strip_prefix('"').unwrap_or(trimmed);
    let key = key.strip_suffix('"').unwrap_or(key);
    let Some(idp) = target.identity_provider_by_id_or_alias(key) else {
        return error_message_in(
            Some(target),
            400,
            "Identity provider not found with the given alias",
        );
    };
    match idp.organization_id.as_deref() {
        Some(id) if id == org.id => error_message_in(
            Some(target),
            409,
            "Identity provider already associated to the organization",
        ),
        Some(_) => error_message_in(
            Some(target),
            400,
            "Identity provider already associated with a different organization",
        ),
        None => {
            let writes = vec![Write::Update {
                table: "identity_provider",
                key: vec![("internal_id", json!(idp.internal_id))],
                set: vec![("organization_id", json!(org.id))],
            }];
            if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, None)).await {
                return r;
            }
            super::no_content(request, Some(target))
        }
    }
}
