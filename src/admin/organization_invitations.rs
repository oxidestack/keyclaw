//! `OrganizationInvitationResource` (`services/.../organization/admin/resource/OrganizationInvitationResource.java`)
//! over `JpaInvitationManager` (`model/jpa/.../organization/jpa/JpaInvitationManager.java`) and the `ORG_INVITATION`
//! table (`jpa-changelog-26.5.0.xml`): `organizations/{id}/members/invite-user` and `invite-existing-user`, and
//! `organizations/{id}/invitations` (list, get, delete, resend), with their `ORGANIZATION_MEMBERSHIP` admin events.
//!
//! An invitation is written, its link built (an `InviteOrgActionToken`, [`crate::action_token`]: the registration
//! page for a new address, `login-actions/action-token` for an existing user), the `org-invite.ftl` mail rendered and
//! sent through the realm's SMTP settings, and only then committed: a failed send answers 500 and leaves no row, and
//! a second invitation of the same address (`invite-existing-user` does not look for a pending one) is refused by
//! `UK_ORG_INVITATION_EMAIL` at commit, after its mail went out, as the oracle does (scenario
//! `admin_organization_invitations`).
//!
//! As upstream: `getById` and `remove` do not look at the organization, so any organization's path reads, deletes
//! and resends any invitation of the server; the `email` filter is a case-sensitive `LIKE` of the lower-cased value
//! (so `invite-user` treats a pending `bob@x` as an invitation of `ob@x`), and `firstName` / `lastName` compare for
//! equality with `%value%`, which matches nothing but that literal.

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::organizations::{Org, memberships};
use super::roles::{like, paginate};
use super::users::{int_param, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity_with, error, error_message_in};
use crate::email::{RealmContext, SmtpConfig};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::Realm;
use crate::store::{self, Write};
use crate::users::User;

const TABLE: &str = "org_invitation";

/// `Constants.ACCOUNT_MANAGEMENT_CLIENT_ID`.
const ACCOUNT: &str = "account";

/// `RealmModel.getActionTokenGeneratedByAdminLifespan()` without the attribute.
const DEFAULT_ADMIN_LIFESPAN: i64 = 43_200;

/// One `ORG_INVITATION` row (`OrganizationInvitationEntity`).
#[derive(Debug, Clone)]
struct Invitation {
    id: String,
    organization_id: String,
    email: String,
    first_name: Option<String>,
    last_name: Option<String>,
    created_at: i64,
    expires_at: i64,
    invite_link: Option<String>,
}

impl Invitation {
    fn from_row(r: crate::realm::Row<'_>) -> Invitation {
        let int = |c: &str| match r.get(c) {
            Value::Number(n) => n.as_i64().unwrap_or(0),
            Value::String(s) => s.parse().unwrap_or(0),
            _ => 0,
        };
        let opt = |c: &str| r.get(c).as_str().map(str::to_owned);
        Invitation {
            id: r.str("id").to_owned(),
            organization_id: r.str("organization_id").to_owned(),
            email: r.str("email").to_owned(),
            first_name: opt("first_name"),
            last_name: opt("last_name"),
            created_at: int("created_at"),
            expires_at: int("expires_at"),
            invite_link: opt("invite_link"),
        }
    }

    /// `OrganizationInvitationModel.isExpired()`.
    fn is_expired(&self, now: i64) -> bool {
        now > self.expires_at
    }

    /// `OrganizationInvitationRepresentation` (Jackson, `null`s left out).
    fn json(&self, now: i64) -> String {
        let mut out = format!(
            r#"{{"id":{},"organizationId":{},"email":{}"#,
            json_string(&self.id),
            json_string(&self.organization_id),
            json_string(&self.email)
        );
        if let Some(f) = &self.first_name {
            out.push_str(&format!(r#","firstName":{}"#, json_string(f)));
        }
        if let Some(l) = &self.last_name {
            out.push_str(&format!(r#","lastName":{}"#, json_string(l)));
        }
        let status = if self.is_expired(now) {
            "EXPIRED"
        } else {
            "PENDING"
        };
        out.push_str(&format!(
            r#","sentDate":{},"expiresAt":{},"status":"{status}""#,
            self.created_at, self.expires_at
        ));
        if let Some(link) = &self.invite_link {
            out.push_str(&format!(r#","inviteLink":{}"#, json_string(link)));
        }
        out.push('}');
        out
    }

    fn insert(&self) -> Write {
        Write::Insert {
            table: TABLE,
            values: vec![
                ("id", json!(self.id)),
                ("organization_id", json!(self.organization_id)),
                ("email", json!(self.email)),
                ("first_name", json!(self.first_name)),
                ("last_name", json!(self.last_name)),
                ("created_at", json!(self.created_at)),
                ("expires_at", json!(self.expires_at)),
                ("invite_link", json!(self.invite_link)),
            ],
        }
    }
}

fn remove(id: &str) -> Write {
    Write::Delete {
        table: TABLE,
        key: vec![("id", json!(id))],
    }
}

/// The organization's invitations in stored order.
async fn of_organization(org_id: &str) -> Result<Vec<Invitation>, String> {
    Ok(store::backend()
        .select(TABLE, &[("organization_id", json!(org_id))])
        .await?
        .iter()
        .map(Invitation::from_row)
        .collect())
}

/// `InvitationManager.getById`: any organization's invitation.
async fn by_id(id: &str) -> Result<Option<Invitation>, String> {
    Ok(store::backend()
        .select(TABLE, &[("id", json!(id))])
        .await?
        .first()
        .map(Invitation::from_row))
}

/// Java's `String.trim()`: every leading and trailing character up to U+0020.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// `StringUtil.isBlank`.
fn is_blank(s: Option<&str>) -> bool {
    s.is_none_or(|s| java_trim(s).is_empty())
}

/// A `@FormParam`: the first value, `None` when absent (or the request is not a form).
fn form_param(form: &[(String, String)], name: &str) -> Option<String> {
    form.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

/// `realm.getActionTokenGeneratedByAdminLifespan()`.
fn admin_lifespan(target: &Realm) -> i64 {
    target
        .attribute("actionTokenGeneratedByAdminLifespan")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(DEFAULT_ADMIN_LIFESPAN)
}

// ---------------------------------------------------------------------------------------------------------------
// Inviting
// ---------------------------------------------------------------------------------------------------------------

/// What one invitation request carries along: the writes before its own (a removed predecessor) and the ids those
/// writes remove, which the request no longer sees.
#[derive(Default)]
struct Pending {
    writes: Vec<Write>,
    removed: Vec<String>,
}

/// `POST organizations/{id}/members/invite-user` (form `email`, `firstName`, `lastName`).
pub(super) async fn invite_user_request(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
) -> Response {
    let form = crate::oidc::form(request);
    invite_user(
        request,
        auth,
        target,
        org,
        form_param(&form, "email"),
        form_param(&form, "firstName"),
        form_param(&form, "lastName"),
        Pending::default(),
    )
    .await
}

/// `OrganizationInvitationResource.inviteUser`.
#[allow(clippy::too_many_arguments)]
async fn invite_user(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    mut pending: Pending,
) -> Response {
    let Some(email) = email.filter(|e| !is_blank(Some(e))) else {
        return error_message_in(Some(target), 400, "Email is required to invite a member");
    };
    let email = java_trim(&email).to_lowercase();
    if !crate::user_profile::valid_email(&email, 64) {
        return error_message_in(Some(target), 400, "Invalid email format");
    }
    // `invitationManager.getByEmail(organization, email)`: the first match of the `email` filter.
    let existing = match of_organization(&org.id).await {
        Ok(all) => all
            .into_iter()
            .filter(|i| !pending.removed.contains(&i.id))
            .find(|i| like(&i.email, &format!("%{email}%"))),
        Err(e) => return server_error(&e),
    };
    if let Some(existing) = existing {
        if !existing.is_expired(crate::clock::current_time()) {
            return error_message_in(Some(target), 409, "User already has a pending invitation");
        }
        pending.writes.push(remove(&existing.id));
        pending.removed.push(existing.id);
    }
    let user = match crate::users::by_email(&target.id, &email).await {
        Ok(Ok(u)) => u.filter(|u| u.realm_id == target.id),
        Ok(Err(())) => {
            return server_error(
                "org.keycloak.models.ModelDuplicateException: Multiple users with email",
            );
        }
        Err(e) => return server_error(&e),
    };
    if let Some(user) = user {
        match memberships(org).await {
            Ok(m) if m.iter().any(|(id, _)| *id == user.id) => {
                return error_message_in(
                    Some(target),
                    409,
                    "User already a member of the organization",
                );
            }
            Ok(_) => {}
            Err(e) => return server_error(&e),
        }
        return send_invitation(request, auth, target, org, &user, false, pending).await;
    }
    // `new InMemoryUserAdapter(session, realm, null)` for a new registration.
    let mut user = User {
        realm_id: target.id.clone(),
        email: Some(email),
        ..User::default()
    };
    if let (Some(f), Some(l)) = (first_name, last_name) {
        user.first_name = Some(f);
        user.last_name = Some(l);
    }
    send_invitation(request, auth, target, org, &user, true, pending).await
}

/// `POST organizations/{id}/members/invite-existing-user` (form `id`).
pub(super) async fn invite_existing_user(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
) -> Response {
    let form = crate::oidc::form(request);
    let id = form_param(&form, "id");
    let Some(id) = id.filter(|i| !is_blank(Some(i))) else {
        // `new BadRequestException(message)`.
        return error(
            Some(target),
            400,
            format!(
                r#"{{"error":{}}}"#,
                json_string("To invite a member you need to provide the user id")
            ),
        );
    };
    let user = match crate::users::by_id_in(&target.id, &id).await {
        Ok(u) => u,
        Err(e) => return server_error(&e),
    };
    let Some(user) = user else {
        return error_message_in(Some(target), 400, "User does not exist");
    };
    send_invitation(request, auth, target, org, &user, false, Pending::default()).await
}

/// `ResolveRelative.resolveRelativeUri(session, rootUrl, url)`.
fn resolve_relative(request: &Request, target: &Realm, root: Option<&str>, url: &str) -> String {
    if !url.starts_with('/') {
        return url.to_owned();
    }
    let strip = |u: String| u.strip_suffix('/').map(str::to_owned).unwrap_or(u);
    match root.filter(|r| !r.is_empty()) {
        Some("${authBaseUrl}") => format!(
            "{}{url}",
            strip(crate::hostname::frontend(request, Some(target)))
        ),
        Some("${authAdminUrl}") => format!(
            "{}{url}",
            strip(crate::hostname::base_url(
                request,
                Some(target),
                crate::hostname::UrlType::Admin
            ))
        ),
        Some(r) => format!("{r}{url}"),
        // `UriBuilder.fromUri(frontendUrl).replacePath(url)`: the frontend URL's origin, its path (the
        // `http-relative-path` included) replaced.
        None => format!(
            "{}{url}",
            without_path(&crate::hostname::frontend(request, Some(target)))
        ),
    }
}

/// `scheme://authority` of an absolute URL (the whole text when it has no path).
fn without_path(url: &str) -> &str {
    let Some(authority) = url.find("://").map(|i| i + 3) else {
        return url;
    };
    match url[authority..].find(['/', '?', '#']) {
        Some(end) => &url[..authority + end],
        None => url,
    }
}

/// `resolveAccountClientBaseUrl`: the `account` client's base URL resolved against its root URL, else the account
/// console's URL (`Urls.accountBase(baseUri).path("/")`).
fn account_base_url(request: &Request, target: &Realm) -> String {
    if let Some(client) = target.client_by_client_id(ACCOUNT) {
        let column = |c: &str| client.columns.get(c).and_then(Value::as_str);
        if let Some(base) = column("base_url").filter(|b| !b.trim().is_empty()) {
            return resolve_relative(request, target, column("root_url"), base);
        }
    }
    format!(
        "{}/realms/{}/account/",
        crate::hostname::frontend(request, Some(target)),
        crate::realm::http::path_segment(&target.name)
    )
}

/// `sendInvitation(user)`: `new_user` is the in-memory user of a registration (no id).
async fn send_invitation(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
    user: &User,
    new_user: bool,
    pending: Pending,
) -> Response {
    // `invitationManager.create(organization, user.getEmail(), ...)`: `email.trim()`.
    let Some(email) = user.email.as_deref() else {
        return server_error(
            "java.lang.NullPointerException: Cannot invoke \"String.trim()\" because \"email\" is null",
        );
    };
    let now = crate::clock::current_time();
    let lifespan = admin_lifespan(target);
    let mut invitation = Invitation {
        id: crate::crypto::uuid_v4(),
        organization_id: org.id.clone(),
        email: java_trim(email).to_owned(),
        first_name: user.first_name.as_deref().map(|f| java_trim(f).to_owned()),
        last_name: user.last_name.as_deref().map(|l| java_trim(l).to_owned()),
        created_at: now,
        expires_at: now + lifespan,
        invite_link: None,
    };
    let redirect = match org.redirect_url.as_deref().filter(|r| !r.trim().is_empty()) {
        Some(r) => r.to_owned(),
        None => account_base_url(request, target),
    };
    let token = crate::action_token::InviteOrg {
        id: &invitation.id,
        user_id: (!new_user).then_some(user.id.as_str()),
        expiration: invitation.expires_at,
        email: Some(email),
        client_id: ACCOUNT,
        redirect_uri: Some(&redirect),
        org_id: &org.id,
    }
    .serialize(target, &crate::hostname::realm_issuer(request, target));
    let token = match token {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let realm_base = format!(
        "{}/realms/{}",
        crate::hostname::frontend(request, Some(target)),
        crate::realm::http::path_segment(&target.name)
    );
    let link = if new_user {
        format!(
            "{realm_base}/protocol/openid-connect/registrations?response_type=code&client_id={ACCOUNT}&token={token}"
        )
    } else {
        format!("{realm_base}/login-actions/action-token?key={token}")
    };
    invitation.invite_link = Some(link.clone());

    // `EmailTemplateProvider.setRealm(realm).setUser(user).sendOrgInviteEmail(organization, link, minutes)`.
    let failed = |detail: &str| {
        super::log_error_in(
            "org.keycloak.services",
            &format!("KC-SERVICES0029: Failed to send email: {detail}"),
        );
        error_message_in(Some(target), 500, "Failed to send invite email")
    };
    let view = match crate::email::templates::realm_view(target).await {
        Ok(v) => v,
        Err(e) => return server_error(&e),
    };
    let locale = crate::email::templates::Locale::for_language_tag(
        &super::console::resolve_locale(target, user, request),
    );
    let mail = crate::email::templates::EmailTemplates::new(
        view,
        crate::email::templates::EmailUser::of(user),
        locale,
    )
    .org_invite(&org.name, &link, lifespan / 60);
    let mail = match mail {
        Ok(m) => m,
        Err(f) => {
            return failed(&format!(
                "org.keycloak.email.EmailException: {}: {}",
                f.message, f.cause
            ));
        }
    };
    let config = SmtpConfig::from_pairs(target.rows.smtp.iter().map(|(k, v)| (k, v)));
    let realm = RealmContext {
        id: &target.id,
        name: &target.name,
    };
    let sent = crate::outgoing::blocking(|| {
        crate::email::send_traced(
            &config,
            &realm,
            email,
            &mail.subject,
            Some(&mail.text),
            Some(&mail.html),
        )
    });
    match sent {
        Ok(()) => {}
        Err(crate::email::Failure {
            error: crate::email::Error::Email(m),
            cause,
        }) => {
            let mut detail = format!("org.keycloak.email.EmailException: {m}");
            if let Some(cause) = cause {
                detail = format!("{detail}\nCaused by: {}", crate::email::chain_text(&cause));
            }
            return failed(&detail);
        }
        Err(crate::email::Failure {
            error: crate::email::Error::Unexpected(m),
            ..
        }) => return server_error(&m),
    }

    // `UK_ORG_INVITATION_EMAIL` (ORGANIZATION_ID, EMAIL) at commit: `ModelDuplicateException`.
    let duplicate = match of_organization(&org.id).await {
        Ok(all) => all
            .iter()
            .any(|i| !pending.removed.contains(&i.id) && i.email == invitation.email),
        Err(e) => return server_error(&e),
    };
    if duplicate {
        return error(
            Some(target),
            409,
            r#"{"error":"conflict","error_description":"Duplicate resource error"}"#,
        );
    }
    let mut writes = pending.writes;
    writes.push(invitation.insert());
    let ev = event(
        request,
        auth,
        target,
        "ORGANIZATION_MEMBERSHIP",
        Operation::Action,
        &relative_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content(request, Some(target))
}

// ---------------------------------------------------------------------------------------------------------------
// The invitations resource
// ---------------------------------------------------------------------------------------------------------------

/// Everything under `organizations/{id}/invitations`.
pub(super) async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
    rest: &[&str],
    method: &str,
) -> Response {
    match (rest, method) {
        ([], "GET") => list(request, target, org).await,
        ([id], "GET") => match by_id(id).await {
            Ok(Some(i)) => entity_with(Some(target), i.json(crate::clock::current_time()), false),
            Ok(None) => error_message_in(Some(target), 404, "Invitation not found"),
            Err(e) => server_error(&e),
        },
        ([id], "DELETE") => delete(request, auth, target, id).await,
        ([_], _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        ([id, "resend"], "POST") => resend(request, auth, target, org, id).await,
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// `GET organizations/{id}/invitations`: `getAllStream(organization, filters, first, max)`. Neither GET is `@NoCache`.
async fn list(request: &Request, target: &Realm, org: &Org) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let param = |n: &str| super::realms::query_param(request, n);
    let now = crate::clock::current_time();
    let mut all = match of_organization(&org.id).await {
        Ok(a) => a,
        Err(e) => return server_error(&e),
    };
    if let Some(status) = param("status") {
        // `Status.valueOf(value)`.
        let expired = match status.as_str() {
            "EXPIRED" => true,
            "PENDING" => false,
            other => {
                return server_error(&format!(
                    "java.lang.IllegalArgumentException: No enum constant \
                     org.keycloak.representations.idm.OrganizationInvitationRepresentation.Status.{other}"
                ));
            }
        };
        all.retain(|i| (i.expires_at < now) == expired);
    }
    if let Some(email) = param("email") {
        let pattern = format!("%{}%", email.to_lowercase());
        all.retain(|i| like(&i.email, &pattern));
    }
    if let Some(search) = param("search") {
        let pattern = format!("%{}%", search.to_lowercase());
        let matches = |v: &Option<String>| {
            v.as_deref()
                .is_some_and(|v| like(&v.to_lowercase(), &pattern))
        };
        all.retain(|i| {
            like(&i.email.to_lowercase(), &pattern)
                || matches(&i.first_name)
                || matches(&i.last_name)
        });
    }
    // `builder.equal(firstName, "%value%")`: equality with the literal.
    if let Some(first_name) = param("firstName") {
        let literal = format!("%{}%", first_name.to_lowercase());
        all.retain(|i| i.first_name.as_deref() == Some(literal.as_str()));
    }
    if let Some(last_name) = param("lastName") {
        let literal = format!("%{}%", last_name.to_lowercase());
        all.retain(|i| i.last_name.as_deref() == Some(literal.as_str()));
    }
    let page = paginate(all, first, max);
    let items: Vec<String> = page.iter().map(|i| i.json(now)).collect();
    entity_with(Some(target), format!("[{}]", items.join(",")), false)
}

/// `DELETE organizations/{id}/invitations/{id}`.
async fn delete(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    match by_id(id).await {
        Ok(Some(_)) => {}
        Ok(None) => return error_message_in(Some(target), 404, "Invitation not found"),
        Err(e) => return server_error(&e),
    }
    let ev = event(
        request,
        auth,
        target,
        "ORGANIZATION_MEMBERSHIP",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = commit(target, vec![remove(id)], Some(&ev)).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `POST organizations/{id}/invitations/{id}/resend`: the invitation removed and `inviteUser` again with its
/// address and names, in the same transaction.
async fn resend(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    org: &Org,
    id: &str,
) -> Response {
    let invitation = match by_id(id).await {
        Ok(Some(i)) => i,
        Ok(None) => return error_message_in(Some(target), 404, "Invitation not found"),
        Err(e) => return server_error(&e),
    };
    let pending = Pending {
        writes: vec![remove(&invitation.id)],
        removed: vec![invitation.id.clone()],
    };
    invite_user(
        request,
        auth,
        target,
        org,
        Some(invitation.email),
        invitation.first_name,
        invitation.last_name,
        pending,
    )
    .await
}
