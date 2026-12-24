//! The classes a `RealmRepresentation` body binds through, as Jackson 2 reads them: every property of the root class
//! with its Java type, and the nested beans (`RoleRepresentation`, `UserRepresentation`, `ClientRepresentation`, ...) a
//! request carries at any depth, so that an unknown property or an uncoercible scalar inside them fails as it does
//! at the root (`json::bind`), and the admin event's `representation` is written back through the same classes
//! (`written`: scalars coerced to their Java types, nulls dropped, the classes' own defaults, `StripSecretsUtils`).
//!
//! Classes the other admin resources already bind (`ROLE_REP`, `USER_REP`, `CLIENT_REP`, ...) are shared with them.

use super::authentication::required_actions::PROVIDER_REP;
use super::authentication::{CONFIG_REP, FLOW_REP};
use super::clients::{CLIENT_REP, MAPPER_REP};
use super::groups::GROUP_REP;
use super::identity_providers::{IDP_REP, MAPPER_REP as IDP_MAPPER_REP};
use super::organizations::ORGANIZATION_REP;
use super::partial_import::ROLES_REP;
use super::roles::ROLE_REP;
use super::users::USER_REP;
use crate::json::{self, Class, Json, Shape};

static STR: Shape = Shape::Str;
static STRINGS: Shape = Shape::List(&STR);
static STRING_MAP: Shape = Shape::Map(&STR);
static STRINGS_MAP: Shape = Shape::Map(&STRINGS);

/// `ScopeMappingRepresentation`; `clientTemplate` has a getter only.
static SCOPE_MAPPING_REP: Class = Class {
    name: "ScopeMappingRepresentation",
    properties: &[
        ("self", Shape::Str),
        ("client", Shape::Str),
        ("clientTemplate", Shape::Any),
        ("clientScope", Shape::Str),
        ("roles", STRINGS),
    ],
};
static SCOPE_MAPPINGS: Shape = Shape::List(&Shape::Class(&SCOPE_MAPPING_REP));
static SCOPE_MAPPINGS_MAP: Shape = Shape::Map(&SCOPE_MAPPINGS);

/// `UserFederationProviderRepresentation`.
static FEDERATION_PROVIDER_REP: Class = Class {
    name: "UserFederationProviderRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("displayName", Shape::Str),
        ("providerName", Shape::Str),
        ("config", STRING_MAP),
        ("priority", Shape::Int),
        ("fullSyncPeriod", Shape::Int),
        ("changedSyncPeriod", Shape::Int),
        ("lastSync", Shape::Int),
    ],
};

/// `UserFederationMapperRepresentation`.
static FEDERATION_MAPPER_REP: Class = Class {
    name: "UserFederationMapperRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("federationProviderDisplayName", Shape::Str),
        ("federationMapperType", Shape::Str),
        ("config", STRING_MAP),
    ],
};

static COMPONENTS: Shape = Shape::List(&Shape::Class(&COMPONENT_EXPORT_REP));

/// `ComponentExportRepresentation`: `MultivaluedHashMap`s read as maps of lists.
static COMPONENT_EXPORT_REP: Class = Class {
    name: "ComponentExportRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("providerId", Shape::Str),
        ("subType", Shape::Str),
        ("subComponents", Shape::Map(&COMPONENTS)),
        ("config", STRINGS_MAP),
    ],
};

/// `ClaimRepresentation`.
static CLAIM_REP: Class = Class {
    name: "ClaimRepresentation",
    properties: &[
        ("name", Shape::Bool),
        ("username", Shape::Bool),
        ("profile", Shape::Bool),
        ("picture", Shape::Bool),
        ("website", Shape::Bool),
        ("email", Shape::Bool),
        ("gender", Shape::Bool),
        ("locale", Shape::Bool),
        ("address", Shape::Bool),
        ("phone", Shape::Bool),
    ],
};

const CLIENT_LEN: usize = CLIENT_REP.properties.len();

const fn extend<const N: usize>(
    base: &'static [(&'static str, Shape)],
    more: &'static [(&'static str, Shape)],
) -> [(&'static str, Shape); N] {
    let mut out = [("", Shape::Any); N];
    let mut i = 0;
    while i < base.len() {
        out[i] = base[i];
        i += 1;
    }
    let mut j = 0;
    while j < more.len() {
        out[i + j] = more[j];
        j += 1;
    }
    out
}

static APPLICATION_PROPERTIES: [(&str, Shape); CLIENT_LEN + 1] = extend(
    CLIENT_REP.properties,
    &[("claims", Shape::Class(&CLAIM_REP))],
);

/// `ApplicationRepresentation`: a `ClientRepresentation` (which has the `name`) with `claims`.
static APPLICATION_REP: Class = Class {
    name: "ApplicationRepresentation",
    properties: &APPLICATION_PROPERTIES,
};

/// `OAuthClientRepresentation`: an application.
static OAUTH_CLIENT_REP: Class = Class {
    name: "OAuthClientRepresentation",
    properties: &APPLICATION_PROPERTIES,
};

/// `ClientTemplateRepresentation`.
static CLIENT_TEMPLATE_REP: Class = Class {
    name: "ClientTemplateRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("protocolMappers", Shape::List(&Shape::Class(&MAPPER_REP))),
        ("protocol", Shape::Str),
        ("fullScopeAllowed", Shape::Bool),
        ("bearerOnly", Shape::Bool),
        ("consentRequired", Shape::Bool),
        ("standardFlowEnabled", Shape::Bool),
        ("implicitFlowEnabled", Shape::Bool),
        ("directAccessGrantsEnabled", Shape::Bool),
        ("serviceAccountsEnabled", Shape::Bool),
        ("publicClient", Shape::Bool),
        ("frontchannelLogout", Shape::Bool),
        ("attributes", STRING_MAP),
    ],
};

macro_rules! beans {
    ($name:ident, $class:expr) => {
        static $name: Shape = Shape::List(&Shape::Class($class));
    };
}
beans!(GROUPS, &GROUP_REP);
beans!(USERS, &USER_REP);
beans!(CLIENTS, &CLIENT_REP);
static CLIENT_SCOPES: Shape = Shape::List(&Shape::Lenient(&CLIENT_SCOPE_LENIENT));
beans!(FEDERATION_PROVIDERS, &FEDERATION_PROVIDER_REP);
beans!(FEDERATION_MAPPERS, &FEDERATION_MAPPER_REP);
beans!(IDPS, &IDP_REP);
beans!(IDP_MAPPERS, &IDP_MAPPER_REP);
beans!(PROTOCOL_MAPPERS, &MAPPER_REP);
beans!(FLOWS, &FLOW_REP);
beans!(AUTHENTICATOR_CONFIGS, &CONFIG_REP);
beans!(REQUIRED_ACTIONS, &PROVIDER_REP);
beans!(ORGANIZATIONS, &ORGANIZATION_REP);
beans!(APPLICATIONS, &APPLICATION_REP);
beans!(OAUTH_CLIENTS, &OAUTH_CLIENT_REP);
beans!(CLIENT_TEMPLATES, &CLIENT_TEMPLATE_REP);

/// `ClientScopeRepresentation` is `@JsonIgnoreProperties(ignoreUnknown = true)`, its protocol mappers are not.
static CLIENT_SCOPE_LENIENT: Class = Class {
    name: "ClientScopeRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("protocol", Shape::Str),
        ("attributes", STRING_MAP),
        ("protocolMappers", Shape::List(&Shape::Class(&MAPPER_REP))),
    ],
};

static BRUTE_FORCE_STRATEGY: [&str; 2] = ["LINEAR", "MULTIPLE"];
static COMPONENT_MAP: Shape = Shape::Map(&COMPONENTS);
static LOCALIZATION: Shape = Shape::Map(&STRING_MAP);
static NODE: Shape = Shape::Any;

/// `RealmRepresentation`: every property Jackson binds, in the class's field order.
pub static REALM_REP: Class = Class {
    name: "RealmRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("realm", Shape::Str),
        ("displayName", Shape::Str),
        ("displayNameHtml", Shape::Str),
        ("notBefore", Shape::Int),
        ("defaultSignatureAlgorithm", Shape::Str),
        ("revokeRefreshToken", Shape::Bool),
        ("refreshTokenMaxReuse", Shape::Int),
        ("accessTokenLifespan", Shape::Int),
        ("accessTokenLifespanForImplicitFlow", Shape::Int),
        ("ssoSessionIdleTimeout", Shape::Int),
        ("ssoSessionMaxLifespan", Shape::Int),
        ("ssoSessionIdleTimeoutRememberMe", Shape::Int),
        ("ssoSessionMaxLifespanRememberMe", Shape::Int),
        ("offlineSessionIdleTimeout", Shape::Int),
        ("offlineSessionMaxLifespanEnabled", Shape::Bool),
        ("offlineSessionMaxLifespan", Shape::Int),
        ("clientSessionIdleTimeout", Shape::Int),
        ("clientSessionMaxLifespan", Shape::Int),
        ("clientOfflineSessionIdleTimeout", Shape::Int),
        ("clientOfflineSessionMaxLifespan", Shape::Int),
        ("accessCodeLifespan", Shape::Int),
        ("accessCodeLifespanUserAction", Shape::Int),
        ("accessCodeLifespanLogin", Shape::Int),
        ("actionTokenGeneratedByAdminLifespan", Shape::Int),
        ("actionTokenGeneratedByUserLifespan", Shape::Int),
        ("oauth2DeviceCodeLifespan", Shape::Int),
        ("oauth2DevicePollingInterval", Shape::Int),
        ("enabled", Shape::Bool),
        ("sslRequired", Shape::Str),
        ("passwordCredentialGrantAllowed", Shape::Bool),
        ("registrationAllowed", Shape::Bool),
        ("registrationEmailAsUsername", Shape::Bool),
        ("rememberMe", Shape::Bool),
        ("verifyEmail", Shape::Bool),
        ("loginWithEmailAllowed", Shape::Bool),
        ("duplicateEmailsAllowed", Shape::Bool),
        ("resetPasswordAllowed", Shape::Bool),
        ("editUsernameAllowed", Shape::Bool),
        ("userCacheEnabled", Shape::Bool),
        ("realmCacheEnabled", Shape::Bool),
        ("bruteForceProtected", Shape::Bool),
        ("permanentLockout", Shape::Bool),
        ("maxTemporaryLockouts", Shape::Int),
        ("bruteForceStrategy", Shape::Enum(&BRUTE_FORCE_STRATEGY)),
        ("maxFailureWaitSeconds", Shape::Int),
        ("minimumQuickLoginWaitSeconds", Shape::Int),
        ("waitIncrementSeconds", Shape::Int),
        ("quickLoginCheckMilliSeconds", Shape::Long),
        ("maxDeltaTimeSeconds", Shape::Int),
        ("failureFactor", Shape::Int),
        ("privateKey", Shape::Str),
        ("publicKey", Shape::Str),
        ("certificate", Shape::Str),
        ("codeSecret", Shape::Str),
        ("roles", Shape::Class(&ROLES_REP)),
        ("groups", GROUPS),
        ("defaultRoles", STRINGS),
        ("defaultRole", Shape::Class(&ROLE_REP)),
        ("adminPermissionsClient", Shape::Class(&CLIENT_REP)),
        ("defaultGroups", STRINGS),
        ("requiredCredentials", STRINGS),
        ("passwordPolicy", Shape::Str),
        ("otpPolicyType", Shape::Str),
        ("otpPolicyAlgorithm", Shape::Str),
        ("otpPolicyInitialCounter", Shape::Int),
        ("otpPolicyDigits", Shape::Int),
        ("otpPolicyLookAheadWindow", Shape::Int),
        ("otpPolicyPeriod", Shape::Int),
        ("otpPolicyCodeReusable", Shape::Bool),
        ("otpSupportedApplications", STRINGS),
        ("localizationTexts", LOCALIZATION),
        ("webAuthnPolicyRpEntityName", Shape::Str),
        ("webAuthnPolicySignatureAlgorithms", STRINGS),
        ("webAuthnPolicyRpId", Shape::Str),
        ("webAuthnPolicyAttestationConveyancePreference", Shape::Str),
        ("webAuthnPolicyAuthenticatorAttachment", Shape::Str),
        ("webAuthnPolicyRequireResidentKey", Shape::Str),
        ("webAuthnPolicyUserVerificationRequirement", Shape::Str),
        ("webAuthnPolicyCreateTimeout", Shape::Int),
        ("webAuthnPolicyAvoidSameAuthenticatorRegister", Shape::Bool),
        ("webAuthnPolicyAcceptableAaguids", STRINGS),
        ("webAuthnPolicyExtraOrigins", STRINGS),
        ("webAuthnPolicyPasswordlessRpEntityName", Shape::Str),
        ("webAuthnPolicyPasswordlessSignatureAlgorithms", STRINGS),
        ("webAuthnPolicyPasswordlessRpId", Shape::Str),
        (
            "webAuthnPolicyPasswordlessAttestationConveyancePreference",
            Shape::Str,
        ),
        (
            "webAuthnPolicyPasswordlessAuthenticatorAttachment",
            Shape::Str,
        ),
        ("webAuthnPolicyPasswordlessRequireResidentKey", Shape::Str),
        (
            "webAuthnPolicyPasswordlessUserVerificationRequirement",
            Shape::Str,
        ),
        ("webAuthnPolicyPasswordlessCreateTimeout", Shape::Int),
        (
            "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister",
            Shape::Bool,
        ),
        ("webAuthnPolicyPasswordlessAcceptableAaguids", STRINGS),
        ("webAuthnPolicyPasswordlessExtraOrigins", STRINGS),
        ("webAuthnPolicyPasswordlessPasskeysEnabled", Shape::Bool),
        ("users", USERS),
        ("federatedUsers", USERS),
        ("scopeMappings", SCOPE_MAPPINGS),
        ("clientScopeMappings", SCOPE_MAPPINGS_MAP),
        ("clients", CLIENTS),
        ("clientScopes", CLIENT_SCOPES),
        ("defaultDefaultClientScopes", STRINGS),
        ("defaultOptionalClientScopes", STRINGS),
        ("browserSecurityHeaders", STRING_MAP),
        ("smtpServer", STRING_MAP),
        ("userFederationProviders", FEDERATION_PROVIDERS),
        ("userFederationMappers", FEDERATION_MAPPERS),
        ("loginTheme", Shape::Str),
        ("accountTheme", Shape::Str),
        ("adminTheme", Shape::Str),
        ("emailTheme", Shape::Str),
        ("eventsEnabled", Shape::Bool),
        ("eventsExpiration", Shape::Long),
        ("eventsListeners", STRINGS),
        ("enabledEventTypes", STRINGS),
        ("adminEventsEnabled", Shape::Bool),
        ("adminEventsDetailsEnabled", Shape::Bool),
        ("identityProviders", IDPS),
        ("identityProviderMappers", IDP_MAPPERS),
        ("protocolMappers", PROTOCOL_MAPPERS),
        ("components", COMPONENT_MAP),
        ("internationalizationEnabled", Shape::Bool),
        ("supportedLocales", STRINGS),
        ("defaultLocale", Shape::Str),
        ("authenticationFlows", FLOWS),
        ("authenticatorConfig", AUTHENTICATOR_CONFIGS),
        ("requiredActions", REQUIRED_ACTIONS),
        ("browserFlow", Shape::Str),
        ("registrationFlow", Shape::Str),
        ("directGrantFlow", Shape::Str),
        ("resetCredentialsFlow", Shape::Str),
        ("clientAuthenticationFlow", Shape::Str),
        ("dockerAuthenticationFlow", Shape::Str),
        ("firstBrokerLoginFlow", Shape::Str),
        ("attributes", STRING_MAP),
        ("keycloakVersion", Shape::Str),
        ("userManagedAccessAllowed", Shape::Bool),
        ("organizationsEnabled", Shape::Bool),
        ("organizations", ORGANIZATIONS),
        ("verifiableCredentialsEnabled", Shape::Bool),
        ("adminPermissionsEnabled", Shape::Bool),
        ("social", Shape::Bool),
        ("updateProfileOnInitialSocialLogin", Shape::Bool),
        ("socialProviders", STRING_MAP),
        ("applicationScopeMappings", SCOPE_MAPPINGS_MAP),
        ("applications", APPLICATIONS),
        ("oauthClients", OAUTH_CLIENTS),
        ("clientTemplates", CLIENT_TEMPLATES),
        ("clientProfiles", NODE),
        ("clientPolicies", NODE),
        ("parsedClientProfiles", NODE),
        ("parsedClientPolicies", NODE),
        ("attributesOrEmpty", NODE),
        ("identityFederationEnabled", NODE),
    ],
};

/// The shape of a `RealmRepresentation` property.
pub fn property(name: &str) -> Option<Shape> {
    REALM_REP.shape(name)
}

/// Members a class writes by itself when the body left them out (primitive fields and initialised ones), by class.
fn defaults(class: &str) -> &'static [(&'static str, &'static str)] {
    match class {
        "RoleRepresentation" => &[("composite", "false")],
        "GroupRepresentation" => &[("subGroups", "[]")],
        "ProtocolMapperRepresentation" => &[("consentRequired", "false"), ("config", "{}")],
        "PolicyRepresentation" => &[
            ("logic", "\"POSITIVE\""),
            ("decisionStrategy", "\"UNANIMOUS\""),
            ("config", "{}"),
        ],
        "ResourceServerRepresentation" => &[
            ("allowRemoteResourceManagement", "true"),
            ("policyEnforcementMode", "\"ENFORCING\""),
            ("resources", "[]"),
            ("policies", "[]"),
            ("scopes", "[]"),
        ],
        "UserFederationProviderRepresentation" => &[
            ("priority", "0"),
            ("fullSyncPeriod", "0"),
            ("changedSyncPeriod", "0"),
            ("lastSync", "0"),
        ],
        "AuthenticationFlowRepresentation" => &[("topLevel", "false"), ("builtIn", "false")],
        "AuthenticationExecutionExportRepresentation" => &[
            ("authenticatorFlow", "false"),
            ("autheticatorFlow", "false"),
            ("userSetupAllowed", "false"),
        ],
        "AuthenticatorConfigRepresentation" => &[("config", "{}")],
        "RequiredActionProviderRepresentation" => &[
            ("enabled", "false"),
            ("defaultAction", "false"),
            ("priority", "0"),
        ],
        "IdentityProviderRepresentation" => &[("enabled", "true"), ("config", "{}")],
        "IdentityProviderMapperRepresentation" => &[("config", "{}")],
        "OrganizationRepresentation" => &[("enabled", "true")],
        "OrganizationDomainRepresentation" => &[("verified", "false")],
        "ClaimRepresentation" => &[
            ("name", "false"),
            ("username", "false"),
            ("profile", "false"),
            ("picture", "false"),
            ("website", "false"),
            ("email", "false"),
            ("gender", "false"),
            ("locale", "false"),
            ("address", "false"),
            ("phone", "false"),
        ],
        _ => &[],
    }
}

fn is_present(members: &[(String, Json)], name: &str) -> bool {
    members.iter().any(|(k, v)| k == name && *v != Json::Null)
}

/// A bound value as `JsonSerialization.writeValueAsString` writes it through its Java type: scalars as the type holds
/// them, members the class does not have dropped, nulls dropped, the class's defaults added. `None`: not written.
pub fn written(shape: &Shape, v: &Json) -> Option<Json> {
    use super::realm_input::{json_bool, json_int, json_text};
    if *v == Json::Null {
        return None;
    }
    Some(match shape {
        Shape::Any => without_nulls(v),
        Shape::Str => Json::String(json_text(v)?),
        Shape::Bool => Json::Bool(json_bool(v)?),
        Shape::Int | Shape::Long => Json::Number(json_int(v)?.to_string()),
        Shape::Enum(names) => match v {
            Json::Number(n) | Json::String(n) if n.bytes().all(|b| b.is_ascii_digit()) => {
                Json::String(names.get(n.parse::<usize>().ok()?)?.to_string())
            }
            other => Json::String(json_text(other)?),
        },
        Shape::List(item) => {
            let Json::Array(items) = v else { return None };
            Json::Array(
                items
                    .iter()
                    .map(|i| written(item, i).unwrap_or(Json::Null))
                    .collect(),
            )
        }
        Shape::Map(item) => {
            let Json::Object(members) = v else {
                return None;
            };
            let mut out: Vec<(String, Json)> = Vec::new();
            for (k, m) in members {
                // A later duplicate replaces the earlier value in place (`LinkedHashMap.put`).
                let Some(w) = written(item, m) else {
                    out.retain(|(n, _)| n != k);
                    continue;
                };
                match out.iter_mut().find(|(n, _)| n == k) {
                    Some(e) => e.1 = w,
                    None => out.push((k.clone(), w)),
                }
            }
            Json::Object(out)
        }
        Shape::Creator(class, property) => match v {
            Json::String(_) => written(
                &Shape::Class(class),
                &Json::Object(vec![((*property).to_owned(), v.clone())]),
            )?,
            _ => written(&Shape::Class(class), v)?,
        },
        Shape::Class(class) | Shape::Lenient(class) => {
            let Json::Object(members) = v else {
                return None;
            };
            let mut out: Vec<(String, Json)> = Vec::new();
            for (name, shape) in class.properties {
                if json::setter_only(class.name, name) {
                    continue;
                }
                let Some((_, m)) = members.iter().rev().find(|(k, _)| k == name) else {
                    continue;
                };
                if let Some(w) = written(shape, m) {
                    out.push(((*name).to_owned(), w));
                }
            }
            for (name, literal) in defaults(class.name) {
                if !out.iter().any(|(k, _)| k == name)
                    && let Some(d) = crate::json::parse(literal)
                {
                    out.push(((*name).to_owned(), d));
                }
            }
            // `@JsonInclude(NON_EMPTY)`: an empty list is not written.
            out.retain(|(k, w)| {
                !(matches!(w, Json::Array(items) if items.is_empty())
                    && matches!(
                        (class.name, k.as_str()),
                        ("ResourceRepresentation", "scopes")
                            | ("PolicyRepresentation", "resourcesData" | "scopesData")
                    ))
            });
            if class.name == "ClientRepresentation"
                && is_present(&out, "authorizationSettings")
                && !out.iter().any(|(k, _)| k == "authorizationServicesEnabled")
            {
                out.push(("authorizationServicesEnabled".into(), Json::Bool(true)));
            }
            Json::Object(out)
        }
    })
}

fn without_nulls(v: &Json) -> Json {
    match v {
        Json::Object(m) => Json::Object(
            m.iter()
                .filter(|(_, v)| *v != Json::Null)
                .map(|(k, v)| (k.clone(), without_nulls(v)))
                .collect(),
        ),
        Json::Array(items) => Json::Array(items.iter().map(without_nulls).collect()),
        other => other.clone(),
    }
}

/// `StripSecretsUtils.stripRealm` over a written property: the users' credentials removed, the clients' secrets and
/// rotated secrets masked, the brokers' `clientSecret` masked (vault references stay).
pub fn strip(name: &str, v: &mut Json) {
    const MASK: &str = "**********";
    let mask = |v: &mut Json| {
        if let Json::String(s) = v
            && !(s.len() > "${vault.}".len() && s.starts_with("${vault.") && s.ends_with('}'))
        {
            *s = MASK.into();
        }
    };
    let Json::Array(items) = v else { return };
    for item in items {
        let Json::Object(members) = item else {
            continue;
        };
        match name {
            "users" | "federatedUsers" => members.retain(|(k, _)| k != "credentials"),
            "clients" => {
                for (k, m) in members.iter_mut() {
                    match (k.as_str(), m) {
                        ("secret", m) => mask(m),
                        ("attributes", Json::Object(attributes)) => {
                            for (a, m) in attributes.iter_mut() {
                                if a == "client.secret.rotated" {
                                    mask(m);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "identityProviders" => {
                for (k, m) in members.iter_mut() {
                    if let ("config", Json::Object(config)) = (k.as_str(), m) {
                        for (c, m) in config.iter_mut() {
                            if c == "clientSecret" {
                                mask(m);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
