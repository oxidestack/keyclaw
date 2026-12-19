//! The built-in `ldap` user storage factory as the admin components endpoints see it
//! (`federation/ldap/src/main/java/org/keycloak/storage/ldap/LDAPStorageProviderFactory.java`): `validateConfiguration`
//! over `LDAPConfig`'s reading of the configuration, the short id of a new provider, and `onCreate` / `onUpdate`, which
//! write the provider's default LDAP mappers and keep its username mapper in step. Nothing here talks to an LDAP server:
//! Keycloak does not either while a provider is created, updated or removed. Enabling Kerberos authentication switches
//! the realm's `kerberos` executions (the caller, `CredentialHelper.setOrReplaceAuthenticationRequirement`).

use crate::json::Json;
use crate::realm::keys::{self, Config, Invalid};

pub const PROVIDER_ID: &str = "ldap";
pub const MAPPER_TYPE: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";

const EDIT_MODE: &str = "editMode";
const VENDOR_ACTIVE_DIRECTORY: &str = "ad";
const USERNAME_LDAP_ATTRIBUTE: &str = "usernameLDAPAttribute";
const RDN_LDAP_ATTRIBUTE: &str = "rdnLDAPAttribute";
const ALLOW_KERBEROS_AUTHENTICATION: &str = "allowKerberosAuthentication";
const KERBEROS_PRINCIPAL_ATTRIBUTE: &str = "krbPrincipalAttribute";

const USER_ATTRIBUTE_MAPPER: &str = "user-attribute-ldap-mapper";
const FULL_NAME_MAPPER: &str = "full-name-ldap-mapper";
const MSAD_ACCOUNT_CONTROL_MAPPER: &str = "msad-user-account-control-mapper";
const KERBEROS_PRINCIPAL_MAPPER: &str = "kerberos-principal-attribute-mapper";
const HARDCODED_LDAP_ATTRIBUTE_MAPPER: &str = "hardcoded-ldap-attribute-mapper";

/// Why `validateConfiguration` refuses a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A `ComponentValidationException` (localised from the admin messages) or an unsupported configuration.
    Invalid(Invalid),
    /// An `IllegalArgumentException` (`EditMode.valueOf` of an unknown mode), which `ComponentResource` answers as an
    /// invalid provider.
    IllegalArgument,
}

fn first<'a>(config: &'a Config, key: &str) -> Option<&'a str> {
    keys::get(config, key)
}

/// `Boolean.parseBoolean` / `Boolean.valueOf(String)`.
fn boolean(config: &Config, key: &str) -> bool {
    first(config, key).is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `Long.parseLong`.
fn is_long(v: &str) -> bool {
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && v.parse::<i64>().is_ok()
}

fn message(text: &str) -> Refusal {
    Refusal::Invalid(Invalid::Message(text.to_owned()))
}

/// `UserStorageProvider.EditMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditMode {
    ReadOnly,
    Writable,
    Unsynced,
}

/// `LDAPConfig.getEditMode`: `READ_ONLY` when unset, `EditMode.valueOf` otherwise.
fn edit_mode(config: &Config) -> Result<EditMode, Refusal> {
    match first(config, EDIT_MODE) {
        None => Ok(EditMode::ReadOnly),
        Some("READ_ONLY") => Ok(EditMode::ReadOnly),
        Some("WRITABLE") => Ok(EditMode::Writable),
        Some("UNSYNCED") => Ok(EditMode::Unsynced),
        Some(_) => Err(Refusal::IllegalArgument),
    }
}

fn is_active_directory(config: &Config) -> bool {
    first(config, "vendor") == Some(VENDOR_ACTIVE_DIRECTORY)
}

/// `LDAPConfig.getUsernameLdapAttribute`.
fn username_attribute(config: &Config) -> String {
    match first(config, USERNAME_LDAP_ATTRIBUTE) {
        Some(v) => v.to_owned(),
        None if is_active_directory(config) => "cn".into(),
        None => "uid".into(),
    }
}

/// `LDAPConfig.getRdnLdapAttribute`.
fn rdn_attribute(config: &Config) -> String {
    match first(config, RDN_LDAP_ATTRIBUTE) {
        Some(v) => v.to_owned(),
        None => {
            let username = username_attribute(config);
            if username.eq_ignore_ascii_case("sAMAccountName") {
                "cn".into()
            } else {
                username
            }
        }
    }
}

/// `LDAPStorageProviderFactory.validateConfiguration`, without the short id it gives a new provider (the caller's).
pub fn validate(config: &Config) -> Result<(), Refusal> {
    // `LDAPUtils.validateCustomLdapFilter` of `LDAPConfig.getCustomUserSearchFilter` (trimmed, empty as none).
    if let Some(filter) = first(config, "customUserSearchFilter").map(str::trim)
        && !filter.is_empty()
        && !(filter.starts_with('(') && filter.ends_with(')'))
    {
        return Err(message(
            r#"Custom configured LDAP filter does not start with "(" or does not end with ")"."#,
        ));
    }
    // `getConnectionTimeout` falls back to a number (`DEFAULT_CONNECTION_TIMEOUT`, or the JVM property).
    if let Some(v) = first(config, "connectionTimeout")
        && !v.is_empty()
        && !is_long(v)
    {
        return Err(message("Connection Timeout must be a number"));
    }
    if let Some(v) = first(config, "readTimeout")
        && !v.is_empty()
        && !is_long(v)
    {
        return Err(message("Read Timeout must be a number"));
    }
    if boolean(config, "startTls") && boolean(config, "connectionPooling") {
        return Err(message(
            "Can not enable both StartTLS and connection pooling.",
        ));
    }
    if first(config, EDIT_MODE).is_none() {
        return Err(message("Edit Mode is mandatory"));
    }
    let mode = edit_mode(config)?;
    if mode != EditMode::Writable && boolean(config, "validatePasswordPolicy") {
        return Err(message(
            "Validate Password Policy is applicable only with WRITABLE edit mode",
        ));
    }
    // `UserStorageProviderModel.isImportEnabled`: `true` unless configured.
    let import_enabled =
        first(config, "importEnabled").is_none_or(|v| v.eq_ignore_ascii_case("true"));
    if !import_enabled && mode == EditMode::Unsynced {
        return Err(message(
            "Can not disable Importing users when LDAP provider mode is UNSYNCED",
        ));
    }
    Ok(())
}

/// What an LDAP mapper factory's `validateConfiguration` reads beyond the mapper's own configuration: the parent
/// provider's configuration (`realm.getComponent(config.getParentId())`) and the realm's roles and groups.
/// A lookup the caller cannot make answers `None`, and a factory that needs it refuses the configuration as
/// unsupported (named for the log) instead of guessing.
pub struct MapperRealm<'a> {
    /// The parent `ldap` provider's configuration (`Some(None)` when the realm holds no such component).
    pub parent: Option<Option<&'a Config>>,
    /// `KeycloakModelUtils.getRoleFromString(realm, name) != null`.
    pub role_exists: &'a dyn Fn(&str) -> Option<bool>,
    /// `KeycloakModelUtils.findGroupByPath(session, realm, path) != null`.
    pub group_exists: &'a dyn Fn(&str) -> Option<bool>,
}

impl MapperRealm<'static> {
    /// A caller that can look nothing up: only the mappers that read their own configuration validate.
    pub fn unknown() -> Self {
        MapperRealm {
            parent: None,
            role_exists: &|_| None,
            group_exists: &|_| None,
        }
    }
}

fn known<T>(value: Option<T>, what: &str) -> Result<T, Refusal> {
    value.ok_or_else(|| {
        Refusal::Invalid(Invalid::Unsupported(format!(
            "keyclaw cannot look up the LDAP mapper's {what} here yet"
        )))
    })
}

/// `AbstractLDAPStorageMapperFactory.checkMandatoryConfigAttribute`: the message after `MessageFormat`, which drops the
/// single quotes of `Missing configuration for '{name}'`.
fn mandatory(config: &Config, key: &str, display: &str) -> Result<(), Refusal> {
    if first(config, key).is_none_or(|v| v.trim().is_empty()) {
        return Err(message(&format!("Missing configuration for {display}")));
    }
    Ok(())
}

/// `ConfigurationValidationHelper.checkRequired`: the key present at all (`''{0}'' is required`).
fn required(config: &Config, key: &str, label: &str) -> Result<(), Refusal> {
    if !config.iter().any(|(k, _)| k == key) {
        return Err(message(&format!("'{label}' is required")));
    }
    Ok(())
}

/// `LDAPUtils.validateCustomLdapFilter`.
fn custom_filter(config: &Config, key: &str) -> Result<(), Refusal> {
    if let Some(filter) = first(config, key).map(str::trim)
        && !filter.is_empty()
        && !(filter.starts_with('(') && filter.ends_with(')'))
    {
        return Err(message(
            r#"Custom configured LDAP filter does not start with "(" or does not end with ")"."#,
        ));
    }
    Ok(())
}

/// `validateConfiguration` of the LDAP mapper factories
/// (`federation/ldap/src/main/java/org/keycloak/storage/ldap/mappers/**/*Factory.java`), messages as
/// `ComponentResource.localizedErrorResponse` formats them; `None` for a provider id that is no LDAP mapper factory.
/// The MSAD and Kerberos principal mappers inherit the no-op default.
pub fn validate_mapper(
    provider_id: &str,
    config: &Config,
    realm: &MapperRealm,
) -> Option<Result<(), Refusal>> {
    Some(match provider_id {
        USER_ATTRIBUTE_MAPPER => user_attribute_valid(config),
        "certificate-ldap-mapper" => user_attribute_valid(config).and_then(|()| {
            if boolean(config, "is.der.formatted") && !boolean(config, "is.binary.attribute") {
                Err(message(
                    "With DER formatted certificate enabled, the 'Is Binary Attribute' option must be enabled too",
                ))
            } else {
                Ok(())
            }
        }),
        FULL_NAME_MAPPER => full_name_valid(config, realm),
        "hardcoded-attribute-mapper" => required(config, "user.model.attribute", "Attribute Name")
            .and_then(|()| required(config, "attribute.value", "Attribute Value"))
            .and_then(|()| match first(config, "user.model.attribute") {
                Some(a) if a.eq_ignore_ascii_case("username") || a.eq_ignore_ascii_case("email") => {
                    Err(message("Attribute Name cannot be set to username or email"))
                }
                Some(_) => Ok(()),
                // `config.get(...).equalsIgnoreCase` on a key present without a value: a NullPointerException.
                None => Err(Refusal::Invalid(Invalid::Unsupported(
                    "hardcoded-attribute-mapper without a user.model.attribute value".into(),
                ))),
            }),
        HARDCODED_LDAP_ATTRIBUTE_MAPPER => required(config, "ldap.attribute.name", "LDAP Attribute Name")
            .and_then(|()| required(config, "ldap.attribute.value", "LDAP Attribute Value")),
        "hardcoded-ldap-role-mapper" => match first(config, "role") {
            None => Err(message("Role cant be null")),
            Some(role) => match known((realm.role_exists)(role), "role") {
                Ok(false) => Err(message("There is no role corresponding to configured value")),
                other => other.map(|_| ()),
            },
        },
        "hardcoded-ldap-group-mapper" => match first(config, "group") {
            None => Err(message("Group cant be null")),
            Some(group) => match known((realm.group_exists)(group), "group") {
                Ok(false) => Err(message("There is no group corresponding to configured value")),
                other => other.map(|_| ()),
            },
        },
        "role-ldap-mapper" => role_mapper_valid(config),
        "group-ldap-mapper" => group_mapper_valid(config, realm),
        MSAD_ACCOUNT_CONTROL_MAPPER | "msad-lds-user-account-control-mapper" | KERBEROS_PRINCIPAL_MAPPER => Ok(()),
        _ => return None,
    })
}

/// `UserAttributeLDAPStorageMapperFactory.validateConfiguration`.
fn user_attribute_valid(config: &Config) -> Result<(), Refusal> {
    mandatory(config, "user.model.attribute", "User Model Attribute")?;
    mandatory(config, "ldap.attribute", "LDAP Attribute")?;
    if boolean(config, "is.binary.attribute") && !boolean(config, "always.read.value.from.ldap") {
        return Err(message(
            "With Binary attribute enabled, the 'Always read value from LDAP' must be enabled too",
        ));
    }
    Ok(())
}

/// `FullNameLDAPStorageMapperFactory.validateConfiguration`.
fn full_name_valid(config: &Config, realm: &MapperRealm) -> Result<(), Refusal> {
    mandatory(
        config,
        "ldap.full.name.attribute",
        "LDAP Full Name Attribute",
    )?;
    let read_only = boolean(config, "read.only");
    let write_only = boolean(config, "write.only");
    let Some(parent) = known(realm.parent, "parent provider")? else {
        return Err(message("cant find parent component model"));
    };
    let mode = edit_mode(parent)?;
    if write_only && mode != EditMode::Writable {
        return Err(message(
            "Can not set write only when LDAP provider mode is not WRITABLE",
        ));
    }
    if write_only && read_only {
        return Err(message("Can not set write-only and read-only together"));
    }
    Ok(())
}

/// `RoleLDAPStorageMapperFactory.validateConfiguration`.
fn role_mapper_valid(config: &Config) -> Result<(), Refusal> {
    mandatory(config, "roles.dn", "LDAP Roles DN")?;
    mandatory(config, "mode", "Mode")?;
    if !boolean(config, "use.realm.roles.mapping")
        && first(config, "client.id").is_none_or(|c| c.trim().is_empty())
    {
        return Err(message(
            "Client ID needs to be provided in config when Realm Roles Mapping is not used.",
        ));
    }
    custom_filter(config, "roles.ldap.filter")
}

/// `GroupLDAPStorageMapperFactory.validateConfiguration`.
fn group_mapper_valid(config: &Config, realm: &MapperRealm) -> Result<(), Refusal> {
    mandatory(config, "groups.dn", "LDAP Groups DN")?;
    mandatory(config, "mode", "Mode")?;
    // `Enum.valueOf(MembershipType.class, mt)`: an unknown type is an `IllegalArgumentException`.
    let dn_membership = match first(config, "membership.attribute.type") {
        None | Some("DN") => true,
        Some("UID") => false,
        Some(_) => return Err(Refusal::IllegalArgument),
    };
    if boolean(config, "preserve.group.inheritance") && !dn_membership {
        return Err(message(
            "Not possible to preserve group inheritance and use UID membership type together.",
        ));
    }
    custom_filter(config, "groups.ldap.filter")?;
    // `GroupMapperConfig.getGroupsPath`: blank is the root.
    let path = first(config, "groups.path")
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or("/");
    if path != "/" && !known((realm.group_exists)(path), "groups path")? {
        return Err(message(
            "Groups path group does not exist - please create the group on specified path first",
        ));
    }
    Ok(())
}

/// `GroupLDAPStorageMapperFactory.onCreate` / `onUpdate` of a group mapper under `parent`: `onParentUpdate` (with
/// importing disabled on the parent, an `IMPORT` mode becomes `READ_ONLY`; `getMode` refuses an unknown mode with an
/// `IllegalArgumentException`) and `setDefaultGroupsPath` (a missing groups path becomes `/`). The other mapper
/// factories inherit the no-op `onCreate` and `onUpdate`.
pub fn mapper_on_save(
    provider_id: &str,
    config: &mut Config,
    parent: &Config,
) -> Result<(), Refusal> {
    if provider_id != "group-ldap-mapper" {
        return Ok(());
    }
    // `UserStorageProviderModel.isImportEnabled`: `Boolean.parseBoolean`, `true` when unset.
    let import_enabled =
        first(parent, "importEnabled").is_none_or(|v| v.eq_ignore_ascii_case("true"));
    if !import_enabled {
        let mode = match first(config, "mode") {
            Some(m) if !m.is_empty() => m.to_uppercase(),
            // `ModelException("Mode is missing! ...")`: validation already requires a mode.
            _ => {
                return Err(Refusal::Invalid(Invalid::Unsupported(
                    "LDAP group mapper without a mode".into(),
                )));
            }
        };
        match mode.as_str() {
            "IMPORT" => keys::put(config, "mode", "READ_ONLY".into()),
            "READ_ONLY" | "LDAP_ONLY" => {}
            _ => return Err(Refusal::IllegalArgument),
        }
    }
    if first(config, "groups.path").is_none_or(|p| p.trim().is_empty()) {
        keys::put(config, "groups.path", "/".into());
    }
    Ok(())
}

/// `CommonKerberosConfig.isAllowKerberosAuthentication`.
pub fn kerberos(config: &Config) -> bool {
    boolean(config, ALLOW_KERBEROS_AUTHENTICATION)
}

/// `KeycloakModelUtils.generateShortId()`: the 16 bytes of a random UUID, base64url without padding (22 characters).
pub fn short_id() -> String {
    use base64::Engine;
    let uuid = crate::crypto::uuid_v4().replace('-', "");
    let bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&uuid[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A mapper `onCreate` adds under the provider (`KeycloakModelUtils.createComponentModel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapper {
    pub name: &'static str,
    pub provider_id: &'static str,
    pub config: Config,
}

fn mapper(name: &'static str, provider_id: &'static str, pairs: &[(&str, &str)]) -> Mapper {
    Mapper {
        name,
        provider_id,
        config: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), vec![(*v).to_owned()]))
            .collect(),
    }
}

fn user_attribute(
    name: &'static str,
    model_attribute: &str,
    ldap_attribute: &str,
    read_only: &str,
    always_read: &str,
    mandatory: &str,
) -> Mapper {
    mapper(
        name,
        USER_ATTRIBUTE_MAPPER,
        &[
            ("user.model.attribute", model_attribute),
            ("ldap.attribute", ldap_attribute),
            ("read.only", read_only),
            ("always.read.value.from.ldap", always_read),
            ("is.mandatory.in.ldap", mandatory),
        ],
    )
}

/// `LDAPStorageProviderFactory.onCreate`: the default mappers, in creation order; the provider's configuration gains
/// the vendor's default `krbPrincipalAttribute` when it has none (`realm.updateComponent`).
pub fn on_create(config: &mut Config) -> Vec<Mapper> {
    let active_directory = is_active_directory(config);
    let mode = edit_mode(config).unwrap_or(EditMode::ReadOnly);
    let read_only = if matches!(mode, EditMode::ReadOnly | EditMode::Unsynced) {
        "true"
    } else {
        "false"
    };
    let username = username_attribute(config);
    let sync_registrations = boolean(config, "syncRegistrations");
    let always_read = if matches!(mode, EditMode::ReadOnly | EditMode::Writable) {
        "true"
    } else {
        "false"
    };

    let mut mappers = vec![user_attribute(
        "username", "username", &username, read_only, "false", "true",
    )];
    if rdn_attribute(config).eq_ignore_ascii_case("cn") {
        if username.eq_ignore_ascii_case("cn") {
            mappers.push(user_attribute(
                "first name",
                "firstName",
                "givenName",
                read_only,
                always_read,
                "true",
            ));
        } else if mode == EditMode::Writable {
            mappers.push(user_attribute(
                "first name",
                "firstName",
                "givenName",
                read_only,
                always_read,
                "true",
            ));
            mappers.push(user_attribute(
                "username-cn",
                "username",
                "cn",
                read_only,
                "false",
                "true",
            ));
        } else {
            mappers.push(mapper(
                "full name",
                FULL_NAME_MAPPER,
                &[
                    ("ldap.full.name.attribute", "cn"),
                    ("read.only", read_only),
                    ("write.only", "false"),
                ],
            ));
        }
    } else {
        mappers.push(user_attribute(
            "first name",
            "firstName",
            "cn",
            read_only,
            always_read,
            "true",
        ));
    }
    mappers.push(user_attribute(
        "last name",
        "lastName",
        "sn",
        read_only,
        always_read,
        "true",
    ));
    mappers.push(user_attribute(
        "email", "email", "mail", read_only, "false", "false",
    ));
    let (created, modified) = if active_directory {
        ("whenCreated", "whenChanged")
    } else {
        ("createTimestamp", "modifyTimestamp")
    };
    mappers.push(user_attribute(
        "creation date",
        "createTimestamp",
        created,
        "true",
        always_read,
        "false",
    ));
    mappers.push(user_attribute(
        "modify date",
        "modifyTimestamp",
        modified,
        "true",
        always_read,
        "false",
    ));
    if active_directory {
        mappers.push(mapper(
            "MSAD account controls",
            MSAD_ACCOUNT_CONTROL_MAPPER,
            &[("always.read.enabled.value.from.ldap", always_read)],
        ));
    }
    if first(config, KERBEROS_PRINCIPAL_ATTRIBUTE).is_none() {
        // `LDAPUtils.getDefaultKerberosUserPrincipalAttribute(vendor)`.
        let default = match first(config, "vendor") {
            Some("rhds") => "krbPrincipalName",
            Some(VENDOR_ACTIVE_DIRECTORY) => "userPrincipalName",
            _ => "krb5PrincipalName",
        };
        keys::put(config, KERBEROS_PRINCIPAL_ATTRIBUTE, default.to_owned());
    }
    mappers.push(mapper(
        "Kerberos principal attribute mapper",
        KERBEROS_PRINCIPAL_MAPPER,
        &[],
    ));
    if !active_directory && sync_registrations && boolean(config, "usePasswordModifyExtendedOp") {
        mappers.push(mapper(
            "random initial password",
            HARDCODED_LDAP_ATTRIBUTE_MAPPER,
            &[
                ("ldap.attribute.name", "userpassword"),
                ("ldap.attribute.value", "${RANDOM}"),
            ],
        ));
    }
    mappers
}

/// `LDAPStorageProviderFactory.onUpdate`'s username propagation: the new `ldap.attribute` of the provider's mapper
/// named `username`, when the provider's username LDAP attribute changed.
pub fn username_change(old: &Config, new: &Config) -> Option<String> {
    let (before, after) = (username_attribute(old), username_attribute(new));
    (before != after).then_some(after)
}

/// `SubComponentFactory.getConfigProperties(realm, parent)` of the LDAP mapper factories: the factory's
/// `ComponentTypeRepresentation` as `getConfigProperties()` describes it (`rep`, the server info's) adjusted to the
/// parent's configuration as each factory does; `Err` where `LDAPConfig.getEditMode` fails on the parent (an unknown
/// edit mode, a server error).
pub fn mapper_type(rep: &Json, parent: &Config) -> Result<Json, ()> {
    let Json::Object(members) = rep else {
        return Ok(rep.clone());
    };
    let id = members
        .iter()
        .find(|(k, _)| k == "id")
        .and_then(|(_, v)| match v {
            Json::String(s) => Some(s.as_str()),
            _ => None,
        });
    let mut out = rep.clone();
    let writable = || {
        edit_mode(parent)
            .map(|m| m == EditMode::Writable)
            .map_err(|_| ())
    };
    // `UserStorageProviderModel.isImportEnabled`.
    let import = first(parent, "importEnabled").is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let ad = is_active_directory(parent);
    match id {
        Some(USER_ATTRIBUTE_MAPPER) => {
            let read_only = if writable()? { "false" } else { "true" };
            set_default(&mut out, "read.only", read_only);
            if !import {
                drop_property(&mut out, "always.read.value.from.ldap");
            }
        }
        Some(FULL_NAME_MAPPER) => {
            let w = writable()?;
            set_default(&mut out, "read.only", if w { "false" } else { "true" });
            set_default(&mut out, "write.only", if w { "true" } else { "false" });
        }
        Some(MSAD_ACCOUNT_CONTROL_MAPPER) if !import => {
            drop_property(&mut out, "always.read.enabled.value.from.ldap")
        }
        Some("msad-lds-user-account-control-mapper") if !import => {
            drop_property(&mut out, "always.read.enabled.value.from.ldap")
        }
        Some(kind @ ("group-ldap-mapper" | "role-ldap-mapper")) => {
            let (things, upper, no_import_help) = if kind == "group-ldap-mapper" {
                (
                    "group",
                    "GROUPS",
                    "LDAP_ONLY means that specified group mappings are writable to LDAP. READ_ONLY means that group \
                     mappings are not writable to LDAP.",
                )
            } else {
                (
                    "role",
                    "ROLES",
                    "LDAP_ONLY means that specified role mappings are writable to LDAP. READ_ONLY means LDAP is readonly.",
                )
            };
            let classes = if ad { "group" } else { "groupOfNames" };
            set_default(&mut out, &format!("{things}.object.classes"), classes);
            let mode = if writable()? {
                "LDAP_ONLY"
            } else {
                "READ_ONLY"
            };
            set_default(&mut out, "mode", mode);
            set_default(
                &mut out,
                "membership.user.ldap.attribute",
                &username_attribute(parent),
            );
            if !import {
                set_member(
                    &mut out,
                    "mode",
                    "helpText",
                    Json::String(no_import_help.into()),
                );
                let options = ["LDAP_ONLY", "READ_ONLY"]
                    .map(|o| Json::String(o.into()))
                    .to_vec();
                set_member(&mut out, "mode", "options", Json::Array(options));
            }
            if ad {
                let strategy = "user.roles.retrieve.strategy";
                let help = format!(
                    "{}LOAD_{upper}_BY_MEMBER_ATTRIBUTE_RECURSIVELY is applicable just in Active Directory and it means \
                     that {things}s of user will be retrieved recursively with usage of LDAP_MATCHING_RULE_IN_CHAIN Ldap \
                     extension.",
                    member_text(&out, strategy, "helpText").unwrap_or_default()
                );
                set_member(&mut out, strategy, "helpText", Json::String(help));
                if let Some(Json::Array(mut options)) = member_of(&out, strategy, "options") {
                    options.push(Json::String(format!(
                        "LOAD_{upper}_BY_MEMBER_ATTRIBUTE_RECURSIVELY"
                    )));
                    set_member(&mut out, strategy, "options", Json::Array(options));
                }
            }
        }
        _ => {}
    }
    Ok(out)
}

/// The `properties` array of a `ComponentTypeRepresentation`.
fn properties_mut(rep: &mut Json) -> Option<&mut Vec<Json>> {
    let Json::Object(members) = rep else {
        return None;
    };
    match members.iter_mut().find(|(k, _)| k == "properties") {
        Some((_, Json::Array(items))) => Some(items),
        _ => None,
    }
}

fn named(p: &Json, name: &str) -> bool {
    p.members().is_some_and(|m| {
        m.iter()
            .any(|(k, v)| k == "name" && *v == Json::String(name.to_owned()))
    })
}

fn member_of(rep: &Json, property: &str, member: &str) -> Option<Json> {
    let Json::Object(members) = rep else {
        return None;
    };
    let Some((_, Json::Array(items))) = members.iter().find(|(k, _)| k == "properties") else {
        return None;
    };
    let p = items.iter().find(|p| named(p, property))?;
    p.members()?
        .iter()
        .find(|(k, _)| k == member)
        .map(|(_, v)| v.clone())
}

fn member_text(rep: &Json, property: &str, member: &str) -> Option<String> {
    match member_of(rep, property, member)? {
        Json::String(s) => Some(s),
        _ => None,
    }
}

/// Sets a member of the named property, in place, or after the existing ones in `ConfigPropertyRepresentation`'s
/// order (`defaultValue` and `options` come before `secret`).
fn set_member(rep: &mut Json, property: &str, member: &str, value: Json) {
    let Some(items) = properties_mut(rep) else {
        return;
    };
    let Some(Json::Object(members)) = items.iter_mut().find(|p| named(p, property)) else {
        return;
    };
    match members.iter_mut().find(|(k, _)| k == member) {
        Some((_, v)) => *v = value,
        None => {
            let at = members
                .iter()
                .position(|(k, _)| k == "secret")
                .unwrap_or(members.len());
            members.insert(at, (member.to_owned(), value));
        }
    }
}

fn set_default(rep: &mut Json, property: &str, value: &str) {
    set_member(
        rep,
        property,
        "defaultValue",
        Json::String(value.to_owned()),
    );
}

fn drop_property(rep: &mut Json, property: &str) {
    if let Some(items) = properties_mut(rep) {
        items.retain(|p| !named(p, property));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> Config {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), vec![(*v).to_owned()]))
            .collect()
    }

    fn refusal(c: &Config) -> String {
        match validate(c) {
            Err(Refusal::Invalid(Invalid::Message(m))) => m,
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn validation_follows_the_factory_order() {
        assert_eq!(
            refusal(&config(&[
                ("editMode", "WRITABLE"),
                ("customUserSearchFilter", "dc=something)")
            ])),
            r#"Custom configured LDAP filter does not start with "(" or does not end with ")"."#
        );
        assert!(
            validate(&config(&[
                ("editMode", "WRITABLE"),
                ("customUserSearchFilter", " (dc=x) ")
            ]))
            .is_ok()
        );
        assert_eq!(
            refusal(&config(&[("connectionTimeout", "x")])),
            "Connection Timeout must be a number"
        );
        assert_eq!(
            refusal(&config(&[("readTimeout", "1.5")])),
            "Read Timeout must be a number"
        );
        assert_eq!(
            refusal(&config(&[
                ("startTls", "TRUE"),
                ("connectionPooling", "true")
            ])),
            "Can not enable both StartTLS and connection pooling."
        );
        assert_eq!(
            refusal(&config(&[("priority", "2")])),
            "Edit Mode is mandatory"
        );
        assert_eq!(
            validate(&config(&[("editMode", "writable")])),
            Err(Refusal::IllegalArgument)
        );
        assert_eq!(
            refusal(&config(&[
                ("editMode", "UNSYNCED"),
                ("validatePasswordPolicy", "true")
            ])),
            "Validate Password Policy is applicable only with WRITABLE edit mode"
        );
        assert_eq!(
            refusal(&config(&[
                ("editMode", "UNSYNCED"),
                ("importEnabled", "false")
            ])),
            "Can not disable Importing users when LDAP provider mode is UNSYNCED"
        );
        assert!(
            validate(&config(&[
                ("editMode", "WRITABLE"),
                ("validatePasswordPolicy", "true")
            ]))
            .is_ok()
        );
    }

    #[test]
    fn default_mappers_of_a_writable_provider_are_the_oracles() {
        // Oracle (start-dev, 2026-10-05): {"priority":["2"],"editMode":["WRITABLE"]}.
        let mut c = config(&[("priority", "2"), ("editMode", "WRITABLE")]);
        let mappers = on_create(&mut c);
        let names: Vec<&str> = mappers.iter().map(|m| m.name).collect();
        assert_eq!(
            names,
            [
                "username",
                "first name",
                "last name",
                "email",
                "creation date",
                "modify date",
                "Kerberos principal attribute mapper"
            ]
        );
        assert_eq!(
            keys::get(&c, "krbPrincipalAttribute"),
            Some("krb5PrincipalName")
        );
        let first_name = &mappers[1];
        assert_eq!(keys::get(&first_name.config, "ldap.attribute"), Some("cn"));
        assert_eq!(
            keys::get(&first_name.config, "always.read.value.from.ldap"),
            Some("true")
        );
        assert_eq!(keys::get(&mappers[0].config, "read.only"), Some("false"));
        assert!(mappers[6].config.is_empty());
    }

    #[test]
    fn active_directory_and_registrations_add_their_mappers() {
        let mut ad = config(&[
            ("editMode", "READ_ONLY"),
            ("vendor", "ad"),
            ("usernameLDAPAttribute", "sAMAccountName"),
        ]);
        let names: Vec<&str> = on_create(&mut ad).iter().map(|m| m.name).collect();
        assert_eq!(
            names,
            [
                "username",
                "full name",
                "last name",
                "email",
                "creation date",
                "modify date",
                "MSAD account controls",
                "Kerberos principal attribute mapper"
            ]
        );
        assert_eq!(
            keys::get(&ad, "krbPrincipalAttribute"),
            Some("userPrincipalName")
        );
        let mut sync = config(&[
            ("editMode", "WRITABLE"),
            ("syncRegistrations", "true"),
            ("usePasswordModifyExtendedOp", "true"),
            ("krbPrincipalAttribute", "x"),
        ]);
        let mappers = on_create(&mut sync);
        assert_eq!(
            mappers.last().map(|m| m.name),
            Some("random initial password")
        );
        assert_eq!(keys::get(&sync, "krbPrincipalAttribute"), Some("x"));
    }

    fn mapper_refusal(provider_id: &str, c: &Config, parent: Option<&Config>) -> String {
        let realm = MapperRealm {
            parent: Some(parent),
            role_exists: &|r| Some(r == "admin"),
            group_exists: &|g| Some(g == "/top"),
        };
        match validate_mapper(provider_id, c, &realm) {
            Some(Err(Refusal::Invalid(Invalid::Message(m)))) => m,
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn mapper_validation_follows_each_factory() {
        let ok = "Some(Ok(()))";
        // The test realm's mappers (partialexport-testrealm.json).
        let username = config(&[
            ("ldap.attribute", "uid"),
            ("is.mandatory.in.ldap", "true"),
            ("read.only", "false"),
            ("always.read.value.from.ldap", "false"),
            ("user.model.attribute", "username"),
        ]);
        assert_eq!(
            mapper_refusal("user-attribute-ldap-mapper", &username, None),
            ok
        );
        let roles = config(&[
            ("roles.dn", "ou=RealmRoles,dc=keycloak,dc=org"),
            ("mode", "LDAP_ONLY"),
            ("use.realm.roles.mapping", "true"),
        ]);
        assert_eq!(mapper_refusal("role-ldap-mapper", &roles, None), ok);

        assert_eq!(
            mapper_refusal(
                "user-attribute-ldap-mapper",
                &config(&[("user.model.attribute", " ")]),
                None
            ),
            "Missing configuration for User Model Attribute"
        );
        assert_eq!(
            mapper_refusal(
                "user-attribute-ldap-mapper",
                &config(&[
                    ("user.model.attribute", "a"),
                    ("ldap.attribute", "b"),
                    ("is.binary.attribute", "true")
                ]),
                None
            ),
            "With Binary attribute enabled, the 'Always read value from LDAP' must be enabled too"
        );
        assert_eq!(
            mapper_refusal(
                "certificate-ldap-mapper",
                &config(&[
                    ("user.model.attribute", "a"),
                    ("ldap.attribute", "b"),
                    ("is.der.formatted", "true")
                ]),
                None
            ),
            "With DER formatted certificate enabled, the 'Is Binary Attribute' option must be enabled too"
        );
        assert_eq!(
            mapper_refusal(
                "role-ldap-mapper",
                &config(&[("roles.dn", "x"), ("mode", "READ_ONLY")]),
                None
            ),
            "Client ID needs to be provided in config when Realm Roles Mapping is not used."
        );
        assert_eq!(
            mapper_refusal(
                "role-ldap-mapper",
                &config(&[
                    ("roles.dn", "x"),
                    ("mode", "m"),
                    ("client.id", "c"),
                    ("roles.ldap.filter", "x")
                ]),
                None
            ),
            r#"Custom configured LDAP filter does not start with "(" or does not end with ")"."#
        );
        let full_name = config(&[("ldap.full.name.attribute", "cn"), ("write.only", "true")]);
        assert_eq!(
            mapper_refusal("full-name-ldap-mapper", &full_name, None),
            "cant find parent component model"
        );
        assert_eq!(
            mapper_refusal(
                "full-name-ldap-mapper",
                &full_name,
                Some(&config(&[("editMode", "READ_ONLY")]))
            ),
            "Can not set write only when LDAP provider mode is not WRITABLE"
        );
        let both = config(&[
            ("ldap.full.name.attribute", "cn"),
            ("write.only", "true"),
            ("read.only", "true"),
        ]);
        assert_eq!(
            mapper_refusal(
                "full-name-ldap-mapper",
                &both,
                Some(&config(&[("editMode", "WRITABLE")]))
            ),
            "Can not set write-only and read-only together"
        );
        assert_eq!(
            mapper_refusal(
                "hardcoded-attribute-mapper",
                &config(&[("attribute.value", "x")]),
                None
            ),
            "'Attribute Name' is required"
        );
        assert_eq!(
            mapper_refusal(
                "hardcoded-attribute-mapper",
                &config(&[("user.model.attribute", "Email"), ("attribute.value", "x")]),
                None
            ),
            "Attribute Name cannot be set to username or email"
        );
        assert_eq!(
            mapper_refusal(
                "hardcoded-ldap-attribute-mapper",
                &config(&[("ldap.attribute.name", "a")]),
                None
            ),
            "'LDAP Attribute Value' is required"
        );
        assert_eq!(
            mapper_refusal("hardcoded-ldap-role-mapper", &config(&[]), None),
            "Role cant be null"
        );
        assert_eq!(
            mapper_refusal(
                "hardcoded-ldap-role-mapper",
                &config(&[("role", "nope")]),
                None
            ),
            "There is no role corresponding to configured value"
        );
        assert_eq!(
            mapper_refusal(
                "hardcoded-ldap-role-mapper",
                &config(&[("role", "admin")]),
                None
            ),
            ok
        );
        assert_eq!(
            mapper_refusal(
                "hardcoded-ldap-group-mapper",
                &config(&[("group", "/x")]),
                None
            ),
            "There is no group corresponding to configured value"
        );
        let group = |extra: &[(&str, &str)]| {
            let mut pairs = vec![("groups.dn", "ou=g"), ("mode", "READ_ONLY")];
            pairs.extend_from_slice(extra);
            config(&pairs)
        };
        assert_eq!(
            mapper_refusal(
                "group-ldap-mapper",
                &group(&[
                    ("membership.attribute.type", "UID"),
                    ("preserve.group.inheritance", "true")
                ]),
                None
            ),
            "Not possible to preserve group inheritance and use UID membership type together."
        );
        assert_eq!(
            mapper_refusal(
                "group-ldap-mapper",
                &group(&[("membership.attribute.type", "uid")]),
                None
            ),
            "Some(Err(IllegalArgument))"
        );
        assert_eq!(
            mapper_refusal(
                "group-ldap-mapper",
                &group(&[("groups.path", "/missing")]),
                None
            ),
            "Groups path group does not exist - please create the group on specified path first"
        );
        assert_eq!(
            mapper_refusal(
                "group-ldap-mapper",
                &group(&[("groups.path", " /top ")]),
                None
            ),
            ok
        );
        assert_eq!(
            mapper_refusal("kerberos-principal-attribute-mapper", &config(&[]), None),
            ok
        );
        assert_eq!(mapper_refusal("no-such-mapper", &config(&[]), None), "None");
        // A caller without lookups validates the mappers that need none and refuses the others as unsupported.
        let unknown = MapperRealm::unknown();
        assert_eq!(
            validate_mapper("role-ldap-mapper", &roles, &unknown),
            Some(Ok(()))
        );
        assert!(matches!(
            validate_mapper(
                "hardcoded-ldap-role-mapper",
                &config(&[("role", "admin")]),
                &unknown
            ),
            Some(Err(Refusal::Invalid(Invalid::Unsupported(_))))
        ));
        assert!(matches!(
            validate_mapper("full-name-ldap-mapper", &full_name, &unknown),
            Some(Err(Refusal::Invalid(Invalid::Unsupported(_))))
        ));
    }

    #[test]
    fn short_ids_are_22_base64url_characters() {
        let id = short_id();
        assert_eq!(id.len(), 22);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }
}
