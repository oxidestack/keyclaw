//! `FreeMarkerLoginFormsProvider`: the data model the login theme's templates read, and their rendering with
//! freemarker-rs (`DefaultFreeMarkerProvider.processTemplate`).
//!
//! [`LoginForms`] holds what the provider gets from the authentication flow (realm, client, the base URI's query,
//! the action URI, the access code, the authentication session, form data and messages); [`LoginForms::render`]
//! builds the attributes as `createResponse` does (`handleThemeResources`, `handleMessages`,
//! `createCommonAttributes`, the page's own beans, `processTemplate`'s `templateName`/`pageId`, the provider's
//! `kcSanitize`) and processes the template. The beans are Java beans wrapped by FreeMarker's `DefaultObjectWrapper`
//! (incompatible improvements 2.3.0): getters as hash keys, methods callable, `String`s as scalars, `List`s as
//! sequences, `Properties` as hashes, `null`s missing.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use freemarker::TemplateError;
use freemarker::engine::TemplateLoader;
use freemarker::model::{
    Args, BooleanValue, FnMethod, HashModel, Model, ModelError, ModelResult, ScalarModel,
    SimpleHash, SimpleNumber, SimpleScalar, SimpleSequence, TemplateModel,
};
use freemarker::number::Number;

use super::message_format::{Arg, MessageFormat};
use super::messages::locale::{self, LocaleInputs, RealmI18n};
use super::messages::{self, Locale, Messages, RealmLocales};
use super::{Theme, ThemeType};
use crate::json::Json;

/// A Java bean as `DefaultObjectWrapper` wraps it (`StringModel`): its properties and methods by name.
pub(super) struct Bean {
    class: &'static str,
    members: HashMap<String, Option<Model>>,
    /// `toString()`, for a bean a template uses as a string (`StringModel` is a `TemplateScalarModel`).
    text: Option<String>,
    /// The class's public `get(String)`, which `BeanModel.invokeGenericGet` calls for a key that is neither a
    /// property nor a method (`messagesPerField.username`).
    generic_get: Option<GenericGet>,
}

type GenericGet = Box<dyn Fn(&str) -> ModelResult<Option<Model>>>;

impl Bean {
    pub(super) fn new(class: &'static str) -> Bean {
        Bean {
            class,
            members: HashMap::new(),
            text: None,
            generic_get: None,
        }
    }

    /// The bean as a string, its `toString()`.
    pub(super) fn with_text(mut self, text: &str) -> Bean {
        self.text = Some(text.to_owned());
        self
    }

    pub(super) fn put(mut self, name: &str, value: Option<Model>) -> Bean {
        self.members.insert(name.to_owned(), value);
        self
    }

    pub(super) fn string(self, name: &str, value: Option<&str>) -> Bean {
        self.put(name, value.map(SimpleScalar::model))
    }

    pub(super) fn boolean(self, name: &str, value: bool) -> Bean {
        self.put(name, Some(BooleanValue::model(value)))
    }

    pub(super) fn method(
        self,
        name: &str,
        f: impl Fn(Args) -> ModelResult<Option<Model>> + 'static,
    ) -> Bean {
        self.put(name, Some(FnMethod::model(f)))
    }

    /// The class has a public `get(String)`: keys that are not members go to it.
    pub(super) fn generic_get(
        mut self,
        f: impl Fn(&str) -> ModelResult<Option<Model>> + 'static,
    ) -> Bean {
        self.generic_get = Some(Box::new(f));
        self
    }

    pub(super) fn model(self) -> Model {
        Rc::new(self)
    }
}

impl TemplateModel for Bean {
    fn class_name(&self) -> &str {
        "freemarker.ext.beans.StringModel"
    }

    fn wrapped_class_name(&self) -> Option<&str> {
        Some(self.class)
    }

    fn primary_type_name(&self) -> Option<&str> {
        Some("extended_hash")
    }

    fn as_hash(&self) -> Option<&dyn HashModel> {
        Some(self)
    }

    fn as_scalar(&self) -> Option<&dyn ScalarModel> {
        self.text.as_ref().map(|_| self as &dyn ScalarModel)
    }

    fn bean_is_empty(&self) -> Option<ModelResult<bool>> {
        Some(Ok(false))
    }
}

impl ScalarModel for Bean {
    fn get_as_string(&self) -> ModelResult<Option<String>> {
        Ok(self.text.clone())
    }
}

impl HashModel for Bean {
    fn get(&self, key: &str) -> ModelResult<Option<Model>> {
        match (self.members.get(key), &self.generic_get) {
            (Some(member), _) => Ok(member.clone()),
            (None, Some(get)) => get(key),
            (None, None) => Ok(None),
        }
    }

    fn is_empty(&self) -> ModelResult<bool> {
        Ok(false)
    }
}

/// The string value of a method argument (`String` parameters of bean methods).
pub(super) fn string_arg(args: &Args, i: usize) -> ModelResult<Option<String>> {
    match args.get(i) {
        None | Some(None) => Ok(None),
        Some(Some(m)) => match m.as_scalar() {
            Some(s) => s.get_as_string(),
            None => Err(ModelError::new("argument is not a string")),
        },
    }
}

/// `MessageType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageType {
    Success,
    Warning,
    Error,
    Info,
}

impl MessageType {
    fn lower(self) -> &'static str {
        match self {
            MessageType::Success => "success",
            MessageType::Warning => "warning",
            MessageType::Error => "error",
            MessageType::Info => "info",
        }
    }
}

/// `FormMessage`: a message key (or text) with its parameters, for a field or the whole form.
#[derive(Clone, Debug)]
pub struct FormMessage {
    pub field: Option<String>,
    pub message: String,
    pub parameters: Vec<String>,
}

impl FormMessage {
    pub fn new(message: &str) -> FormMessage {
        FormMessage {
            field: None,
            message: message.to_owned(),
            parameters: Vec::new(),
        }
    }
}

/// What `RealmBean` reads of the realm.
#[derive(Clone, Debug, Default)]
pub struct RealmView {
    pub name: String,
    pub display_name: Option<String>,
    pub display_name_html: Option<String>,
    pub identity_federation_enabled: bool,
    pub registration_allowed: bool,
    pub registration_email_as_username: bool,
    pub login_with_email_allowed: bool,
    pub duplicate_emails_allowed: bool,
    pub reset_password_allowed: bool,
    pub remember_me: bool,
    pub internationalization_enabled: bool,
    pub edit_username_allowed: bool,
    /// A `password` required credential.
    pub password: bool,
    pub default_locale: Option<String>,
    /// `getSupportedLocalesStream()`.
    pub supported_locales: Vec<String>,
    pub login_theme: Option<String>,
    /// The `password_policy` column.
    pub password_policy: Option<String>,
    pub attributes: BTreeMap<String, String>,
    /// The realm's localization texts by language tag.
    pub localization_texts: HashMap<String, BTreeMap<String, String>>,
    /// The path of the realm's frontend base URI (`uriInfo.getBaseUri().getPath()` of the FRONTEND `KeycloakUriInfo`),
    /// with its trailing `/`: the realm `frontendUrl`'s path, else the `hostname` URL's, else the
    /// `http-relative-path`. Empty stands for `/`.
    pub base_path: String,
}

/// [`RealmView::base_path`]: the path of the realm's frontend base URL. Only the host of a request ever comes from the
/// request (`front`), so a request without headers gives the path every request of the realm sees.
fn frontend_base_path(realm: &crate::realm::Realm) -> String {
    let request = crate::http1::Request {
        method: "GET".into(),
        target: "/".into(),
        headers: Vec::new(),
        body: Vec::new(),
        peer: None,
        forwarded_for: None,
    };
    let base = crate::hostname::frontend(&request, Some(realm));
    format!("{}/", uri_path(&base).trim_end_matches('/'))
}

impl RealmView {
    /// The view of a cached realm (the `REALM` row and its attributes).
    pub fn of(realm: &crate::realm::Realm) -> RealmView {
        let attributes: BTreeMap<String, String> = realm
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        RealmView {
            name: realm.name.clone(),
            display_name: attributes.get("displayName").cloned(),
            display_name_html: attributes.get("displayNameHtml").cloned(),
            identity_federation_enabled: !realm.identity_providers.is_empty(),
            registration_allowed: realm.registration_allowed,
            registration_email_as_username: realm.column_bool("reg_email_as_username"),
            login_with_email_allowed: realm.column_bool("login_with_email_allowed"),
            duplicate_emails_allowed: realm.column_bool("duplicate_emails_allowed"),
            reset_password_allowed: realm.column_bool("reset_password_allowed"),
            remember_me: realm.column_bool("remember_me"),
            internationalization_enabled: realm.column_bool("internationalization_enabled"),
            edit_username_allowed: realm.column_bool("edit_username_allowed"),
            password: true,
            default_locale: realm.column_str("default_locale").map(str::to_owned),
            supported_locales: realm.supported_locales(),
            login_theme: realm
                .column_str("login_theme")
                .filter(|t| !t.is_empty())
                .map(str::to_owned),
            password_policy: realm.column_str("password_policy").map(str::to_owned),
            attributes,
            localization_texts: HashMap::new(),
            base_path: frontend_base_path(realm),
        }
    }

    fn i18n(&self) -> RealmI18n {
        RealmI18n {
            internationalization_enabled: self.internationalization_enabled,
            default_locale: self.default_locale.clone(),
            supported_locales: self.supported_locales.clone(),
        }
    }

    fn locales(&self) -> RealmLocales {
        RealmLocales {
            internationalization_enabled: self.internationalization_enabled,
            default_locale: self.default_locale.clone(),
        }
    }

    /// `RealmBean.getDisplayName`.
    fn display_name(&self) -> String {
        self.display_name
            .clone()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| self.name.clone())
    }

    /// `RealmBean.getDisplayNameHtml`.
    fn display_name_html(&self) -> String {
        self.display_name_html
            .clone()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| self.display_name())
    }

    /// `realm.getAttribute("darkMode", true)`.
    fn dark_mode(&self) -> bool {
        self.attributes
            .get("darkMode")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    fn model(&self) -> Model {
        let attrs = SimpleHash::new();
        for (k, v) in &self.attributes {
            attrs.put(k, SimpleScalar::model(v.clone()));
        }
        let attributes = self.attributes.clone();
        Bean::new("org.keycloak.forms.login.freemarker.model.RealmBean")
            .string("name", Some(&self.name))
            .string("displayName", Some(&self.display_name()))
            .string("displayNameHtml", Some(&self.display_name_html()))
            .boolean(
                "identityFederationEnabled",
                self.identity_federation_enabled,
            )
            .boolean("registrationAllowed", self.registration_allowed)
            .boolean(
                "registrationEmailAsUsername",
                self.registration_email_as_username,
            )
            .boolean("loginWithEmailAllowed", self.login_with_email_allowed)
            .boolean("duplicateEmailsAllowed", self.duplicate_emails_allowed)
            .boolean("resetPasswordAllowed", self.reset_password_allowed)
            .boolean("rememberMe", self.remember_me)
            .boolean(
                "internationalizationEnabled",
                self.internationalization_enabled,
            )
            .boolean("editUsernameAllowed", self.edit_username_allowed)
            .boolean("password", self.password)
            .put("attributes", Some(Rc::new(attrs)))
            .method("getAttribute", move |args| {
                let key = string_arg(&args, 0)?.unwrap_or_default();
                Ok(attributes.get(&key).map(|v| SimpleScalar::model(v.clone())))
            })
            .model()
    }
}

/// What `ClientBean` reads of the client.
#[derive(Clone, Debug, Default)]
pub struct ClientView {
    pub client_id: String,
    pub name: Option<String>,
    pub description: Option<String>,
    /// `ResolveRelative.resolveRelativeUri(rootUrl, baseUrl)`.
    pub base_url: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

impl ClientView {
    /// `ClientBean`'s view of a stored client.
    pub fn of(client: &crate::realm::model::Client) -> ClientView {
        let column = |name: &str| {
            client
                .columns
                .get(name)
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        // `ResolveRelative.resolveRelativeUri(rootUrl, baseUrl)`: a relative base URL after the root URL.
        let base_url = column("base_url").map(|b| match column("root_url") {
            Some(root) if b.starts_with('/') => format!("{root}{b}"),
            _ => b,
        });
        ClientView {
            client_id: client.client_id.clone(),
            name: column("name"),
            description: column("description"),
            base_url,
            attributes: client
                .attributes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// `ResolveRelative.resolveRelativeUri` of a root URL that starts with `${authBaseUrl}` or `${authAdminUrl}`:
    /// the server's base URL for the request (`auth_base`, without a trailing slash) in its place.
    pub fn with_auth_base(mut self, auth_base: &str) -> ClientView {
        if let Some(url) = &self.base_url {
            for var in ["${authBaseUrl}", "${authAdminUrl}"] {
                if let Some(rest) = url.strip_prefix(var) {
                    self.base_url = Some(format!("{auth_base}{rest}"));
                    break;
                }
            }
        }
        self
    }

    fn model(&self) -> Model {
        let attrs = SimpleHash::new();
        for (k, v) in &self.attributes {
            attrs.put(k, SimpleScalar::model(v.clone()));
        }
        let attributes = self.attributes.clone();
        Bean::new("org.keycloak.forms.login.freemarker.model.ClientBean")
            .string("clientId", Some(&self.client_id))
            .string("name", self.name.as_deref())
            .string("description", self.description.as_deref())
            .string("baseUrl", self.base_url.as_deref())
            .put("attributes", Some(Rc::new(attrs)))
            .method("getAttribute", move |args| {
                let key = string_arg(&args, 0)?.unwrap_or_default();
                Ok(attributes.get(&key).map(|v| SimpleScalar::model(v.clone())))
            })
            .model()
    }
}

/// An identity provider offered for login (enabled, not link-only, not hidden on the login page), as
/// `IdentityProviderBean.createIdentityProvider` reads it.
#[derive(Clone, Debug, Default)]
pub struct IdentityProviderView {
    pub alias: String,
    pub provider_id: String,
    pub display_name: Option<String>,
    pub gui_order: Option<String>,
    /// `getDisplayIconClasses()` of the model.
    pub display_icon_classes: Option<String>,
    pub config: BTreeMap<String, String>,
}

impl IdentityProviderView {
    /// The view of a stored identity provider.
    pub fn of(idp: &crate::realm::idps::IdentityProvider) -> IdentityProviderView {
        IdentityProviderView {
            alias: idp.alias.clone().unwrap_or_default(),
            provider_id: idp.provider_id.clone(),
            display_name: idp.display_name.clone(),
            gui_order: idp.config("guiOrder").map(str::to_owned),
            display_icon_classes: crate::realm::idps::display_icon_classes(&idp.provider_id)
                .map(str::to_owned),
            config: idp.config.iter().cloned().collect(),
        }
    }

    /// `KeycloakModelUtils.getIdentityProviderDisplayName`: the display name, the social factory's name, or the alias.
    pub fn shown_name(&self) -> String {
        if let Some(d) = self.display_name.as_deref().filter(|d| !d.is_empty()) {
            return d.to_owned();
        }
        social_name(&self.provider_id).map_or_else(|| self.alias.clone(), str::to_owned)
    }
}

/// `SocialIdentityProviderFactory.getName` of the built-in social providers.
fn social_name(provider_id: &str) -> Option<&'static str> {
    Some(match provider_id {
        "google" => "Google",
        "github" => "GitHub",
        "facebook" => "Facebook",
        "microsoft" => "Microsoft",
        "linkedin-openid-connect" => "LinkedIn",
        "twitter" => "Twitter",
        "stackoverflow" => "StackOverflow",
        "gitlab" => "GitLab",
        "bitbucket" => "BitBucket",
        "paypal" => "PayPal",
        "openshift-v4" => "Openshift v4",
        "instagram" => "Instagram",
        _ => return None,
    })
}

/// What `AuthenticationContextBean` answers (no flow context: everything off).
#[derive(Clone, Debug, Default)]
pub struct AuthView {
    pub show_username: bool,
    pub show_reset_credentials: bool,
    pub show_try_another_way_link: bool,
    pub attempted_username: Option<String>,
    pub selected_credential: Option<String>,
    /// `authenticationSelections`: the options of the try another way page.
    pub authentication_selections: Vec<SelectionView>,
}

/// An `AuthenticationSelectionOption` as the select-authenticator page reads it.
#[derive(Clone, Debug, Default)]
pub struct SelectionView {
    pub auth_exec_id: String,
    pub display_name: String,
    pub help_text: String,
    pub icon_css_class: String,
}

/// A value of an extra attribute an authenticator sets (`form.setAttribute`).
#[derive(Clone, Debug)]
pub enum AttributeValue {
    Str(String),
    Bool(bool),
    Int(i64),
    /// A `List<String>` (`requiredActions` of the execute-actions confirmation page).
    List(Vec<String>),
    /// A bean read by property (`brokerContext` of the first broker login's email page): its string properties.
    Hash(Vec<(String, String)>),
    /// A bean whose properties are lists of beans with string properties (`authenticators.authenticators`, the
    /// `WebAuthnAuthenticatorsBean` of the passkeys conditional UI).
    BeanLists(Vec<(String, Vec<Vec<(String, String)>>)>),
    /// `WebAuthnAuthenticatorsBean`: `authenticators`, each with `credentialId`, `label`, `createdAt` and a
    /// `transports` bean (`displayNameProperties`, `iconClass`).
    WebAuthnAuthenticators(Vec<WebAuthnAuthenticatorView>),
    /// A `List<Long>` (`signatureAlgorithms` of `webauthn-register.ftl`, COSE algorithm identifiers).
    LongList(Vec<i64>),
    /// `CodeBean(accessCode, error)` of `code.ftl`: `code` and `error`; `success` is a code without error.
    Code(Option<String>, Option<String>),
}

/// One `WebAuthnAuthenticatorsBean.WebAuthnAuthenticatorBean`.
#[derive(Clone, Debug)]
pub struct WebAuthnAuthenticatorView {
    pub credential_id: String,
    pub label: String,
    pub created_at: String,
    pub transport_names: Vec<String>,
    pub icon_class: String,
}

/// What `ProfileBean` reads of the user and the posted form on the `UPDATE_PROFILE` page.
#[derive(Clone, Debug, Default)]
pub struct UpdateProfileUser {
    pub username: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    /// `UserModel.getAttributes()` as (name, value) in stored order: the first value of each name is the bean's.
    pub attributes: Vec<(String, String)>,
    /// `realm.isEditUsernameAllowed()`, `!UpdateEmail.isEnabled(realm)`.
    pub edit_username_allowed: bool,
    pub edit_email_allowed: bool,
    /// The posted form (`formData`), when the page shows one: its values replace the user's.
    pub form: Option<BTreeMap<String, String>>,
}

impl UpdateProfileUser {
    /// `ProfileBean`.
    fn model(&self) -> Model {
        let attributes = SimpleHash::new();
        let mut seen = std::collections::HashSet::new();
        for (k, v) in [
            ("username", Some(&self.username)),
            ("firstName", self.first_name.as_ref()),
            ("lastName", self.last_name.as_ref()),
            ("email", self.email.as_ref()),
        ] {
            if let Some(v) = v
                && seen.insert(k.to_owned())
            {
                attributes.put(k, SimpleScalar::model(v.clone()));
            }
        }
        for (k, v) in &self.attributes {
            if seen.insert(k.clone()) {
                attributes.put(k, SimpleScalar::model(v.clone()));
            }
        }
        if let Some(form) = &self.form {
            for (k, v) in form {
                if let Some(name) = k.strip_prefix("user.attributes.") {
                    attributes.put(name, SimpleScalar::model(v.clone()));
                }
            }
        }
        let posted = |name: &str, own: Option<&str>| match &self.form {
            Some(f) => f.get(name).cloned(),
            None => own.map(str::to_owned),
        };
        let username = posted("username", Some(&self.username));
        let first_name = posted("firstName", self.first_name.as_deref());
        let last_name = posted("lastName", self.last_name.as_deref());
        let email = posted("email", self.email.as_deref());
        Bean::new("org.keycloak.forms.login.freemarker.model.ProfileBean")
            .boolean("editUsernameAllowed", self.edit_username_allowed)
            .boolean("editEmailAllowed", self.edit_email_allowed)
            .string("username", username.as_deref())
            .string("firstName", first_name.as_deref())
            .string("lastName", last_name.as_deref())
            .string("email", email.as_deref())
            .put("attributes", Some(Rc::new(attributes)))
            .model()
    }
}

/// A user profile attribute group as `AbstractUserProfileBean.AttributeGroup` reads its metadata.
#[derive(Clone, Debug, Default)]
pub struct ProfileGroupView {
    pub name: String,
    pub display_header: Option<String>,
    pub display_description: Option<String>,
    pub annotations: Vec<(String, Json)>,
}

impl ProfileGroupView {
    /// `getHtml5DataAnnotations`: the annotations whose names start with `kc`.
    fn html5(&self) -> Vec<(String, Json)> {
        self.annotations
            .iter()
            .filter(|(k, _)| k.starts_with("kc"))
            .cloned()
            .collect()
    }

    fn model(&self) -> Model {
        Bean::new(
            "org.keycloak.forms.login.freemarker.model.AbstractUserProfileBean$AttributeGroup",
        )
        .with_text(&self.name)
        .string("name", Some(&self.name))
        // `getDisplayHeader`: the header, or the name.
        .string(
            "displayHeader",
            Some(self.display_header.as_deref().unwrap_or(&self.name)),
        )
        .string("displayDescription", self.display_description.as_deref())
        .put("annotations", Some(json_map_model(&self.annotations)))
        .put("html5DataAnnotations", Some(json_map_model(&self.html5())))
        .model()
    }
}

/// One attribute of a user profile form (`AbstractUserProfileBean.Attribute`): its metadata in the profile's
/// context and the form's values for it.
#[derive(Clone, Debug, Default)]
pub struct ProfileAttributeView {
    pub name: String,
    pub display_name: Option<String>,
    pub required: bool,
    pub read_only: bool,
    pub multivalued: bool,
    pub default_value: Option<String>,
    /// The form data's values for the attribute (`formData.get(name)`; a `null` value is `None`).
    pub values: Vec<Option<String>>,
    /// The metadata's annotations (`getAnnotations`: an empty map when there are none).
    pub annotations: Vec<(String, Json)>,
    pub group: Option<ProfileGroupView>,
    /// Validator ids with their configuration (`getValidators`).
    pub validators: Vec<(String, Vec<(String, Json)>)>,
}

impl ProfileAttributeView {
    /// `AttributeMetadata.getAttributeDisplayName`: the name when the display name is missing or blank.
    fn display_name(&self) -> String {
        self.display_name
            .clone()
            .filter(|d| !d.trim().is_empty())
            .unwrap_or_else(|| self.name.clone())
    }

    /// `getHtml5DataAnnotations`: the attribute's and its group's `kc` annotations, `kcMultivalued` when multivalued.
    fn html5(&self) -> Vec<(String, Json)> {
        let mut out: Vec<(String, Json)> = Vec::new();
        let group = self
            .group
            .as_ref()
            .map(|g| g.annotations.clone())
            .unwrap_or_default();
        for (k, v) in self.annotations.iter().chain(group.iter()) {
            if k.starts_with("kc") && !out.iter().any(|(n, _)| n == k) {
                out.push((k.clone(), v.clone()));
            }
        }
        if self.multivalued {
            out.push(("kcMultivalued".into(), Json::String(String::new())));
        }
        out
    }

    fn model(&self) -> Model {
        let values: Vec<Option<Model>> = self
            .values
            .iter()
            .map(|v| v.as_ref().map(|v| SimpleScalar::model(v.clone())))
            .collect();
        let value = self.values.first().cloned().flatten();
        let validators = SimpleHash::new();
        for (id, config) in &self.validators {
            validators.put(id, json_map_model(config));
        }
        // `getAutocomplete`: the name, for `email` and `username`.
        let autocomplete =
            matches!(self.name.as_str(), "email" | "username").then_some(self.name.as_str());
        Bean::new("org.keycloak.forms.login.freemarker.model.AbstractUserProfileBean$Attribute")
            .string("name", Some(&self.name))
            .string("displayName", Some(&self.display_name()))
            .boolean("multivalued", self.multivalued)
            .string("defaultValue", self.default_value.as_deref())
            .string("value", value.as_deref())
            .put("values", Some(SimpleSequence::model(values)))
            .boolean("required", self.required)
            .boolean("readOnly", self.read_only)
            .string("autocomplete", autocomplete)
            .put("annotations", Some(json_map_model(&self.annotations)))
            .put("html5DataAnnotations", Some(json_map_model(&self.html5())))
            .put("validators", Some(Rc::new(validators)))
            .put("group", self.group.as_ref().map(ProfileGroupView::model))
            .model()
    }
}

/// `RegisterBean` (`AbstractUserProfileBean`): the attributes to show, already in the bean's order (by group, then
/// `guiOrder`), and the form data's first values (`formData`, the legacy template's map).
#[derive(Clone, Debug, Default)]
pub struct ProfileView {
    pub attributes: Vec<ProfileAttributeView>,
    pub form_data: Vec<(String, Option<String>)>,
}

impl ProfileView {
    /// `RegisterBean`.
    fn model(&self) -> Model {
        self.bean(false)
    }

    /// `EmailBean`: the attributes of the user's `UPDATE_EMAIL` profile, context `UPDATE_PROFILE`, and `value`.
    fn email_bean(&self, value: Option<&str>) -> Model {
        let attributes: Vec<Option<Model>> =
            self.attributes.iter().map(|a| Some(a.model())).collect();
        let by_name = SimpleHash::new();
        for (a, m) in self.attributes.iter().zip(&attributes) {
            if let Some(m) = m {
                by_name.put(&a.name, m.clone());
            }
        }
        let mut html5: Vec<(String, Json)> = Vec::new();
        for a in &self.attributes {
            for (k, v) in a.html5() {
                if !html5.iter().any(|(n, _)| *n == k) {
                    html5.push((k, v));
                }
            }
        }
        Bean::new("org.keycloak.forms.login.freemarker.model.EmailBean")
            .put("attributes", Some(SimpleSequence::model(attributes)))
            .put("attributesByName", Some(Rc::new(by_name)))
            .put("html5DataAnnotations", Some(json_map_model(&html5)))
            .string("context", Some("UPDATE_PROFILE"))
            .string("value", value)
            .model()
    }

    /// `IdpReviewProfileBean`: the attributes of the `IDP_REVIEW` profile, context `IDP_REVIEW`, no `formData`.
    fn idp_review_bean(&self) -> Model {
        let attributes: Vec<Option<Model>> =
            self.attributes.iter().map(|a| Some(a.model())).collect();
        let by_name = SimpleHash::new();
        for (a, m) in self.attributes.iter().zip(&attributes) {
            if let Some(m) = m {
                by_name.put(&a.name, m.clone());
            }
        }
        let mut html5: Vec<(String, Json)> = Vec::new();
        for a in &self.attributes {
            for (k, v) in a.html5() {
                if !html5.iter().any(|(n, _)| *n == k) {
                    html5.push((k, v));
                }
            }
        }
        Bean::new("org.keycloak.forms.login.freemarker.model.IdpReviewProfileBean")
            .put("attributes", Some(SimpleSequence::model(attributes)))
            .put("attributesByName", Some(Rc::new(by_name)))
            .put("html5DataAnnotations", Some(json_map_model(&html5)))
            .string("context", Some("IDP_REVIEW"))
            .model()
    }

    /// `RegisterBean`, or with `update_profile` the `VerifyProfileBean` (context `UPDATE_PROFILE`, no `formData`).
    fn bean(&self, update_profile: bool) -> Model {
        let attributes: Vec<Option<Model>> =
            self.attributes.iter().map(|a| Some(a.model())).collect();
        let by_name = SimpleHash::new();
        for (a, m) in self.attributes.iter().zip(&attributes) {
            if let Some(m) = m {
                by_name.put(&a.name, m.clone());
            }
        }
        // `getHtml5DataAnnotations`: every attribute's, the first value of a key kept.
        let mut html5: Vec<(String, Json)> = Vec::new();
        for a in &self.attributes {
            for (k, v) in a.html5() {
                if !html5.iter().any(|(n, _)| *n == k) {
                    html5.push((k, v));
                }
            }
        }
        if update_profile {
            return Bean::new("org.keycloak.forms.login.freemarker.model.VerifyProfileBean")
                .put("attributes", Some(SimpleSequence::model(attributes)))
                .put("attributesByName", Some(Rc::new(by_name)))
                .put("html5DataAnnotations", Some(json_map_model(&html5)))
                .string("context", Some("UPDATE_PROFILE"))
                .model();
        }
        let form = SimpleHash::new();
        for (k, v) in &self.form_data {
            match v {
                Some(v) => form.put(k, SimpleScalar::model(v.clone())),
                None => form.put_null(k),
            }
        }
        Bean::new("org.keycloak.forms.login.freemarker.model.RegisterBean")
            .put("attributes", Some(SimpleSequence::model(attributes)))
            .put("attributesByName", Some(Rc::new(by_name)))
            .put("html5DataAnnotations", Some(json_map_model(&html5)))
            .string("context", Some("REGISTRATION"))
            .put("formData", Some(Rc::new(form)))
            .model()
    }
}

/// A JSON value as `DefaultObjectWrapper` wraps what Jackson read: strings, numbers, booleans, lists and maps.
fn json_model(value: &Json) -> Option<Model> {
    Some(match value {
        Json::Null => return None,
        Json::Bool(b) => BooleanValue::model(*b),
        Json::Number(n) => {
            let number = if let Ok(i) = n.parse::<i32>() {
                Number::Int(i)
            } else if let Ok(l) = n.parse::<i64>() {
                Number::Long(l)
            } else {
                Number::Double(n.parse::<f64>().unwrap_or(f64::NAN))
            };
            SimpleNumber::model(number)
        }
        Json::String(s) => SimpleScalar::model(s.clone()),
        Json::Array(items) => SimpleSequence::model(items.iter().map(json_model).collect()),
        Json::Object(members) => json_map_model(members),
    })
}

fn json_map_model(members: &[(String, Json)]) -> Model {
    let hash = SimpleHash::new();
    for (k, v) in members {
        match json_model(v) {
            Some(m) => hash.put(k, m),
            None => hash.put_null(k),
        }
    }
    Rc::new(hash)
}

/// `PasswordPoliciesBean`: the realm policy's configured values (`getPolicyConfig`: the term's value, or the
/// policy's default when it has none), `null` for policies the realm does not use.
fn password_policies_model(policy: Option<&str>) -> Model {
    let policy = crate::credential::PasswordPolicy::parse(policy);
    let config = |name: &str, default: i32| -> Option<Model> {
        policy.terms.iter().find(|(n, _)| n == name).map(|(_, v)| {
            let value = v
                .as_deref()
                .and_then(|v| v.trim().parse::<i32>().ok())
                .unwrap_or(default);
            SimpleNumber::model(Number::Int(value))
        })
    };
    let has = |name: &str| policy.terms.iter().any(|(n, _)| n == name);
    Bean::new("org.keycloak.forms.login.freemarker.model.PasswordPoliciesBean")
        .put("length", config("length", 8))
        .put("maxLength", config("maxLength", 64))
        .put("lowerCase", config("lowerCase", 1))
        .put("upperCase", config("upperCase", 1))
        .put("specialChars", config("specialChars", 1))
        .put("digits", config("digits", 1))
        .put("passwordHistory", config("passwordHistory", 3))
        .put(
            "forceExpiredPasswordChange",
            config("forceExpiredPasswordChange", 365),
        )
        .boolean("notUsername", has("notUsername"))
        .boolean("notEmail", has("notEmail"))
        .model()
}

/// The pages this port renders (`LoginFormsPages` with `Templates.getTemplate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Login,
    /// `LoginFormsPages.LOGIN_USERNAME` (`createLoginUsername`): the identity-first page.
    LoginUsername,
    /// `createForm("select-organization.ftl")`: the organization authenticator's organization selection.
    SelectOrganization,
    Error,
    /// `LoginFormsPages.INFO` (`createInfoPage`).
    Info,
    /// `LoginFormsPages.REGISTER` (`createRegistration`).
    Register,
    /// `LoginFormsPages.LOGIN_UPDATE_PASSWORD` (`createResponse(UPDATE_PASSWORD)`).
    UpdatePassword,
    /// `LoginFormsPages.LOGIN_PAGE_EXPIRED` (`createLoginExpiredPage`).
    PageExpired,
    /// `createForm("terms.ftl")`: an authenticator's own form (the test providers' `ClickThroughAuthenticator`), no
    /// `LoginFormsPages` value.
    Terms,
    /// `LoginFormsPages.OAUTH_GRANT` (`createOAuthGrant`): the consent screen.
    OAuthGrant,
    /// `LoginFormsPages.LOGIN_TOTP` (`OTPFormAuthenticator`): the one-time code form.
    LoginTotp,
    /// `LoginFormsPages.LOGIN_PASSWORD` (`createLoginPassword`): `PasswordForm`'s password-only page.
    LoginPassword,
    /// `LoginFormsPages.LOGIN_RESET_PASSWORD` (`createPasswordReset`): the reset-credentials username form.
    LoginResetPassword,
    /// `LoginFormsPages.LOGIN_RESET_OTP` (`createOtpReset`): `reset-otp`'s `Remove one` choice; the caller sets
    /// `otp_login` (`configuredOtpCredentials`, a `TotpLoginBean`).
    LoginResetOtp,
    /// `LoginFormsPages.LOGIN_VERIFY_EMAIL` (`createResponse(VERIFY_EMAIL)`): the `VERIFY_EMAIL` required action.
    LoginVerifyEmail,
    /// `LoginFormsPages.LOGIN_UPDATE_PROFILE` (`createResponse(UPDATE_PROFILE)`): the `UPDATE_PROFILE` and
    /// `VERIFY_PROFILE` required actions.
    LoginUpdateProfile,
    /// `createForm("delete-account-confirm.ftl")`: the `delete_account` required action.
    DeleteAccountConfirm,
    /// `LoginFormsPages.UPDATE_EMAIL` (`createResponse(UPDATE_EMAIL)`): the `UPDATE_EMAIL` required action.
    UpdateEmail,
    /// `LoginFormsPages.LOGIN_CONFIG_TOTP` (`createResponse(CONFIGURE_TOTP)`): the `CONFIGURE_TOTP` required action.
    LoginConfigTotp,
    /// `LoginFormsPages.LOGIN_RECOVERY_AUTHN_CODES_CONFIG` (`createResponse(CONFIGURE_RECOVERY_AUTHN_CODES)`): the
    /// `CONFIGURE_RECOVERY_AUTHN_CODES` required action.
    LoginRecoveryAuthnCodesConfig,
    /// `LoginFormsPages.LOGIN_RECOVERY_AUTHN_CODES_INPUT` (`createLoginRecoveryAuthnCode`): the recovery code form of
    /// the authentication flow; the caller sets `recovery_input_number`.
    LoginRecoveryAuthnCodeInput,
    /// `LoginFormsPages.LOGIN_WEBAUTHN` (`createLoginWebAuthn`): the passkey authentication form; the caller puts
    /// `challenge`, `rpId`, `createTimeout`, `isUserIdentified`, `userVerification`, `shouldDisplayAuthenticators` and
    /// the `authenticators` bean in `attributes`.
    LoginWebauthn,
    /// `LoginFormsPages.LOGIN_WEBAUTHN_ERROR` (`createWebAuthnErrorPage`).
    LoginWebauthnError,
    /// `createForm("webauthn-register.ftl")`: the `webauthn-register` and `webauthn-register-passwordless` required
    /// actions; the caller puts the policy's creation options in `attributes`.
    WebauthnRegister,
    /// `createForm("delete-credential.ftl")`: the `delete_credential` required action.
    DeleteCredential,
    /// `createForm("link-idp-action.ftl")`: the `idp_link` required action.
    LinkIdpAction,
    /// `LoginFormsPages.FRONTCHANNEL_LOGOUT` (`createFrontChannelLogoutPage`): the browser logout's iframes.
    FrontChannelLogout,
    /// `LoginFormsPages.LOGOUT_CONFIRM` (`createLogoutConfirmPage`): the browser logout's confirmation; the caller sets
    /// `logout_confirm`.
    LogoutConfirm,
    /// `LoginFormsPages.IDP_REVIEW_USER_PROFILE` (`createUpdateProfilePage` with an `IDP_REVIEW` context): the first
    /// broker login's review profile page.
    IdpReviewUserProfile,
    /// `LoginFormsPages.LOGIN_IDP_LINK_CONFIRM` (`createIdpLinkConfirmLinkPage`): the first broker login's confirm link
    /// page; the caller puts `idpAlias`, `idpDisplayName` and `hideReviewButton` in `attributes`.
    LoginIdpLinkConfirm,
    /// `LoginFormsPages.LOGIN_IDP_LINK_CONFIRM_OVERRIDE` (`createIdpLinkConfirmOverrideLinkPage`): the first broker
    /// login's confirm override link page; the caller puts `idpAlias` and `idpDisplayName` in `attributes`.
    LoginIdpLinkConfirmOverride,
    /// `LoginFormsPages.LOGIN_IDP_LINK_EMAIL` (`createIdpLinkEmailPage`): the first broker login's email sent page;
    /// the caller puts `brokerContext`, `idpAlias` and `idpDisplayName` in `attributes` and the `linkIdpMessage`
    /// warning in `messages`.
    LoginIdpLinkEmail,
    /// `select-authenticator.ftl` (`createSelectAuthenticator`): the try another way choices.
    SelectAuthenticator,
    /// `LoginFormsPages.SAML_POST_FORM` (`createSamlPostForm`): the SAML POST binding's self-submitting form; the
    /// caller sets `saml_post`.
    SamlPostForm,
    /// `LoginFormsPages.X509_CONFIRM` (`createX509ConfirmPage`): the browser x509 authenticator's identity
    /// confirmation; the caller sets `x509_form`.
    LoginX509Info,
    /// `LoginFormsPages.LOGIN_OAUTH2_DEVICE_VERIFY_USER_CODE` (`createOAuth2DeviceVerifyUserCodePage`): the device
    /// grant's user code form.
    LoginOAuth2DeviceVerifyUserCode,
    /// `LoginFormsPages.CODE` (`createCode`): the installed-app `oauth/oob` page; the caller puts the `code` bean
    /// ([`AttributeValue::Code`]) in `attributes`.
    Code,
}

impl Page {
    pub fn template(self) -> &'static str {
        match self {
            Page::Login => "login.ftl",
            Page::LoginUsername => "login-username.ftl",
            Page::SelectOrganization => "select-organization.ftl",
            Page::Error => "error.ftl",
            Page::Info => "info.ftl",
            Page::Register => "register.ftl",
            Page::UpdatePassword => "login-update-password.ftl",
            Page::PageExpired => "login-page-expired.ftl",
            Page::Terms => "terms.ftl",
            Page::OAuthGrant => "login-oauth-grant.ftl",
            Page::LoginTotp => "login-otp.ftl",
            Page::LoginPassword => "login-password.ftl",
            Page::LoginResetPassword => "login-reset-password.ftl",
            Page::LoginResetOtp => "login-reset-otp.ftl",
            Page::LoginVerifyEmail => "login-verify-email.ftl",
            Page::LoginUpdateProfile => "login-update-profile.ftl",
            Page::DeleteAccountConfirm => "delete-account-confirm.ftl",
            Page::UpdateEmail => "update-email.ftl",
            Page::LoginConfigTotp => "login-config-totp.ftl",
            Page::LoginRecoveryAuthnCodesConfig => "login-recovery-authn-code-config.ftl",
            Page::LoginRecoveryAuthnCodeInput => "login-recovery-authn-code-input.ftl",
            Page::LoginWebauthn => "webauthn-authenticate.ftl",
            Page::LoginWebauthnError => "webauthn-error.ftl",
            Page::WebauthnRegister => "webauthn-register.ftl",
            Page::DeleteCredential => "delete-credential.ftl",
            Page::LinkIdpAction => "link-idp-action.ftl",
            Page::IdpReviewUserProfile => "idp-review-user-profile.ftl",
            Page::LoginIdpLinkConfirm => "login-idp-link-confirm.ftl",
            Page::LoginIdpLinkConfirmOverride => "login-idp-link-confirm-override.ftl",
            Page::LoginIdpLinkEmail => "login-idp-link-email.ftl",
            Page::SelectAuthenticator => "select-authenticator.ftl",
            Page::FrontChannelLogout => "frontchannel-logout.ftl",
            Page::LogoutConfirm => "logout-confirm.ftl",
            Page::SamlPostForm => "saml-post-form.ftl",
            Page::LoginX509Info => "login-x509-info.ftl",
            Page::LoginOAuth2DeviceVerifyUserCode => "login-oauth2-device-verify-user-code.ftl",
            Page::Code => "code.ftl",
        }
    }
}

/// A `FreeMarkerLoginFormsProvider` about to create a page.
#[derive(Clone, Debug)]
pub struct LoginForms {
    pub realm: RealmView,
    pub client: Option<ClientView>,
    /// `uriInfo.getBaseUri().getPath()`.
    pub base_path: String,
    /// The tab id and client data of the authentication session (`prepareBaseUriBuilder`).
    pub tab_id: Option<String>,
    pub client_data: Option<String>,
    /// The access code (`session_code`).
    pub access_code: Option<String>,
    /// `actionUri`, as the authenticator built it.
    pub action_uri: Option<String>,
    pub execution: Option<String>,
    /// The root authentication session id (for `authenticationSession.authSessionIdHash`), when the session's action
    /// is `AUTHENTICATE`, `REQUIRED_ACTIONS` or `OAUTH_GRANT`.
    pub auth_session_id: Option<String>,
    pub identity_providers: Vec<IdentityProviderView>,
    pub auth: AuthView,
    pub form_data: BTreeMap<String, String>,
    pub messages: Vec<FormMessage>,
    pub message_type: MessageType,
    /// The answer's status (`statusCode`), when set.
    pub status: Option<u16>,
    pub attributes: Vec<(String, AttributeValue)>,
    /// The user profile form (`RegisterBean`) of the registration page.
    pub profile: Option<ProfileView>,
    /// The `user` (`ProfileBean`) of the `UPDATE_PROFILE` page.
    pub update_profile_user: Option<UpdateProfileUser>,
    /// What the locale selector reads of the request, the authentication session and the user.
    pub locale_inputs: LocaleInputs,
    /// `uriInfo.getPath()`: the request's path, for the language links of pages without their own.
    pub request_path: Option<String>,
    /// The request's action `token`, which the language links forward.
    pub action_token: Option<String>,
    /// The authentication session's `key` note (the action token that started it, `Constants.KEY`), which the
    /// language links forward instead of the request's `token`.
    pub action_key: Option<String>,
    /// `OAuthGrantBean` of the consent screen.
    pub oauth: Option<OAuthGrantView>,
    /// `TotpLoginBean` of the OTP form.
    pub otp_login: Option<TotpLoginView>,
    /// `TotpBean` of the `CONFIGURE_TOTP` page.
    pub totp: Option<TotpView>,
    /// `RecoveryAuthnCodesBean` of the `CONFIGURE_RECOVERY_AUTHN_CODES` page: the generated codes and their time
    /// (milliseconds).
    pub recovery_codes: Option<(Vec<String>, i64)>,
    /// `RecoveryAuthnCodeInputLoginBean.codeNumber`: the number of the user's next recovery code.
    pub recovery_input_number: Option<i64>,
    /// The `renderedUrlState` of the `KC_STATE_CHECKER` cookie set for an info or error page without authentication
    /// session in a realm with internationalization (`isDetachedAuthenticationSession`): its language links go to
    /// `login-actions/detached-info`.
    pub detached_state: Option<String>,
    /// `EmailBean.getValue` of the update-email page: the form's email, else the user's.
    pub email_value: Option<String>,
    /// `ProfileBean.getOrganizations` of the organization selection page's `user`: (alias, name) in membership order.
    pub user_organizations: Option<Vec<(String, String)>>,
    /// `OrganizationBean` of `org`: the organization the page signs in to (`Organizations.resolveOrganization`).
    pub organization: Option<OrganizationView>,
    /// `ProfileBean` (`UserUpdateProfileContext`) of the verify email page's `user`: the user's email.
    pub user_email: Option<Option<String>>,
    /// `FrontChannelLogoutBean` of the front-channel logout page.
    pub frontchannel_logout: Option<FrontChannelLogoutView>,
    /// `LogoutConfirmBean` of the logout confirmation page: `(getCode(), isSkipLink())`.
    pub logout_confirm: Option<(String, bool)>,
    /// `samlPost` of the SAML POST form (`FreeMarkerLoginFormsProvider.setSamlPost`).
    pub saml_post: Option<SamlPostView>,
    /// `X509ConfirmBean.formData` of the x509 confirmation page (`subjectDN`, `username`, `isUserEnabled`).
    pub x509_form: Option<BTreeMap<String, String>>,
}

/// The `samlPost` map of the SAML POST form: the target URL and the form's fields.
#[derive(Clone, Debug, Default)]
pub struct SamlPostView {
    pub url: String,
    pub saml_request: Option<String>,
    pub saml_response: Option<String>,
    pub relay_state: Option<String>,
}

/// `FrontChannelLogoutBean`: the clients the page logs out through iframes, `(getName(), getFrontChannelLogoutUrl())`
/// each, and the redirect after them (`logoutRedirectUri`).
#[derive(Clone, Debug, Default)]
pub struct FrontChannelLogoutView {
    pub clients: Vec<(String, String)>,
    pub logout_redirect_uri: Option<String>,
}

/// `FrontChannelLogoutBean` with its `FrontChannelLogoutHandler.ClientInfo`s.
fn frontchannel_logout_model(view: &FrontChannelLogoutView) -> Model {
    let clients: Vec<Option<Model>> = view
        .clients
        .iter()
        .map(|(name, url)| {
            Some(
                Bean::new("org.keycloak.protocol.oidc.FrontChannelLogoutHandler$ClientInfo")
                    .string("name", Some(name))
                    .string("frontChannelLogoutUrl", Some(url))
                    .model(),
            )
        })
        .collect();
    Bean::new("org.keycloak.forms.login.freemarker.model.FrontChannelLogoutBean")
        .put("clients", Some(SimpleSequence::model(clients)))
        .string("logoutRedirectUri", view.logout_redirect_uri.as_deref())
        .model()
}

/// `OAuthGrantBean`: the access code, the client and the client scopes to approve, by `guiOrder`.
#[derive(Clone, Debug, Default)]
pub struct OAuthGrantView {
    pub code: String,
    pub client_id: String,
    /// `(consentScreenText, guiOrder, dynamicScopeParameter)` of each scope, in the order the session lists them.
    pub scopes: Vec<(String, Option<String>, Option<String>)>,
}

/// `TotpBean` (`login-config-totp.ftl`): the secret (raw, Base32 in groups, QR code PNG), the links to the manual and
/// QR modes, the realm's OTP policy, the supported applications' message keys and the user's OTP credentials.
#[derive(Clone, Debug, Default)]
pub struct TotpView {
    pub enabled: bool,
    pub secret: String,
    pub secret_encoded: String,
    pub secret_qr_code: String,
    pub manual_url: String,
    pub qr_url: String,
    pub policy_type: String,
    pub policy_algorithm: String,
    pub policy_algorithm_key: String,
    pub policy_digits: i64,
    pub policy_period: i64,
    pub policy_initial_counter: i64,
    pub policy_look_ahead_window: i64,
    pub supported_applications: Vec<String>,
    /// The ids of the user's OTP credentials.
    pub otp_credentials: Vec<String>,
    pub username: String,
}

/// `TotpLoginBean`: the user's OTP credentials (id, label) and the selected one.
#[derive(Clone, Debug, Default)]
pub struct TotpLoginView {
    pub credentials: Vec<(String, Option<String>)>,
    pub selected: Option<String>,
}

/// `OrganizationBean`: the organization a login page signs in to.
#[derive(Clone, Debug)]
pub struct OrganizationView {
    pub name: String,
    pub alias: String,
    pub domains: Vec<String>,
    /// `getAttributes`, in stored order.
    pub attributes: Vec<(String, Vec<String>)>,
    /// `isMember`: whether the page's user is a member.
    pub member: bool,
}

impl OrganizationView {
    fn model(&self) -> Model {
        let attributes = SimpleHash::new();
        for (name, values) in &self.attributes {
            let items: Vec<Option<Model>> = values
                .iter()
                .map(|v| Some(SimpleScalar::model(v.clone())))
                .collect();
            attributes.put(name, SimpleSequence::model(items));
        }
        let domains: Vec<Option<Model>> = self
            .domains
            .iter()
            .map(|d| Some(SimpleScalar::model(d.clone())))
            .collect();
        Bean::new("org.keycloak.forms.login.freemarker.model.OrganizationBean")
            .string("name", Some(&self.name))
            .string("alias", Some(&self.alias))
            .put("domains", Some(SimpleSequence::model(domains)))
            .put("attributes", Some(Rc::new(attributes)))
            .boolean("member", self.member)
            .model()
    }
}

impl LoginForms {
    pub fn new(realm: RealmView) -> LoginForms {
        let base_path = if realm.base_path.is_empty() {
            "/".into()
        } else {
            realm.base_path.clone()
        };
        LoginForms {
            realm,
            client: None,
            base_path,
            tab_id: None,
            client_data: None,
            access_code: None,
            action_uri: None,
            execution: None,
            auth_session_id: None,
            identity_providers: Vec::new(),
            auth: AuthView::default(),
            form_data: BTreeMap::new(),
            messages: Vec::new(),
            message_type: MessageType::Error,
            status: None,
            attributes: Vec::new(),
            profile: None,
            update_profile_user: None,
            locale_inputs: LocaleInputs::default(),
            request_path: None,
            action_token: None,
            action_key: None,
            oauth: None,
            otp_login: None,
            totp: None,
            recovery_codes: None,
            recovery_input_number: None,
            detached_state: None,
            email_value: None,
            user_organizations: None,
            organization: None,
            user_email: None,
            frontchannel_logout: None,
            logout_confirm: None,
            saml_post: None,
            x509_form: None,
        }
    }

    /// `getTheme()`: the client's `login_theme` attribute, the realm's login theme, or the default.
    pub fn theme(&self) -> Theme {
        let name = self
            .client
            .as_ref()
            .and_then(|c| c.attributes.get("login_theme"))
            .filter(|t| !t.is_empty())
            .cloned()
            .or_else(|| self.realm.login_theme.clone())
            .unwrap_or_else(|| super::default_theme_name(ThemeType::Login));
        super::theme(&name, ThemeType::Login)
    }

    /// `session.getContext().resolveLocale(user)`.
    pub fn locale(&self) -> Locale {
        locale::resolve(&self.realm.i18n(), &self.locale_inputs)
    }

    /// The base URI's query (`prepareBaseUriBuilder`): `client_id`, `tab_id`, `client_data`.
    fn base_query(&self) -> Vec<(&'static str, String)> {
        let mut q = Vec::new();
        if let Some(c) = &self.client {
            q.push(("client_id", c.client_id.clone()));
        }
        if let Some(t) = &self.tab_id {
            q.push(("tab_id", t.clone()));
            if let Some(d) = &self.client_data {
                q.push(("client_data", d.clone()));
            }
        }
        q
    }

    /// `getMessage(message, parameters)`: the message of the page's bundle in its locale, formatted.
    pub fn get_message(&self, message: &str, parameters: &[&str]) -> Result<String, String> {
        let locale = self.locale();
        let bundle = locale::enhanced_messages(
            &self.theme(),
            &locale,
            &self.realm.locales(),
            &self.realm.localization_texts,
        );
        let message = FormMessage {
            field: None,
            message: message.to_owned(),
            parameters: parameters.iter().map(|p| (*p).to_owned()).collect(),
        };
        Self::format_message(&message, &bundle, &locale)
    }

    /// `formatMessage(message, bundle, locale)`.
    fn format_message(
        message: &FormMessage,
        bundle: &Messages,
        locale: &Locale,
    ) -> Result<String, String> {
        match bundle.get(&message.message) {
            Some(pattern) => {
                let args: Vec<Arg> = message
                    .parameters
                    .iter()
                    .map(|p| Arg::Str(p.clone()))
                    .collect();
                MessageFormat::new_in(pattern, locale)?.format(&args)
            }
            None => Ok(message.message.clone()),
        }
    }

    /// `createResponse(page)` up to `processTemplate`: the rendered page, or FreeMarker's exception.
    pub fn render(&self, page: Page) -> Result<String, TemplateError> {
        let theme = self.theme();
        let locale = self.locale();
        let data = SimpleHash::new();

        // handleThemeResources
        let bundle = Rc::new(locale::enhanced_messages(
            &theme,
            &locale,
            &self.realm.locales(),
            &self.realm.localization_texts,
        ));
        // `msgParams`: the provider's attributes with the bundle over them; `getProperty` sees only `String`s.
        let mut params = (*bundle).clone();
        for (name, value) in &self.attributes {
            if let AttributeValue::Str(v) = value {
                params.0.entry(name.clone()).or_insert_with(|| v.clone());
            }
        }
        data.put(
            "msg",
            messages::msg_method_in(Rc::new(params), locale.clone()),
        );
        data.put(
            "advancedMsg",
            messages::advanced_msg_method_in(bundle.clone(), locale.clone()),
        );
        let properties = SimpleHash::new();
        for (k, v) in theme.properties() {
            properties.put(k, SimpleScalar::model(v.clone()));
        }
        data.put("properties", Rc::new(properties));
        data.put(
            "darkMode",
            BooleanValue::model(
                theme.property("darkMode") == Some("true") && self.realm.dark_mode(),
            ),
        );

        // handleMessages
        let mut per_field: HashMap<String, (String, MessageType)> = HashMap::new();
        if !self.messages.is_empty() {
            let mut summary: Option<String> = None;
            for m in &self.messages {
                let text = Self::format_message(m, &bundle, &locale).map_err(template_failure)?;
                summary = Some(match summary {
                    None => text.clone(),
                    Some(s) => format!("{s} {text}"),
                });
                if !text.trim().is_empty() {
                    let field = m.field.clone().unwrap_or_else(|| "global".into());
                    match per_field.get_mut(&field) {
                        Some((s, _)) => {
                            s.push(' ');
                            s.push_str(&text);
                        }
                        None => {
                            per_field.insert(field, (text, self.message_type));
                        }
                    }
                }
            }
            // `case CODE`: "No need to include "message" attribute as error is included in separate field anyway".
            if page != Page::Code {
                data.put("message", message_bean(summary, self.message_type));
            }
        }
        data.put("messagesPerField", messages_per_field(per_field));

        // createCommonAttributes
        let query = self.base_query();
        let base = UriBase {
            path: self.base_path.clone(),
            query: query.clone(),
        };
        let mut with_code = query.clone();
        if let Some(code) = &self.access_code {
            with_code.push(("session_code", code.clone()));
        }
        let base_with_code = UriBase {
            path: self.base_path.clone(),
            query: with_code,
        };
        if let Some(c) = &self.client {
            data.put("client", c.model());
        }
        data.put("realm", self.realm.model());
        data.put("social", self.social_model(&theme, &base_with_code));
        data.put(
            "url",
            url_model(&self.realm.name, &theme, &base, self.action_uri.clone()),
        );
        data.put(
            "requiredActionUrl",
            required_action_url(&self.realm.name, &base),
        );
        data.put("auth", auth_model(&self.auth));
        if let Some(e) = &self.execution {
            data.put("execution", SimpleScalar::model(e.clone()));
        }
        data.put(
            "passwordPolicies",
            password_policies_model(self.realm.password_policy.as_deref()),
        );
        if self.realm.internationalization_enabled {
            data.put("locale", self.locale_bean(page, &locale, &bundle));
        }
        data.put("lang", SimpleScalar::model(locale.to_language_tag()));

        // createResponse
        data.put("login", login_model(&self.form_data));
        if page == Page::Register
            && let Some(profile) = &self.profile
        {
            // `RegisterBean`: `register` (the legacy name) and `profile`.
            let bean = profile.model();
            data.put("register", bean.clone());
            data.put("profile", bean);
        }
        if page == Page::LoginUpdateProfile
            && let Some(profile) = &self.profile
        {
            // `VerifyProfileBean` as `profile`, and the `user` `ProfileBean` beside it, which a custom theme reads.
            data.put("profile", profile.bean(true));
            if let Some(user) = &self.update_profile_user {
                data.put("user", user.model());
            }
        }
        if page == Page::IdpReviewUserProfile
            && let Some(profile) = &self.profile
        {
            // `IdpReviewProfileBean` as `profile` (the `user` `ProfileBean` beside it is read by no template).
            data.put("profile", profile.idp_review_bean());
        }
        if page == Page::UpdateEmail
            && let Some(profile) = &self.profile
        {
            // `EmailBean` as `profile` and, for backward compatibility, `email`.
            let bean = profile.email_bean(self.email_value.as_deref());
            data.put("profile", bean.clone());
            data.put("email", bean);
        }
        if page == Page::LoginVerifyEmail
            && let Some(email) = &self.user_email
        {
            data.put(
                "user",
                Bean::new("org.keycloak.forms.login.freemarker.model.ProfileBean")
                    .string("email", email.as_deref())
                    .model(),
            );
        }
        if let Some(org) = &self.organization {
            data.put("org", org.model());
        }
        if let Some(orgs) = &self.user_organizations {
            // `ProfileBean` with its `OrganizationBean`s.
            let items: Vec<Option<Model>> = orgs
                .iter()
                .map(|(alias, name)| {
                    Some(
                        Bean::new("org.keycloak.forms.login.freemarker.model.OrganizationBean")
                            .string("alias", Some(alias))
                            .string("name", Some(name))
                            .model(),
                    )
                })
                .collect();
            data.put(
                "user",
                Bean::new("org.keycloak.email.freemarker.beans.ProfileBean")
                    .put("organizations", Some(SimpleSequence::model(items)))
                    .model(),
            );
        }
        if page == Page::FrontChannelLogout
            && let Some(logout) = &self.frontchannel_logout
        {
            data.put("logout", frontchannel_logout_model(logout));
        }
        if page == Page::LoginX509Info {
            // `X509ConfirmBean(formData)`: the first value of each key.
            let map = SimpleHash::new();
            for (key, value) in self.x509_form.iter().flatten() {
                map.put(key, SimpleScalar::model(value.clone()));
            }
            data.put(
                "x509",
                Bean::new("org.keycloak.forms.login.freemarker.model.X509ConfirmBean")
                    .put("formData", Some(Rc::new(map)))
                    .model(),
            );
        }
        if page == Page::SamlPostForm
            && let Some(post) = &self.saml_post
        {
            // `createSamlPostForm`: a `HashMap` of the URL and the fields that are set.
            let map = SimpleHash::new();
            map.put("url", SimpleScalar::model(post.url.clone()));
            for (key, value) in [
                ("SAMLRequest", &post.saml_request),
                ("SAMLResponse", &post.saml_response),
                ("relayState", &post.relay_state),
            ] {
                if let Some(v) = value {
                    map.put(key, SimpleScalar::model(v.clone()));
                }
            }
            data.put("samlPost", Rc::new(map));
        }
        if page == Page::LogoutConfirm
            && let Some((code, skip_link)) = &self.logout_confirm
        {
            data.put(
                "logoutConfirm",
                Bean::new("org.keycloak.forms.login.freemarker.model.LogoutConfirmBean")
                    .string("code", Some(code))
                    .boolean("skipLink", *skip_link)
                    .model(),
            );
        }
        if page == Page::OAuthGrant
            && let Some(oauth) = &self.oauth
        {
            data.put("oauth", oauth_grant_model(oauth));
        }
        if page == Page::LoginTotp
            && let Some(otp) = &self.otp_login
        {
            data.put("otpLogin", totp_login_model(otp));
        }
        // `case LOGIN_RESET_OTP`: `new TotpLoginBean(session, realm, user, SELECTED_OTP_CREDENTIAL_ID)`.
        if page == Page::LoginResetOtp
            && let Some(otp) = &self.otp_login
        {
            data.put("configuredOtpCredentials", totp_login_model(otp));
        }
        if page == Page::LoginConfigTotp
            && let Some(totp) = &self.totp
        {
            data.put("totp", totp_model(totp));
        }
        if page == Page::LoginRecoveryAuthnCodesConfig
            && let Some((codes, at)) = &self.recovery_codes
        {
            data.put(
                "recoveryAuthnCodesConfigBean",
                recovery_codes_model(codes, *at),
            );
        }
        if page == Page::LoginRecoveryAuthnCodeInput
            && let Some(number) = self.recovery_input_number
        {
            data.put(
                "recoveryAuthnCodesInputBean",
                Bean::new(
                    "org.keycloak.forms.login.freemarker.model.RecoveryAuthnCodeInputLoginBean",
                )
                .put(
                    "codeNumber",
                    Some(SimpleNumber::model(Number::Int(number as i32))),
                )
                .model(),
            );
        }
        if let Some(status) = self.status {
            data.put(
                "statusCode",
                SimpleNumber::model(Number::Int(i32::from(status))),
            );
        }
        if let Some(id) = &self.auth_session_id {
            data.put(
                "authenticationSession",
                auth_session_model(id, self.tab_id.as_deref()),
            );
        }
        for (name, value) in &self.attributes {
            data.put(
                name,
                match value {
                    AttributeValue::Str(s) => SimpleScalar::model(s.clone()),
                    AttributeValue::Bool(b) => BooleanValue::model(*b),
                    AttributeValue::Int(i) => SimpleNumber::model(Number::Long(*i)),
                    AttributeValue::LongList(items) => SimpleSequence::model(
                        items
                            .iter()
                            .map(|i| Some(SimpleNumber::model(Number::Long(*i))))
                            .collect(),
                    ),
                    AttributeValue::List(items) => SimpleSequence::model(
                        items
                            .iter()
                            .map(|i| Some(SimpleScalar::model(i.clone())))
                            .collect(),
                    ),
                    AttributeValue::Code(code, error) => {
                        Bean::new("org.keycloak.forms.login.freemarker.model.CodeBean")
                            .boolean("success", code.is_some() && error.is_none())
                            .string("code", code.as_deref())
                            .string("error", error.as_deref())
                            .model()
                    }
                    AttributeValue::Hash(properties) => {
                        let hash = SimpleHash::new();
                        for (k, v) in properties {
                            hash.put(k, SimpleScalar::model(v.clone()));
                        }
                        Rc::new(hash)
                    }
                    AttributeValue::WebAuthnAuthenticators(list) => {
                        let items = list
                            .iter()
                            .map(|a| {
                                let transports = SimpleHash::new();
                                transports.put(
                                    "displayNameProperties",
                                    SimpleSequence::model(
                                        a.transport_names
                                            .iter()
                                            .map(|n| Some(SimpleScalar::model(n.clone())))
                                            .collect(),
                                    ),
                                );
                                transports
                                    .put("iconClass", SimpleScalar::model(a.icon_class.clone()));
                                let bean = SimpleHash::new();
                                bean.put(
                                    "credentialId",
                                    SimpleScalar::model(a.credential_id.clone()),
                                );
                                bean.put("label", SimpleScalar::model(a.label.clone()));
                                bean.put("createdAt", SimpleScalar::model(a.created_at.clone()));
                                bean.put("transports", Rc::new(transports) as _);
                                Some(Rc::new(bean) as _)
                            })
                            .collect();
                        let hash = SimpleHash::new();
                        hash.put("authenticators", SimpleSequence::model(items));
                        Rc::new(hash)
                    }
                    AttributeValue::BeanLists(lists) => {
                        let hash = SimpleHash::new();
                        for (k, beans) in lists {
                            let items = beans
                                .iter()
                                .map(|properties| {
                                    let bean = SimpleHash::new();
                                    for (name, v) in properties {
                                        bean.put(name, SimpleScalar::model(v.clone()));
                                    }
                                    Some(Rc::new(bean) as _)
                                })
                                .collect();
                            hash.put(k, SimpleSequence::model(items));
                        }
                        Rc::new(hash)
                    }
                },
            );
        }

        // processTemplate and DefaultFreeMarkerProvider
        let template = page.template();
        data.put("templateName", SimpleScalar::model(template));
        data.put(
            "pageId",
            SimpleScalar::model(&template[..template.len() - 4]),
        );
        data.put("kcSanitize", kc_sanitize_method());
        super::process_cached(&theme, template, Rc::new(data))
    }

    /// `KeycloakErrorHandler.getResponse` for an HTML request: `error.ftl` of the login theme with `initAttributes`
    /// (the realm model itself, not `RealmBean`; `UrlBean` of the absolute `base_url`; the language links from the
    /// request URI `request_uri`, `kc_locale` replaced; the `pageNotFound` or `internalServerError` text), with the
    /// locale the request resolves. The page and its locale.
    pub fn render_error_handler(
        &self,
        status: u16,
        base_url: &str,
        request_uri: &str,
    ) -> Result<(String, Locale), TemplateError> {
        let theme = self.theme();
        let locale = self.locale();
        let bundle = Rc::new(locale::enhanced_messages(
            &theme,
            &locale,
            &self.realm.locales(),
            &self.realm.localization_texts,
        ));
        let data = SimpleHash::new();
        data.put("pageId", SimpleScalar::model("error"));
        data.put(
            "statusCode",
            SimpleNumber::model(Number::Int(i32::from(status))),
        );
        let realm = &self.realm;
        data.put(
            "realm",
            Bean::new("org.keycloak.models.cache.infinispan.RealmAdapter")
                .string("name", Some(&realm.name))
                .string("displayName", realm.display_name.as_deref())
                .string("displayNameHtml", realm.display_name_html.as_deref())
                .boolean(
                    "internationalizationEnabled",
                    realm.internationalization_enabled,
                )
                .boolean("loginWithEmailAllowed", realm.login_with_email_allowed)
                .boolean(
                    "registrationEmailAsUsername",
                    realm.registration_email_as_username,
                )
                .boolean("registrationAllowed", realm.registration_allowed)
                .boolean("resetPasswordAllowed", realm.reset_password_allowed)
                .boolean("rememberMe", realm.remember_me)
                .model(),
        );
        let base = UriBase {
            path: base_url.to_owned(),
            query: Vec::new(),
        };
        data.put("url", url_model(&realm.name, &theme, &base, None));
        let (path, query) = request_uri.split_once('?').unwrap_or((request_uri, ""));
        data.put(
            "locale",
            locale_bean_model(realm, &locale, &bundle, |l| {
                let params: Vec<String> = query
                    .split('&')
                    .filter(|p| {
                        !p.is_empty()
                            && p.split_once('=').map_or(*p, |(k, _)| k) != locale::KC_LOCALE_PARAM
                    })
                    .map(str::to_owned)
                    .chain(std::iter::once(format!(
                        "{}={}",
                        locale::KC_LOCALE_PARAM,
                        encode_query(l)
                    )))
                    .collect();
                format!("{path}?{}", params.join("&"))
            }),
        );
        let lang = if realm.internationalization_enabled {
            locale.to_language_tag()
        } else {
            "en".to_owned()
        };
        data.put("lang", SimpleScalar::model(lang));
        let key = if status == 404 {
            "pageNotFound"
        } else {
            "internalServerError"
        };
        data.put(
            "message",
            message_bean(bundle.get(key).map(str::to_owned), MessageType::Error),
        );
        data.put(
            "msg",
            messages::msg_method_in(bundle.clone(), locale.clone()),
        );
        data.put(
            "advancedMsg",
            messages::advanced_msg_method_in(bundle.clone(), locale.clone()),
        );
        let properties = SimpleHash::new();
        for (k, v) in theme.properties() {
            properties.put(k, SimpleScalar::model(v.clone()));
        }
        data.put("properties", Rc::new(properties));
        data.put(
            "darkMode",
            BooleanValue::model(theme.property("darkMode") == Some("true") && realm.dark_mode()),
        );
        data.put("kcSanitize", kc_sanitize_method());
        let html = super::process_cached(&theme, Page::Error.template(), Rc::new(data))?;
        Ok((html, locale))
    }

    /// The language links' base (`createCommonAttributes`): the login, registration or default page URI (the action
    /// URI's path, or the request's path, with the base URI's query), then the execution.
    fn locale_link_base(&self, page: Page) -> (String, Vec<(&'static str, String)>) {
        let realm_path = |tail: &str| {
            format!(
                "{}/realms/{}/{tail}",
                self.base_path.trim_end_matches('/'),
                encode_segment(&self.realm.name)
            )
        };
        let mut query = self.base_query();
        let path = match page {
            Page::Login | Page::LoginUsername | Page::LoginX509Info => {
                realm_path("login-actions/authenticate")
            }
            Page::Register => realm_path("login-actions/registration"),
            Page::LogoutConfirm => realm_path("protocol/openid-connect/logout/logout-confirm"),
            // `Urls.loginActionsDetachedInfo` with the cookie's `renderedUrlState`.
            Page::Error | Page::Info if self.detached_state.is_some() => {
                query.push((
                    "kc_state_checker",
                    self.detached_state.clone().unwrap_or_default(),
                ));
                realm_path("login-actions/detached-info")
            }
            // `getDefaultPageUriForLocale`.
            Page::Error
            | Page::Info
            | Page::UpdatePassword
            | Page::Terms
            | Page::OAuthGrant
            | Page::LoginTotp
            | Page::LoginPassword
            | Page::SelectOrganization
            | Page::LoginResetPassword
            | Page::LoginResetOtp
            | Page::LoginVerifyEmail
            | Page::LoginUpdateProfile
            | Page::DeleteAccountConfirm
            | Page::UpdateEmail
            | Page::LoginConfigTotp
            | Page::LoginRecoveryAuthnCodesConfig
            | Page::LoginRecoveryAuthnCodeInput
            | Page::LoginWebauthn
            | Page::LoginWebauthnError
            | Page::WebauthnRegister
            | Page::DeleteCredential
            | Page::LinkIdpAction
            | Page::IdpReviewUserProfile
            | Page::LoginIdpLinkConfirm
            | Page::LoginIdpLinkConfirmOverride
            | Page::LoginIdpLinkEmail
            | Page::SelectAuthenticator
            | Page::SamlPostForm
            | Page::LoginOAuth2DeviceVerifyUserCode
            | Page::Code
            | Page::FrontChannelLogout => match &self.action_uri {
                Some(action) => uri_path(action).to_owned(),
                None => format!(
                    "{}{}",
                    self.base_path.trim_end_matches('/'),
                    self.request_path.as_deref().unwrap_or("/")
                ),
            },
            // The page expired links elsewhere (the last step) than the language links, which keep the request's
            // path (`uriInfo.getPath()`; the oracle: `authenticate` while the tab is at its required actions).
            Page::PageExpired => match (&self.request_path, &self.action_uri) {
                (Some(path), _) => format!("{}{path}", self.base_path.trim_end_matches('/')),
                (None, Some(action)) => uri_path(action).to_owned(),
                (None, None) => format!("{}/", self.base_path.trim_end_matches('/')),
            },
        };
        if let Some(e) = &self.execution {
            query.push(("execution", e.clone()));
        }
        if let Some(k) = &self.action_key {
            query.push(("key", k.clone()));
        } else if let Some(t) = &self.action_token {
            // "changing locale should forward the action token"
            query.push(("token", t.clone()));
        }
        (path, query)
    }

    /// `LocaleBean(realm, locale, uriBuilder, messages)`.
    fn locale_bean(&self, page: Page, current: &Locale, bundle: &Messages) -> Model {
        let (path, query) = self.locale_link_base(page);
        locale_bean_model(&self.realm, current, bundle, |l| {
            let params: Vec<String> = query
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .chain(std::iter::once((locale::KC_LOCALE_PARAM, l)))
                .map(|(k, v)| format!("{k}={}", encode_query(v)))
                .collect();
            format!("{path}?{}", params.join("&"))
        })
    }

    fn social_model(&self, theme: &Theme, base_with_code: &UriBase) -> Model {
        let mut providers: Vec<&IdentityProviderView> = self.identity_providers.iter().collect();
        // `OrderedModelComparator`: `guiOrder` as an int, 10000 when absent or not a number; a stable sort.
        providers.sort_by_key(|p| {
            p.gui_order
                .as_deref()
                .and_then(|o| o.parse::<i32>().ok())
                .unwrap_or(10000)
        });
        let items: Vec<Option<Model>> = providers
            .into_iter()
            .map(|p| {
                let login_url = base_with_code.url(&format!(
                    "realms/{}/broker/{}/login",
                    encode_segment(&self.realm.name),
                    encode_segment(&p.alias)
                ));
                let icon = theme
                    .property(&format!("kcLogoIdP-{}", p.alias))
                    .or_else(|| theme.property(&format!("kcLogoIdP-{}", p.provider_id)))
                    .map(str::to_owned)
                    .or_else(|| p.display_icon_classes.clone())
                    .unwrap_or_default();
                let theme_config = SimpleHash::new();
                for (k, v) in &p.config {
                    if let Some(name) = k.strip_prefix("kcTheme-") {
                        theme_config.put(name, SimpleScalar::model(v.clone()));
                    }
                }
                Some(
                    Bean::new("org.keycloak.forms.login.freemarker.model.IdentityProviderBean$IdentityProvider")
                        .string("alias", Some(&p.alias))
                        .string("displayName", Some(&p.shown_name()))
                        .string("providerId", Some(&p.provider_id))
                        .string("loginUrl", Some(&login_url))
                        .string("guiOrder", p.gui_order.as_deref())
                        .string("iconClasses", Some(&icon))
                        .put("themeConfig", Some(Rc::new(theme_config)))
                        .model(),
                )
            })
            .collect();
        Bean::new("org.keycloak.forms.login.freemarker.model.IdentityProviderBean")
            .put(
                "providers",
                Some(SimpleSequence::with_class(
                    items,
                    "freemarker.template.SimpleSequence",
                )),
            )
            .model()
    }
}

/// `OAuthGrantBean`: `clientScopesRequested` sorted by `guiOrder` (`OrderedModelComparator`: an int, 10000 when
/// absent or not a number; a stable sort).
fn oauth_grant_model(oauth: &OAuthGrantView) -> Model {
    let mut scopes: Vec<&(String, Option<String>, Option<String>)> = oauth.scopes.iter().collect();
    scopes.sort_by_key(|(_, order, _)| {
        order
            .as_deref()
            .and_then(|o| o.parse::<i32>().ok())
            .unwrap_or(10000)
    });
    let items: Vec<Option<Model>> = scopes
        .into_iter()
        .map(|(text, order, parameter)| {
            Some(
                Bean::new(
                    "org.keycloak.forms.login.freemarker.model.OAuthGrantBean$ClientScopeEntry",
                )
                .string("consentScreenText", Some(text))
                .string("guiOrder", order.as_deref())
                .string("dynamicScopeParameter", parameter.as_deref())
                .model(),
            )
        })
        .collect();
    Bean::new("org.keycloak.forms.login.freemarker.model.OAuthGrantBean")
        .string("code", Some(&oauth.code))
        .string("client", Some(&oauth.client_id))
        .put(
            "clientScopesRequested",
            Some(SimpleSequence::with_class(items, "java.util.ArrayList")),
        )
        .model()
}

/// `RecoveryAuthnCodesBean`: the codes, joined by commas, and the time they were generated.
fn recovery_codes_model(codes: &[String], at: i64) -> Model {
    let list: Vec<Option<Model>> = codes
        .iter()
        .map(|c| Some(SimpleScalar::model(c.clone())))
        .collect();
    Bean::new("org.keycloak.forms.login.freemarker.model.RecoveryAuthnCodesBean")
        .put(
            "generatedRecoveryAuthnCodesList",
            Some(SimpleSequence::with_class(list, "java.util.ArrayList")),
        )
        .string(
            "generatedRecoveryAuthnCodesAsString",
            Some(&codes.join(",")),
        )
        .put("generatedAt", Some(SimpleNumber::model(Number::Long(at))))
        .model()
}

/// `TotpBean` with its `OTPPolicy` (`type`, `algorithm`, `getAlgorithmKey()`, `digits`, `period`, `initialCounter`,
/// `lookAheadWindow`).
fn totp_model(totp: &TotpView) -> Model {
    let int = |v: i64| Some(SimpleNumber::model(Number::Int(v as i32)));
    let key = totp.policy_algorithm_key.clone();
    let policy = Bean::new("org.keycloak.models.OTPPolicy")
        .string("type", Some(&totp.policy_type))
        .string("algorithm", Some(&totp.policy_algorithm))
        .string("algorithmKey", Some(&totp.policy_algorithm_key))
        .method("getAlgorithmKey", move |_| {
            Ok(Some(SimpleScalar::model(key.clone())))
        })
        .put("digits", int(totp.policy_digits))
        .put("period", int(totp.policy_period))
        .put("initialCounter", int(totp.policy_initial_counter))
        .put("lookAheadWindow", int(totp.policy_look_ahead_window))
        .model();
    let apps: Vec<Option<Model>> = totp
        .supported_applications
        .iter()
        .map(|a| Some(SimpleScalar::model(a.clone())))
        .collect();
    let credentials: Vec<Option<Model>> = totp
        .otp_credentials
        .iter()
        .map(|id| {
            Some(
                Bean::new("org.keycloak.credential.CredentialModel")
                    .string("id", Some(id))
                    .string("type", Some("otp"))
                    .model(),
            )
        })
        .collect();
    Bean::new("org.keycloak.forms.login.freemarker.model.TotpBean")
        .boolean("enabled", totp.enabled)
        .string("totpSecret", Some(&totp.secret))
        .string("totpSecretEncoded", Some(&totp.secret_encoded))
        .string("totpSecretQrCode", Some(&totp.secret_qr_code))
        .string("manualUrl", Some(&totp.manual_url))
        .string("qrUrl", Some(&totp.qr_url))
        .put("policy", Some(policy))
        .put(
            "supportedApplications",
            Some(SimpleSequence::with_class(apps, "java.util.ArrayList")),
        )
        .put(
            "otpCredentials",
            Some(SimpleSequence::with_class(
                credentials,
                "java.util.ArrayList",
            )),
        )
        .string("username", Some(&totp.username))
        .model()
}

/// `TotpLoginBean`: `userOtpCredentials` (id and `userLabel`) and `selectedCredentialId`.
fn totp_login_model(otp: &TotpLoginView) -> Model {
    let items: Vec<Option<Model>> = otp
        .credentials
        .iter()
        .map(|(id, label)| {
            Some(
                Bean::new("org.keycloak.forms.login.freemarker.model.TotpLoginBean$OTPCredential")
                    .string("id", Some(id))
                    .string("userLabel", label.as_deref())
                    .model(),
            )
        })
        .collect();
    Bean::new("org.keycloak.forms.login.freemarker.model.TotpLoginBean")
        .put(
            "userOtpCredentials",
            Some(SimpleSequence::with_class(items, "java.util.ArrayList")),
        )
        .string("selectedCredentialId", otp.selected.as_deref())
        .model()
}

/// `KeycloakSanitizerMethod`, which `DefaultFreeMarkerProvider.processTemplate` puts into every data model.
pub(super) fn kc_sanitize_method() -> Model {
    FnMethod::model(|args: Args| {
        let html = match args.first() {
            Some(Some(m)) => match (m.as_scalar(), m.as_markup()) {
                (Some(s), _) => s.get_as_string()?.unwrap_or_default(),
                (_, Some(markup)) => markup.markup(),
                _ => m.class_name().to_owned(),
            },
            _ => {
                return Err(ModelError::new(
                    "java.lang.NullPointerException: Can not escape null value.",
                ));
            }
        };
        Ok(Some(SimpleScalar::model(super::sanitize::kc_sanitize(
            &html,
        ))))
    })
}

/// `TemplateModelException`s raised while building the model, as FreeMarker would report a failing method.
fn template_failure(message: String) -> TemplateError {
    TemplateError {
        class: "freemarker.template.TemplateModelException".into(),
        description: message.clone(),
        message,
        position: None,
    }
}

fn message_bean(summary: Option<String>, ty: MessageType) -> Model {
    Bean::new("org.keycloak.theme.beans.MessageBean")
        .string("summary", summary.as_deref())
        .string("type", Some(ty.lower()))
        .boolean("success", ty == MessageType::Success)
        .boolean("warning", ty == MessageType::Warning)
        .boolean("error", ty == MessageType::Error)
        .model()
}

/// `MessagesPerFieldBean`.
fn messages_per_field(fields: HashMap<String, (String, MessageType)>) -> Model {
    let fields = Rc::new(fields);
    let strings = |args: &Args| -> ModelResult<Vec<String>> {
        (0..args.len())
            .map(|i| string_arg(args, i).map(Option::unwrap_or_default))
            .collect()
    };
    let exists_error = {
        let fields = fields.clone();
        move |names: &[String]| {
            names
                .iter()
                .any(|n| fields.get(n).is_some_and(|(_, t)| *t == MessageType::Error))
        }
    };
    let get = {
        let fields = fields.clone();
        move |name: &str| fields.get(name).map(|(s, _)| s.clone()).unwrap_or_default()
    };
    let (f1, f2, f3, f4) = (
        fields.clone(),
        exists_error.clone(),
        exists_error.clone(),
        get.clone(),
    );
    let get2 = get.clone();
    let get3 = get.clone();
    let f5 = fields.clone();
    Bean::new("org.keycloak.theme.beans.MessagesPerFieldBean")
        .method("exists", move |args| {
            let name = string_arg(&args, 0)?.unwrap_or_default();
            Ok(Some(BooleanValue::model(f1.contains_key(&name))))
        })
        .method("existsError", move |args| {
            Ok(Some(BooleanValue::model(f2(&strings(&args)?))))
        })
        .method("getFirstError", move |args| {
            let names = strings(&args)?;
            let first = names.iter().find(|n| f3(std::slice::from_ref(n)));
            Ok(Some(SimpleScalar::model(
                first.map(|n| f4(n)).unwrap_or_default(),
            )))
        })
        .method("get", move |args| {
            let name = string_arg(&args, 0)?.unwrap_or_default();
            Ok(Some(SimpleScalar::model(get2(&name))))
        })
        .method("printIfExists", move |args| {
            let name = string_arg(&args, 0)?.unwrap_or_default();
            let text = string_arg(&args, 1)?.unwrap_or_default();
            Ok(Some(SimpleScalar::model(if f5.contains_key(&name) {
                text
            } else {
                String::new()
            })))
        })
        .generic_get(move |name| Ok(Some(SimpleScalar::model(get3(name)))))
        .model()
}

fn login_model(form: &BTreeMap<String, String>) -> Model {
    Bean::new("org.keycloak.forms.login.freemarker.model.LoginBean")
        .string("username", form.get("username").map(String::as_str))
        .string("password", form.get("password").map(String::as_str))
        .string(
            "passwordToken",
            form.get("password-token").map(String::as_str),
        )
        .string("rememberMe", form.get("rememberMe").map(String::as_str))
        .model()
}

fn auth_model(auth: &AuthView) -> Model {
    let selections = auth
        .authentication_selections
        .iter()
        .map(|s| {
            Some(
                Bean::new("org.keycloak.authentication.AuthenticationSelectionOption")
                    .string("authExecId", Some(&s.auth_exec_id))
                    .string("displayName", Some(&s.display_name))
                    .string("helpText", Some(&s.help_text))
                    .string("iconCssClass", Some(&s.icon_css_class))
                    .model(),
            )
        })
        .collect();
    let (u, r, t) = (
        auth.show_username,
        auth.show_reset_credentials,
        auth.show_try_another_way_link,
    );
    Bean::new("org.keycloak.forms.login.freemarker.model.AuthenticationContextBean")
        .put(
            "authenticationSelections",
            Some(SimpleSequence::model(selections)),
        )
        .method("showUsername", move |_| Ok(Some(BooleanValue::model(u))))
        .method("showResetCredentials", move |_| {
            Ok(Some(BooleanValue::model(r)))
        })
        .method("showTryAnotherWayLink", move |_| {
            Ok(Some(BooleanValue::model(t)))
        })
        .string("attemptedUsername", auth.attempted_username.as_deref())
        .string("selectedCredential", auth.selected_credential.as_deref())
        .model()
}

/// `AuthenticationSessionBean`: `authSessionIdHash` is the unpadded base64 of the id's SHA-256.
fn auth_session_model(id: &str, tab_id: Option<&str>) -> Model {
    use base64::Engine;
    use sha2::Digest;
    let hash = base64::engine::general_purpose::STANDARD_NO_PAD
        .encode(sha2::Sha256::digest(id.as_bytes()));
    Bean::new("org.keycloak.forms.login.freemarker.model.AuthenticationSessionBean")
        .string("authSessionId", Some(id))
        .string("authSessionIdHash", Some(&hash))
        .string("tabId", tab_id)
        .model()
}

/// `LocaleBean(realm, locale, uriBuilder, messages)` with `link(tag)` the builder's URI for `kc_locale=tag`.
fn locale_bean_model(
    realm: &RealmView,
    current: &Locale,
    bundle: &Messages,
    link: impl Fn(&str) -> String,
) -> Model {
    let tag = current.to_language_tag();
    let label = bundle
        .get(&format!("locale_{tag}"))
        .unwrap_or(&tag)
        .to_owned();
    let mut supported: Vec<(String, String, String)> = realm
        .supported_locales
        .iter()
        .map(|l| {
            let label = bundle.get(&format!("locale_{l}")).unwrap_or(l).to_owned();
            (l.clone(), label, link(l))
        })
        .collect();
    supported.sort_by_key(|(_, label, _)| locale::primary_key(label));
    let items: Vec<Option<Model>> = supported
        .into_iter()
        .map(|(l, label, url)| {
            Some(
                Bean::new("org.keycloak.theme.beans.LocaleBean$Locale")
                    .string("languageTag", Some(&l))
                    .string("label", Some(&label))
                    .string("url", Some(&url))
                    .model(),
            )
        })
        .collect();
    Bean::new("org.keycloak.theme.beans.LocaleBean")
        .string("current", Some(&label))
        .string("currentLanguageTag", Some(&tag))
        .boolean("rtl", !locale::is_left_to_right(&label))
        .put(
            "supported",
            Some(SimpleSequence::with_class(
                items,
                "freemarker.template.SimpleSequence",
            )),
        )
        .model()
}

/// A base URI (path and query) that `Urls` builders extend with a path and further query parameters.
#[derive(Clone, Debug)]
struct UriBase {
    path: String,
    query: Vec<(&'static str, String)>,
}

impl UriBase {
    /// `UriBuilder.fromUri(base).path(path)` plus extra query parameters, as a string.
    fn url_with(&self, path: &str, extra: &[(&str, &str)]) -> String {
        let mut s = self.path.trim_end_matches('/').to_owned();
        s.push('/');
        s.push_str(path);
        let params: Vec<String> = self
            .query
            .iter()
            .map(|(k, v)| format!("{k}={}", encode_param(k, v)))
            .chain(
                extra
                    .iter()
                    .map(|(k, v)| format!("{k}={}", encode_param(k, v))),
            )
            .collect();
        if !params.is_empty() {
            s.push('?');
            s.push_str(&params.join("&"));
        }
        s
    }

    fn url(&self, path: &str) -> String {
        self.url_with(path, &[])
    }
}

/// The path of an absolute or relative URI.
fn uri_path(uri: &str) -> &str {
    let rest = match uri.find("://") {
        Some(i) => {
            let after = &uri[i + 3..];
            after.find('/').map_or("", |j| &after[j..])
        }
        None => uri,
    };
    rest.split(['?', '#']).next().unwrap_or(rest)
}

/// `UriBuilder` path template value encoding.
fn encode_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A flow URL's query parameter: `client_id` comes out fully encoded, a URL (a SAML client's entity id) as
/// `http%3A%2F%2F...` (oracle), the rest as [`encode_query`].
fn encode_param(name: &str, value: &str) -> String {
    if name == "client_id" {
        crate::oidc::browser::form_encode(value)
    } else {
        encode_query(value)
    }
}

/// `UriBuilder.queryParam` value encoding.
pub(crate) fn encode_query(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$'()*,;:@/?".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `UrlBean`.
fn url_model(realm: &str, theme: &Theme, base: &UriBase, action: Option<String>) -> Model {
    let actions = |name: &str| format!("realms/{}/login-actions/{name}", encode_segment(realm));
    // `Urls.themeRoot(baseUri).getPath()`.
    let theme_root = format!(
        "{}/resources/{}",
        uri_path(&base.path).trim_end_matches('/'),
        super::resources_version()
    );
    let resources = format!(
        "{theme_root}/{}/{}",
        theme.theme_type().lower(),
        theme.name()
    );
    let common = theme
        .property("common")
        .filter(|c| !c.is_empty())
        .unwrap_or("common/keycloak")
        .to_owned();
    let action_path = action.as_deref().map(|a| {
        // `URI.getPath()` of the action URI.
        let without_scheme = a
            .split_once("://")
            .map_or(a, |(_, rest)| rest.find('/').map_or("", |i| &rest[i..]));
        without_scheme
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_owned()
    });
    let has_action = action.is_some();
    let (login_action, registration_action) = match &action {
        Some(a) => (Some(a.clone()), a.clone()),
        None => (None, base.url(&actions("registration"))),
    };
    let login_action_for_method = login_action.clone();
    Bean::new("org.keycloak.forms.login.freemarker.model.UrlBean")
        .string("loginAction", login_action.as_deref())
        .method("getLoginAction", move |_| match &login_action_for_method {
            Some(a) => Ok(Some(SimpleScalar::model(a.clone()))),
            None => Err(ModelError::new(
                "java.lang.RuntimeException: action URI not set",
            )),
        })
        .string("loginUrl", Some(&base.url(&actions("authenticate"))))
        .string(
            "loginRestartFlowUrl",
            Some(&base.url_with(&actions("restart"), &[("skip_logout", "false")])),
        )
        .string(
            "ssoLoginInOtherTabsUrl",
            Some(&base.url_with(&actions("restart"), &[("skip_logout", "true")])),
        )
        .method("hasAction", move |_| {
            Ok(Some(BooleanValue::model(has_action)))
        })
        .string("registrationAction", Some(&registration_action))
        .string("registrationUrl", Some(&base.url(&actions("registration"))))
        .string(
            "loginResetCredentialsUrl",
            Some(&base.url(&actions("reset-credentials"))),
        )
        .string(
            "loginUsernameReminderUrl",
            Some(&base.url(&actions("username-reminder"))),
        )
        .string(
            "firstBrokerLoginUrl",
            Some(&base.url(&actions("first-broker-login"))),
        )
        .string(
            "logoutConfirmAction",
            Some(&base.url(&format!(
                "realms/{}/protocol/openid-connect/logout/logout-confirm",
                encode_segment(realm)
            ))),
        )
        .string("resourcesUrl", Some(&resources))
        .string(
            "oauthAction",
            Some(
                &action_path
                    .clone()
                    .unwrap_or_else(|| base.url(&actions("consent"))),
            ),
        )
        .string(
            "oauth2DeviceVerificationAction",
            Some(
                &action_path.unwrap_or_else(|| {
                    base.url(&format!("realms/{}/device", encode_segment(realm)))
                }),
            ),
        )
        .string("resourcesPath", Some(&resources))
        .string(
            "resourcesCommonPath",
            Some(&format!("{theme_root}/{common}")),
        )
        .model()
}

/// `RequiredActionUrlFormatterMethod`: `requiredActionUrl(alias, tokenUrl)`.
fn required_action_url(realm: &str, base: &UriBase) -> Model {
    let base = base.clone();
    let realm = realm.to_owned();
    FnMethod::model(move |args: Args| {
        let alias = string_arg(&args, 0)?.unwrap_or_default();
        let token_url = string_arg(&args, 1)?.unwrap_or_default();
        let url = base.url_with(
            &format!(
                "realms/{}/login-actions/required-action",
                encode_segment(&realm)
            ),
            &[("execution", &alias), ("token", &token_url)],
        );
        Ok(Some(SimpleScalar::model(url)))
    })
}

/// `DefaultFreeMarkerProvider.ThemeTemplateLoader`: templates through the theme chain, read as UTF-8.
pub(super) struct ThemeLoader(pub(super) Theme);

impl TemplateLoader for ThemeLoader {
    /// `findTemplateSource`: the theme chain's `getTemplate(name)` URL, an existence check (the template is read later
    /// by `getReader`).
    fn find(&self, name: &str) -> bool {
        self.0.has_template(name)
    }

    fn load(&self, name: &str) -> Option<String> {
        self.0
            .template(name)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    fn describe(&self) -> String {
        "org.keycloak.theme.freemarker.DefaultFreeMarkerProvider$ThemeTemplateLoader@0".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value the oracle's page carried (session-bound: tab id, client data, codes, resource tag).
    fn captured(html: &str, re: &str) -> String {
        let re = fancy_regex::Regex::new(re).unwrap();
        re.captures(html)
            .unwrap()
            .unwrap_or_else(|| panic!("no match for {re}"))
            .get(1)
            .unwrap()
            .as_str()
            .to_owned()
    }

    fn unescape(s: &str) -> String {
        s.replace("&amp;", "&")
    }

    /// The page's session-bound values set on `forms`, and the resource tag returned.
    fn session_values(forms: &mut LoginForms, html: &str) -> String {
        let action = unescape(&captured(
            html,
            r#"id="kc-form-login"[^>]*action="([^"]+)""#,
        ));
        forms.action_uri = Some(action.clone());
        forms.access_code = Some(captured(&action, r"session_code=([^&]+)"));
        forms.execution = Some(captured(&action, r"execution=([^&]+)"));
        forms.tab_id = Some(captured(&action, r"tab_id=([^&]+)"));
        forms.client_data = Some(captured(&action, r"client_data=([^&]+)"));
        captured(html, r#"/resources/([0-9a-z]{5})/"#)
    }

    fn assert_same(name: &str, expected: &str, actual: &str) {
        if expected != actual {
            let line = expected
                .lines()
                .zip(actual.lines())
                .position(|(a, b)| a != b);
            panic!(
                "{name}: rendering differs from the oracle's page at line {:?}\n--- oracle\n{}\n--- keyclaw\n{}",
                line.map(|l| l + 1),
                line.map_or("", |l| expected.lines().nth(l).unwrap_or("")),
                line.map_or("", |l| actual.lines().nth(l).unwrap_or("")),
            );
        }
    }

    /// The page's resource tag set as the server's (a test process holds one tag; every golden is checked against
    /// its own by substitution).
    fn render_with_tag(forms: &LoginForms, tag: &str, golden: &str) -> (String, String) {
        let _ = crate::storage::RESOURCES_VERSION.set("ztest".into());
        let actual = forms
            .render(Page::Login)
            .unwrap_or_else(|e| panic!("{}: {}", e.class, e.message));
        (
            golden.replace(&format!("/resources/{tag}/"), "/resources/ztest/"),
            actual,
        )
    }

    fn master() -> RealmView {
        RealmView {
            name: "master".into(),
            display_name: Some("Keycloak".into()),
            display_name_html: Some(
                "<div class=\"kc-logo-text\"><span>Keycloak</span></div>".into(),
            ),
            login_with_email_allowed: true,
            password: true,
            ..RealmView::default()
        }
    }

    #[test]
    fn login_page_of_the_master_realm() {
        let golden = include_str!("golden/login-master.html");
        let mut forms = LoginForms::new(master());
        forms.client = Some(ClientView {
            client_id: "security-admin-console".into(),
            ..ClientView::default()
        });
        let tag = session_values(&mut forms, golden);
        forms.auth_session_id = Some(String::new());
        let (expected, mut actual) = render_with_tag(&forms, &tag, golden);
        // The auth session id is not in the page, its hash is: put the oracle's hash in.
        let hash = captured(golden, r#"checkAuthSession\(\s*"([^"]+)""#);
        let ours = captured(&actual, r#"checkAuthSession\(\s*"([^"]+)""#);
        actual = actual.replace(&ours, &hash);
        assert_same("master", &expected, &actual);
    }

    #[test]
    fn login_page_with_registration_remember_me_and_identity_providers() {
        let golden = include_str!("golden/login-demo.html");
        let mut realm = RealmView {
            name: "demo".into(),
            registration_allowed: true,
            remember_me: true,
            reset_password_allowed: true,
            identity_federation_enabled: true,
            ..master()
        };
        realm.display_name = None;
        realm.display_name_html = None;
        let mut forms = LoginForms::new(realm);
        forms.client = Some(ClientView {
            client_id: "account-console".into(),
            ..ClientView::default()
        });
        forms.identity_providers = vec![
            IdentityProviderView {
                alias: "corp".into(),
                provider_id: "oidc".into(),
                display_name: Some("Corp SSO".into()),
                ..IdentityProviderView::default()
            },
            IdentityProviderView {
                alias: "github".into(),
                provider_id: "github".into(),
                ..IdentityProviderView::default()
            },
        ];
        let tag = session_values(&mut forms, golden);
        forms.auth_session_id = Some(String::new());
        let (expected, mut actual) = render_with_tag(&forms, &tag, golden);
        let hash = captured(golden, r#"checkAuthSession\(\s*"([^"]+)""#);
        let ours = captured(&actual, r#"checkAuthSession\(\s*"([^"]+)""#);
        actual = actual.replace(&ours, &hash);
        assert_same("demo", &expected, &actual);
    }

    #[test]
    fn custom_folder_theme_overriding_login_ftl_and_messages() {
        let golden = include_str!("golden/login-custom.html");
        let mut realm = RealmView {
            name: "custom".into(),
            display_name: Some("Custom Realm".into()),
            login_theme: Some("mytheme".into()),
            ..master()
        };
        realm.display_name_html = None;
        let mut forms = LoginForms::new(realm);
        forms.client = Some(ClientView {
            client_id: "account-console".into(),
            ..ClientView::default()
        });
        let tag = session_values(&mut forms, golden);
        forms.auth_session_id = Some(String::new());
        let (expected, mut actual) = render_with_tag(&forms, &tag, golden);
        let hash = captured(golden, r#"checkAuthSession\(\s*"([^"]+)""#);
        let ours = captured(&actual, r#"checkAuthSession\(\s*"([^"]+)""#);
        actual = actual.replace(&ours, &hash);
        assert_same("custom", &expected, &actual);
    }

    #[test]
    fn syntax_error_in_a_custom_template_fails_the_rendering() {
        let realm = RealmView {
            name: "brokenrealm".into(),
            login_theme: Some("broken".into()),
            ..master()
        };
        let forms = LoginForms::new(realm);
        let e = forms.render(Page::Login).unwrap_err();
        assert_eq!(e.class, "freemarker.core.ParseException");
        let e = forms.render(Page::Error).unwrap_err();
        assert_eq!(e.class, "freemarker.core.ParseException");
    }
}
