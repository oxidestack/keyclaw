//! Themes (`DefaultThemeManager`, `upstream/keycloak/services/src/main/java/org/keycloak/theme/`): the built-in
//! themes of the image's theme JARs, carried verbatim in `jars/` and read as the JVM reads them, and
//! folder themes under `<home>/themes` (or `spi-theme--folder--dir`). A theme is resolved with its `parent` and
//! `import` chain into an `ExtendingTheme`, which looks templates, resources and messages up through the chain and
//! merges `theme.properties`.
//!
//! - `messages`: message bundles, locales, `java.text.MessageFormat` and the `msg`/`advancedMsg` methods.
//! - `sanitize`: `kcSanitize` (`KeycloakSanitizerMethod`).
//! - `login_forms`: the beans `FreeMarkerLoginFormsProvider` gives the login templates, and the rendering.
//! - `resources`: `ThemeResource.getResource` (`/resources/{version}/{type}/{theme}/{path}`) and the authorization
//!   endpoint's error page for a request without `client_id`.

pub mod email;
pub mod java_text;
pub mod login_forms;
pub mod message_format;
pub mod messages;
pub mod resources;
pub mod sanitize;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::config::Config;
use messages::{Locale, Messages};

/// `org.keycloak.keycloak-themes-26.5.3.jar`, `org.keycloak.keycloak-themes-vendor-26.5.3.jar`,
/// `org.keycloak.keycloak-admin-ui-26.5.3.jar` (the administration console's `keycloak.v2` admin theme: `index.ftl`,
/// the Vite build and its manifest) and `org.keycloak.keycloak-account-ui-26.5.3.jar` (the account console's
/// `keycloak.v3` account theme: its message bundles, `index.ftl`, `content.json`, the Vite build) from the oracle
/// image's `lib/lib/main`, byte for byte.
const ACCOUNT_UI_JAR: &[u8] = include_bytes!("jars/org.keycloak.keycloak-account-ui-26.5.3.jar");
const ADMIN_UI_JAR: &[u8] = include_bytes!("jars/org.keycloak.keycloak-admin-ui-26.5.3.jar");
const THEMES_JAR: &[u8] = include_bytes!("jars/org.keycloak.keycloak-themes-26.5.3.jar");
const VENDOR_JAR: &[u8] = include_bytes!("jars/org.keycloak.keycloak-themes-vendor-26.5.3.jar");

/// `Theme.Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ThemeType {
    Login,
    Account,
    Admin,
    Email,
    Welcome,
    Common,
}

impl ThemeType {
    /// `Theme.Type.valueOf(s.toUpperCase())`.
    pub fn parse(s: &str) -> Option<ThemeType> {
        Some(match s.to_uppercase().as_str() {
            "LOGIN" => ThemeType::Login,
            "ACCOUNT" => ThemeType::Account,
            "ADMIN" => ThemeType::Admin,
            "EMAIL" => ThemeType::Email,
            "WELCOME" => ThemeType::Welcome,
            "COMMON" => ThemeType::Common,
            _ => return None,
        })
    }

    /// `type.toString().toLowerCase()`.
    pub fn lower(self) -> &'static str {
        match self {
            ThemeType::Login => "login",
            ThemeType::Account => "account",
            ThemeType::Admin => "admin",
            ThemeType::Email => "email",
            ThemeType::Welcome => "welcome",
            ThemeType::Common => "common",
        }
    }

    fn upper(self) -> &'static str {
        match self {
            ThemeType::Login => "LOGIN",
            ThemeType::Account => "ACCOUNT",
            ThemeType::Admin => "ADMIN",
            ThemeType::Email => "EMAIL",
            ThemeType::Welcome => "WELCOME",
            ThemeType::Common => "COMMON",
        }
    }
}

/// The theme settings of the configuration (`spi-theme--*`), set once by [`init`].
struct Settings {
    /// `QuarkusFolderThemeProviderFactory`: `spi-theme--folder--dir`, or `<home>/themes`; `None` when missing.
    folder: Option<PathBuf>,
    /// `spi-theme--default`.
    default: Option<String>,
    /// `<home>/providers`, whose JARs may carry themes.
    providers: Option<PathBuf>,
    /// `spi-theme--static-max-age` (seconds; `CacheControlUtil.getDefaultCacheControl`).
    static_max_age: i64,
    /// `spi-theme--cache-themes`.
    cache_themes: bool,
    /// `spi-theme--cache-templates` (`DefaultFreeMarkerProviderFactory`: `true` by default; `start-dev` sets `false`).
    cache_templates: bool,
    /// `spi-theme--welcome-theme` (`Config.scope("theme").get("welcomeTheme")`).
    welcome: Option<String>,
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

fn settings() -> &'static Settings {
    SETTINGS.get_or_init(|| Settings {
        // Unit tests see the custom themes recorded with the goldens.
        folder: if cfg!(test) {
            Some(PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/theme/golden/themes"
            )))
        } else {
            Some(PathBuf::from("/opt/keycloak/themes")).filter(|p| p.exists())
        },
        default: None,
        providers: None,
        static_max_age: 2_592_000,
        cache_themes: true,
        cache_templates: true,
        welcome: None,
    })
}

/// Reads the theme options; called when the realms are bootstrapped.
pub fn init(config: &Config) {
    let spi = |name: &str| {
        config
            .value(&format!("spi-theme--{name}"))
            .or_else(|| config.value(&format!("spi-theme-{name}")))
    };
    let folder = spi("folder--dir")
        .or_else(|| config.value("spi-theme-folder-dir"))
        .unwrap_or_else(|| format!("{}/themes", config.home()));
    let _ = SETTINGS.set(Settings {
        folder: Some(PathBuf::from(folder)).filter(|p| p.exists()),
        default: spi("default").filter(|d| !d.is_empty()),
        providers: Some(PathBuf::from(format!("{}/providers", config.home())))
            .filter(|p| p.is_dir()),
        static_max_age: spi("static-max-age")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(2_592_000),
        cache_themes: spi("cache-themes").is_none_or(|v| v.trim().eq_ignore_ascii_case("true")),
        cache_templates: spi("cache-templates")
            .is_none_or(|v| v.trim().eq_ignore_ascii_case("true")),
        welcome: spi("welcome-theme").filter(|w| !w.is_empty()),
    });
}

/// Five characters of `[0-9a-z]`, the shape of a `MIGRATION_MODEL.ID`.
fn random_tag() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    (0..5)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

/// `Version.RESOURCES_VERSION`: the newest `MIGRATION_MODEL.ID` PostgreSQL bootstrapping set, or, without a
/// persistent store, a fresh one, as an empty dev-file database gets.
pub fn resources_version() -> String {
    crate::storage::RESOURCES_VERSION
        .get_or_init(random_tag)
        .clone()
}

/// `ThemeSelectorProvider.getDefaultThemeName`.
pub fn default_theme_name(theme_type: ThemeType) -> String {
    if let Some(name) = &settings().default {
        return name.clone();
    }
    use crate::realm::features::enabled_version;
    let v2 = match theme_type {
        ThemeType::Account if enabled_version("account", 3) => return "keycloak.v3".into(),
        ThemeType::Admin => enabled_version("admin", 2),
        ThemeType::Login => enabled_version("login", 2),
        _ => false,
    };
    if v2 {
        "keycloak.v2".into()
    } else {
        "keycloak".into()
    }
}

/// `DefaultFreeMarkerProvider.processTemplate(attributes, templateName, theme)`: the template through the theme
/// chain with `kcSanitize` added to the data model.
pub fn process_template(
    theme: &Theme,
    template: &str,
    data: freemarker::model::SimpleHash,
) -> Result<String, freemarker::TemplateError> {
    data.put("kcSanitize", login_forms::kc_sanitize_method());
    process_cached(theme, template, std::rc::Rc::new(data))
}

type ParsedTemplates = HashMap<String, freemarker::engine::TRef>;

thread_local! {
    /// The parsed templates (imports included) of each `<type>/<theme name>`, as `DefaultFreeMarkerProvider.cache`
    /// keeps its `Template`s by `type/name/templateName` (and their `Configuration`s with the imports they loaded).
    /// Templates are `Rc`, so each worker thread parses a template once rather than the process.
    static TEMPLATES: std::cell::RefCell<HashMap<String, ParsedTemplates>> = Default::default();
}

/// `cfg.process(template, data)` over the theme's templates, parsed once per theme and thread while
/// `spi-theme--cache-templates` is `true`, else read and parsed on every call.
pub(crate) fn process_cached(
    theme: &Theme,
    template: &str,
    data: freemarker::model::Model,
) -> Result<String, freemarker::TemplateError> {
    let cfg = freemarker::engine::Configuration::keycloak(Box::new(login_forms::ThemeLoader(
        theme.clone(),
    )));
    process_with(cfg, theme, template, data, settings().cache_templates)
}

fn process_with(
    cfg: freemarker::engine::Configuration,
    theme: &Theme,
    template: &str,
    data: freemarker::model::Model,
    cache_templates: bool,
) -> Result<String, freemarker::TemplateError> {
    if !cache_templates {
        return cfg.process(template, data);
    }
    let key = format!("{}/{}", theme.theme_type().lower(), theme.name());
    let mut cache = TEMPLATES
        .with(|t| t.borrow_mut().remove(&key))
        .unwrap_or_default();
    let result = cfg.process_with_cache(&mut cache, template, data);
    TEMPLATES.with(|t| t.borrow_mut().insert(key, cache));
    result
}

/// A theme's `theme.properties` as the `properties` FreeMarker variable (`java.util.Properties`).
pub fn properties_model(theme: &Theme) -> freemarker::model::Model {
    let properties = freemarker::model::SimpleHash::new();
    for (k, v) in theme.properties() {
        properties.put(k, freemarker::model::SimpleScalar::model(v.clone()));
    }
    std::rc::Rc::new(properties)
}

/// `DefaultThemeSelectorProvider.getThemeName(WELCOME)`: `spi-theme--welcome-theme`, else the default.
pub fn welcome_theme_name() -> String {
    settings()
        .welcome
        .clone()
        .unwrap_or_else(|| default_theme_name(ThemeType::Welcome))
}

/// The static max age `CacheControlUtil.getDefaultCacheControl` uses; `None` for `no-cache`.
pub fn static_max_age() -> Option<i64> {
    Some(settings().static_max_age).filter(|a| *a > 0)
}

/// `ThemeManager.isCacheEnabled`.
pub fn cache_enabled() -> bool {
    settings().cache_themes
}

// ---------------------------------------------------------------------------------------------------------------
// Theme sources

/// One built-in theme JAR: its entries, read on demand from the embedded bytes.
struct Jar {
    archive: Mutex<zip::ZipArchive<Cursor<Cow<'static, [u8]>>>>,
    /// Entry names (files only).
    files: std::collections::HashSet<String>,
    /// Directory names (without the trailing `/`), declared or implied by a file's path.
    dirs: std::collections::HashSet<String>,
    /// `META-INF/keycloak-themes.json`: (name, types).
    themes: Vec<(String, Vec<ThemeType>)>,
}

impl Jar {
    fn open(bytes: Cow<'static, [u8]>) -> Option<Jar> {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
        let files: std::collections::HashSet<String> = archive
            .file_names()
            .filter_map(Result::ok)
            .filter(|n| !n.ends_with('/'))
            .map(Cow::into_owned)
            .collect();
        let mut dirs: std::collections::HashSet<String> = archive
            .file_names()
            .filter_map(Result::ok)
            .filter_map(|n| n.strip_suffix('/').map(str::to_owned))
            .collect();
        for f in &files {
            let mut p = f.as_str();
            while let Some(i) = p.rfind('/') {
                p = &p[..i];
                dirs.insert(p.to_owned());
            }
        }
        let mut themes = Vec::new();
        let mut json = String::new();
        if let Ok(mut f) = archive.by_name("META-INF/keycloak-themes.json") {
            let _ = f.read_to_string(&mut json);
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) {
            for t in v["themes"].as_array().into_iter().flatten() {
                let name = t["name"].as_str().unwrap_or_default().to_owned();
                let types = t["types"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|ty| ty.as_str().and_then(ThemeType::parse))
                    .collect();
                themes.push((name, types));
            }
        }
        Some(Jar {
            archive: Mutex::new(archive),
            files,
            dirs,
            themes,
        })
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        if !self.files.contains(name) {
            return None;
        }
        let mut archive = self.archive.lock().unwrap();
        let mut f = archive.by_name(name).ok()?;
        let mut out = Vec::with_capacity(f.size() as usize);
        f.read_to_end(&mut out).ok()?;
        Some(out)
    }
}

/// The class path's theme JARs, in class path order: a resource is found in the first JAR holding it. The built-in
/// ones come first, then the JARs of `providers/` declaring themes (`META-INF/keycloak-themes.json`), by file name.
fn jars() -> &'static [Jar] {
    static JARS: OnceLock<Vec<Jar>> = OnceLock::new();
    JARS.get_or_init(|| {
        let mut jars: Vec<Jar> = [ACCOUNT_UI_JAR, ADMIN_UI_JAR, THEMES_JAR, VENDOR_JAR]
            .into_iter()
            .map(|b| Jar::open(Cow::Borrowed(b)).expect("an embedded theme JAR"))
            .collect();
        if let Some(dir) = &settings().providers {
            let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "jar") && p.is_file())
                .collect();
            paths.sort();
            for path in paths {
                if let Some(jar) = std::fs::read(&path)
                    .ok()
                    .and_then(|b| Jar::open(Cow::Owned(b)))
                    && !jar.themes.is_empty()
                {
                    jars.push(jar);
                }
            }
        }
        jars
    })
}

/// `ClasspathThemeResourceProviderFactory` (`theme-resources/` of the class path): the JARs of `providers/` holding
/// entries under it, by file name. Every theme falls back to them after its chain (`ExtendingTheme`).
fn theme_resource_jars() -> &'static [Jar] {
    static JARS: OnceLock<Vec<Jar>> = OnceLock::new();
    JARS.get_or_init(|| {
        let Some(dir) = &settings().providers else {
            return Vec::new();
        };
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "jar") && p.is_file())
            .collect();
        paths.sort();
        paths
            .into_iter()
            .filter_map(|path| {
                std::fs::read(&path)
                    .ok()
                    .and_then(|b| Jar::open(Cow::Owned(b)))
            })
            .filter(|jar| jar.dirs.contains("theme-resources"))
            .collect()
    })
}

/// `ThemeResourceProvider.getTemplate(name)`: `theme-resources/templates/<name>` of the first JAR holding it.
fn provider_template(name: &str) -> Option<Vec<u8>> {
    let entry = format!("theme-resources/templates/{name}");
    theme_resource_jars().iter().find_map(|j| j.read(&entry))
}

/// `ThemeResourceProvider.getResourceAsStream(path)`: `ResourceLoader` under `theme-resources/resources/`. The
/// context class loader of a production server finds no URL for a directory of a provider JAR, so a directory is
/// missing (404 on the oracle), unlike a theme JAR's directory read through `class_path_resource_or_dir`.
fn provider_resource(path: &str) -> Option<Vec<u8>> {
    let entry = normalize_under("theme-resources/resources/", path)?;
    theme_resource_jars().iter().find_map(|j| j.read(&entry))
}

/// `ThemeResourceProvider.getMessages(bundle, locale)`: `theme-resources/messages/<bundle>_<locale>.properties` of
/// every JAR holding it (`FlatClasspathThemeResourceProviderFactory`), the later JAR winning a key.
fn provider_messages(bundle: &str, locale: &Locale) -> BTreeMap<String, String> {
    let entry = format!(
        "theme-resources/messages/{bundle}_{}.properties",
        locale.to_java_string()
    );
    let mut m = BTreeMap::new();
    for bytes in theme_resource_jars().iter().filter_map(|j| j.read(&entry)) {
        m.extend(read_properties(&bytes));
    }
    m
}

/// `ClassLoader.getResource(name) != null` over the theme JARs: whether a JAR holds the entry, nothing read.
fn class_path_has(name: &str) -> bool {
    jars().iter().any(|j| j.files.contains(name))
}

/// `ClassLoader.getResource(name)` over the theme JARs.
fn class_path_resource(name: &str) -> Option<Vec<u8>> {
    jars().iter().find_map(|j| j.read(name))
}

/// `ClassLoader.getResource(name).openStream()` where `name` may also be a directory of a JAR, whose stream is empty.
fn class_path_resource_or_dir(name: &str) -> Option<Vec<u8>> {
    let name = name.trim_end_matches('/');
    class_path_resource(name)
        .or_else(|| jars().iter().any(|j| j.dirs.contains(name)).then(Vec::new))
}

#[derive(Clone, Debug)]
enum Source {
    /// `ClassLoaderTheme`: rooted at `theme/<name>/<type>/` of the class path.
    ClassPath,
    /// `FolderTheme`: the theme type's directory.
    Folder(PathBuf),
}

/// One theme of a chain (`ClassLoaderTheme` or `FolderTheme`).
#[derive(Clone, Debug)]
struct BaseTheme {
    name: String,
    theme_type: ThemeType,
    source: Source,
    properties: BTreeMap<String, String>,
}

impl BaseTheme {
    fn parent_name(&self) -> Option<&str> {
        self.properties.get("parent").map(String::as_str)
    }

    fn import_name(&self) -> Option<&str> {
        self.properties.get("import").map(String::as_str)
    }

    fn root(&self) -> String {
        format!("theme/{}/{}/", self.name, self.theme_type.lower())
    }

    /// `getTemplate(name)`.
    fn template(&self, name: &str) -> Option<Vec<u8>> {
        match &self.source {
            // `classLoader.getResource(templateRoot + name)`: the JDK resolves no `..` in a JAR entry name.
            Source::ClassPath => class_path_resource(&format!("{}{name}", self.root())),
            Source::Folder(dir) => {
                let file = dir.join(name);
                if file.is_file() {
                    std::fs::read(file).ok()
                } else {
                    None
                }
            }
        }
    }

    /// `getTemplate(name) != null`: whether this theme holds the template, without reading it.
    fn has_template(&self, name: &str) -> bool {
        match &self.source {
            Source::ClassPath => class_path_has(&format!("{}{name}", self.root())),
            Source::Folder(dir) => dir.join(name).is_file(),
        }
    }

    /// `getResourceAsStream(path)` (`ResourceLoader`): the path normalised under the resources root, which it must not
    /// leave.
    fn resource(&self, path: &str) -> Option<Vec<u8>> {
        match &self.source {
            Source::ClassPath => {
                let root = format!("{}resources/", self.root());
                let resolved = normalize_under(&root, path)?;
                class_path_resource_or_dir(&resolved)
            }
            Source::Folder(dir) => {
                let root = dir.join("resources");
                let resolved = normalize_under(&root.to_string_lossy(), path)?;
                let file = PathBuf::from(resolved);
                if file.is_file() {
                    std::fs::read(file).ok()
                } else {
                    None
                }
            }
        }
    }

    /// `FileBasedTheme.getMessages(baseBundlename, locale)`: the bundle file of exactly this locale, and for `zh` with
    /// a country the script bundle too.
    fn messages(&self, bundle: &str, locale: &Locale) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        self.load_bundle(bundle, locale, &mut m);
        if locale.language == "zh" && !locale.country.is_empty() {
            let script = match locale.country.as_str() {
                "TW" => Some("zh-Hant"),
                "CN" => Some("zh-Hans"),
                _ => None,
            };
            if let Some(tag) = script {
                self.load_bundle(bundle, &Locale::for_language_tag(tag), &mut m);
            }
        }
        m
    }

    fn load_bundle(&self, bundle: &str, locale: &Locale, m: &mut BTreeMap<String, String>) {
        let file = format!("{}.properties", locale.bundle_name(bundle));
        let bytes = match &self.source {
            Source::ClassPath => class_path_resource(&format!("{}messages/{file}", self.root())),
            Source::Folder(dir) => {
                let path = dir.join("messages").join(&file);
                if path.is_file() {
                    std::fs::read(path).ok()
                } else {
                    None
                }
            }
        };
        if let Some(bytes) = bytes {
            m.extend(read_properties(&bytes));
        }
    }
}

/// `ResourceLoader`: `root.resolve(resource).normalize()`, `None` when it leaves `root.normalize()` (both sides are
/// normalised, so a root such as `<home>/bin/../themes/x` still contains its own resources).
fn normalize_under(root: &str, resource: &str) -> Option<String> {
    let root_path = Path::new("/").join(root);
    let parts = normalized_parts(&root_path.join(resource));
    let root_parts = normalized_parts(&root_path);
    if !parts.starts_with(&root_parts) {
        return None;
    }
    let joined = parts.join("/");
    // The class path form drops the leading `/`; a folder root keeps its absolute form.
    if root.starts_with('/') {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

/// `Path.normalize()` of an absolute path, as its name elements (`..` at the root stays at the root).
fn normalized_parts(path: &Path) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::Prefix(_) => parts.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
        }
    }
    parts
}

/// `PropertiesUtil.readCharsetAware` (`PropertyResourceBundle`): UTF-8, or ISO-8859-1 when the bytes are not UTF-8.
pub fn read_properties(bytes: &[u8]) -> BTreeMap<String, String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    };
    crate::config::properties::parse(&text)
}

/// `ThemeProvider`s in priority order: the folder provider (100), then the class path (0).
fn find_theme(name: &str, theme_type: ThemeType) -> Option<BaseTheme> {
    if let Some(folder) = &settings().folder {
        // `FolderThemeProvider.getThemeDir`: exactly one directory of that name holding the type's directory.
        let dir = folder.join(name).join(theme_type.lower());
        if folder.join(name).is_dir()
            && dir.is_dir()
            && !name.contains('/')
            && name != ".."
            && name != "."
        {
            let properties = std::fs::read(dir.join("theme.properties"))
                .map(|b| read_properties(&b))
                .unwrap_or_default();
            return Some(BaseTheme {
                name: name.to_owned(),
                theme_type,
                source: Source::Folder(dir),
                properties,
            });
        }
    }
    let declared = jars().iter().any(|j| {
        j.themes
            .iter()
            .any(|(n, types)| n == name && types.contains(&theme_type))
    });
    if !declared {
        return None;
    }
    let mut theme = BaseTheme {
        name: name.to_owned(),
        theme_type,
        source: Source::ClassPath,
        properties: BTreeMap::new(),
    };
    if let Some(bytes) = class_path_resource(&format!("{}theme.properties", theme.root())) {
        theme.properties = read_properties(&bytes);
    }
    Some(theme)
}

/// `ExtendingTheme`: a theme with its imports and parents, most specific first.
#[derive(Clone, Debug)]
pub struct Theme {
    themes: Vec<BaseTheme>,
    properties: BTreeMap<String, String>,
}

impl Theme {
    pub fn name(&self) -> &str {
        &self.themes[0].name
    }

    pub fn theme_type(&self) -> ThemeType {
        self.themes[0].theme_type
    }

    /// The chain's theme names with their types, most specific first.
    pub fn chain(&self) -> Vec<(String, ThemeType)> {
        self.themes
            .iter()
            .map(|t| (t.name.clone(), t.theme_type))
            .collect()
    }

    /// `getProperties()`: the chain's `theme.properties`, the most specific winning, with `${...}` replaced
    /// (`StringPropertyReplacer` over system properties and environment variables).
    pub fn properties(&self) -> &BTreeMap<String, String> {
        &self.properties
    }

    pub fn property(&self, name: &str) -> Option<&str> {
        self.properties.get(name).map(String::as_str)
    }

    /// `getTemplate(name)`: the first theme of the chain holding it.
    pub fn template(&self, name: &str) -> Option<Vec<u8>> {
        self.themes
            .iter()
            .find_map(|t| t.template(name))
            .or_else(|| provider_template(name))
    }

    /// `getTemplate(name) != null` through the chain, without reading the template.
    pub fn has_template(&self, name: &str) -> bool {
        self.themes.iter().any(|t| t.has_template(name))
            || theme_resource_jars().iter().any(|j| {
                j.files
                    .contains(&format!("theme-resources/templates/{name}"))
            })
    }

    /// `getResourceAsStream(path)`.
    pub fn resource(&self, path: &str) -> Option<Vec<u8>> {
        self.themes
            .iter()
            .find_map(|t| t.resource(path))
            .or_else(|| provider_resource(path))
    }

    /// `hasContentHash(path)`: `contentHashPattern` of the properties matching the whole path.
    pub fn has_content_hash(&self, path: &str) -> bool {
        self.property("contentHashPattern")
            .and_then(|p| fancy_regex::Regex::new(&format!("^(?:{p})$")).ok())
            .is_some_and(|re| re.is_match(path).unwrap_or(false))
    }

    /// The bundle of one locale merged through the chain, least specific theme first (`getMessagesByLocale`'s
    /// `currentMessages`).
    fn locale_messages(&self, bundle: &str, locale: &Locale) -> BTreeMap<String, String> {
        // The theme resource providers' messages first, the chain's over them.
        let mut m = provider_messages(bundle, locale);
        for t in self.themes.iter().rev() {
            m.extend(t.messages(bundle, locale));
        }
        m
    }

    /// `getMessages(baseBundlename, locale)` / `getEnhancedMessages(realm, locale)`: the bundles of the locale and its
    /// parents (`LocaleUtil.getApplicableLocales`), with the realm's localization texts over the theme's for each
    /// locale when given.
    pub fn messages(
        &self,
        bundle: &str,
        locale: &Locale,
        realm: &messages::RealmLocales,
        realm_texts: Option<&HashMap<String, BTreeMap<String, String>>>,
    ) -> Messages {
        let applicable = messages::applicable_locales(locale, realm);
        let mut merged = BTreeMap::new();
        for l in applicable.iter().rev() {
            merged.extend(self.locale_messages(bundle, l));
            if let Some(texts) = realm_texts.and_then(|t| t.get(&l.to_language_tag())) {
                merged.extend(texts.clone());
            }
        }
        Messages(merged)
    }
}

/// `StringPropertyReplacer.replaceProperties` with `SystemEnvProperties.UNFILTERED`: `${a}`, `${a:default}`,
/// `${a,b:default}`, `${env.NAME}`, `${/}` and `${:}`; an unresolved expression stays as written.
fn replace_properties(value: &str) -> String {
    if !value.contains("${") {
        return value.to_owned();
    }
    let lookup = |key: &str| -> Option<String> {
        if let Some(env) = key.strip_prefix("env.") {
            std::env::var(env).ok()
        } else {
            None
        }
    };
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let expr = &after[..end];
        let (keys, default) = match expr.split_once(':') {
            Some((k, d)) if !k.is_empty() => (k, Some(d)),
            _ => (expr, None),
        };
        let resolved = match keys {
            "/" => Some("/".to_owned()),
            ":" => Some(":".to_owned()),
            _ => keys.split(',').find_map(|k| lookup(k.trim())),
        };
        match resolved.or_else(|| default.map(str::to_owned)) {
            Some(v) => out.push_str(&v),
            None => out.push_str(&rest[start..start + 2 + end + 1]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// `DefaultThemeManager.loadTheme`: the theme, its import, then each parent with its import; `None` when any is
/// missing (with upstream's warning).
fn load_theme(name: &str, theme_type: ThemeType) -> Option<Theme> {
    let first = find_theme(name, theme_type)?;
    let mut themes = vec![first.clone()];
    let warn = |message: String| {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.theme.DefaultThemeManager",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 0,
            message: &message,
        });
    };
    let import = |themes: &mut Vec<BaseTheme>, theme: &BaseTheme| -> bool {
        if let Some(import) = theme.import_name() {
            let mut parts = import.split('/');
            let ty = parts.next().and_then(ThemeType::parse);
            let imported = parts
                .next()
                .and_then(|n| ty.and_then(|ty| find_theme(n, ty)));
            match imported {
                Some(t) => themes.push(t),
                None => {
                    warn(format!(
                        "Not found theme '{import}' referenced as import of theme '{}'. Unable to load {} theme '{name}' due to this.",
                        theme.name,
                        theme_type.upper()
                    ));
                    return false;
                }
            }
        }
        true
    };
    if !import(&mut themes, &first) {
        return None;
    }
    let mut theme = first;
    let mut depth = 0;
    while let Some(parent) = theme.parent_name().map(str::to_owned) {
        depth += 1;
        if depth > 64 {
            return None;
        }
        let Some(next) = find_theme(&parent, theme_type) else {
            warn(format!(
                "Not found parent theme '{parent}' of theme '{}'. Unable to load {} theme '{name}' due to this.",
                theme.name,
                theme_type.upper()
            ));
            return None;
        };
        themes.push(next.clone());
        if !import(&mut themes, &next) {
            return None;
        }
        theme = next;
    }
    let mut properties = BTreeMap::new();
    for t in themes.iter().rev() {
        properties.extend(t.properties.clone());
    }
    for v in properties.values_mut() {
        *v = replace_properties(v);
    }
    Some(Theme { themes, properties })
}

type Cache = RwLock<HashMap<(String, ThemeType), Theme>>;

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// `DefaultThemeManager.getTheme(name, type)`: the named theme, or the default theme of the type (with upstream's
/// error) when it cannot be loaded. Loaded themes are cached when theme caching is on.
pub fn theme(name: &str, theme_type: ThemeType) -> Theme {
    let key = (name.to_owned(), theme_type);
    if cache_enabled()
        && let Some(t) = cache().read().unwrap().get(&key)
    {
        return t.clone();
    }
    match load_theme(name, theme_type) {
        Some(t) => {
            if cache_enabled() {
                cache().write().unwrap().insert(key, t.clone());
            }
            t
        }
        None => {
            let default = default_theme_name(theme_type);
            let t = load_theme(&default, theme_type)
                .or_else(|| load_theme("keycloak", theme_type))
                .or_else(|| load_theme("base", theme_type))
                .expect("the built-in themes");
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.theme.DefaultThemeManager",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &format!(
                    "Failed to find {} theme {name}, using built-in themes",
                    theme_type.upper()
                ),
            });
            t
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed_count(key: &str) -> usize {
        TEMPLATES.with(|t| t.borrow().get(key).map_or(0, HashMap::len))
    }

    /// `spi-theme--cache-templates`: parsed templates stay across renders when `true`, none are kept when `false`.
    #[test]
    fn templates_are_kept_only_with_cache_templates() {
        let render = |name: &str, cache: bool| {
            let t = theme(name, ThemeType::Login);
            let cfg = freemarker::engine::Configuration::keycloak(Box::new(
                login_forms::ThemeLoader(t.clone()),
            ));
            // Missing data fails the render after the templates are parsed.
            let data = std::rc::Rc::new(freemarker::model::SimpleHash::new());
            let _ = process_with(cfg, &t, "login.ftl", data, cache);
        };
        render("keycloak.v2", true);
        let kept = parsed_count("login/keycloak.v2");
        assert!(kept >= 1, "login.ftl is kept");
        render("keycloak.v2", true);
        assert_eq!(parsed_count("login/keycloak.v2"), kept);
        render("base", false);
        assert_eq!(parsed_count("login/base"), 0);
    }

    #[test]
    fn keycloak_v2_login_chain_and_properties() {
        let t = theme("keycloak.v2", ThemeType::Login);
        assert_eq!(
            t.chain(),
            vec![
                ("keycloak.v2".to_owned(), ThemeType::Login),
                ("keycloak".to_owned(), ThemeType::Common),
                ("base".to_owned(), ThemeType::Login),
            ]
        );
        // keycloak.v2 overrides base's value; base's own keys come through.
        assert_eq!(t.property("parent"), Some("base"));
        assert_eq!(t.property("kcFormGroupClass"), Some("pf-v5-c-form__group"));
        assert_eq!(t.property("darkMode"), Some("true"));
        assert!(
            t.property("locales")
                .is_some_and(|l| l.starts_with("ar,az,"))
        );
        assert!(t.template("login.ftl").is_some());
        // base's passkeys.ftl through the chain.
        assert!(t.template("passkeys.ftl").is_some());
        assert!(t.template("nope.ftl").is_none());
    }

    /// `has_template` (the loader's `find`) answers as `template` does, without reading.
    #[test]
    fn has_template_agrees_with_template() {
        let t = theme("keycloak.v2", ThemeType::Login);
        for name in [
            "login.ftl",
            "passkeys.ftl",
            "nope.ftl",
            "resources",
            "resources/css",
            "../login.ftl",
            "theme.properties",
        ] {
            assert_eq!(t.has_template(name), t.template(name).is_some(), "{name}");
        }
    }

    #[test]
    fn resources_through_the_chain_and_vendor_jar() {
        let t = theme("keycloak.v2", ThemeType::Login);
        assert!(t.resource("css/styles.css").is_some());
        let common = theme("keycloak", ThemeType::Common);
        assert!(
            common
                .resource("vendor/patternfly-v5/patternfly.min.css")
                .is_some()
        );
        assert!(common.resource("img/favicon.ico").is_some());
        // `ResourceLoader` refuses paths leaving the resources root.
        assert!(t.resource("../theme.properties").is_none());
        assert!(t.resource("css/../css/styles.css").is_some());
        // A directory of the JAR is an empty resource.
        assert_eq!(t.resource("css"), Some(Vec::new()));
        assert_eq!(t.resource(""), Some(Vec::new()));
    }

    #[test]
    fn missing_theme_falls_back_to_the_default() {
        assert_eq!(theme("nosuch", ThemeType::Login).name(), "keycloak.v2");
        assert_eq!(theme("nosuch", ThemeType::Common).name(), "keycloak");
    }

    #[test]
    fn normalisation() {
        assert_eq!(
            normalize_under("theme/a/login/resources/", "x/../y.css").as_deref(),
            Some("theme/a/login/resources/y.css")
        );
        assert_eq!(
            normalize_under("theme/a/login/resources/", "../y.css"),
            None
        );
        assert_eq!(normalize_under("/t/r", "a/b").as_deref(), Some("/t/r/a/b"));
        // `kc.home.dir` is `<home>/bin/..`: the root is normalised too.
        assert_eq!(
            normalize_under("/kc/bin/../themes/x/login/resources", "css/a.css").as_deref(),
            Some("/kc/themes/x/login/resources/css/a.css")
        );
        assert_eq!(
            normalize_under("/kc/bin/../themes/x/login/resources", "../theme.properties"),
            None
        );
        assert_eq!(
            normalize_under("/kc/bin/../themes/x/login/resources", "../../../bin/kc.sh"),
            None
        );
        assert_eq!(
            normalize_under(
                "/kc/bin/../themes/x/login/resources",
                "css/../../resources2/a"
            ),
            None
        );
    }

    #[test]
    fn property_replacement() {
        assert_eq!(replace_properties("a ${nope:dflt} b"), "a dflt b");
        assert_eq!(replace_properties("${nope}"), "${nope}");
        assert_eq!(replace_properties("x${/}y"), "x/y");
    }
}
