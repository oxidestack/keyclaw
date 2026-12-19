//! What Keycloak's embedded Infinispan cache configuration reads from the server options while it builds the caches
//! (`CacheConfigurator`), as far as it shows on the wire or in the log.

use super::Config;

/// `InfinispanUserSessionProviderFactory.MIN_EXPIRATION_PERIOD_SECONDS`.
const MIN_EXPIRATION_PERIOD: i64 = 60;

/// `CacheConfigurator.configureSessionExpirationReaper`: each of the four session caches (`sessions`,
/// `clientSessions`, `offlineSessions`, `offlineClientSessions`, with persistent and with volatile sessions alike)
/// sets its reaper's wake-up interval from `InfinispanUserSessionProviderFactory.getExpirationPeriod`, which writes
/// the factory's WARN for a period below 60 s on every call. With the factory's own `init` call
/// (`crate::oidc::session::init_expiration`) the oracle prints that line five times.
pub fn session_expiration_reaper(config: &Config) {
    let Some(period) = config
        .value("spi-user-sessions--infinispan--session-expiration-period")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|p| *p < MIN_EXPIRATION_PERIOD)
    else {
        return;
    };
    for _ in 0..4 {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.models.sessions.infinispan.InfinispanUserSessionProviderFactory",
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: &format!(
                "Invalid user session expiration task period of {period} seconds. Setting it to {MIN_EXPIRATION_PERIOD} seconds"
            ),
        });
    }
}

/// `CachingOptions.LOCAL_MAX_COUNT_CACHES` in their order, each with the default max-count
/// `CacheConfigurator.getCacheConfiguration` gives it (`InfinispanConnectionProvider.CRL_CACHE_DEFAULT_MAX`,
/// `KEYS_CACHE_DEFAULT_MAX`, the literal 10000 of the authorization, realm and user caches).
const LOCAL_MAX_COUNT_CACHES: [(&str, i64); 5] = [
    ("authorization", 10000),
    ("crl", 1000),
    ("keys", 1000),
    ("realms", 10000),
    ("users", 10000),
];

/// The max-count a cache's option sets: `cache-embedded-<cache>-max-count`, mapped to
/// `spi-cache-embedded--default--<cache>-max-count`, which is also read directly (and in its legacy `-` form).
fn configured_max_count(config: &Config, cache: &str) -> Option<i64> {
    let to = format!("spi-cache-embedded--default--{cache}-max-count");
    config
        .value(&format!("cache-embedded-{cache}-max-count"))
        .or_else(|| config.value(&to))
        .or_else(|| config.value(&to.replace("--", "-")))
        .and_then(|v| v.trim().parse::<i64>().ok())
}

/// The bound a local cache ends with, and the record `CacheConfigurator.configureCacheMaxCount` writes for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxCount {
    /// No option: the cache config file's `<memory max-count>` (`-1`, unbounded, for a cache the file defines
    /// without one), else Keycloak's default. Also a negative option on an unbounded cache, which stays unbounded.
    Kept(i64),
    /// A negative option on a bounded cache: the bound stays, with the INFO record.
    Reverted(i64),
    /// A non-negative option replaces the bound, with the DEBUG record.
    Overwritten(i64),
}

impl MaxCount {
    pub fn bound(self) -> i64 {
        match self {
            MaxCount::Kept(n) | MaxCount::Reverted(n) | MaxCount::Overwritten(n) => n,
        }
    }
}

/// `CacheConfigurator.configureCacheMaxCount` for one local cache: `default` is `getCacheConfiguration`'s, which
/// `applyDefaultConfiguration` puts in only when the cache config file does not define the cache (`file`); the option
/// (`option`) overrides either, except that a negative one never unbounds a bounded cache.
pub fn local_max_count(default: i64, file: Option<&FileCache>, option: Option<i64>) -> MaxCount {
    let configured = file.map_or(default, |c| c.max_count.unwrap_or(-1));
    match option {
        None => MaxCount::Kept(configured),
        Some(n) if n < 0 && configured > -1 => MaxCount::Reverted(configured),
        Some(n) if n < 0 => MaxCount::Kept(configured),
        Some(n) => MaxCount::Overwritten(n),
    }
}

/// `CacheConfigurator.configureCacheMaxCount` for the local caches (`configureLocalCaches`), over the caches the cache
/// config file defines (`file`): a negative max-count on a bounded cache reverts to its bound with an INFO record, a
/// non-negative one replaces the bound with a DEBUG record. keyclaw keeps no Infinispan-style realm, user,
/// authorization, key or CRL cache yet, so the effective bound has no reader beyond these records.
fn configure_local_max_counts(config: &Config, file: &CacheFile) {
    for &(cache, default) in &LOCAL_MAX_COUNT_CACHES {
        match local_max_count(
            default,
            file.cache(cache),
            configured_max_count(config, cache),
        ) {
            MaxCount::Reverted(n) => {
                crate::logging::info(
                    CONFIGURATOR,
                    "main",
                    &format!(
                        "Ignoring unbounded max-count for cache '{cache}', reverting to default max of {n} entries."
                    ),
                );
            }
            MaxCount::Overwritten(n) => {
                crate::logging::log_lazy(
                    crate::logging::Level::Debug,
                    CONFIGURATOR,
                    "main",
                    1,
                    || format!("Overwriting max-count for cache '{cache}' to {n} entries"),
                );
            }
            MaxCount::Kept(_) => {}
        }
    }
}

/// Whether a local cache's memory configuration fails Infinispan's `MemoryConfigurationBuilder.validate` (ISPN000424):
/// eviction is enabled (`whenFull(REMOVE)`) only on the configuration `getCacheConfiguration` gives a bounded cache
/// the cache config file does not define, so a bound of 0 there fails; a cache the file defines (with
/// `<memory max-count="0">` too) and the session caches (a max-count without an eviction strategy) start (oracle,
/// `tests/process/cache_max_count_zero`).
pub fn eviction_without_bound(file: Option<&FileCache>, bound: MaxCount) -> bool {
    file.is_none() && bound.bound() == 0
}

/// `ISPN000424` as the start reports it, when a local cache Keycloak bounds by default gets
/// `cache-embedded-<cache>-max-count=0`. Infinispan validates the caches when the container is built, after the
/// session caches are configured (their reaper WARNs, [`session_expiration_reaper`]), so the caller runs this last.
pub fn validate_memory(config: &Config) -> Result<(), Vec<String>> {
    let file = cache_file(config)?;
    let refused = LOCAL_MAX_COUNT_CACHES.iter().any(|&(cache, default)| {
        let defined = file.cache(cache);
        eviction_without_bound(
            defined,
            local_max_count(default, defined, configured_max_count(config, cache)),
        )
    });
    if refused {
        return Err(vec![
            "ISPN000424: Memory eviction is enabled, please specify a maximum size or count greater than zero"
                .to_owned(),
        ]);
    }
    Ok(())
}

const CONFIGURATOR: &str = "org.keycloak.spi.infinispan.impl.embedded.CacheConfigurator";

/// `InfinispanConnectionProvider.ALL_CACHES_NAME`: `LOCAL_CACHE_NAMES`, then `CLUSTERED_CACHE_NAMES`.
const KEYCLOAK_CACHES: [&str; 16] = [
    "realms",
    "realmRevisions",
    "users",
    "userRevisions",
    "authorization",
    "authorizationRevisions",
    "keys",
    "crl",
    "sessions",
    "clientSessions",
    "offlineSessions",
    "offlineClientSessions",
    "loginFailures",
    "authenticationSessions",
    "actionTokens",
    "work",
];

/// How a cache of the cache config file is clustered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMode {
    Local,
    Distributed,
    Replicated,
}

impl CacheMode {
    /// `CacheMode.friendlyCacheModeString`, lower-cased as `validateWorkCacheConfiguration` prints it.
    fn friendly(self) -> &'static str {
        match self {
            CacheMode::Local => "local",
            CacheMode::Distributed => "distributed",
            CacheMode::Replicated => "replicated",
        }
    }
}

/// One cache the cache config file defines, with what keyclaw reads of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCache {
    pub name: String,
    pub mode: CacheMode,
    /// `<memory max-count>`; `None` without one (Infinispan's `-1`, unbounded).
    pub max_count: Option<i64>,
    /// `<expiration lifespan>`, `max-idle` and `interval`, in milliseconds.
    pub lifespan: Option<i64>,
    pub max_idle: Option<i64>,
    pub interval: Option<i64>,
}

/// The subset of an Infinispan configuration (`cache-ispn.xml`, `cache-config-file`) keyclaw reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheFile {
    /// The cache container has a `<transport>`: the caches are clustered (keyclaw has no channel until M7).
    pub transport: bool,
    pub caches: Vec<FileCache>,
}

impl CacheFile {
    pub fn cache(&self, name: &str) -> Option<&FileCache> {
        self.caches.iter().find(|c| c.name == name)
    }
}

/// What keyclaw reads, as its refusals name it.
const SUBSET: &str = "keyclaw reads <cache-container name>, <transport lock-timeout>, <local-cache name simple-cache>, \
     <distributed-cache name owners> and <replicated-cache name>, each cache with <encoding>, <memory max-count> and \
     <expiration lifespan max-idle interval>";

/// The namespace of `xsi:schemaLocation`, the one foreign attribute an Infinispan file carries.
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// The element children of `n` in the Infinispan namespace, or the first child that is not (`Some`), or `None` for text
/// other than white space.
fn element_children<'a, 'i>(
    n: roxmltree::Node<'a, 'i>,
) -> Result<Vec<roxmltree::Node<'a, 'i>>, Option<roxmltree::Node<'a, 'i>>> {
    let mut out = Vec::new();
    for c in n.children() {
        if c.is_element() {
            if !c
                .tag_name()
                .namespace()
                .is_some_and(|ns| ns.starts_with("urn:infinispan:config:"))
            {
                return Err(Some(c));
            }
            out.push(c);
        } else if c.is_text() && c.text().is_some_and(|t| !t.trim().is_empty()) {
            return Err(None);
        }
    }
    Ok(out)
}

/// Parses the subset of an Infinispan 15.0 configuration keyclaw reads (the shipped `cache-ispn.xml`,
/// `quarkus/runtime/src/main/resources/cache-ispn.xml:19-26`, is within it). Anything else, and a value that is not
/// a number where Infinispan wants one, is refused: the reason, without the file's name.
pub fn parse_cache_file(xml: &str) -> Result<CacheFile, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("not valid XML: {e}"))?;
    let line = |n: roxmltree::Node| doc.text_pos_at(n.range().start).row;
    let unsupported = |n: roxmltree::Node| {
        format!(
            "element <{}> (line {}) is not supported; {SUBSET}",
            n.tag_name().name(),
            line(n)
        )
    };
    let in_namespace = |n: roxmltree::Node| {
        n.tag_name()
            .namespace()
            .is_some_and(|ns| ns.starts_with("urn:infinispan:config:"))
    };
    // The element's attributes, each in `allowed` (an `xsi:` one is also accepted), else refused.
    let attributes = |n: roxmltree::Node, allowed: &[&str]| -> Result<(), String> {
        for a in n.attributes() {
            let foreign = a.namespace().is_some_and(|ns| ns == XSI);
            if !foreign && (a.namespace().is_some() || !allowed.contains(&a.name())) {
                return Err(format!(
                    "attribute '{}' of <{}> (line {}) is not supported; {SUBSET}",
                    a.name(),
                    n.tag_name().name(),
                    line(n)
                ));
            }
        }
        Ok(())
    };
    let number = |n: roxmltree::Node, attribute: &str| -> Result<Option<i64>, String> {
        n.attribute(attribute)
            .map(|v| {
                v.trim().parse::<i64>().map_err(|_| {
                    format!(
                        "attribute '{attribute}' of <{}> (line {}) has an illegal value '{v}'",
                        n.tag_name().name(),
                        line(n)
                    )
                })
            })
            .transpose()
    };
    // The element children of `n`, each in the Infinispan namespace; text other than white space is refused.
    let children = |n| {
        element_children(n).map_err(|bad| match bad {
            Some(c) => unsupported(c),
            None => format!(
                "text in <{}> (line {}) is not supported; {SUBSET}",
                n.tag_name().name(),
                line(n)
            ),
        })
    };

    let root = doc.root_element();
    if root.tag_name().name() != "infinispan" || !in_namespace(root) {
        return Err(format!(
            "the root element is <{}>, not Infinispan's <infinispan>",
            root.tag_name().name()
        ));
    }
    attributes(root, &[])?;
    let mut file = CacheFile::default();
    let mut containers = 0;
    for container in children(root)? {
        if container.tag_name().name() != "cache-container" {
            return Err(unsupported(container));
        }
        containers += 1;
        if containers > 1 {
            return Err(format!(
                "a second <cache-container> (line {}) is not supported; {SUBSET}",
                line(container)
            ));
        }
        attributes(container, &["name"])?;
        let mut transports = 0;
        for element in children(container)? {
            let mode = match element.tag_name().name() {
                "transport" => {
                    transports += 1;
                    if transports > 1 {
                        return Err(format!(
                            "a second <transport> (line {}) is not supported",
                            line(element)
                        ));
                    }
                    attributes(element, &["lock-timeout"])?;
                    number(element, "lock-timeout")?;
                    if let Some(c) = children(element)?.first() {
                        return Err(unsupported(*c));
                    }
                    file.transport = true;
                    continue;
                }
                "local-cache" => {
                    attributes(element, &["name", "simple-cache"])?;
                    if let Some(v) = element
                        .attribute("simple-cache")
                        .filter(|v| !matches!(*v, "true" | "false"))
                    {
                        return Err(format!(
                            "attribute 'simple-cache' of <local-cache> (line {}) has an illegal value '{v}'",
                            line(element)
                        ));
                    }
                    CacheMode::Local
                }
                "distributed-cache" => {
                    attributes(element, &["name", "owners"])?;
                    number(element, "owners")?;
                    CacheMode::Distributed
                }
                "replicated-cache" => {
                    attributes(element, &["name"])?;
                    CacheMode::Replicated
                }
                _ => return Err(unsupported(element)),
            };
            let Some(name) = element.attribute("name").filter(|n| !n.is_empty()) else {
                return Err(format!(
                    "<{}> (line {}) has no 'name'",
                    element.tag_name().name(),
                    line(element)
                ));
            };
            if file.cache(name).is_some() {
                return Err(format!(
                    "cache '{name}' is defined twice (line {})",
                    line(element)
                ));
            }
            let mut cache = FileCache {
                name: name.to_owned(),
                mode,
                max_count: None,
                lifespan: None,
                max_idle: None,
                interval: None,
            };
            let mut seen: Vec<&str> = Vec::new();
            for part in children(element)? {
                let tag = part.tag_name().name();
                if seen.contains(&tag) {
                    return Err(format!(
                        "a second <{tag}> (line {}) in cache '{name}' is not supported",
                        line(part)
                    ));
                }
                seen.push(tag);
                match tag {
                    "encoding" => {
                        attributes(part, &["media-type"])?;
                        for side in children(part)? {
                            if !matches!(side.tag_name().name(), "key" | "value") {
                                return Err(unsupported(side));
                            }
                            attributes(side, &["media-type"])?;
                            if let Some(c) = children(side)?.first() {
                                return Err(unsupported(*c));
                            }
                        }
                    }
                    "memory" => {
                        attributes(part, &["max-count"])?;
                        cache.max_count = number(part, "max-count")?;
                    }
                    "expiration" => {
                        attributes(part, &["lifespan", "max-idle", "interval"])?;
                        cache.lifespan = number(part, "lifespan")?;
                        cache.max_idle = number(part, "max-idle")?;
                        cache.interval = number(part, "interval")?;
                    }
                    _ => return Err(unsupported(part)),
                }
                if tag != "encoding" {
                    if let Some(c) = children(part)?.first() {
                        return Err(unsupported(*c));
                    }
                }
            }
            file.caches.push(cache);
        }
    }
    if !file.transport {
        if let Some(c) = file.caches.iter().find(|c| c.mode != CacheMode::Local) {
            // Infinispan refuses it too (`ISPN000343`), in its own words.
            return Err(format!(
                "the {} cache '{}' needs a <transport> in the cache container",
                c.mode.friendly(),
                c.name
            ));
        }
    }
    Ok(file)
}

/// The cache config file the embedded caches are built from, as `CachingPropertyMappers` maps it: `cache-config-file`
/// under `conf/` (`resolveConfigFile`), else the provider's own `config-file` as a path, else from `cache`: `local`
/// names the built-in `cache-local.xml` (an empty container; a `conf/cache-local.xml` is not read), `ispn` (the
/// default outside dev mode) `conf/cache-ispn.xml`. `DefaultCacheEmbeddedConfigProviderFactory.parseConfiguration`
/// falls back to the class path when the path does not exist: the built-in `cache-ispn.xml`, a bare transport.
/// `Err(transport)` is a built-in file, with its transport (`cache-ispn.xml`) or without (`cache-local.xml`).
fn cache_file_source(config: &Config) -> Result<(String, std::path::PathBuf), bool> {
    let conf = |file: &str| {
        std::path::Path::new(&config.home())
            .join("conf")
            .join(file.trim_start_matches('/'))
    };
    if let Some(file) = config.value("cache-config-file") {
        let path = conf(&file);
        return Ok((file, path));
    }
    let spi = "spi-cache-embedded--default--config-file";
    if let Some(file) = config
        .value(spi)
        .or_else(|| config.value(&spi.replace("--", "-")))
    {
        let path = std::path::PathBuf::from(&file);
        if path.exists() {
            return Ok((file, path));
        }
        return Err(path.file_name().is_some_and(|n| n == "cache-ispn.xml"));
    }
    if config.value("cache").as_deref() == Some("local") {
        return Err(false);
    }
    let path = conf("cache-ispn.xml");
    if path.exists() {
        Ok(("cache-ispn.xml".to_owned(), path))
    } else {
        Err(true)
    }
}

/// The cache config file's subset (`parse_cache_file`), or the start's failure: one `ExecutionExceptionHandler` cause
/// naming the file (keyclaw's own text; the oracle fails the start with exit 1 on a file Infinispan
/// cannot parse, after the schema's records, as keyclaw does on one outside the subset).
pub fn cache_file(config: &Config) -> Result<CacheFile, Vec<String>> {
    let (name, path) = match cache_file_source(config) {
        Ok(source) => source,
        Err(transport) => {
            return Ok(CacheFile {
                transport,
                caches: Vec::new(),
            });
        }
    };
    let xml = std::fs::read_to_string(&path)
        .map_err(|e| vec![format!("Cache config file '{name}' cannot be read: {e}")])?;
    parse_cache_file(&xml).map_err(|reason| vec![format!("Cache config file '{name}': {reason}")])
}

/// The embedded cache container's configuration, in `DefaultCacheEmbeddedConfigProviderFactory.createConfiguration`'s
/// order up to the JGroups stack: the cache config file is parsed (`parseConfiguration`; refused outside keyclaw's
/// subset), `CacheConfigurator.applyDefaultConfiguration` WARNs when the file defines one of Keycloak's caches without
/// `cache-config-mutate=true`, `configureLocalCaches` applies the max-count options, then, single-site,
/// `validateWorkCacheConfiguration` refuses a clustered container whose `work` cache is not replicated and
/// `JGroupsConfigurator.configureJGroups` checks the stack (`jgroups_stack`). Each failure is a start's causes.
pub fn configure_container(config: &Config) -> Result<(), Vec<String>> {
    let file = cache_file(config)?;
    let mutate = config
        .mapped_value("cache-config-mutate")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if !mutate
        && file
            .caches
            .iter()
            .any(|c| KEYCLOAK_CACHES.contains(&c.name.as_str()))
    {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: CONFIGURATOR,
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: "Modifying the default cache configuration in the config file without setting cache-config-mutate=true is deprecated.",
        });
    }
    configure_local_max_counts(config, &file);
    if super::remote_infinispan(config) {
        return Ok(());
    }
    if let Some(work) = file
        .cache("work")
        .filter(|w| file.transport && w.mode != CacheMode::Replicated)
    {
        return Err(vec![format!(
            "Unable to start Keycloak. 'work' cache must be replicated but is {}",
            work.mode.friendly()
        )]);
    }
    jgroups_stack(config)
}

/// The JGroups stacks a clustered start can name: Infinispan's built-in ones (`BuiltinJGroupsChannelConfigurator`:
/// `default-configs/default-jgroups-<name>.xml` of infinispan-core 15.0.19) and the two `JGroupsConfigurator` adds for
/// JDBC_PING discovery (`configureDiscovery`).
const JGROUPS_STACKS: [&str; 9] = [
    "jdbc-ping",
    "jdbc-ping-udp",
    "tcp",
    "udp",
    "kubernetes",
    "ec2",
    "google",
    "azure",
    "tunnel",
];

/// `JGroupsConfigurator.warnDeprecatedStack`'s list.
const DEPRECATED_JGROUPS_STACKS: [&str; 6] =
    ["jdbc-ping-udp", "tcp", "udp", "azure", "ec2", "google"];

/// The cloud stacks whose discovery protocol the distribution does not ship, as JGroups names it in `JGRP000002`
/// (the relative name, then the absolute one under `org.jgroups.protocols.`).
const MISSING_DISCOVERY: [(&str, &str); 3] = [
    ("azure", "azure.AZURE_PING"),
    ("ec2", "aws.S3_PING"),
    ("google", "org.jgroups.protocols.google.GOOGLE_PING2"),
];

/// Whether the cache container gets a transport: its cache config file has one (`cache=ispn`, the default outside dev
/// mode, reads `cache-ispn.xml`, which has; `cache=local` an empty container). A file keyclaw refuses decides by `cache`
/// (the start fails on it anyway).
pub fn clustered(config: &Config) -> bool {
    cache_file(config).map_or_else(
        |_| config.value("cache").is_none_or(|v| v != "local"),
        |f| f.transport,
    )
}

/// The JGroups stack a clustered start uses: `cache-stack`, mapped to `spi-cache--embedded--default-stack`;
/// `jdbc-ping` when unset (`JGroupsConfigurator.configureDiscovery`).
pub fn jgroups_stack_name(config: &Config) -> String {
    config
        .mapped_value("cache-stack")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "jdbc-ping".to_owned())
}

/// What a clustered start's choice of JGroups stack says before any channel runs, in oracle order:
/// `JGroupsConfigurator.configureJGroups`' WARN for a deprecated stack (`warnDeprecatedStack`), then the failures
/// of making the channel, as `ExecutionExceptionHandler` lists their causes (without its `ERROR: ` prefix): an unknown
/// stack (Infinispan's `ISPN000540`), and `ISPN000541` (twice, as the oracle prints it) over the cause for a stack
/// whose required property is missing (`kubernetes`: DNS_PING's `jgroups.dns.query`; `tunnel`:
/// `jgroups.tunnel.hosts`) or whose discovery protocol the distribution lacks (`azure`, `ec2`, `google`). keyclaw has
/// no transport yet (M7), so a stack that would make a channel starts without one. A cache config file's own stacks
/// (`<jgroups>`, `<transport stack>`) are outside keyclaw's subset (G7, `parse_cache_file`), so its transport uses the
/// stack the options name, as Keycloak's does without them.
pub fn jgroups_stack(config: &Config) -> Result<(), Vec<String>> {
    if !clustered(config) {
        return Ok(());
    }
    let stack = jgroups_stack_name(config);
    if !JGROUPS_STACKS.contains(&stack.as_str()) {
        return Err(vec![format!("ISPN000540: No such JGroups stack '{stack}'")]);
    }
    if DEPRECATED_JGROUPS_STACKS.contains(&stack.as_str()) {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.spi.infinispan.impl.embedded.JGroupsConfigurator",
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: &format!(
                "Stack '{stack}' is deprecated. We recommend to use 'jdbc-ping' instead"
            ),
        });
    }
    let property = |name: &str| config.system_properties.get(name).filter(|v| !v.is_empty());
    let cause = match stack.as_str() {
        "kubernetes" if property("jgroups.dns.query").is_none() => {
            "dns_query can not be null or empty".to_owned()
        }
        "tunnel"
            if !config
                .system_properties
                .contains_key("jgroups.tunnel.hosts") =>
        {
            "Cannot invoke \"String.length()\" because \"str\" is null".to_owned()
        }
        s => match MISSING_DISCOVERY.iter().find(|(name, _)| *name == s) {
            Some((_, protocol)) => format!(
                "JGRP000002: unable to load protocol {protocol} (either with relative - {protocol} - or absolute - \
                 org.jgroups.protocols.{protocol} - class name)"
            ),
            None => return Ok(()),
        },
    };
    let channel = format!(
        "ISPN000541: Error while trying to create a channel using the specified configuration '{stack}'"
    );
    Err(vec![channel.clone(), channel, cause])
}

/// `JdbcPingClusterHealthImpl.inject`'s WARN: a clustered start whose stack has no `KEYCLOAK_JDBC_PING2` (every
/// stack but `jdbc-ping` and `jdbc-ping-udp`) cannot check the cluster's health.
pub fn health_check_unavailable(config: &Config) -> bool {
    clustered(config)
        && !matches!(
            jgroups_stack_name(config).as_str(),
            "jdbc-ping" | "jdbc-ping-udp"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every stack `JGroupsConfigurator.warnDeprecatedStack` names is a stack keyclaw accepts, and only those warn.
    #[test]
    fn deprecated_stacks_are_known_stacks() {
        for stack in DEPRECATED_JGROUPS_STACKS {
            assert!(JGROUPS_STACKS.contains(&stack), "{stack}");
        }
        assert!(!DEPRECATED_JGROUPS_STACKS.contains(&"jdbc-ping"));
        assert!(!DEPRECATED_JGROUPS_STACKS.contains(&"kubernetes"));
        assert!(!DEPRECATED_JGROUPS_STACKS.contains(&"tunnel"));
    }

    const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<infinispan xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xsi:schemaLocation="urn:infinispan:config:15.0 http://www.infinispan.org/schemas/infinispan-config-15.0.xsd"
        xmlns="urn:infinispan:config:15.0">"#;

    fn file(body: &str) -> String {
        format!(
            "{HEAD}\n<cache-container name=\"keycloak\">\n{body}\n</cache-container>\n</infinispan>\n"
        )
    }

    /// The shipped `cache-ispn.xml` and the upstream test files of `ClusterConfigDistTest` are within the subset.
    #[test]
    fn shipped_and_upstream_test_files_parse() {
        let resources = concat!(env!("CARGO_MANIFEST_DIR"), "/upstream/keycloak/quarkus");
        let shipped = std::fs::read_to_string(format!(
            "{resources}/runtime/src/main/resources/cache-ispn.xml"
        ))
        .unwrap();
        assert_eq!(
            parse_cache_file(&shipped).unwrap(),
            CacheFile {
                transport: true,
                caches: vec![]
            }
        );
        let local = std::fs::read_to_string(format!(
            "{resources}/runtime/src/main/resources/cache-local.xml"
        ))
        .unwrap();
        assert_eq!(parse_cache_file(&local).unwrap(), CacheFile::default());
        let custom = std::fs::read_to_string(format!(
            "{resources}/tests/integration/src/test/resources/cache-ispn-custom-cache.xml"
        ))
        .unwrap();
        let custom = parse_cache_file(&custom).unwrap();
        assert!(custom.transport);
        assert_eq!(custom.cache("realms").unwrap().max_count, Some(10000));
        let user = std::fs::read_to_string(format!(
            "{resources}/tests/integration/src/test/resources/cache-ispn-custom-user-cache.xml"
        ))
        .unwrap();
        assert_eq!(
            parse_cache_file(&user).unwrap().caches[0].name,
            "user-cache"
        );
        // The JGroups stack of its own is M7's.
        let asym = std::fs::read_to_string(format!(
            "{resources}/tests/integration/src/test/resources/cache-ispn-asym-enc.xml"
        ))
        .unwrap();
        assert!(
            parse_cache_file(&asym)
                .unwrap_err()
                .starts_with("element <jgroups> (line ")
        );
    }

    #[test]
    fn max_count_and_expiration_are_read() {
        let f = parse_cache_file(&file(
            r#"<transport lock-timeout="60000"/>
<local-cache name="users" simple-cache="true">
  <encoding><key media-type="application/x-java-object"/><value media-type="application/x-java-object"/></encoding>
  <memory max-count="500"/>
  <expiration lifespan="60000" max-idle="30000" interval="5000"/>
</local-cache>
<distributed-cache name="sessions" owners="2"><memory max-count="100"/></distributed-cache>
<replicated-cache name="work"><expiration lifespan="-1"/></replicated-cache>"#,
        ))
        .unwrap();
        let users = f.cache("users").unwrap();
        assert_eq!(
            (
                users.mode,
                users.max_count,
                users.lifespan,
                users.max_idle,
                users.interval
            ),
            (
                CacheMode::Local,
                Some(500),
                Some(60000),
                Some(30000),
                Some(5000)
            )
        );
        assert_eq!(f.cache("sessions").unwrap().mode, CacheMode::Distributed);
        assert_eq!(f.cache("work").unwrap().lifespan, Some(-1));
    }

    #[test]
    fn outside_the_subset_is_refused() {
        let refused = |body: &str| parse_cache_file(&file(body)).unwrap_err();
        assert_eq!(
            refused(
                r#"<local-cache name="c"><persistence><file-store/></persistence></local-cache>"#
            ),
            format!("element <persistence> (line 6) is not supported; {SUBSET}")
        );
        assert_eq!(
            refused(r#"<local-cache name="c" statistics="true"/>"#),
            format!("attribute 'statistics' of <local-cache> (line 6) is not supported; {SUBSET}")
        );
        assert_eq!(
            refused(r#"<transport lock-timeout="1" stack="udp"/>"#),
            format!("attribute 'stack' of <transport> (line 6) is not supported; {SUBSET}")
        );
        assert_eq!(
            refused(r#"<local-cache name="users"><memory max-count="abc"/></local-cache>"#),
            "attribute 'max-count' of <memory> (line 6) has an illegal value 'abc'"
        );
        assert_eq!(
            refused(r#"<local-cache name="users"><memory max-size="1MB"/></local-cache>"#),
            format!("attribute 'max-size' of <memory> (line 6) is not supported; {SUBSET}")
        );
        assert_eq!(
            refused(r#"<local-cache/>"#),
            "<local-cache> (line 6) has no 'name'"
        );
        assert_eq!(
            refused("<local-cache name=\"a\"/>\n<local-cache name=\"a\"/>"),
            "cache 'a' is defined twice (line 7)"
        );
        assert_eq!(
            refused(r#"<distributed-cache name="sessions"/>"#),
            "the distributed cache 'sessions' needs a <transport> in the cache container"
        );
        assert!(refused(r#"<local-cache name="users">"#).starts_with("not valid XML: "));
        assert!(
            parse_cache_file(
                "<infinispan xmlns=\"urn:infinispan:config:15.0\"><threads/></infinispan>"
            )
            .unwrap_err()
            .starts_with("element <threads> (line 1)")
        );
    }

    /// ISPN000424 only on a default bounded cache set to 0 (oracle, `tests/process/cache_max_count_zero`).
    #[test]
    fn zero_bound_fails_only_with_eviction() {
        let zero = |file: Option<&FileCache>, option| {
            eviction_without_bound(file, local_max_count(1000, file, option))
        };
        assert!(zero(None, Some(0)));
        assert!(!zero(None, Some(1)));
        assert!(!zero(None, Some(-1)));
        assert!(!zero(None, None));
        let parsed = parse_cache_file(&file(
            r#"<local-cache name="realms"><memory max-count="0"/></local-cache><local-cache name="users"/>"#,
        ))
        .unwrap();
        // A cache the file defines starts at 0, kept, reverted to or set by the option.
        assert!(!zero(parsed.cache("realms"), None));
        assert!(!zero(parsed.cache("realms"), Some(-1)));
        assert!(!zero(parsed.cache("users"), Some(0)));
    }

    /// The file's max-count is the bound a local cache keeps, and the one a negative option reverts to
    /// (`ClusterConfigDistTest`-style `--cache-embedded-users-max-count=-1` over a file's `<memory max-count="500">`).
    #[test]
    fn file_max_count_is_the_bound() {
        let cache = |max_count| FileCache {
            name: "users".into(),
            mode: CacheMode::Local,
            max_count,
            lifespan: None,
            max_idle: None,
            interval: None,
        };
        let from_file = cache(Some(500));
        assert_eq!(
            local_max_count(10000, Some(&from_file), None),
            MaxCount::Kept(500)
        );
        assert_eq!(
            local_max_count(10000, Some(&from_file), Some(-1)),
            MaxCount::Reverted(500)
        );
        assert_eq!(
            local_max_count(10000, Some(&from_file), Some(20)),
            MaxCount::Overwritten(20)
        );
        assert_eq!(
            local_max_count(10000, Some(&from_file), Some(-1)).bound(),
            500
        );
        // A cache the file defines without <memory> is unbounded, and a negative option leaves it so.
        let unbounded = cache(None);
        assert_eq!(
            local_max_count(10000, Some(&unbounded), Some(-1)),
            MaxCount::Kept(-1)
        );
        assert_eq!(
            local_max_count(10000, None, Some(-1)),
            MaxCount::Reverted(10000)
        );
        assert_eq!(local_max_count(1000, None, None), MaxCount::Kept(1000));
    }
}
