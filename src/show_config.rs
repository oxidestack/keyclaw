//! `kc.sh show-config`: the `kc.` properties every source advertises, with their values and source names.

use crate::commands::Run;
use crate::config::{self, MASK};

/// Logger categories Keycloak declares levels for in code; show-config lists them with the value `null`.
const DERIVED_LOG_LEVELS: &[&str] = &[
    "kc.log-level-org.infinispan.transaction.lookup.JBossStandaloneJTAManagerLookup",
    "kc.log-level-io.quarkus.config",
    "kc.log-level-io.quarkus.hibernate.orm.deployment.HibernateOrmProcessor",
    "kc.log-level-liquibase.database.core.PostgresDatabase",
    "kc.log-level-io.smallrye.openapi.runtime.scanner.dataobject",
    "kc.log-level-org.jboss.resteasy.resteasy_jaxrs.i18n",
    "kc.log-level-io.quarkus.arc.processor.BeanArchives",
    "kc.log-level-io.quarkus.deployment.steps.ReflectiveHierarchyStep",
    "kc.log-level-org.hibernate.SQL_SLOW",
    "kc.log-level-io.quarkus.arc.processor.IndexClassLookupUtils",
    "kc.log-level-org.hibernate.engine.jdbc.spi.SqlExceptionHelper",
];

/// `(key, value, source)` rows for the `Current Configuration:` block.
pub fn lines(run: &Run) -> Vec<(String, String, String)> {
    let config = run.config();
    let mut names = run.names();
    names.extend(DERIVED_LOG_LEVELS.iter().map(|s| (*s).to_owned()));
    names.insert("kc.version".into());
    // The `config-keystore` source advertises its aliases like any other source (`ShowConfigCommandDistTest.java:79-87`).
    names.extend(
        config
            .keystore
            .keys()
            .filter(|k| k.starts_with("kc."))
            .cloned(),
    );
    if run.root.config_file.is_some() {
        names.insert("kc.config-file".into());
    }
    if config.process_env.contains_key("KC_RUN_IN_CONTAINER") {
        names.insert("kc.run-in-container".into());
    }
    let mut rows = Vec::new();
    for name in names {
        if DERIVED_LOG_LEVELS.contains(&name.as_str()) && config.raw(&name).is_none() {
            rows.push((name, "null".to_owned(), "Derived".to_owned()));
            continue;
        }
        if name == "kc.profile" {
            continue;
        }
        if name == "kc.config-file" {
            if let Some(file) = &run.root.config_file {
                // `ConfigArgsConfigSource` holds `--config-file` like any other argument.
                rows.push((name, file.clone(), "CLI".to_owned()));
                continue;
            }
        }
        let Some(raw) = config.raw(&name) else {
            continue;
        };
        if raw.source == config::Source::Default {
            continue;
        }
        let value = config.expand(&raw.value, &name, 0).unwrap_or(raw.value);
        // `PropertyMappers.maskValue`: every value from the key store source is masked.
        let masked = raw.source == config::Source::Keystore
            || name.strip_prefix("kc.").is_some_and(config::is_masked);
        rows.push((
            name,
            if masked { MASK.to_owned() } else { value },
            raw.source.display(),
        ));
    }
    rows
}

/// `(key, value, source)` rows for the `Quarkus Configuration:` block of `show-config all`.
pub fn quarkus_lines(run: &Run) -> Vec<(String, String, String)> {
    let home = run.config().home();
    let cp = "classpath application.properties".to_owned();
    let mut rows = [
        (
            "quarkus.package.jar.user-providers-directory",
            "../providers".to_owned(),
        ),
        ("quarkus.banner.enabled", "false".to_owned()),
        ("quarkus.package.output-directory", "lib".to_owned()),
        ("quarkus.smallrye-openapi.path", "/openapi".to_owned()),
        (
            "quarkus.http.access-log.category",
            "org.keycloak.http.access-log".to_owned(),
        ),
        (
            "quarkus.arc.ignored-split-packages",
            "org.keycloak.*".to_owned(),
        ),
        (
            "quarkus.http.limits.max-form-attribute-size",
            "131072".to_owned(),
        ),
        (
            "quarkus.transaction-manager.default-transaction-timeout",
            "300".to_owned(),
        ),
        ("quarkus.devservices.enabled", "false".to_owned()),
        (
            "quarkus.log.syslog.filter",
            "keycloak-filter-syslog".to_owned(),
        ),
        (
            "quarkus.package.jar.include-dependency-list",
            "false".to_owned(),
        ),
        ("quarkus.http.non-application-root-path", "//".to_owned()),
        (
            "quarkus.http.limits.max-initial-line-length",
            "32779".to_owned(),
        ),
        ("quarkus.http.limits.max-header-size", "65535".to_owned()),
        ("quarkus.package.jar.type", "mutable-jar".to_owned()),
        ("quarkus.naming.enable-jndi", "true".to_owned()),
        ("quarkus.log.file.filter", "keycloak-filter-file".to_owned()),
        ("quarkus.application.name", "Keycloak".to_owned()),
        ("quarkus.package.output-name", "keycloak".to_owned()),
        (
            "quarkus.transaction-manager.enable-recovery",
            "true".to_owned(),
        ),
        ("quarkus.log.min-level", "TRACE".to_owned()),
        (
            "quarkus.log.console.filter",
            "keycloak-filter-console".to_owned(),
        ),
        ("quarkus.swagger-ui.path", "/openapi/ui".to_owned()),
        ("quarkus.package.main-class", "keycloak".to_owned()),
        ("quarkus.swagger-ui.always-include", "true".to_owned()),
        (
            "quarkus.transaction-manager.object-store.directory",
            format!("{home}/data/transaction-logs"),
        ),
        (
            "quarkus.http.body.multipart.file-content-types",
            "application/octet-stream".to_owned(),
        ),
        ("quarkus.datasource.metrics.enabled", "false".to_owned()),
        ("quarkus.swagger-ui.filter", "true".to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v, cp.clone()))
    .collect::<Vec<_>>();
    // `conf/quarkus.properties` (`QuarkusPropertiesConfigSource`, above the classpath file): its `quarkus.` keys, each
    // replacing the classpath row it overrides (`ShowConfigCommandDistTest.java:115`).
    let Ok(text) = std::fs::read_to_string(format!("{home}/conf/quarkus.properties")) else {
        return rows;
    };
    for (key, value) in config::properties::parse(&text) {
        if !key.starts_with("quarkus.") {
            continue;
        }
        rows.retain(|(k, _, _)| *k != key);
        rows.push((key, value, "quarkus.properties".to_owned()));
    }
    rows
}
