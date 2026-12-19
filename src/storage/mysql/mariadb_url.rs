//! `DatabaseMetaData.getURL()` of MariaDB Connector/J 3.5.6 (the driver the oracle ships), which is
//! `Configuration.toString()`: the URL parsed into the driver's configuration and printed again (
//! `org/mariadb/jdbc/Configuration.java` `parseInternal`, `buildUrl`).
//!
//! What the printing does, as recorded from the oracle (`tests/mysql/serverinfo-shapes-mariadb.golden.jsonl`) and from
//! the driver itself on a wide corpus (`tests/mysql/mariadb-url/golden.jsonl`):
//!
//! - hosts as `host[:port]` joined by commas, the port only when it is not 3306, IPv6 brackets dropped; then `/` and
//!   the database;
//! - `?` and the options that differ from their default, in the declaration order of the driver's `Configuration`
//!   fields (`user`, `password` masked as `***`, then the parameters the driver does not know, then the known ones),
//!   booleans and integers by value, enums by constant name (`sslMode=VERIFY_FULL`), a case-insensitive name and the
//!   legacy aliases mapped to the option's own name;
//! - the unknown parameters keep their name and raw value; the driver lists them in the iteration order of a Java hash
//!   map, which is not reproduced: they are printed in the URL's order, and comparisons with the oracle sort that
//!   segment ([`sorted_unknown`]) -- collection order is not part of the contract (user decision 2026-10-03);
//! - `useSsl`/`useSSL` (unknown to the driver as an option) set `sslMode` as `handleLegacySslSettings` does.
//!
//! Not modelled (the caller falls back to the plain form): `address=(...)` hosts, a high-availability mode in the
//! scheme, and values the driver refuses (the oracle does not start with them).

/// One option the driver maps: its name in `Configuration`'s declaration order and how it prints.
#[derive(Clone, Copy)]
enum Kind {
    /// A string; printed when set.
    Str,
    /// A string printed as `***`.
    Secret,
    /// A primitive `boolean` with its default.
    Bool(bool),
    /// A `Boolean` that is null until set.
    BoolOpt,
    /// A primitive `int` with its default.
    Int(i64),
    /// An `Integer` that is null until set.
    IntOpt,
    SslMode,
    CatalogTerm,
    Isolation,
    ExportedKeys,
}

use Kind::*;

/// The `Configuration` fields in declaration order, without `database`, `haMode` and `addresses` (not printed as
/// options). `user` and `password` come first; the unknown options sit between `password` and `timezone`.
const FIELDS: &[(&str, Kind)] = &[
    ("user", Str),
    ("password", Secret),
    ("timezone", Str),
    ("connectionCollation", Str),
    ("connectionTimeZone", Str),
    ("forceConnectionTimeZoneToSession", BoolOpt),
    ("preserveInstants", Bool(false)),
    ("autocommit", BoolOpt),
    ("useMysqlMetadata", Bool(false)),
    ("nullDatabaseMeansCurrent", Bool(false)),
    ("useCatalogTerm", CatalogTerm),
    ("createDatabaseIfNotExist", Bool(false)),
    ("useLocalSessionState", Bool(false)),
    ("returnMultiValuesGeneratedIds", Bool(false)),
    ("jdbcCompliantTruncation", Bool(true)),
    ("oldModeNoPrecisionTimestamp", Bool(false)),
    ("permitRedirect", BoolOpt),
    ("transactionIsolation", Isolation),
    ("defaultFetchSize", Int(0)),
    ("maxQuerySizeToLog", Int(1024)),
    ("maxAllowedPacket", IntOpt),
    ("geometryDefaultType", Str),
    ("restrictedAuth", Str),
    ("initSql", Str),
    ("pinGlobalTxToPhysicalConnection", Bool(false)),
    ("permitNoResults", Bool(true)),
    ("cacheCodecs", Bool(false)),
    ("metaExportedKeys", ExportedKeys),
    ("socketFactory", Str),
    ("connectTimeout", Int(30_000)),
    ("pipe", Str),
    ("localSocket", Str),
    ("uuidAsString", Bool(false)),
    ("tcpKeepAlive", Bool(true)),
    ("tcpKeepIdle", Int(0)),
    ("tcpKeepCount", Int(0)),
    ("tcpKeepInterval", Int(0)),
    ("tcpAbortiveClose", Bool(false)),
    ("localSocketAddress", Str),
    ("socketTimeout", Int(0)),
    ("useReadAheadInput", Bool(false)),
    ("tlsSocketType", Str),
    ("sslMode", SslMode),
    ("serverSslCert", Str),
    ("keyStore", Str),
    ("trustStore", Str),
    ("keyStorePassword", Secret),
    ("trustStorePassword", Secret),
    ("keyPassword", Str),
    ("keyStoreType", Str),
    ("trustStoreType", Str),
    ("enabledSslCipherSuites", Str),
    ("enabledSslProtocolSuites", Str),
    ("fallbackToSystemKeyStore", Bool(true)),
    ("fallbackToSystemTrustStore", Bool(true)),
    ("allowMultiQueries", Bool(false)),
    ("allowLocalInfile", Bool(true)),
    ("rewriteBatchedStatements", Bool(false)),
    ("useCompression", Bool(false)),
    ("useAffectedRows", Bool(false)),
    ("useBulkStmts", Bool(false)),
    ("useBulkStmtsForInserts", Bool(true)),
    ("disablePipeline", Bool(false)),
    ("cachePrepStmts", Bool(true)),
    ("prepStmtCacheSize", Int(250)),
    ("useServerPrepStmts", Bool(false)),
    ("credentialType", Str),
    ("sessionVariables", Str),
    ("connectionAttributes", Str),
    ("servicePrincipalName", Str),
    ("disconnectOnExpiredPasswords", Bool(true)),
    ("blankTableNameMeta", Bool(false)),
    ("tinyInt1isBit", Bool(true)),
    ("transformedBitIsBoolean", Bool(true)),
    ("yearIsDateType", Bool(true)),
    ("dumpQueriesOnException", Bool(false)),
    ("includeInnodbStatusInDeadlockExceptions", Bool(false)),
    ("includeThreadDumpInDeadlockExceptions", Bool(false)),
    ("retriesAllDown", Int(120)),
    ("galeraAllowedState", Str),
    ("transactionReplay", Bool(false)),
    ("transactionReplaySize", Int(64)),
    ("pool", Bool(false)),
    ("poolName", Str),
    ("maxPoolSize", Int(8)),
    ("minPoolSize", Int(8)),
    ("maxIdleTime", Int(600_000)),
    ("registerJmxPool", Bool(true)),
    ("poolValidMinDelay", Int(1000)),
    ("useResetConnection", Bool(false)),
    ("serverRsaPublicKeyFile", Str),
    ("allowPublicKeyRetrieval", Bool(false)),
];

/// `OptionAliases.OPTIONS_ALIASES` (keys lower-cased).
const ALIASES: &[(&str, &str)] = &[
    ("clientcertificatekeystoreurl", "keyStore"),
    ("clientcertificatekeystorepassword", "keyStorePassword"),
    ("clientcertificatekeystoretype", "keyStoreType"),
    ("trustcertificatekeystoreurl", "trustStore"),
    ("trustcertificatekeystorepassword", "trustStorePassword"),
    ("trustcertificatekeystoretype", "trustStoreType"),
    ("nullcatalogmeanscurrent", "nullDatabaseMeansCurrent"),
    ("databaseterm", "useCatalogTerm"),
];

/// An insertion-ordered string map: a repeated key keeps its first position and takes the last value.
#[derive(Default)]
struct Props(Vec<(String, String)>);

impl Props {
    fn put(&mut self, key: &str, value: &str) {
        match self.0.iter_mut().find(|e| e.0 == key) {
            Some(e) => e.1 = value.to_owned(),
            None => self.0.push((key.to_owned(), value.to_owned())),
        }
    }

    fn entries(&self) -> impl Iterator<Item = &(String, String)> {
        self.0.iter()
    }
}

/// `String.split("&")`: trailing empty strings are dropped.
fn split_amp(s: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split('&').collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

#[derive(Default, Clone)]
struct Conf {
    values: std::collections::HashMap<&'static str, String>,
}

/// The URL `getURL()` returns for `url` (`jdbc:mariadb://...`) opened as `user` with a password when `has_password`;
/// `None` when the shape is not modelled or the driver would refuse it.
pub(crate) fn metadata_url(url: &str, user: &str, has_password: bool) -> Option<String> {
    let rest = url.strip_prefix("jdbc:mariadb:")?;
    if !rest.starts_with("//") {
        return None; // a high-availability mode
    }
    let second = &rest[2..];
    if second.contains("address=(") {
        return None;
    }
    let db_index = second.find('/').map_or(-1, |i| i as i64);
    let param_index = second.find('?').map_or(-1, |i| i as i64);
    let (hosts, additional): (&str, Option<&str>) = if (db_index < param_index && db_index < 0)
        || (db_index > param_index && param_index > -1)
    {
        (
            &second[..param_index as usize],
            Some(&second[param_index as usize..]),
        )
    } else if db_index < param_index || db_index > param_index {
        (
            &second[..db_index as usize],
            Some(&second[db_index as usize..]),
        )
    } else {
        (second, None)
    };
    let mut database: Option<String> = None;
    // The Properties the driver parses into: user and password as Keycloak's pool passes them, then the URL's own.
    let mut props = Props::default();
    props.put("user", user);
    if has_password {
        props.put("password", "x");
    }
    if let Some(add) = additional {
        match add.find('?') {
            None => database = (add.len() > 1).then(|| add[1..].to_owned()),
            Some(opt) => {
                database = (opt != 0 && opt > 1).then(|| add[1..opt].to_owned());
                for part in split_amp(&add[opt + 1..]) {
                    match part.split_once('=') {
                        None => props.put(part, ""),
                        Some((k, v)) => props.put(k, v),
                    }
                }
            }
        }
    }
    // mapPropertiesToOption
    let mut conf = Conf::default();
    let mut unmapped = Props::default();
    let entries: Vec<(String, String)> = props.entries().map(|e| e.clone()).collect();
    for (key, value) in &entries {
        let lower = key.to_lowercase();
        let real = ALIASES
            .iter()
            .find(|(a, _)| *a == lower)
            .map_or(key.as_str(), |(_, r)| *r);
        let real_lower = real.to_lowercase();
        if real_lower == "database" {
            if !value.is_empty() {
                database = Some(value.clone());
            }
        } else if let Some((name, kind)) =
            FIELDS.iter().find(|(n, _)| n.to_lowercase() == real_lower)
        {
            set_field(&mut conf, name, *kind, value)?;
        } else {
            unmapped.put(real, value);
        }
    }
    let is_set = |k: &str| {
        unmapped
            .entries()
            .find(|e| e.0 == k)
            .is_some_and(|e| e.1 == "1" || e.1 == "true" || e.1.is_empty())
    };
    if is_set("useSsl") || is_set("useSSL") {
        let mode = if is_set("trustServerCertificate") {
            "TRUST"
        } else if is_set("disableSslHostnameVerification") {
            "VERIFY_CA"
        } else {
            "VERIFY_FULL"
        };
        conf.values.insert("sslMode", mode.to_owned());
    }
    derive(&mut conf)?;

    let mut out = String::from("jdbc:mariadb://");
    for (i, token) in hosts.trim().split(',').enumerate() {
        if i > 0 {
            out.push(',');
        }
        let (host, port) = host_port(token)?;
        out.push_str(&host);
        if port != 3306 {
            out.push_str(&format!(":{port}"));
        }
    }
    out.push('/');
    out.push_str(database.as_deref().unwrap_or(""));
    let mut params: Vec<String> = Vec::new();
    for (name, kind) in FIELDS {
        if *name == "timezone" {
            params.extend(unmapped.entries().map(|e| format!("{}={}", e.0, e.1)));
        }
        let Some(v) = conf.values.get(name) else {
            continue;
        };
        let print = match kind {
            Str => Some(v.clone()),
            Secret => Some("***".to_owned()),
            Bool(d) => (v.parse::<bool>().ok() != Some(*d)).then(|| v.clone()),
            BoolOpt => Some(v.clone()),
            Int(d) => (v.parse::<i64>().ok() != Some(*d)).then(|| v.clone()),
            IntOpt => Some(v.clone()),
            SslMode => (v != "DISABLE").then(|| v.clone()),
            CatalogTerm => (v != "CATALOG").then(|| v.clone()),
            Isolation => Some(v.clone()),
            ExportedKeys => (v != "Auto").then(|| v.clone()),
        };
        if let Some(p) = print {
            params.push(format!("{name}={p}"));
        }
    }
    if params.is_empty() {
        return Some(out);
    }
    Some(format!("{out}?{}", params.join("&")))
}

fn host_port(token: &str) -> Option<(String, i64)> {
    if token.is_empty() {
        return None;
    }
    if let Some(inner) = token.strip_prefix('[') {
        let end = inner.find(']')?;
        let host = inner[..end].to_owned();
        let tail = &inner[end + 1..];
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => 3306,
        };
        return Some((host, port));
    }
    if token.contains(':') {
        let mut it = token.split(':');
        let host = it.next()?.to_owned();
        let port = it.next()?.parse().ok()?;
        return Some((host, port));
    }
    Some((token.to_owned(), 3306))
}

/// `setFieldValue`: a string option ignores an empty value, a boolean takes `""`/`1`/`true`/`0`/`false`, an integer
/// parses as `Integer`; the enum options are checked when the configuration is built.
fn set_field(conf: &mut Conf, name: &'static str, kind: Kind, value: &str) -> Option<()> {
    let stored = match kind {
        Str | Secret | CatalogTerm | Isolation | ExportedKeys | SslMode => {
            if value.is_empty() {
                return Some(());
            }
            match kind {
                SslMode => ssl_mode(value)?,
                CatalogTerm => match value.to_uppercase().as_str() {
                    "CATALOG" => "CATALOG".to_owned(),
                    "SCHEMA" => "SCHEMA".to_owned(),
                    _ => return None,
                },
                Isolation => {
                    let norm: String = value
                        .chars()
                        .filter(|c| !matches!(c, ' ' | '-' | '_'))
                        .collect::<String>()
                        .to_uppercase();
                    [
                        "REPEATABLE_READ",
                        "READ_COMMITTED",
                        "READ_UNCOMMITTED",
                        "SERIALIZABLE",
                    ]
                    .iter()
                    .find(|c| c.replace('_', "") == norm)
                    .map(|c| (*c).to_owned())?
                }
                ExportedKeys => ["UseInformationSchema", "UseShowCreate", "Auto"]
                    .iter()
                    .find(|c| c.eq_ignore_ascii_case(value))
                    .map(|c| (*c).to_owned())?,
                _ => value.to_owned(),
            }
        }
        Bool(_) | BoolOpt => match value.to_lowercase().as_str() {
            "" | "1" | "true" => "true".to_owned(),
            "0" | "false" => "false".to_owned(),
            _ => return None,
        },
        Int(_) | IntOpt => value.parse::<i32>().ok()?.to_string(),
    };
    conf.values.insert(name, stored);
    Some(())
}

/// `SslMode.from`.
fn ssl_mode(value: &str) -> Option<String> {
    const MODES: &[(&str, &str, &[&str])] = &[
        ("DISABLE", "disable", &["DISABLED", "0", "false"]),
        ("TRUST", "trust", &["REQUIRED"]),
        ("VERIFY_CA", "verify-ca", &["VERIFY_CA"]),
        (
            "VERIFY_FULL",
            "verify-full",
            &["VERIFY_IDENTITY", "1", "true"],
        ),
    ];
    MODES
        .iter()
        .find(|(name, v, aliases)| {
            name.eq_ignore_ascii_case(value)
                || v.eq_ignore_ascii_case(value)
                || aliases.iter().any(|a| a.eq_ignore_ascii_case(value))
        })
        .map(|(name, _, _)| (*name).to_owned())
}

/// What the `Configuration` constructor derives from the options.
fn derive(conf: &mut Conf) -> Option<()> {
    let get = |c: &Conf, k: &str| c.values.get(k).cloned();
    let is_true = |c: &Conf, k: &str| get(c, k).as_deref() == Some("true");
    // useBulkStmtsForInserts follows useBulkStmts (unset: true).
    if !conf.values.contains_key("useBulkStmtsForInserts") {
        let v = get(conf, "useBulkStmts").is_none_or(|v| v == "true");
        conf.values.insert("useBulkStmtsForInserts", v.to_string());
    }
    // client-side batch rewriting disables server-side prepare.
    if is_true(conf, "rewriteBatchedStatements") {
        conf.values.insert("useServerPrepStmts", "false".to_owned());
    }
    if !conf.values.contains_key("minPoolSize")
        && let Some(max) = get(conf, "maxPoolSize")
    {
        conf.values.insert("minPoolSize", max);
    }
    // validateConfiguration: the time zone options.
    if let Some(tz) = get(conf, "timezone")
        && !conf.values.contains_key("connectionTimeZone")
    {
        if tz.eq_ignore_ascii_case("disable") {
            conf.values
                .insert("forceConnectionTimeZoneToSession", "false".to_owned());
        } else {
            conf.values
                .insert("forceConnectionTimeZoneToSession", "true".to_owned());
            if !tz.eq_ignore_ascii_case("auto") {
                conf.values.insert("connectionTimeZone", tz);
            }
        }
    }
    if let Some(c) = get(conf, "connectionCollation")
        && (!c.to_lowercase().starts_with("utf8mb4_")
            || !c.chars().all(|ch| ch.is_alphanumeric() || ch == '_'))
    {
        return None;
    }
    // every primitive int must be >= 0.
    for (name, kind) in FIELDS {
        if matches!(kind, Int(_))
            && let Some(v) = conf.values.get(name)
            && v.parse::<i64>().ok()? < 0
        {
            return None;
        }
    }
    Some(())
}

/// `url` with its unknown-parameter run (parameters whose name is not an option of the driver, which the driver lists in
/// hash order) sorted: what comparisons with the oracle use. The known options keep their declared order.
#[cfg(test)]
pub(crate) fn sorted_unknown(url: &str) -> String {
    let Some((head, query)) = url.split_once('?') else {
        return url.to_owned();
    };
    let known = |kv: &str| {
        let name = kv.split_once('=').map_or(kv, |(k, _)| k);
        FIELDS.iter().any(|(n, _)| *n == name)
    };
    let parts: Vec<&str> = query.split('&').collect();
    let mut unknown: Vec<&str> = parts.iter().copied().filter(|p| !known(p)).collect();
    unknown.sort_unstable();
    let mut sorted = unknown.into_iter();
    let out: Vec<&str> = parts
        .iter()
        .map(|p| if known(p) { *p } else { sorted.next().unwrap() })
        .collect();
    format!("{head}?{}", out.join("&"))
}

#[cfg(test)]
mod tests {
    use super::{metadata_url, sorted_unknown};

    /// The option names `tests/mysql_serverinfo.rs` reads to sort the unknown parameters is this module's table.
    #[test]
    fn the_known_option_list_of_the_integration_test_is_the_table() {
        let text = std::fs::read_to_string("tests/mysql/mariadb-url/known-options.txt").unwrap();
        let names: Vec<&str> = text.lines().collect();
        let table: Vec<&str> = super::FIELDS.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, table);
    }

    #[test]
    fn unknown_parameters_are_printed_in_the_urls_order() {
        let url = metadata_url(
            "jdbc:mariadb://h/db?zz=1&aa=2&connectTimeout=5000",
            "u",
            true,
        )
        .unwrap();
        assert_eq!(
            url,
            "jdbc:mariadb://h/db?user=u&password=***&zz=1&aa=2&connectTimeout=5000"
        );
        assert_eq!(
            sorted_unknown(&url),
            "jdbc:mariadb://h/db?user=u&password=***&aa=2&zz=1&connectTimeout=5000"
        );
    }

    /// Every line of the corpus the driver itself answered (`tests/mysql/mariadb-url/golden.jsonl`, made by `Shapes.java`
    /// from the oracle's 3.5.6 jar): the URL it prints, or the error it throws.
    #[test]
    fn urls_equal_what_the_oracles_driver_prints_for_the_corpus() {
        let text = std::fs::read_to_string("tests/mysql/mariadb-url/golden.jsonl").unwrap();
        let mut failures = Vec::new();
        let mut n = 0;
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let url = format!(
                "jdbc:mariadb://{}/kc1346{}",
                v["host"].as_str().unwrap(),
                v["query"].as_str().unwrap()
            );
            let got = metadata_url(&url, "test", true);
            let want = v["url"].as_str().map(str::to_owned);
            n += 1;
            let got = got.map(|g| sorted_unknown(&g));
            let want = want.map(|w| sorted_unknown(&w));
            if got != want {
                failures.push(format!("{url}\n  got  {got:?}\n  want {want:?}"));
            }
        }
        assert!(n > 100);
        assert!(
            failures.is_empty(),
            "{} of {n} differ:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}
