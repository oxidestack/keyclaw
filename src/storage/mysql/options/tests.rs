use super::*;
use serde_json::Value;

fn datasource(vendor: &str, query: &str) -> Datasource {
    Datasource {
        vendor: vendor.into(),
        url: format!("jdbc:{vendor}://h/kc{query}"),
        host: "h".into(),
        port: 3306,
        database: "kc".into(),
        user: "u".into(),
        password: Some("p".into()),
        max_lifetime: None,
        query: query.trim_start_matches('?').into(),
    }
}

/// Every line of the table the drivers themselves answered (`TlsOptions.java`, the jars of the oracle).
fn recorded() -> Vec<(Datasource, Value)> {
    let text = std::fs::read_to_string("tests/mysql/tls-options/golden.jsonl").unwrap();
    text.lines()
        .map(|line| {
            let answer: Value = serde_json::from_str(line).unwrap();
            let vendor = answer["vendor"].as_str().unwrap();
            let mut ds = datasource(vendor, "");
            let query = answer["query"].as_str().unwrap();
            ds.query = query.strip_prefix('?').unwrap_or(query).into();
            (ds, answer)
        })
        .collect()
}

/// The queries the driver starts with and keyclaw refuses, because an option in them that asks for TLS has no effect or
/// one that depends on a hash table.
const REFUSED: &str = "tests/mysql/tls-options/refused.txt";

#[test]
fn the_tls_mode_is_the_one_the_drivers_select() {
    let refused = std::fs::read_to_string(REFUSED).unwrap();
    let refused: Vec<&str> = refused.lines().filter(|l| !l.starts_with('#')).collect();
    let mut seen = Vec::new();
    let mut wrong = Vec::new();
    let table = recorded();
    for (ds, answer) in &table {
        let case = format!("{}|{}", ds.vendor, answer["query"].as_str().unwrap());
        let name = |tls: Tls| {
            if ds.vendor == "mysql" {
                tls.mysql_name()
            } else {
                tls.mariadb_name()
            }
        };
        match (tls_mode(ds), answer["mode"].as_str()) {
            (Ok(tls), Some(mode)) if name(tls) == mode => {
                // What the driver did at a server with TLS and at one without.
                let offered = if tls == Tls::Off { "login" } else { "tls" };
                assert_eq!(answer["offered"], offered, "{case}");
                let plain = if tls <= Tls::Preferred {
                    "login"
                } else {
                    "refused"
                };
                assert_eq!(answer["plain"], plain, "{case}");
            }
            (Err(_), Some(_)) if refused.contains(&case.as_str()) => seen.push(case),
            (Err(Failure(lines)), None) => {
                let mut error: Vec<&str> = answer["error"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|line| line.as_str().unwrap())
                    .collect();
                // `Driver.connect` wraps the exception once more.
                if ds.vendor == "mysql" {
                    error.insert(0, error[0]);
                }
                if error[0] != "Malformed database URL, failed to parse the main URL sections." {
                    assert_eq!(lines[1..], error, "{case}");
                }
            }
            (got, mode) => wrong.push(format!("{case}: {got:?}, the driver {mode:?}")),
        }
    }
    assert!(table.len() > 500, "{}", table.len());
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(seen, refused, "the list of refusals is not exact");
}

#[test]
fn the_settings_beside_the_mode_are_the_ones_the_drivers_read() {
    let mut settings = 0;
    for (ds, answer) in recorded() {
        if tls_mode(&ds).is_err() {
            continue;
        }
        for (name, value) in answer["options"].as_object().unwrap() {
            let alias = match name.as_str() {
                "trustStore" => "trustCertificateKeyStoreUrl",
                "trustStorePassword" => "trustCertificateKeyStorePassword",
                "trustStoreType" => "trustCertificateKeyStoreType",
                "keyStore" => "clientCertificateKeyStoreUrl",
                "tlsVersions" => "enabledTLSProtocols",
                "tlsCiphersuites" => "enabledSSLCipherSuites",
                other => other,
            };
            let mut got = ds.param(name).or_else(|| ds.param(alias)).unwrap();
            if matches!(value.as_str().unwrap(), "true" | "false") {
                got = boolean(&ds, name).unwrap().unwrap().to_string();
            }
            assert_eq!(got, value.as_str().unwrap(), "{}", ds.query);
            settings += 1;
        }
    }
    assert!(settings > 30, "{settings}");
}

#[test]
fn a_trust_store_in_an_option_the_driver_does_not_read_is_refused() {
    for query in [
        "trustcertificatekeystoreurl=file:/a",
        "trustStore=/a",
        " trustStore =/a",
    ] {
        let ds = datasource("mysql", &format!("?sslMode=VERIFY_CA&{query}"));
        assert!(tls_mode(&ds).is_err(), "{query}");
        // It is not asked for where no certificate is checked.
        let ds = datasource("mysql", &format!("?sslMode=REQUIRED&{query}"));
        assert_eq!(tls_mode(&ds).unwrap(), Tls::Trust, "{query}");
    }
}

#[test]
fn the_versions_and_suites_are_the_ones_the_url_allows() {
    let (two, three) = (0x0303, 0x0304);
    for (vendor, query, versions) in [
        ("mysql", "", None),
        ("mysql", "tlsVersions=TLSv1.3", Some(vec![three])),
        ("mysql", "enabledTLSProtocols=TLSv1.2", Some(vec![two])),
        (
            "mysql",
            "tlsVersions=TLSv1.2, TLSv1.3",
            Some(vec![two, three]),
        ),
        ("mysql", "tlsVersions=TLSv1.1,TLSv1.2", Some(vec![two])),
        ("mysql", "tlsVersions=foo,TLSv1.3", Some(vec![three])),
        ("mariadb", "", None),
        ("mariadb", "enabledSslProtocolSuites=", None),
        (
            "mariadb",
            "enabledSslProtocolSuites=TLSv1.3",
            Some(vec![three]),
        ),
        (
            "mariadb",
            "enabledsslprotocolsuites=TLSv1.2, TLSv1.3",
            Some(vec![two, three]),
        ),
    ] {
        let got = allowed(&datasource(vendor, query)).unwrap();
        assert_eq!(got.versions, versions, "{vendor} {query}");
        assert_eq!(got.suites, None, "{vendor} {query}");
    }
    // Refused by the driver as well.
    for (vendor, query, text) in [
        ("mysql", "tlsVersions=", "is empty"),
        ("mysql", "tlsVersions=TLSv1.1", "TLSv1 and TLSv1.1"),
        ("mysql", "tlsVersions=tlsv1.3", "non valid"),
        (
            "mariadb",
            "enabledSslProtocolSuites=foo,TLSv1.3",
            "Unsupported SSL protocol 'foo'",
        ),
        (
            "mariadb",
            "enabledSslProtocolSuites=TLSv1.1",
            "No appropriate",
        ),
        ("mysql", "tlsCiphersuites=foo", "No appropriate"),
        ("mariadb", "enabledSslCipherSuites=foo", "No appropriate"),
    ] {
        let Err(Failure(lines)) = allowed(&datasource(vendor, query)) else {
            panic!("{vendor} {query} is allowed");
        };
        assert!(lines[1].contains(text), "{vendor} {query}: {lines:?}");
    }
    let suites = |query: &str| allowed(&datasource("mysql", query)).unwrap().suites;
    let mixed =
        "TLS_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_NULL_MD5";
    let list = format!("tlsCiphersuites={mixed}");
    assert_eq!(suites(&list), Some(vec![0x1301, 0xc030]));
    // A suite goes with its version.
    let list = format!("tlsVersions=TLSv1.3&enabledSSLCipherSuites={mixed}");
    assert_eq!(suites(&list), Some(vec![0x1301]));
}
