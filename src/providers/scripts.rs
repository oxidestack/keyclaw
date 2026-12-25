//! Deployed script providers (`KeycloakProcessor.loadDeployedScriptProviders`): a provider JAR's
//! `META-INF/keycloak-scripts.json` names JavaScript files in the same JAR, each registered as a provider factory of
//! id `script-<fileName>`: `DeployedScriptAuthenticatorFactory` (`authenticators`), `DeployedScriptPolicyFactory`
//! (`policies`), `DeployedScriptOIDCProtocolMapper` (`mappers`) and `DeployedScriptSAMLProtocolMapper`
//! (`saml-mappers`).
//!
//! keyclaw reads the descriptor of every JAR it recognises (today `keycloak-tests-custom-scripts` 26.5.3, the old
//! suite's `integration-arquillian-testsuite-providers-deployment` 26.5.3 and keycloak-client's
//! `keycloak-client-testsuite-providers` 26.0.12). Policy types are known to the
//! authorization services (`crate::authz::resource_server`) and listed by `policy/providers` (`crate::admin::authz`) and
//! the server info (`crate::admin::serverinfo`); evaluating the JavaScript is M6. Script authenticators and mappers are
//! registered but not listed: upstream lists them only with the preview feature `scripts`.

use std::sync::OnceLock;

use serde_json::Value;

/// `keycloak-scripts.json`'s path in a JAR (`KeycloakProcessor.KEYCLOAK_SCRIPTS_JSON_PATH`).
pub const DESCRIPTOR: &str = "META-INF/keycloak-scripts.json";

/// `org.keycloak.tests:keycloak-tests-custom-scripts:26.5.3` (Maven Central, SHA-1
/// `ccc651cd220a3c2ec632ed0c6af5e283a8cdda5f`): its descriptor (one policy, `scripts/default-policy.js`) and its
/// `pom.properties`. It declares no `META-INF/services` factories.
pub const EVIDENCE: &[(&str, u64, u32)] = &[
    (DESCRIPTOR, 245, 0xacae_65a5),
    (
        "META-INF/maven/org.keycloak.tests/keycloak-tests-custom-scripts/pom.properties",
        83,
        0x8bb0_222e,
    ),
];

/// `org.keycloak.testsuite:integration-arquillian-testsuite-providers-deployment:26.5.3`, which upstream's old
/// Arquillian suite deploys into every server (`testsuite/integration-arquillian/servers/auth-server/services/
/// testsuite-providers-deployment`; not on Maven Central, built from the submodule by `bin/build-testsuite-providers`
/// or the old-suite build): its descriptor (41 scripts: 35 policies, 2 authenticators, 4 mappers; the module's
/// resource verbatim) and its `pom.properties`. It declares no `META-INF/services` factories.
pub const TESTSUITE_EVIDENCE: &[(&str, u64, u32)] = &[
    (DESCRIPTOR, 3709, 0x16e9_2fe3),
    (
        "META-INF/maven/org.keycloak.testsuite/integration-arquillian-testsuite-providers-deployment/pom.properties",
        111,
        0x8975_0c54,
    ),
];

/// keyclaw's own script fixture JARs under `tests/fixtures/providers/`: `script-syntax-errors.jar` (sixteen
/// mapper scripts that each fail to compile, deployed to read the oracle's Nashorn compile errors) and
/// `script-browser-authenticators.jar` (a probe authenticator for the browser flow), and `script-mapper-runtime-errors.jar`
/// and `script-saml-mapper-errors.jar` (mapper scripts that throw, answer null or do not compile). Not upstream
/// artifacts; they share one `pom.properties` (the evidence) and differ in their descriptors.
pub const SYNTAX_ERRORS_EVIDENCE: &[(&str, u64, u32)] = &[(
    "META-INF/maven/org.keycloak.tests/keycloak-rs-script-syntax-errors/pom.properties",
    86,
    0x3258_0e96,
)];

/// The SPI a deployed script extends (`ScriptProviderDescriptor`'s keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `authenticators`.
    Authenticator,
    /// `policies`.
    Policy,
    /// `mappers` (OIDC protocol mappers).
    Mapper,
    /// `saml-mappers`.
    SamlMapper,
}

/// One deployed script provider (`ScriptProviderMetadata`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub kind: Kind,
    /// `script-<fileName>`.
    pub id: String,
    /// The descriptor's `name`, else the file name (`configureScriptDescriptor`).
    pub name: String,
    pub file_name: String,
    pub description: Option<String>,
    /// The script file's text (UTF-8).
    pub code: String,
}

/// `KeycloakProcessor.getScriptProviderDescriptorsFromJarFile` and `configureScriptDescriptor`: the descriptor of a
/// JAR, each entry's code read from the JAR. `Ok(empty)` when the JAR has no descriptor.
pub fn load(jar: &[u8]) -> Result<Vec<Script>, String> {
    let Some(descriptor) = super::member(jar, DESCRIPTOR) else {
        return Ok(Vec::new());
    };
    let descriptor: Value = serde_json::from_slice(&descriptor)
        .map_err(|e| format!("Failed to discover script providers: {e}"))?;
    let mut scripts = Vec::new();
    for (key, kind) in [
        ("authenticators", Kind::Authenticator),
        ("policies", Kind::Policy),
        ("mappers", Kind::Mapper),
        ("saml-mappers", Kind::SamlMapper),
    ] {
        // `ScriptProviderDescriptor`'s Jackson mapping reads the lists at the top level (the setters; a JAR's own
        // file) and under `providers` (the getter used as a setter for the map): the file the old suite's
        // `ScriptProviderDescriptor` writes at run time (`JsonSerialization.writeValueAsPrettyString`) nests them there.
        let lists = [
            descriptor.get(key),
            descriptor.get("providers").and_then(|p| p.get(key)),
        ];
        for metadata in lists
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
            .flatten()
        {
            let text = |k: &str| metadata.get(k).and_then(Value::as_str).map(str::to_owned);
            let file_name = text("fileName").ok_or("You must provide the script file name")?;
            let code = super::member(jar, &file_name)
                .ok_or_else(|| format!("Failed to read script file from file: {file_name}"))?;
            scripts.push(Script {
                kind,
                id: format!("script-{file_name}"),
                name: text("name").unwrap_or_else(|| file_name.clone()),
                description: text("description"),
                file_name,
                code: String::from_utf8_lossy(&code).into_owned(),
            });
        }
    }
    Ok(scripts)
}

static DEPLOYED: OnceLock<Vec<Script>> = OnceLock::new();

/// Registers the script providers of the recognised JARs, once, at start.
pub(super) fn install(scripts: Vec<Script>) {
    DEPLOYED.get_or_init(|| scripts);
}

/// The deployed script provider of `kind` with factory id `id`.
pub fn find(kind: Kind, id: &str) -> Option<&'static Script> {
    DEPLOYED
        .get()?
        .iter()
        .find(|s| s.kind == kind && s.id == id)
}

/// The registered deployed script providers of `kind`, in registration order (JAR file name, then descriptor order).
pub fn deployed(kind: Kind) -> impl Iterator<Item = &'static Script> {
    DEPLOYED
        .get()
        .into_iter()
        .flatten()
        .filter(move |s| s.kind == kind)
}

/// The deployed OIDC script mapper `id` (`DeployedScriptOIDCProtocolMapper`), a provider only with the preview
/// feature `scripts` (`isSupported`).
pub fn mapper(id: &str) -> Option<&'static Script> {
    find(Kind::Mapper, id).filter(|_| crate::realm::features::enabled("scripts"))
}

/// The deployed SAML script mapper `id` (`DeployedScriptSAMLProtocolMapper`, a `ScriptBasedMapper`), a provider only
/// with the preview feature `scripts` (`ScriptBasedMapper.isSupported`).
pub fn saml_mapper(id: &str) -> Option<&'static Script> {
    find(Kind::SamlMapper, id).filter(|_| crate::realm::features::enabled("scripts"))
}

/// The deployed policy type `id` (`DeployedScriptPolicyFactory`), if one is registered.
pub fn policy(id: &str) -> Option<&'static Script> {
    find(Kind::Policy, id)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/providers/keycloak-tests-custom-scripts-26.5.3.jar"
        ))
        .unwrap()
    }

    #[test]
    fn the_custom_scripts_jar_deploys_its_default_policy() {
        let scripts = load(&fixture()).unwrap();
        assert_eq!(
            scripts,
            vec![Script {
                kind: Kind::Policy,
                id: "script-scripts/default-policy.js".into(),
                name: "Default Policy".into(),
                file_name: "scripts/default-policy.js".into(),
                description: Some(
                    "A policy that grants access only for users within this realm".into()
                ),
                code: "$evaluation.grant();".into(),
            }]
        );
    }

    /// `integration-arquillian-testsuite-providers-deployment` 26.5.3 as Maven packs it: the module's resources
    /// (`upstream/keycloak/.../testsuite-providers-deployment/src/main/resources`, verbatim) and the `pom.properties`
    /// Maven writes.
    pub(crate) fn testsuite_deployment_jar() -> Vec<u8> {
        use std::io::Write;
        let resources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "upstream/keycloak/testsuite/integration-arquillian/servers/auth-server/services/\
             testsuite-providers-deployment/src/main/resources",
        );
        let mut jar = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        jar.start_file(DESCRIPTOR, options).unwrap();
        jar.write_all(&std::fs::read(resources.join(DESCRIPTOR)).unwrap())
            .unwrap();
        let mut scripts: Vec<_> = std::fs::read_dir(resources.join("scripts"))
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        scripts.sort_by_key(|e| e.file_name());
        for script in scripts {
            jar.start_file(
                format!("scripts/{}", script.file_name().to_string_lossy()),
                options,
            )
            .unwrap();
            jar.write_all(&std::fs::read(script.path()).unwrap())
                .unwrap();
        }
        jar.start_file(TESTSUITE_EVIDENCE[1].0, options).unwrap();
        jar.write_all(
            b"artifactId=integration-arquillian-testsuite-providers-deployment\n\
              groupId=org.keycloak.testsuite\nversion=26.5.3\n",
        )
        .unwrap();
        jar.finish().unwrap().into_inner()
    }

    #[test]
    fn the_old_suite_deployment_jar_deploys_its_41_scripts() {
        let scripts = load(&testsuite_deployment_jar()).unwrap();
        let count = |kind| scripts.iter().filter(|s| s.kind == kind).count();
        assert_eq!(
            (
                count(Kind::Policy),
                count(Kind::Authenticator),
                count(Kind::Mapper),
                count(Kind::SamlMapper)
            ),
            (35, 2, 4, 0)
        );
        let first = &scripts[0];
        assert_eq!(
            (first.kind, first.id.as_str(), first.name.as_str()),
            (
                Kind::Authenticator,
                "script-scripts/auth-example.js",
                "scripts/auth-example.js"
            )
        );
        let owner = scripts
            .iter()
            .find(|s| s.id == "script-scripts/only-owner-policy.js")
            .unwrap();
        assert_eq!(owner.name, "Only Owner Policy");
        assert_eq!(
            owner.description.as_deref(),
            Some("Defines that only the resource owner is allowed to do something")
        );
        assert!(
            scripts
                .iter()
                .any(|s| s.kind == Kind::Mapper
                    && s.id == "script-scripts/test-bad-script-mapper3.js")
        );
    }

    #[test]
    fn a_jar_without_descriptor_deploys_nothing() {
        let jar = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/providers/keycloak-test-framework-remote-providers-26.5.3.jar"
        ))
        .unwrap();
        assert_eq!(load(&jar), Ok(Vec::new()));
    }
}
