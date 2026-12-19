//! `org.keycloak.testsuite.forms.ClickThroughAuthenticator` of `keycloak-tests-custom-providers` 26.5.3
//! (`upstream/keycloak/tests/custom-providers/src/main/java/org/keycloak/testsuite/forms/ClickThroughAuthenticator.java`),
//! the authenticator `i18n.LoginPageTest.configureBrowserFlowWithClickThroughAuthenticator` puts in a copy of the
//! browser flow. It needs no user (`requiresUser` false); `authenticate` challenges with `createForm("terms.ftl")`,
//! `action` renders that form again when the post carries `cancel` and succeeds otherwise. The browser flow runs it
//! (`crate::oidc::browser::first_step`) only while a JAR that declares it is deployed: without its factory Keycloak has
//! no such authenticator. `integration-arquillian-testsuite-providers` declares the same class (its own copy,
//! `testsuite/integration-arquillian/servers/auth-server/services/testsuite-providers`), which the old suite's
//! `forms.CustomFlowTest.testRequiredAfterAlternative` puts in a copy of the browser flow.

use super::Known;

/// `ClickThroughAuthenticator.PROVIDER_ID`.
pub const PROVIDER_ID: &str = "testsuite-dummy-click-through";

/// Whether `authenticator` names this authenticator and a JAR that declares its factory is deployed.
pub fn is(authenticator: Option<&str>) -> bool {
    authenticator == Some(PROVIDER_ID)
        && (super::enabled(Known::CustomProviders) || super::enabled(Known::TestsuiteProviders))
}

/// `action`: whether the posted form makes the authenticator challenge again (`containsKey("cancel")`).
pub fn cancelled(posted: &crate::oidc::Params) -> bool {
    posted.0.iter().any(|(k, _)| k == "cancel")
}
