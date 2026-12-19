//! The old suite JAR's example JPA entity provider (`org.keycloak.testsuite.domainextension.jpa`,
//! `ExampleJpaEntityProviderFactory`, id `example-entity-provider`): its Liquibase changelog
//! `META-INF/example-changelog.xml` runs after the master changelog (`QuarkusJpaUpdaterProvider.update`, :91-130) in a
//! changelog table of its own, and creates `EXAMPLE_COMPANY`. The stores replay what the oracle's Liquibase did
//! (`src/storage/h2/golden/example-changelog.java`, `src/storage/postgres/golden/example-*`).

use super::{Known, enabled as jar_enabled};

/// `ExampleJpaEntityProvider.getChangelogLocation`, as `QuarkusJpaUpdaterProvider` logs it.
pub const CHANGELOG: &str = "META-INF/example-changelog.xml";
/// `JpaUtils.getCustomChangelogTableName("example-entity-provider")`: `DATABASECHANGELOG_` and the id's first ten
/// characters, without `-`, upper case.
pub const CHANGELOG_TABLE: &str = "DATABASECHANGELOG_EXAMPLE_EN";
/// The changelog's one changeset, as `DATABASECHANGELOG_EXAMPLE_EN` records it.
pub const CHANGESET: (&str, &str, &str) = (
    "example-1.0",
    "erik.mulder@docdatapayments.com",
    "META-INF/example-changelog.xml",
);

/// Whether the JAR that carries the provider is deployed.
pub fn enabled() -> bool {
    jar_enabled(Known::TestsuiteProviders)
}
