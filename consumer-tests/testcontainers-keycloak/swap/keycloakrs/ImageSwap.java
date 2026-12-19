package keycloakrs;

import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.ImageNameSubstitutor;

/**
 * The image swap for testcontainers-keycloak's own suite: every `quay.io/keycloak/keycloak:<tag>` the
 * suite asks for (its default `:26.5`, `withNightly()`'s `:nightly`) becomes the target image named by
 * `KEYCLOAK_CONSUMER_IMAGE`, the oracle or keycloak-rs. Other images (Ryuk) pass through. Loaded through
 * `TESTCONTAINERS_IMAGE_SUBSTITUTOR`, so the suite's sources stay unmodified.
 */
public final class ImageSwap extends ImageNameSubstitutor {
    private static final String KEYCLOAK = "quay.io/keycloak/keycloak";

    @Override
    public DockerImageName apply(DockerImageName original) {
        String target = System.getenv("KEYCLOAK_CONSUMER_IMAGE");
        if (target == null || target.isEmpty() || !KEYCLOAK.equals(original.getUnversionedPart())) {
            return original;
        }
        return DockerImageName.parse(target);
    }

    @Override
    protected String getDescription() {
        return "keycloak-rs consumer-suite image swap (" + KEYCLOAK + ":* -> KEYCLOAK_CONSUMER_IMAGE)";
    }
}
