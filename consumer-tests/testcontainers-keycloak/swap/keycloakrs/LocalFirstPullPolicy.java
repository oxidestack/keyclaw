package keycloakrs;

import org.testcontainers.images.AbstractImagePullPolicy;
import org.testcontainers.images.ImageData;
import org.testcontainers.utility.DockerImageName;

/**
 * Testcontainers' default pull policy (pull only what is not local), public so `TESTCONTAINERS_PULL_POLICY` can name
 * it. The suite's own `CustomPullPolicy` re-pulls every non-`localhost/` image, which would fetch a swapped local
 * image (`keycloak-rs:<tag>`) from Docker Hub and fail; the oracle runs under the same policy so both targets match.
 */
public final class LocalFirstPullPolicy extends AbstractImagePullPolicy {
    @Override
    protected boolean shouldPullCached(DockerImageName imageName, ImageData localImageData) {
        return false;
    }
}
