package keycloakrs.upstream;

import java.util.List;

import org.keycloak.testframework.TestFrameworkExtension;
import org.keycloak.testframework.injection.Supplier;

/** Registers the {@code rs} server supplier through the framework's own ServiceLoader mechanism. */
public class KeycloakRsTestFrameworkExtension implements TestFrameworkExtension {

    @Override
    public List<Supplier<?, ?>> suppliers() {
        return List.of(new KeycloakRsServerSupplier());
    }
}
