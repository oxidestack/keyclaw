package keycloakrs.upstream;

import java.nio.file.Path;

import org.keycloak.testframework.server.AbstractKeycloakServerSupplier;
import org.keycloak.testframework.server.KeycloakRsServer;
import org.keycloak.testframework.server.KeycloakServer;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * Server supplier {@code rs}, selected with {@code kc.test.server=rs}. It starts {@code bin/kc.sh} of the
 * Keycloak home named by {@code kc.test.server.home}: {@code /opt/keycloak} copied out of the oracle image or out of
 * keycloak-rs's image. Everything else (the server config of each test class, the bootstrap admin, the database
 * options, TLS, the interceptors that add providers and options, restarts when the next class wants another config)
 * is upstream's {@link AbstractKeycloakServerSupplier}, unchanged.
 */
public class KeycloakRsServerSupplier extends AbstractKeycloakServerSupplier {

    private static final Logger LOGGER = Logger.getLogger(KeycloakRsServerSupplier.class);

    /** The Keycloak home whose {@code bin/kc.sh} is run; copied afresh for every start. */
    @ConfigProperty(name = "home", defaultValue = "")
    String home = "";

    /** Where the copy runs ({@code kc.test.server.work}). */
    @ConfigProperty(name = "work", defaultValue = "")
    String work = "";

    /** One log file per server start ({@code kc.test.server.logs}). */
    @ConfigProperty(name = "logs", defaultValue = "")
    String logs = "";

    /**
     * Seconds to wait for {@code /realms/master/} to answer 200; upstream's distribution reads the same default from
     * {@code keycloak.distribution.start.timeout} (120).
     */
    @ConfigProperty(name = "start-timeout", defaultValue = "120")
    Long startTimeout = 120L;

    /** Start again a configuration that already failed to start in this run ({@code kc.test.server.retry-failed-starts}). */
    @ConfigProperty(name = "retry-failed-starts", defaultValue = "false")
    Boolean retryFailedStarts = false;

    @Override
    public KeycloakServer getServer() {
        if (home == null || home.isEmpty()) {
            throw new IllegalStateException("kc.test.server=rs needs kc.test.server.home (a Keycloak home with bin/kc.sh)");
        }
        Path tmp = Path.of(System.getProperty("java.io.tmpdir"));
        Path workDir = work == null || work.isEmpty() ? tmp.resolve("kc-rs-tests").resolve("home") : Path.of(work);
        Path logDir = logs == null || logs.isEmpty() ? tmp.resolve("kc-rs-tests").resolve("logs") : Path.of(logs);
        return new KeycloakRsServer(Path.of(home), workDir, logDir, startTimeout, retryFailedStarts);
    }

    @Override
    public boolean requiresDatabase() {
        // as DistributionKeycloakServerSupplier: the selected TestDatabase (dev-mem by default) configures --db
        return true;
    }

    @Override
    public String getAlias() {
        return "rs";
    }

    @Override
    public Logger getLogger() {
        return LOGGER;
    }
}
