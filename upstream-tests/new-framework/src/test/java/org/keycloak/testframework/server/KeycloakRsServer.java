package org.keycloak.testframework.server;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.keycloak.it.utils.Maven;

import io.quarkus.maven.dependency.Dependency;
import org.jboss.logging.Logger;

/**
 * keycloak-rs's stand-in for {@link DistributionKeycloakServer}: runs {@code bin/kc.sh} of a Keycloak home directory
 * as a child process, exactly as upstream's {@code RawKeycloakDistribution} does for the distribution zip, so the same
 * class can drive the oracle's own {@code /opt/keycloak} and keycloak-rs's.
 *
 * <p>What it reproduces from {@code quarkus/tests/junit5/.../RawKeycloakDistribution.java} (26.5.3): a fresh copy of the
 * home for every start ({@code prepareDistribution} re-unzips for each new instance), requested provider JARs copied as
 * {@code providers/<artifactId>.jar} ({@code copyProvider}), config files copied into {@code conf/}
 * ({@code copyConfigFile}), the command line {@code ./kc.sh -Djgroups.join_timeout=50 -Dkc.home.dir=<home>/ <args>} run
 * from {@code bin/} ({@code getCliArgs}, {@code startServer}), readiness as {@code GET <scheme>://localhost:<port>
 * <relative-path>realms/master/} answering 200, giving up silently when the process exits
 * ({@code waitForReadiness}), and stop by {@code destroy()} then a bounded wait.
 *
 * <p>It lives in upstream's package only because {@code KeycloakServerConfigBuilder.toArgs()}, {@code toDependencies()}
 * and {@code toConfigFiles()} are package-private; it is keycloak-rs's own code, not upstream material.
 */
public class KeycloakRsServer implements KeycloakServer {

    private static final Logger LOGGER = Logger.getLogger("managed.keycloak");
    private static final AtomicInteger STARTS = new AtomicInteger();
    /** Startups that failed in this run, by configuration (args, provider JARs, config files), with their cause. */
    private static final Map<String, String> FAILED = new ConcurrentHashMap<>();
    /**
     * The framework's HTTP client outlives a restart ({@code HttpClientSupplier} is GLOBAL and does not depend on the
     * server, so {@code Registry.destroy} leaves it and its connection pool alone). Apache HttpClient 4.5 checks a pooled
     * keep-alive connection for staleness only after 2000 ms of inactivity ({@code PoolingHttpClientConnectionManager}
     * {@code setValidateAfterInactivity(2000)}); within that window its first request after a restart goes out on a
     * connection the stopped server closed and, being a sent POST, fails unretried with {@code NoHttpResponseException}
     * Upstream's JVM never restarts that fast; a start that does is held until the window has passed.
     */
    private static final long POOLED_CONNECTION_VALIDATION_MILLIS = 2000 + 100;
    /** {@link System#nanoTime()} when the last server process of this run exited, or 0 before the first stop. */
    private static volatile long lastStop;

    private final Path template;
    private final Path work;
    private final Path logs;
    private final long startTimeoutSeconds;
    private final boolean retryFailedStarts;

    private boolean tlsEnabled;
    private Process process;
    private Thread pump;

    public KeycloakRsServer(Path template, Path work, Path logs, long startTimeoutSeconds, boolean retryFailedStarts) {
        this.template = template;
        this.work = work;
        this.logs = logs;
        this.startTimeoutSeconds = startTimeoutSeconds;
        this.retryFailedStarts = retryFailedStarts;
    }

    @Override
    public void start(KeycloakServerConfigBuilder config, boolean tlsEnabled) {
        this.tlsEnabled = tlsEnabled;
        if (!Files.isRegularFile(template.resolve("bin").resolve("kc.sh"))) {
            throw new IllegalStateException("kc.test.server.home=" + template + " has no bin/kc.sh");
        }
        // The framework asks for the server again for every test that needs it after a failed start. Upstream's
        // distribution then repeats the same start (and its timeout); an identical configuration that already failed in
        // this run fails again at once, citing the first attempt's log, unless kc.test.server.retry-failed-starts=true.
        String key = config.toArgs() + " " + config.toDependencies() + " " + config.toConfigFiles();
        String failed = FAILED.get(key);
        if (failed != null && !retryFailedStarts) {
            throw new IllegalStateException("Not started again: this configuration already failed to start in this run: " + failed);
        }
        Path log = null;
        try {
            Path home = prepareHome();
            for (Dependency dependency : config.toDependencies()) {
                Path jar = Maven.resolveArtifact(dependency.getGroupId(), dependency.getArtifactId());
                Files.copy(jar, home.resolve("providers").resolve(dependency.getArtifactId() + ".jar"));
            }
            for (Path configFile : config.toConfigFiles()) {
                Files.copy(configFile, home.resolve("conf").resolve(configFile.getFileName()));
            }

            List<String> args = config.toArgs();
            List<String> command = new ArrayList<>();
            command.add("./kc.sh");
            command.add("-Djgroups.join_timeout=50");
            command.add("-Dkc.home.dir=" + home + "/");
            command.addAll(args);

            int n = STARTS.incrementAndGet();
            Files.createDirectories(logs);
            log = logs.resolve(String.format("start-%03d.log", n));
            LOGGER.infov("Starting {0} (log {1})", String.join(" ", command), log);

            process = new ProcessBuilder(command).directory(home.resolve("bin").toFile()).redirectErrorStream(true).start();
            pump = pump(process.getInputStream(), log, String.join(" ", command));

            String relativePath = option(args, "--http-relative-path", "/");
            waitForReadiness("http", Integer.parseInt(option(args, "--http-port", "8080")), relativePath);
            if (tlsEnabled) {
                waitForReadiness("https", Integer.parseInt(option(args, "--https-port", "8443")), relativePath);
            }
            outlastPooledConnections();
        } catch (Exception e) {
            stopQuietly(e);
            FAILED.put(key, e + (log != null ? " (log " + log.getFileName() + ")" : ""));
            throw e instanceof RuntimeException r ? r : new RuntimeException("Failed to start the server", e);
        }
    }

    @Override
    public void stop() {
        if (process != null && process.isAlive()) {
            process.destroy();
            try {
                if (!process.waitFor(30, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                    process.waitFor(10, TimeUnit.SECONDS);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            lastStop = System.nanoTime();
        }
        if (pump != null) {
            try {
                pump.join(TimeUnit.SECONDS.toMillis(10));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        process = null;
        pump = null;
    }

    @Override
    public String getBaseUrl() {
        return tlsEnabled ? "https://localhost:8443" : "http://localhost:8080";
    }

    @Override
    public String getManagementBaseUrl() {
        return tlsEnabled ? "https://localhost:9000" : "http://localhost:9000";
    }

    private void stopQuietly(Exception cause) {
        try {
            stop();
        } catch (Exception e) {
            cause.addSuppressed(e);
        }
    }

    private Path prepareHome() throws IOException {
        deleteRecursively(work);
        Files.createDirectories(work.getParent());
        Files.walkFileTree(template, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                Files.createDirectories(work.resolve(template.relativize(dir).toString()));
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.copy(file, work.resolve(template.relativize(file).toString()), StandardCopyOption.COPY_ATTRIBUTES,
                        LinkOption.NOFOLLOW_LINKS);
                return FileVisitResult.CONTINUE;
            }
        });
        Files.createDirectories(work.resolve("providers"));
        Files.createDirectories(work.resolve("conf"));
        if (!work.resolve("bin").resolve("kc.sh").toFile().setExecutable(true)) {
            throw new IOException("Cannot set kc.sh executable");
        }
        return work;
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        Files.walkFileTree(path, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.delete(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException exc) throws IOException {
                Files.delete(dir);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    /** Returns once the client's pooled connections to the previous server are old enough to be validated. */
    private static void outlastPooledConnections() throws InterruptedException {
        if (lastStop == 0) {
            return;
        }
        long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastStop);
        if (waited < POOLED_CONNECTION_VALIDATION_MILLIS) {
            Thread.sleep(POOLED_CONNECTION_VALIDATION_MILLIS - waited);
        }
    }

    private static String option(List<String> args, String name, String defaultValue) {
        return args.stream().filter(a -> a.startsWith(name + "=")).map(a -> a.substring(a.indexOf('=') + 1)).findAny()
                .orElse(defaultValue);
    }

    private static Thread pump(InputStream in, Path log, String command) {
        Thread t = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
                 PrintWriter w = new PrintWriter(Files.newBufferedWriter(log, StandardCharsets.UTF_8), true)) {
                w.println("# " + command);
                String line;
                while ((line = r.readLine()) != null) {
                    w.println(line);
                    LOGGER.info(line);
                }
            } catch (IOException ignored) {
                // the process went away
            }
        }, "keycloak-rs-server-output");
        t.setDaemon(true);
        t.start();
        return t;
    }

    private void waitForReadiness(String scheme, int port, String relativePath) throws Exception {
        String path = relativePath.endsWith("/") ? relativePath : relativePath + "/";
        URL contextRoot = new URL(scheme + "://localhost:" + port + path + "realms/master/");
        long deadline = System.currentTimeMillis() + TimeUnit.SECONDS.toMillis(startTimeoutSeconds);
        Exception last = null;
        while (true) {
            if (System.currentTimeMillis() > deadline) {
                throw new IllegalStateException("Timeout [" + startTimeoutSeconds + "s] while waiting for " + contextRoot
                        + " to answer 200", last);
            }
            if (!process.isAlive()) {
                // as RawKeycloakDistribution.waitForReadiness: a server that exited is left to fail the tests
                LOGGER.warnv("Server exited with code {0} before {1} answered 200", process.exitValue(), contextRoot);
                return;
            }
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) contextRoot.openConnection();
                if (connection instanceof HttpsURLConnection https) {
                    https.setSSLSocketFactory(trustAll().getSocketFactory());
                    https.setHostnameVerifier((h, s) -> true);
                }
                connection.setConnectTimeout(5000);
                connection.setReadTimeout(5000);
                connection.connect();
                if (connection.getResponseCode() == 200) {
                    return;
                }
                last = new IllegalStateException(contextRoot + " answered " + connection.getResponseCode());
            } catch (Exception e) {
                last = e;
            } finally {
                if (connection != null) {
                    connection.disconnect();
                }
            }
            Thread.sleep(250);
        }
    }

    private static SSLContext trustAll() throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return null;
            }
        }}, new SecureRandom());
        return context;
    }
}
