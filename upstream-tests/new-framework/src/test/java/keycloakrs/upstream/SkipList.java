package keycloakrs.upstream;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * Skips listed upstream tests, reported as skipped with their category and reason Registered through
 * JUnit's extension auto-detection, so no upstream class is touched. The lists are read from the source tree
 * ({@code keycloakrs.skipsDir}), one file per upstream class, one line per method ({@code method  # reason}); a line
 * {@code *  # reason} covers the whole class:
 * <ul>
 *   <li>{@code in-jvm/<Class>.txt}: fails on the oracle run through our {@code rs} supplier although it passes upstream's
 *       way ({@code kc.test.server=distribution}); the reason says what the test needs from upstream's own launcher.
 *       Applies to every target except {@code oracle-distribution};</li>
 *   <li>{@code not-applicable/<Class>.txt}: cannot run unmodified against keycloak-rs; the reason starts with the Rust
 *       port that checks the same behaviour ({@code tests/upstream/<file>.rs::<fn>}), which must exist. keycloak-rs
 *       targets only;</li>
 *   <li>{@code feature/<Class>.txt}: not yet implemented in keycloak-rs; the reason says in plain text what is
 *       missing. keycloak-rs targets only;</li>
 *   <li>{@code operator-surface/<Class>.txt}: asserts operator-surface behaviour (launcher output, paths, JVM
 *       options) that keyclaw deliberately does not reproduce; the reason says which behaviour and why. keycloak-rs
 *       targets only.</li>
 * </ul>
 * There is no "accepted" category: any other directory under the skip root fails the run. {@code -DrunSkipped=feature}
 * (or {@code in-jvm}, {@code not-applicable}, {@code operator-surface}) ignores a list, to confirm its entries still fail.
 */
public final class SkipList implements ExecutionCondition {

    static final List<String> CATEGORIES = List.of("in-jvm", "not-applicable", "feature", "operator-surface");
    private static final Pattern PORT = Pattern.compile("^(tests/upstream/[A-Za-z0-9_/]+\\.rs)::([a-z0-9_]+)\\b");

    private static final Map<String, Map<String, String>> CACHE = new HashMap<>();

    @Override
    public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
        if (context.getTestClass().isEmpty()) {
            return ConditionEvaluationResult.enabled("no class");
        }
        Map<String, String> skips = forClass(context.getTestClass().get().getSimpleName());
        String reason = context.getTestMethod().map(m -> skips.get(m.getName())).orElse(null);
        if (reason == null) {
            reason = skips.get("*");
        }
        return reason == null ? ConditionEvaluationResult.enabled("not listed") : ConditionEvaluationResult.disabled(reason);
    }

    static synchronized Map<String, String> forClass(String simpleName) {
        return CACHE.computeIfAbsent(simpleName, SkipList::load);
    }

    private static Map<String, String> load(String simpleName) {
        String target = System.getProperty("keycloakrs.target", "oracle-distribution");
        Path root = Path.of(System.getProperty("keycloakrs.skipsDir", "skips"));
        Path repo = root.toAbsolutePath().getParent().getParent().getParent();
        checkCategories(root);
        Map<String, String> skips = new HashMap<>();
        if (!target.equals("oracle-distribution")) {
            read(root, "in-jvm", simpleName, repo, skips);
        }
        if (target.startsWith("rs")) {
            read(root, "not-applicable", simpleName, repo, skips);
            read(root, "feature", simpleName, repo, skips);
            read(root, "operator-surface", simpleName, repo, skips);
        }
        return skips;
    }

    private static void checkCategories(Path root) {
        if (!Files.isDirectory(root)) {
            return;
        }
        try (DirectoryStream<Path> dirs = Files.newDirectoryStream(root)) {
            for (Path dir : dirs) {
                String name = dir.getFileName().toString();
                if (Files.isDirectory(dir) && !CATEGORIES.contains(name)) {
                    throw new IllegalStateException("Unknown skip category " + dir + "; only " + CATEGORIES
                            + " exist (a skip list is a to-do list, never accepted state)");
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void read(Path root, String category, String simpleName, Path repo, Map<String, String> skips) {
        if (System.getProperty("runSkipped", "").contains(category)) {
            return;
        }
        Path file = root.resolve(category).resolve(simpleName + ".txt");
        if (!Files.isRegularFile(file)) {
            return;
        }
        try {
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String[] parts = trimmed.split("#", 2);
                String method = parts[0].trim();
                String reason = parts.length > 1 ? parts[1].trim() : "";
                validate(category, file, method, reason, repo);
                skips.putIfAbsent(method, category + ": " + reason);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void validate(String category, Path file, String method, String reason, Path repo) throws IOException {
        if (reason.isEmpty()) {
            throw new IllegalStateException(file + ": " + method + " has no reason");
        }
        if (category.equals("not-applicable")) {
            Matcher m = PORT.matcher(reason);
            if (!m.find()) {
                throw new IllegalStateException(file + ": " + method + " must name its Rust port (tests/upstream/<file>.rs::<fn>)");
            }
            Path port = repo.resolve(m.group(1));
            if (!Files.isRegularFile(port) || !Files.readString(port).contains("fn " + m.group(2) + "(")) {
                throw new IllegalStateException(file + ": " + method + " names " + m.group() + ", which does not exist");
            }
        }
    }
}
