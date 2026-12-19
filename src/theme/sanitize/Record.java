// Records kcSanitize vectors from Keycloak 26.5.3 itself: run inside the oracle image's JVM by record.sh with
// `/opt/keycloak/lib/lib/main/*` on the class path. Reads a JSON array of input strings (argument 1) and writes a
// JSON array of [input, output] pairs to standard output (UTF-8), output being KeycloakSanitizerMethod.exec(input).
// With `--css-schema` it writes owasp-java-html-sanitizer's CssSchema.DEFAULT instead (property -> bits, literals,
// function keys), which css_schema.rs is generated from.
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.io.File;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import org.keycloak.theme.KeycloakSanitizerMethod;

public class Record {
    public static void main(String[] args) throws Exception {
        ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        Object out;
        if (args[0].equals("--css-schema")) {
            out = cssSchema();
        } else {
            String[] inputs = mapper.readValue(new File(args[0]), String[].class);
            KeycloakSanitizerMethod method = new KeycloakSanitizerMethod();
            List<List<String>> vectors = new ArrayList<>();
            for (String input : inputs) {
                vectors.add(List.of(input, (String) method.exec(List.of(input))));
            }
            out = vectors;
        }
        System.out.write(mapper.writeValueAsBytes(out));
        System.out.flush();
    }

    private static Object cssSchema() throws Exception {
        Class<?> schema = Class.forName("org.owasp.html.CssSchema");
        Field properties = schema.getDeclaredField("properties");
        properties.setAccessible(true);
        Map<?, ?> props = (Map<?, ?>) properties.get(schema.getField("DEFAULT").get(null));
        Class<?> property = Class.forName("org.owasp.html.CssSchema$Property");
        Field bits = property.getDeclaredField("bits");
        Field literals = property.getDeclaredField("literals");
        Field fnKeys = property.getDeclaredField("fnKeys");
        for (Field f : new Field[] {bits, literals, fnKeys}) {
            f.setAccessible(true);
        }
        Map<String, Object> out = new TreeMap<>();
        for (Map.Entry<?, ?> e : props.entrySet()) {
            Object p = e.getValue();
            out.put((String) e.getKey(), Map.of(
                "bits", bits.get(p),
                "literals", new TreeSet<>((java.util.Set<?>) literals.get(p)),
                "fnKeys", new TreeMap<>((Map<?, ?>) fnKeys.get(p))));
        }
        return out;
    }
}
