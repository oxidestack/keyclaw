// Prints what the MariaDB Connector/J that the oracle (Keycloak 26.5.3) ships, 3.5.6, answers for
// DatabaseMetaData.getURL() -- Configuration.toString() -- for each corpus line. The driver is the
// oracle's own jar; the whole oracle path (Keycloak, Agroal, getURL) was recorded for a sample of these shapes in
// serverinfo-shapes-mariadb.golden.jsonl and the two agree. Keycloak hands the driver user and password as properties
// (the URL's own parameters override them), so does this.
// Run on a host with a JDK: javac -cp <jar> Shapes.java && java -cp <jar>:. Shapes corpus.txt > golden.jsonl
// Corpus line: <host part>|<query as written after the database, with its leading ?, or empty>
import java.nio.file.*;
import java.util.*;

public class Shapes {
    static String esc(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    public static void main(String[] a) throws Exception {
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            int bar = line.indexOf('|');
            String host = line.substring(0, bar);
            String query = line.substring(bar + 1);
            String url = "jdbc:mariadb://" + host + "/kc1346" + query;
            Properties p = new Properties();
            p.setProperty("user", "test");
            p.setProperty("password", "test");
            String out;
            try {
                out = "\"url\":" + esc(org.mariadb.jdbc.Configuration.parse(url, p).toString());
            } catch (Throwable t) {
                out = "\"error\":" + esc(String.valueOf(t.getMessage()));
            }
            System.out.println("{\"host\":" + esc(host) + ",\"query\":" + esc(query) + "," + out + "}");
        }
    }
}
