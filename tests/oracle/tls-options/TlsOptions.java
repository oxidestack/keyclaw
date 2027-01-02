// What ojdbc17 23.26.4.0.0, the driver Keycloak 26.5.3 names for Oracle, does with the address and the TLS options of a
// URL. For each corpus line, one line of golden.jsonl:
//   first, second  what came to each of the two listeners: null (nothing), "plain" (a packet without TLS), "refused"
//                  (the client refused the certificate) or "taken" (a packet inside TLS)
//   errors         the ORA-nnnnn codes of the exception and its causes, each once, in order
// Both listeners present by_ca.pem of tests/fixtures/trust-anchors, take one packet and close.
// In a line, {1} and {2} are the listeners' ports, {trust} and {other} trust stores that hold its CA and another one, and
// {absent} a file that does not exist.
// Run from the repository's root, on a host with a JDK, with by_ca.pem as a PKCS12 file (password "password"):
//   java -cp <jar> tests/oracle/tls-options/TlsOptions.java <p12> tests/oracle/tls-options/corpus.txt > golden.jsonl
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.util.*;
import java.util.regex.*;
import javax.net.ssl.*;

public class TlsOptions {
    static String esc(String s) {
        return s == null ? "null" : "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\t", "\\t") + "\"";
    }

    static class Listener implements AutoCloseable {
        final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final SSLContext context;
        volatile String got;

        Listener(SSLContext context) throws IOException {
            this.context = context;
            Thread t = new Thread(this::run);
            t.setDaemon(true);
            t.start();
        }

        void run() {
            while (!socket.isClosed()) {
                try (Socket s = socket.accept()) {
                    s.setSoTimeout(5000);
                    PushbackInputStream in = new PushbackInputStream(s.getInputStream(), 1);
                    int b = in.read();
                    if (b < 0) continue;
                    if (b != 0x16) {
                        got = "plain";
                        continue;
                    }
                    got = "refused";
                    SSLSocket tls = (SSLSocket) context.getSocketFactory()
                        .createSocket(s, new ByteArrayInputStream(new byte[] {(byte) b}), true);
                    if (tls.getInputStream().read() >= 0) got = "taken";
                } catch (IOException e) {
                    // the next connection
                }
            }
        }

        public void close() throws IOException {
            socket.close();
        }
    }

    public static void main(String[] a) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(a[0])) {
            keys.load(in, "password".toCharArray());
        }
        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(keys, "password".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(factory.getKeyManagers(), null, null);
        Pattern code = Pattern.compile("ORA-\\d{5}");
        for (String line : Files.readAllLines(Path.of(a[1]))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            try (Listener one = new Listener(context); Listener two = new Listener(context)) {
                String url = "jdbc:oracle:thin:@" + line
                    .replace("{1}", "" + one.socket.getLocalPort())
                    .replace("{2}", "" + two.socket.getLocalPort())
                    .replace("{trust}", "tests/fixtures/trust-anchors/trust.p12")
                    .replace("{other}", "tests/fixtures/server-names/trust.p12")
                    .replace("{absent}", "tests/fixtures/absent.p12");
                Properties p = new Properties();
                p.setProperty("user", "u");
                p.setProperty("password", "p");
                Set<String> codes = new LinkedHashSet<>();
                try {
                    new oracle.jdbc.OracleDriver().connect(url, p).close();
                } catch (Throwable t) {
                    for (Throwable c = t; c != null; c = c.getCause()) {
                        Matcher m = code.matcher(String.valueOf(c.getMessage()));
                        while (m.find()) codes.add(m.group());
                    }
                }
                Thread.sleep(30);
                StringBuilder list = new StringBuilder();
                for (String c : codes) list.append(list.length() == 0 ? "" : ",").append(esc(c));
                System.out.println("{\"url\":" + esc(line) + ",\"first\":" + esc(one.got) + ",\"second\":"
                    + esc(two.got) + ",\"errors\":[" + list + "]}");
            }
        }
    }
}
