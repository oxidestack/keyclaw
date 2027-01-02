// What the JDBC drivers that the oracle (Keycloak 26.5.3) ships make of the TLS options of a URL: MySQL Connector/J
// 8.3.0 and MariaDB Connector/J 3.5.6, the oracle's own jars. For each corpus line, one line of golden.jsonl:
//   mode     the TLS mode the driver resolves the options to, or null when it refuses the URL
//   error    its refusal: the messages from the thrown exception down to its cause
//   offered  what the driver does first at a server that offers TLS: "tls", "login" (without TLS) or "refused"
//   plain    the same at a server that does not
//   options  the settings that go with TLS or with the password, as the driver resolved them (those set)
// The two servers here are scripted: a greeting, then the kind of the client's first packet.
// Keycloak hands the driver user and password as properties, so does this.
// Run on a host with a JDK: javac -cp <mysql jar>:<mariadb jar> TlsOptions.java &&
//   java -cp <mysql jar>:<mariadb jar>:. TlsOptions corpus.txt > golden.jsonl
// Corpus line: <vendor>|<query as written after the database, with its leading ?, or empty>
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;

public class TlsOptions {
    static String esc(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 32) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static Properties login() {
        Properties p = new Properties();
        p.setProperty("user", "test");
        p.setProperty("password", "test");
        return p;
    }

    static final int SSL = 0x0800;

    /** A server that greets, takes one packet and closes. */
    static class Server implements AutoCloseable {
        final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final boolean tls;
        volatile String first;

        Server(boolean tls) throws IOException {
            this.tls = tls;
            Thread t = new Thread(this::run);
            t.setDaemon(true);
            t.start();
        }

        void run() {
            while (!socket.isClosed()) {
                try (Socket s = socket.accept()) {
                    s.setSoTimeout(5000);
                    s.getOutputStream().write(greeting());
                    s.getOutputStream().flush();
                    InputStream in = s.getInputStream();
                    byte[] head = in.readNBytes(4);
                    if (head.length < 4) continue;
                    int length = (head[0] & 255) | (head[1] & 255) << 8 | (head[2] & 255) << 16;
                    byte[] body = in.readNBytes(length);
                    int capabilities = (body[0] & 255) | (body[1] & 255) << 8;
                    first = length == 32 && (capabilities & SSL) != 0 ? "tls" : "login";
                } catch (IOException e) {
                    // the next connection
                }
            }
        }

        byte[] greeting() throws IOException {
            int capabilities = 0x0001 | 0x0008 | 0x0200 | 0x2000 | 0x8000 | 0x080000 | (tls ? SSL : 0);
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            b.write(10);
            b.write("8.4.0\0".getBytes());
            b.write(new byte[] {1, 0, 0, 0});
            b.write("abcdefgh\0".getBytes());
            b.write(new byte[] {(byte) capabilities, (byte) (capabilities >> 8), 45, 2, 0});
            b.write(new byte[] {(byte) (capabilities >> 16), (byte) (capabilities >> 24), 21});
            b.write(new byte[10]);
            b.write("ijklmnopqrst\0".getBytes());
            b.write("mysql_native_password\0".getBytes());
            byte[] body = b.toByteArray();
            ByteArrayOutputStream packet = new ByteArrayOutputStream();
            packet.write(new byte[] {(byte) body.length, (byte) (body.length >> 8), 0, 0});
            packet.write(body);
            return packet.toByteArray();
        }

        public void close() throws IOException {
            socket.close();
        }
    }

    static String first(String vendor, String query, boolean tls) throws Exception {
        try (Server server = new Server(tls)) {
            String url = "jdbc:" + vendor + "://127.0.0.1:" + server.socket.getLocalPort() + "/kc" + query;
            java.sql.Driver driver =
                vendor.equals("mysql") ? new com.mysql.cj.jdbc.Driver() : new org.mariadb.jdbc.Driver();
            try {
                driver.connect(url, login()).close();
            } catch (Throwable t) {
                // what was sent is the answer
            }
            return server.first == null ? "refused" : server.first;
        }
    }

    static final String[] MYSQL = {
        "trustCertificateKeyStoreUrl", "trustCertificateKeyStorePassword", "trustCertificateKeyStoreType",
        "fallbackToSystemTrustStore", "clientCertificateKeyStoreUrl", "clientCertificateKeyStorePassword",
        "clientCertificateKeyStoreType", "fallbackToSystemKeyStore", "tlsVersions", "tlsCiphersuites",
        "allowPublicKeyRetrieval", "serverRSAPublicKeyFile",
    };

    static final String[] MARIADB = {
        "trustStore", "trustStorePassword", "trustStoreType", "fallbackToSystemTrustStore", "serverSslCert", "keyStore",
        "keyStorePassword", "keyStoreType", "fallbackToSystemKeyStore", "enabledSslProtocolSuites",
        "enabledSslCipherSuites", "allowPublicKeyRetrieval", "serverRsaPublicKeyFile",
    };

    static String resolve(String vendor, String query, Map<String, String> options) throws Exception {
        String url = "jdbc:" + vendor + "://127.0.0.1:3306/kc" + query;
        if (vendor.equals("mysql")) {
            var host = com.mysql.cj.conf.ConnectionUrl.getConnectionUrlInstance(url, login()).getMainHost();
            var set = new com.mysql.cj.jdbc.JdbcPropertySetImpl();
            set.initializeProperties(host.exposeAsProperties());
            for (String name : MYSQL) {
                var p = set.getProperty(name);
                if (p.isExplicitlySet() && p.getValue() != null) options.put(name, String.valueOf(p.getValue()));
            }
            return String.valueOf(set.getProperty("sslMode").getValue());
        }
        var conf = org.mariadb.jdbc.Configuration.parse(url, login());
        var defaults = org.mariadb.jdbc.Configuration.parse("jdbc:mariadb://127.0.0.1:3306/kc", login());
        for (String name : MARIADB) {
            var getter = org.mariadb.jdbc.Configuration.class.getMethod(name);
            Object value = getter.invoke(conf);
            if (value != null && !value.equals(getter.invoke(defaults))) options.put(name, String.valueOf(value));
        }
        return conf.sslMode().name();
    }

    public static void main(String[] a) throws Exception {
        java.util.logging.LogManager.getLogManager().reset();
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            int bar = line.indexOf('|');
            String vendor = line.substring(0, bar);
            String query = line.substring(bar + 1);
            Map<String, String> options = new TreeMap<>();
            StringBuilder out = new StringBuilder("{\"vendor\":" + esc(vendor) + ",\"query\":" + esc(query));
            try {
                out.append(",\"mode\":" + esc(resolve(vendor, query, options)));
            } catch (Throwable t) {
                out.append(",\"mode\":null,\"error\":[");
                for (Throwable c = t; c != null; c = c.getCause())
                    out.append(c == t ? "" : ",").append(esc(String.valueOf(c.getMessage())));
                out.append("]");
            }
            out.append(",\"offered\":" + esc(first(vendor, query, true)));
            out.append(",\"plain\":" + esc(first(vendor, query, false)));
            out.append(",\"options\":{");
            String comma = "";
            for (var e : options.entrySet()) {
                out.append(comma).append(esc(e.getKey())).append(":").append(esc(e.getValue()));
                comma = ",";
            }
            System.out.println(out.append("}}"));
        }
    }
}
