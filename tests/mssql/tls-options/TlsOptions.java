// What mssql-jdbc 13.2.1, the driver of the oracle (Keycloak 26.5.3), does with the TLS options of a URL. For each corpus
// line, one line of golden.jsonl: what came to a listener that answers the pre-login with each ENCRYPTION value, "off",
// "on", "none" (no TLS there) and "required":
//   null (nothing behind the pre-login), "plain" (the login without TLS), "refused" (the client refused the certificate)
//   or "taken" (the login inside TLS)
// and the first message of the exception of the last one, its connection id left out. A client that starts with TLS
// (encrypt=strict) gets TLS from all of them.
// The listener presents by_ca.pem of tests/fixtures/trust-anchors. In a line, {trust} and {other} are trust stores that
// hold its CA and another one, {absent} is a file that does not exist.
// Run from the repository's root, on a host with a JDK, with by_ca.pem as a PKCS12 file (password "password"):
//   java -cp <jar> tests/mssql/tls-options/TlsOptions.java <p12> tests/mssql/tls-options/corpus.txt > golden.jsonl
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.util.*;
import javax.net.ssl.*;

public class TlsOptions {
    static String esc(String s) {
        return s == null ? "null"
            : "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\t", "\\t") + "\"";
    }

    /** TLS records inside TDS pre-login packets during the handshake, bare after it. */
    static class Wrapped extends Socket {
        final Socket inner;
        final PushbackInputStream in;
        int left;

        Wrapped(Socket inner, PushbackInputStream in) {
            this.inner = inner;
            this.in = in;
        }

        public boolean isConnected() {
            return true;
        }

        public InputStream getInputStream() {
            return new InputStream() {
                public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) < 0 ? -1 : one[0] & 255;
                }

                public int read(byte[] b, int off, int len) throws IOException {
                    if (left == 0) {
                        int first = in.read();
                        if (first < 0) return -1;
                        if (first == 0x12) {
                            byte[] head = in.readNBytes(7);
                            left = ((head[1] & 255) << 8 | head[2] & 255) - 8;
                        } else {
                            in.unread(first);
                            return in.read(b, off, len);
                        }
                    }
                    int n = in.read(b, off, Math.min(len, left));
                    left -= Math.max(n, 0);
                    return n;
                }
            };
        }

        public OutputStream getOutputStream() {
            return new OutputStream() {
                public void write(int b) throws IOException {
                    write(new byte[] {(byte) b}, 0, 1);
                }

                public void write(byte[] b, int off, int len) throws IOException {
                    int size = len + 8;
                    byte[] packet = new byte[size];
                    packet[0] = 0x12;
                    packet[1] = 1;
                    packet[2] = (byte) (size >> 8);
                    packet[3] = (byte) size;
                    System.arraycopy(b, off, packet, 8, len);
                    inner.getOutputStream().write(packet);
                }
            };
        }

        public void close() throws IOException {
            inner.close();
        }
    }

    static class Listener implements AutoCloseable {
        final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final SSLContext context;
        final int encryption;
        volatile String got;

        Listener(SSLContext context, int encryption) throws IOException {
            this.context = context;
            this.encryption = encryption;
            Thread t = new Thread(this::run);
            t.setDaemon(true);
            t.start();
        }

        void run() {
            while (!socket.isClosed()) {
                try (Socket s = socket.accept()) {
                    s.setSoTimeout(5000);
                    serve(s);
                } catch (IOException e) {
                    // the next connection
                }
            }
        }

        void tls(Socket under, InputStream consumed, boolean tls12) throws IOException {
            got = "refused";
            SSLSocket tls = (SSLSocket) (consumed == null
                ? context.getSocketFactory().createSocket(under, "localhost", 1, true)
                : context.getSocketFactory().createSocket(under, consumed, true));
            tls.setUseClientMode(false);
            if (tls12) tls.setEnabledProtocols(new String[] {"TLSv1.2"});
            if (tls.getInputStream().read() >= 0) got = "taken";
        }

        void serve(Socket s) throws IOException {
            PushbackInputStream in = new PushbackInputStream(s.getInputStream(), 1);
            int first = in.read();
            if (first < 0) return;
            if (first == 0x16) {
                tls(s, new ByteArrayInputStream(new byte[] {(byte) first}), false);
                return;
            }
            byte[] head = in.readNBytes(7);
            in.readNBytes(((head[1] & 255) << 8 | head[2] & 255) - 8);
            byte[] answer = {0, 0, 11, 0, 6, 1, 0, 17, 0, 1, (byte) 0xff, 16, 0, 0x10, 0, 0, 0, (byte) encryption};
            byte[] packet = new byte[answer.length + 8];
            packet[0] = 4;
            packet[1] = 1;
            packet[3] = (byte) packet.length;
            System.arraycopy(answer, 0, packet, 8, answer.length);
            s.getOutputStream().write(packet);
            first = in.read();
            if (first < 0) return;
            if (first == 0x10) {
                got = "plain";
                return;
            }
            in.unread(first);
            tls(new Wrapped(s, in), null, true);
        }

        public void close() throws IOException {
            socket.close();
        }
    }

    public static void main(String[] a) throws Exception {
        java.util.logging.LogManager.getLogManager().reset();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(a[0])) {
            keys.load(in, "password".toCharArray());
        }
        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(keys, "password".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(factory.getKeyManagers(), null, null);
        String[] names = {"off", "on", "none", "required"};
        for (String line : Files.readAllLines(Path.of(a[1]))) {
            if (line.startsWith("#")) continue;
            StringBuilder out = new StringBuilder("{\"properties\":" + esc(line));
            String error = null;
            for (int encryption = 0; encryption < 4; encryption++) {
                try (Listener listener = new Listener(context, encryption)) {
                    String url = "jdbc:sqlserver://localhost:" + listener.socket.getLocalPort() + line
                        .replace("{trust}", "tests/fixtures/trust-anchors/trust.p12")
                        .replace("{other}", "tests/fixtures/server-names/trust.p12")
                        .replace("{absent}", "tests/fixtures/absent.p12");
                    Properties p = new Properties();
                    p.setProperty("user", "u");
                    p.setProperty("password", "p");
                    p.setProperty("loginTimeout", "3");
                    p.setProperty("connectRetryCount", "0");
                    try {
                        new com.microsoft.sqlserver.jdbc.SQLServerDriver().connect(url, p).close();
                    } catch (Throwable t) {
                        error = String.valueOf(t.getMessage()).replaceAll(" ClientConnectionId:.*", "")
                            .replaceAll("port \\d+", "port -");
                    }
                    Thread.sleep(20);
                    out.append(",\"" + names[encryption] + "\":" + esc(listener.got));
                }
            }
            System.out.println(out.append(",\"error\":" + esc(error) + "}"));
        }
    }
}
