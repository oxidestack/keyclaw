// Writes these fixtures with upstream's own CryptoKeyStore (keycloak-test-framework-core 26.5.3, JDK 21, BC 1.82); the
// docker command is in src/crypto/keystore/mod.rs. Output: <format>-<key>.<ext>, and <name>.expected with the
// certificate's public key and the certificate as KeystoreInfo holds them.
import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.common.crypto.FipsMode;
import org.keycloak.common.util.CertificateUtils;
import org.keycloak.common.util.KeystoreUtil.KeystoreFormat;
import org.keycloak.crypto.Algorithm;
import org.keycloak.testframework.crypto.CryptoHelper;
import org.keycloak.testframework.crypto.KeystoreInfo;
import org.keycloak.tests.utils.KeyUtils;

public class Gen {
    static File out = new File("/out");
    static void save(String name, KeystoreInfo info) throws Exception {
        File f = new File(out, name + "." + info.getKeystoreFile().getName().replaceAll(".*\\.", ""));
        java.nio.file.Files.copy(info.getKeystoreFile().toPath(), f.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        if (info.getCertificateInfo() != null) {
            try (PrintWriter w = new PrintWriter(new File(out, name + ".expected"))) {
                w.println(info.getCertificateInfo().getPublicKey());
                w.println(info.getCertificateInfo().getCertificate());
            }
        }
        System.out.println("wrote " + f);
    }
    public static void main(String[] a) throws Exception {
        CryptoIntegration.init(Gen.class.getClassLoader());
        for (Provider p : Security.getProviders()) System.out.println("provider " + p.getName());
        var ks = new CryptoHelper(FipsMode.DISABLED).keystore();
        File tmp = new File("/tmp/gen"); tmp.mkdirs();
        for (KeystoreFormat f : KeystoreFormat.values()) {
            String n = f.name().toLowerCase();
            save(n + "-rsa", ks.generateKeystore(tmp, f, "keyalias", "password", "password"));
            Thread.sleep(2);
            save(n + "-ec", ks.generateKeystore(tmp, f, "keyalias", "password", "password", KeyUtils.generateECKey(Algorithm.ES256)));
            Thread.sleep(2);
            save(n + "-ed25519", ks.generateKeystore(tmp, f, "keyalias", "password", "password", KeyUtils.generateEdDSAKey(Algorithm.Ed25519)));
            Thread.sleep(2);
            save(n + "-rsa-keypw", ks.generateKeystore(tmp, f, "keyalias", "password", "keypassword"));
            Thread.sleep(2);
        }
        save("bcfks-aes", ks.generateKeystore(tmp, KeystoreFormat.BCFKS, "keyalias", "password", "password", KeyUtils.generateSecretKey(Algorithm.AES, 256)));
        Thread.sleep(2);
        save("pkcs12-hmac", ks.generateKeystore(tmp, KeystoreFormat.PKCS12, "keyalias", "password", "password", KeyUtils.generateSecretKey(Algorithm.HS256, 256)));
        Thread.sleep(2);
        KeyPair kp = org.keycloak.common.util.KeyUtils.generateRsaKeyPair(2048);
        X509Certificate expired = CertificateUtils.generateV1SelfSignedCertificate(kp, "test", new BigInteger("1"), Date.from(Instant.now().minus(1, ChronoUnit.HOURS)));
        save("bcfks-rsa-expired", ks.generateKeystore(tmp, KeystoreFormat.BCFKS, "keyalias", "password", "password", kp.getPrivate(), expired));
        Thread.sleep(2);
        X509Certificate year = CertificateUtils.generateV1SelfSignedCertificate(kp, "test", new BigInteger("1"), Date.from(Instant.now().plus(3650, ChronoUnit.DAYS)));
        save("jks-rsa-long", ks.generateKeystore(tmp, KeystoreFormat.JKS, "keyalias", "password", "password", kp.getPrivate(), year));
    }
}
