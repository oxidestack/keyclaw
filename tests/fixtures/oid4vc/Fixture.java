// Records the oid4vc LD fixtures from the oracle's own classes: Ed255192018Suite.transform's N-Quads
// and getSignature's signer input (SHA-256 of the N-Quads) for fixed credentials, plus the credential as
// JsonSerialization.mapper writes it. Run with the 26.5.3 image's jars and any JDK 21+:
//   cid=$(docker create quay.io/keycloak/keycloak:26.5.3); docker cp $cid:/opt/keycloak/lib/lib ./lib; docker rm $cid
//   java -cp 'lib/boot/*:lib/main/*' Fixture.java <out dir>
// Titanium's HttpLoader fetches https://www.w3.org/2018/credentials/v1 while it runs (network needed).
import java.lang.reflect.Method;
import java.net.URI;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.protocol.oid4vc.issuance.signing.vcdm.Ed255192018Suite;
import org.keycloak.protocol.oid4vc.model.CredentialSubject;
import org.keycloak.protocol.oid4vc.model.VerifiableCredential;
import org.keycloak.util.JsonSerialization;

// Prints, per case: the credential as JsonSerialization.mapper writes it, the N-Quads Ed255192018Suite.transform
// produces, and getSignature's input to the signer (SHA-256 of the N-Quads).
public class Fixture {
    static VerifiableCredential vc(Map<String, Object> claims, boolean dated) {
        VerifiableCredential c = new VerifiableCredential();
        c.setId(URI.create("uri:uuid:6a7e3a5c-1b51-4f4e-9d3d-2f1f0b8a6c01"));
        c.setContext(List.of("https://www.w3.org/2018/credentials/v1"));
        c.setType(List.of("VerifiableCredential"));
        c.setIssuer(URI.create("did:web:test.org"));
        c.setExpirationDate(Instant.ofEpochSecond(1795996800L));
        if (dated) c.setIssuanceDate(Instant.ofEpochSecond(10));
        CredentialSubject s = new CredentialSubject();
        claims.forEach(s::setClaims);
        c.setCredentialSubject(s);
        return c;
    }
    public static void main(String[] a) throws Exception {
        Map<String, VerifiableCredential> cases = new LinkedHashMap<>();
        cases.put("no-claims", vc(Map.of(), false));
        Map<String, Object> basic = new LinkedHashMap<>();
        basic.put("id", "uri:uuid:0c1f2e3d-4b5a-4968-8778-695a4b3c2d1e");
        basic.put("test", "test");
        basic.put("arrayClaim", List.of("a", "b", "c"));
        cases.put("claims", vc(basic, false));
        Map<String, Object> dated = new LinkedHashMap<>(basic);
        dated.put("issuanceDate", Instant.ofEpochSecond(10));
        cases.put("dated", vc(dated, true));
        VerifiableCredential ev = vc(Map.of(), true);
        ev.setAdditionalProperties("evidence", List.of(Map.of("type", List.of("https://example.org/A")), Map.of("type", List.of("https://example.org/A"))));
        ev.setAdditionalProperties("credentialStatus", Map.of("id", "https://example.org/status#1", "type", "https://example.org/S"));
        cases.put("blank-nodes", ev);
        SignatureSignerContext echo = new SignatureSignerContext() {
            public String getKid() { return "k"; }
            public String getAlgorithm() { return "EdDSA"; }
            public String getHashAlgorithm() { return "SHA-256"; }
            public byte[] sign(byte[] data) { return data; }
        };
        Ed255192018Suite suite = new Ed255192018Suite(echo);
        Method t = Ed255192018Suite.class.getDeclaredMethod("transform", VerifiableCredential.class);
        t.setAccessible(true);
        String dir = a[0];
        for (var e : cases.entrySet()) {
            String json = JsonSerialization.mapper.writeValueAsString(e.getValue());
            byte[] nq = (byte[]) t.invoke(suite, e.getValue());
            byte[] hash = suite.getSignature(e.getValue());
            java.nio.file.Files.writeString(java.nio.file.Path.of(dir, e.getKey() + ".json"), json);
            java.nio.file.Files.write(java.nio.file.Path.of(dir, e.getKey() + ".nq"), nq);
            java.nio.file.Files.writeString(java.nio.file.Path.of(dir, e.getKey() + ".sha256"), HexFormat.of().formatHex(hash) + "\n");
            System.out.println(e.getKey() + " " + HexFormat.of().formatHex(hash));
        }
    }
}
