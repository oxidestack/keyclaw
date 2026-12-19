import java.security.*;
import java.io.*;
import java.nio.file.*;
public class N {
  static String hex(byte[] b){ StringBuilder s=new StringBuilder(); for(byte x:b) s.append(String.format("%02x",x)); return s.toString(); }
  public static void main(String[] a) throws Exception {
    Security.insertProviderAt(new org.bouncycastle.jce.provider.BouncyCastleProvider(), 1);
    final SecureRandom inner = SecureRandom.getInstance("SHA1PRNG"); inner.setSeed(a[1].getBytes());
    final ByteArrayOutputStream rec = new ByteArrayOutputStream();
    SecureRandom r = new SecureRandom() { public void nextBytes(byte[] b) { inner.nextBytes(b); rec.write(b, 0, b.length); } };
    KeyPairGenerator g = KeyPairGenerator.getInstance("NTRU");
    g.initialize(org.bouncycastle.pqc.jcajce.spec.NTRUParameterSpec.ntruhps2048509, r);
    KeyPair kp = g.generateKeyPair();
    String s = "random " + hex(rec.toByteArray()) + "\npkcs8 " + hex(kp.getPrivate().getEncoded()) + "\nspki " + hex(kp.getPublic().getEncoded()) + "\n";
    Files.writeString(Paths.get(a[0]), s);
  }
}
