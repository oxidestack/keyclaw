import java.security.*;
import java.util.*;
import java.nio.file.*;
public class V {
  static String hex(byte[] b){ StringBuilder s=new StringBuilder(); for(byte x:b) s.append(String.format("%02x",x)); return s.toString(); }
  public static void main(String[] a) throws Exception {
    Security.insertProviderAt(new org.bouncycastle.jce.provider.BouncyCastleProvider(), 1);
    byte[] msg = "eyJhbGciOiJFZERTQSJ9.eyJ0ZXN0IjoxfQ".getBytes("US-ASCII");
    Path out = Paths.get(a[0]);
    Files.createDirectories(out);
    for (int i = 1; i < a.length; i++) {
      String n = a[i];
      KeyPair kp = KeyPairGenerator.getInstance(n).generateKeyPair();
      StringBuilder s = new StringBuilder();
      s.append("name ").append(n).append('\n');
      s.append("pkcs8 ").append(hex(kp.getPrivate().getEncoded())).append('\n');
      s.append("spki ").append(hex(kp.getPublic().getEncoded())).append('\n');
      s.append("msg ").append(hex(msg)).append('\n');
      try {
        Signature sig = Signature.getInstance(n);
        sig.initSign(kp.getPrivate()); sig.update(msg); byte[] s1 = sig.sign();
        s.append("sig ").append(hex(s1)).append('\n');
        sig.initSign(kp.getPrivate()); sig.update(msg); byte[] s2 = sig.sign();
        s.append("sig2 ").append(hex(s2)).append('\n');
        s.append("pkcs8after ").append(hex(kp.getPrivate().getEncoded())).append('\n');
        Signature v = Signature.getInstance(n); v.initVerify(kp.getPublic()); v.update(msg);
        s.append("verify ").append(v.verify(s1)).append('\n');
      } catch (Exception e) { s.append("sigerr ").append(e).append("\n"); e.printStackTrace(); }
      Files.writeString(out.resolve(n + ".txt"), s.toString());
      System.out.println(n + " ok");
    }
  }
}
