// JCA peer for the RFC 10073 raw public key and signature exchange.
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.HexFormat;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

class CompositeInterop {
    private static final String ALGORITHM = "MLDSA65-Ed25519-SHA512";
    private static final ASN1ObjectIdentifier OID = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.48");

    public static void main(String[] args) throws Exception {
        var provider = new BouncyCastleProvider();
        String version = provider.getVersionStr();
        if (!version.equals(args[0])) {
            throw new IllegalStateException(
                    "expected Bouncy Castle " + args[0] + ", found " + version);
        }
        Security.addProvider(provider);
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        var hex = HexFormat.of();
        byte[] message = hex.parseHex(input.readLine());
        var context = new ContextParameterSpec(hex.parseHex(input.readLine()));
        byte[] publicKey = hex.parseHex(input.readLine());
        byte[] signature = hex.parseHex(input.readLine());

        var spki = new SubjectPublicKeyInfo(new AlgorithmIdentifier(OID), publicKey);
        var keySpec = new X509EncodedKeySpec(spki.getEncoded());
        var qaKey = KeyFactory.getInstance(ALGORITHM, provider).generatePublic(keySpec);
        var verifier = Signature.getInstance(ALGORITHM, provider);
        verifier.initVerify(qaKey);
        verifier.setParameter(context);
        verifier.update(message);
        if (!verifier.verify(signature)) {
            throw new IllegalStateException("Bouncy Castle rejected the QuantAegis signature");
        }
        verifier.update(new byte[] { 0 });
        if (verifier.verify(signature)) {
            throw new IllegalStateException("Bouncy Castle accepted a changed message");
        }

        var pair = KeyPairGenerator.getInstance(ALGORITHM, provider).generateKeyPair();
        var signer = Signature.getInstance(ALGORITHM, provider);
        signer.initSign(pair.getPrivate());
        signer.setParameter(context);
        signer.update(message);
        var peerSpki = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        if (!peerSpki.getAlgorithm().getAlgorithm().equals(OID)
                || peerSpki.getAlgorithm().getParameters() != null) {
            throw new IllegalStateException("unexpected RFC 10073 algorithm identifier");
        }
        System.out.println(version);
        System.out.println(hex.formatHex(peerSpki.getPublicKeyData().getOctets()));
        System.out.println(hex.formatHex(signer.sign()));
    }
}
