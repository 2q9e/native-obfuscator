package dev.nativeobfuscator.translate;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/** Known-answer test: RFC 8439 section A.2 (counter 1, 114-byte message). */
public final class ChaChaVector {
    public static void main(String[] arguments) {
        if (arguments.length != 0) {
            System.out.print(MethodCompiler.runtimeSupport(true, null, null));
            return;
        }
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) key[i] = (byte) i;
        byte[] nonce = HexFormat.of().parseHex("000000000000004a00000000");
        byte[] plain = ("Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
            + "for the future, sunscreen would be it.").getBytes(StandardCharsets.US_ASCII);
        byte[] expected = HexFormat.of().parseHex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                + "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                + "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                + "5af90bbf74a35be6b40b8eedf2785e42874d");
        byte[] actual = NativeStrings.crypt(key, nonce, plain);
        if (!Arrays.equals(expected, actual))
            throw new AssertionError("ChaCha20 output differs from RFC 8439 A.2: "
                + HexFormat.of().formatHex(actual));
        byte[] zeros = new byte[64];
        byte[] block = HexFormat.of().parseHex(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                + "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
        byte[] blockNonce = HexFormat.of().parseHex("000000090000004a00000000");
        if (!Arrays.equals(block, NativeStrings.crypt(key, blockNonce, zeros)))
            throw new AssertionError("ChaCha20 output differs from RFC 8439 2.3.2");
        byte[] site = {0, 1};
        var aa = NativeStrings.material("Example#Aa()V", "test", 1, 42, site);
        var bb = NativeStrings.material("Example#BB()V", "test", 1, 42, site);
        if ("Example#Aa()V".hashCode() != "Example#BB()V".hashCode()
            || Arrays.equals(aa.key(), bb.key()) || Arrays.equals(aa.nonce(), bb.nonce()))
            throw new AssertionError("Full method identity must separate hash collisions");
        var otherIndex = NativeStrings.material("Example#Aa()V", "test", 2, 42, site);
        if (Arrays.equals(aa.key(), otherIndex.key()) || Arrays.equals(aa.nonce(), otherIndex.nonce()))
            throw new AssertionError("Repeated literals must have distinct site material");
        System.out.println("ChaCha20 matched RFC 8439 A.2 (" + actual.length + " bytes)");
    }
}
