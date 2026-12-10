package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Pattern;

final class JarPublisher {
    private static final Pattern SIGNATURE_METADATA = Pattern.compile(
        "META-INF/(MANIFEST\\.MF|[^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)");
    private static final String CODE_SIGNING = "1.3.6.1.5.5.7.3.3";

    private JarPublisher() {}

    static void verify(Path path, String fingerprint) throws IOException {
        var trusted = new HashSet<X509Certificate>();
        int signed = 0;
        try (var jar = new JarFile(path.toFile(), true)) {
            checkEntries(jar);
            byte[] buffer = new byte[65536];
            var entries = jar.entries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                String name = entry.getName();
                if (entry.isDirectory() || signatureMetadata(name)) continue;
                try (var input = jar.getInputStream(entry)) {
                    long size = 0;
                    for (int read; (read = input.read(buffer)) != -1;) {
                        size += read;
                        if (size > entry.getSize()) throw new IOException("Invalid expanded entry size: " + name);
                    }
                    if (size != entry.getSize()) throw new IOException("Invalid expanded entry size: " + name);
                }
                if (!signedByPublisher(entry, fingerprint, trusted))
                    throw new IOException("JAR entry is unsigned or signed by another publisher: " + name);
                signed++;
            }
            if (signed == 0) throw new IOException("JAR contains no signed payload entries");
        } catch (SecurityException | CertificateException failure) {
            throw new IOException("JAR publisher verification failed: " + failure.getMessage(), failure);
        }
    }

    private static void checkEntries(JarFile jar) throws IOException {
        Archive.checkEntryCount(jar.size(), 0);
        var seen = new HashSet<String>();
        long total = 0;
        long metadataBytes = 0;
        var entries = jar.entries();
        while (entries.hasMoreElements()) {
            var entry = entries.nextElement();
            String name = entry.getName();
            Archive.checkName(name);
            if (!seen.add(name)) throw new IOException("Duplicate JAR entry: " + name);
            Archive.checkExpandedSize(name, entry.getSize(), total);
            total += entry.getSize();
            if (signatureMetadata(name)) {
                metadataBytes += entry.getSize();
                if (metadataBytes > 8L * 1024 * 1024) throw new IOException("JAR signing metadata exceeds 8 MiB");
            }
        }
    }

    private static boolean signatureMetadata(String name) {
        return SIGNATURE_METADATA.matcher(name.toUpperCase(Locale.ROOT)).matches();
    }

    private static boolean signedByPublisher(JarEntry entry, String fingerprint, HashSet<X509Certificate> trusted)
            throws CertificateException {
        var signers = entry.getCodeSigners();
        if (signers == null) return false;
        for (var signer : signers) {
            var certificates = signer.getSignerCertPath().getCertificates();
            if (certificates.isEmpty() || !(certificates.getFirst() instanceof X509Certificate leaf)) continue;
            if (trusted.contains(leaf)) return true;
            if (!HexFormat.of().formatHex(Archive.sha256().digest(leaf.getEncoded())).equals(fingerprint)) continue;
            leaf.checkValidity();
            boolean[] usage = leaf.getKeyUsage();
            if (usage != null && (usage.length == 0 || !usage[0]))
                throw new CertificateException("Publisher certificate lacks digital signature key usage");
            var extended = leaf.getExtendedKeyUsage();
            if (extended != null && !extended.contains(CODE_SIGNING) && !extended.contains("2.5.29.37.0"))
                throw new CertificateException("Publisher certificate lacks code signing key usage");
            trusted.add(leaf);
            return true;
        }
        return false;
    }
}
