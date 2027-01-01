package dev.nativeobfuscator;

import com.google.gson.Gson;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

final class ArtifactAttestation {
    private static final int FORMAT_VERSION = 1;
    private static final int SIDECAR_LIMIT = 4096;
    private static final int PEM_LIMIT = 8192;
    private static final byte[] DOMAIN = "native-obfuscator:artifact-attestation:v1\0"
        .getBytes(StandardCharsets.US_ASCII);
    private static final String ALGORITHM = "Ed25519";
    private static final HexFormat HEX = HexFormat.of();

    private ArtifactAttestation() {}

    record Result(long bytes, String sha256) {}

    private record Document(int formatVersion, long bytes, String sha256, String signature) {}

    static Result sign(Path jar, Path output, Path privateKey) throws IOException {
        jar = regularFile(jar, "Artifact");
        privateKey = regularFile(privateKey, "Private key");
        output = output.toAbsolutePath().normalize();
        checkDistinct(jar, privateKey);
        checkOutput(output, jar, privateKey);

        byte[] key = readPem(privateKey, "PRIVATE KEY");
        Result artifact;
        byte[] signature;
        try {
            var signer = Signature.getInstance(ALGORITHM);
            signer.initSign(KeyFactory.getInstance(ALGORITHM).generatePrivate(new PKCS8EncodedKeySpec(key)));
            artifact = digest(jar);
            signer.update(payload(artifact));
            signature = signer.sign();
        } catch (GeneralSecurityException failure) {
            throw new IOException("Could not sign with the Ed25519 private key", failure);
        } finally {
            Arrays.fill(key, (byte) 0);
        }

        var sidecar = new Document(FORMAT_VERSION, artifact.bytes(), artifact.sha256(),
            Base64.getEncoder().encodeToString(signature));
        Path temporary = Files.createTempFile(output.getParent(), ".native-obfuscator-attest-", ".json");
        try {
            Files.writeString(temporary, new Gson().toJson(sidecar) + "\n", StandardCharsets.UTF_8);
            checkOutput(output, jar, privateKey);
            Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
        return artifact;
    }

    static Result verify(Path jar, Path attestation, Path publicKey) throws IOException {
        return verify(jar, attestation, publicKey, null);
    }

    static Result verify(Path jar, Path attestation, Path publicKey, String pinnedHash) throws IOException {
        jar = regularFile(jar, "Artifact");
        Result expected = verifyStatement(jar, attestation, publicKey);
        requirePin(expected, pinnedHash);
        return requireMatch(expected, digest(jar));
    }

    record Trust(List<Path> attestations, List<Path> publicKeys, int threshold) {
        private static final int LIMIT = 16;

        Trust {
            attestations = List.copyOf(attestations);
            publicKeys = List.copyOf(publicKeys);
            if (threshold < 1 || threshold > publicKeys.size() || threshold > attestations.size()
                    || publicKeys.size() > LIMIT || attestations.size() > LIMIT)
                throw new IllegalArgumentException("The signature threshold must be met by 1 to 16 keys and attestations");
        }

        Result verify(Path artifact) throws IOException {
            if (attestations.size() == 1 && publicKeys.size() == 1)
                return verifyStatement(artifact, attestations.getFirst(), publicKeys.getFirst());
            try {
                var files = new HashSet<Path>();
                var keys = new HashSet<PublicKey>();
                for (Path path : publicKeys) {
                    Path key = regularFile(path, "Public key");
                    checkDistinct(artifact, key);
                    files.add(key);
                    if (!keys.add(readPublicKey(key))) throw new IOException("Duplicate trusted public key");
                }
                var approved = new HashSet<PublicKey>();
                var signatures = new HashSet<String>();
                Result expected = null;
                for (Path path : attestations) {
                    Path sidecar = regularFile(path, "Attestation");
                    checkDistinct(artifact, sidecar);
                    if (!files.add(sidecar)) throw new IOException("Duplicate public key or attestation path");
                    var document = readDocument(sidecar);
                    var identity = new Result(document.bytes(), document.sha256());
                    if (expected != null && !expected.equals(identity))
                        throw new IOException("Attestations describe different artifacts");
                    expected = identity;
                    if (!signatures.add(document.signature())) continue;
                    for (PublicKey key : keys) {
                        if (!approved.contains(key) && verifies(key, identity, document.signature())) {
                            approved.add(key);
                            break;
                        }
                    }
                }
                if (approved.size() < threshold)
                    throw new IOException("Attestation signature threshold was not met by distinct trusted keys");
                return expected;
            } catch (GeneralSecurityException failure) {
                throw new IOException("Could not verify the Ed25519 attestation signatures", failure);
            }
        }
    }

    static Result verifyAndCopy(Path jar, Trust trust, String pinnedHash, Path snapshot, long limit)
            throws IOException {
        jar = regularFile(jar, "Artifact");
        Result expected = trust.verify(jar);
        requirePin(expected, pinnedHash);
        if (expected.bytes() > limit) throw new IOException("Attested artifact exceeds the snapshot size limit");
        return copyVerified(jar, expected, snapshot);
    }

    static Result copyVerified(Path jar, Result expected, Path snapshot) throws IOException {
        jar = regularFile(jar, "Artifact");
        Archive.checkFileSize(expected.bytes());
        if (Files.size(jar) != expected.bytes())
            throw new IOException("Artifact SHA-256 or length does not match its attestation");
        var digest = Archive.sha256();
        long size = 0;
        try (var input = Files.newInputStream(jar, LinkOption.NOFOLLOW_LINKS);
             var output = Files.newOutputStream(snapshot, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            byte[] buffer = new byte[65536];
            for (int count; (count = input.read(buffer)) != -1;) {
                size += count;
                if (size > expected.bytes())
                    throw new IOException("Artifact SHA-256 or length does not match its attestation");
                output.write(buffer, 0, count);
                digest.update(buffer, 0, count);
            }
        }
        return requireMatch(expected, new Result(size, HEX.formatHex(digest.digest())));
    }

    private static Result verifyStatement(Path jar, Path attestation, Path publicKey) throws IOException {
        attestation = regularFile(attestation, "Attestation");
        publicKey = regularFile(publicKey, "Public key");
        checkDistinct(jar, attestation);
        checkDistinct(jar, publicKey);
        checkDistinct(attestation, publicKey);

        var document = readDocument(attestation);
        var expected = new Result(document.bytes(), document.sha256());
        try {
            if (!verifies(readPublicKey(publicKey), expected, document.signature()))
                throw new IOException("Attestation signature does not match the trusted public key");
        } catch (GeneralSecurityException failure) {
            throw new IOException("Could not verify the Ed25519 attestation signature", failure);
        }

        return expected;
    }

    private static PublicKey readPublicKey(Path path) throws IOException, GeneralSecurityException {
        byte[] encoded = readPem(path, "PUBLIC KEY");
        try {
            return KeyFactory.getInstance(ALGORITHM).generatePublic(new X509EncodedKeySpec(encoded));
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    private static boolean verifies(PublicKey key, Result artifact, String signature) throws GeneralSecurityException {
        var verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(key);
        verifier.update(payload(artifact));
        try {
            return verifier.verify(decodeBase64(signature));
        } catch (java.security.SignatureException invalid) {
            return false;
        }
    }

    private static Result requireMatch(Result expected, Result actual) throws IOException {
        if (actual.bytes() != expected.bytes() || !MessageDigest.isEqual(
                HEX.parseHex(actual.sha256()), HEX.parseHex(expected.sha256())))
            throw new IOException("Artifact SHA-256 or length does not match its attestation");
        return actual;
    }

    private static void requirePin(Result expected, String pinnedHash) throws IOException {
        if (pinnedHash != null && !pinnedHash.equals(expected.sha256()))
            throw new IOException("Attested artifact does not match the pinned release SHA-256");
    }

    static Result digest(Path path) throws IOException {
        return digest(path, Archive.FILE_SIZE_LIMIT);
    }

    static void verifyContents(Path path, Result expected) throws IOException {
        requireMatch(expected, digest(path, expected.bytes()));
    }

    private static Result digest(Path path, long limit) throws IOException {
        var before = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!before.isRegularFile()) throw new IOException("Artifact must be a regular file: " + path);
        Archive.checkFileSize(before.size());
        if (before.size() > limit) throw new IOException("Artifact exceeds its verified length: " + path);
        var digest = Archive.sha256();
        long size = 0;
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[65536];
            for (int count; (count = input.read(buffer)) != -1;) {
                size += count;
                if (size > before.size()) throw new IOException("Artifact changed while hashing: " + path);
                digest.update(buffer, 0, count);
            }
        }
        var after = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!after.isRegularFile() || size != before.size() || size != after.size()
            || !before.lastModifiedTime().equals(after.lastModifiedTime())
            || !Objects.equals(before.fileKey(), after.fileKey()))
            throw new IOException("Artifact changed while hashing: " + path);
        return new Result(size, HEX.formatHex(digest.digest()));
    }

    private static byte[] payload(Result artifact) {
        // Versioned domain, big-endian length, and raw SHA-256. Sidecar formatting is immaterial.
        return ByteBuffer.allocate(DOMAIN.length + Long.BYTES + 32)
            .put(DOMAIN).putLong(artifact.bytes()).put(HEX.parseHex(artifact.sha256())).array();
    }

    private static Document readDocument(Path path) throws IOException {
        var fields = new HashMap<String, String>();
        String json = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(readSmall(path, SIDECAR_LIMIT))).toString();
        try (var reader = new JsonReader(new StringReader(json))) {
            reader.setStrictness(Strictness.STRICT);
            reader.beginObject();
            while (reader.hasNext()) {
                String field = reader.nextName();
                JsonToken type = switch (field) {
                    case "formatVersion", "bytes" -> JsonToken.NUMBER;
                    case "sha256", "signature" -> JsonToken.STRING;
                    default -> throw new IOException("Unknown attestation field");
                };
                if (reader.peek() != type || fields.putIfAbsent(field, reader.nextString()) != null)
                    throw new IOException("Invalid or duplicate attestation field: " + field);
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT || fields.size() != 4)
                throw new IOException("Attestation must contain exactly four fields and no trailing data");
        } catch (IllegalStateException failure) {
            throw new IOException("Invalid attestation JSON", failure);
        }
        if (!Integer.toString(FORMAT_VERSION).equals(fields.get("formatVersion")))
            throw new IOException("Unsupported attestation format version");
        String size = fields.get("bytes");
        String hash = fields.get("sha256");
        String signature = fields.get("signature");
        if (!size.matches("0|[1-9][0-9]{0,18}") || !hash.matches("[0-9a-f]{64}"))
            throw new IOException("Invalid attestation length or SHA-256");
        try {
            long bytes = Long.parseLong(size);
            Archive.checkFileSize(bytes);
            if (decodeBase64(signature).length != 64) throw new IOException("Invalid Ed25519 signature length");
            return new Document(FORMAT_VERSION, bytes, hash, signature);
        } catch (IllegalArgumentException failure) {
            throw new IOException("Invalid attestation length or signature encoding", failure);
        }
    }

    private static byte[] readPem(Path path, String label) throws IOException {
        byte[] decoded = null;
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            decoded = readPem(input, label);
            return decoded;
        } catch (IOException failure) {
            // A close failure also prevents the caller from taking ownership.
            if (decoded != null) Arrays.fill(decoded, (byte) 0);
            throw failure;
        }
    }

    /** Returns a caller-owned buffer. Avoid immutable copies of the PEM body. */
    static byte[] readPem(InputStream input, String label) throws IOException {
        byte[] pem = new byte[PEM_LIMIT + 1];
        byte[] encoded = null;
        byte[] canonical = null;
        byte[] decoded = null;
        try {
            int end = input.readNBytes(pem, 0, pem.length);
            if (end > PEM_LIMIT) throw new IOException("File exceeds attestation input limit");
            int start = 0;
            while (start < end && Character.isWhitespace(pem[start])) start++;
            while (end > start && Character.isWhitespace(pem[end - 1])) end--;
            byte[] header = ("-----BEGIN " + label + "-----").getBytes(StandardCharsets.US_ASCII);
            byte[] footer = ("-----END " + label + "-----").getBytes(StandardCharsets.US_ASCII);
            if (end - start < header.length + footer.length + 3
                    || !Arrays.equals(pem, start, start + header.length, header, 0, header.length)
                    || !Arrays.equals(pem, end - footer.length, end, footer, 0, footer.length))
                throw new IOException("Expected an unencrypted Ed25519 " + label + " PEM file");
            start += header.length;
            end -= footer.length;
            if (pem[start] == '\r') start++;
            if (pem[start++] != '\n' || pem[end - 1] != '\n')
                throw new IOException("Expected a line break around the " + label + " PEM body");
            int size = 0;
            for (int i = start; i < end; i++)
                if (pem[i] != '\r' && pem[i] != '\n') pem[size++] = pem[i];
            if (size == 0) throw new IOException("Empty " + label + " PEM body");
            encoded = Arrays.copyOf(pem, size);
            decoded = Base64.getDecoder().decode(encoded);
            canonical = Base64.getEncoder().encode(decoded);
            if (!Arrays.equals(encoded, canonical)) throw new IOException("Noncanonical Base64 in " + label + " PEM file");
            byte[] result = decoded;
            decoded = null; // Transferred to the caller.
            return result;
        } catch (IllegalArgumentException invalid) {
            throw new IOException("Invalid Base64 in " + label + " PEM file");
        } finally {
            Arrays.fill(pem, (byte) 0);
            if (encoded != null) Arrays.fill(encoded, (byte) 0);
            if (canonical != null) Arrays.fill(canonical, (byte) 0);
            if (decoded != null) Arrays.fill(decoded, (byte) 0);
        }
    }

    private static byte[] decodeBase64(String text) {
        byte[] bytes = Base64.getDecoder().decode(text);
        if (!Base64.getEncoder().encodeToString(bytes).equals(text))
            throw new IllegalArgumentException("Noncanonical Base64");
        return bytes;
    }

    private static byte[] readSmall(Path path, int limit) throws IOException {
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(limit + 1);
            if (bytes.length > limit) throw new IOException("File exceeds attestation input limit: " + path);
            return bytes;
        }
    }

    private static Path regularFile(Path path, String name) throws IOException {
        Path absolute = path.toAbsolutePath().normalize();
        if (!Files.isRegularFile(absolute, LinkOption.NOFOLLOW_LINKS))
            throw new IOException(name + " must be a regular, non-symlink file: " + absolute);
        return absolute;
    }

    private static void checkDistinct(Path first, Path second) throws IOException {
        if (first.equals(second) || Files.isSameFile(first, second))
            throw new IOException("Artifact, attestation, and key must be distinct files");
    }

    private static void checkOutput(Path output, Path jar, Path key) throws IOException {
        if (output.getParent() == null || output.equals(jar) || output.equals(key))
            throw new IOException("Attestation output must be separate from the artifact and key");
        if (!Files.notExists(output, LinkOption.NOFOLLOW_LINKS)) {
            regularFile(output, "Attestation output");
            checkDistinct(output, jar);
            checkDistinct(output, key);
        }
    }
}
