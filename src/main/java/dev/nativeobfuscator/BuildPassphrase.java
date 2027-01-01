package dev.nativeobfuscator;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** Owns one build's input material. Callers only borrow it for the duration of the build. */
final class BuildPassphrase implements AutoCloseable {
    private static final int LIMIT = 4096;
    private transient byte[] material;

    private BuildPassphrase(byte[] bytes, int length) {
        var digest = Archive.sha256();
        digest.update(bytes, 0, length);
        material = digest.digest();
    }

    static BuildPassphrase resolve(String literal, String variable, Path file, InputStream stdin) throws IOException {
        int sources = (literal == null ? 0 : 1) + (variable == null ? 0 : 1)
            + (file == null ? 0 : 1) + (stdin == null ? 0 : 1);
        if (sources > 1) throw new IllegalArgumentException("Choose a single build key source");
        if (variable != null) {
            if (!variable.matches("[A-Za-z_][A-Za-z0-9_]*"))
                throw new IllegalArgumentException("--native-key-password-env must name an environment variable");
            String value = System.getenv(variable);
            if (value == null || value.isEmpty())
                throw new IllegalArgumentException("--native-key-password-env has no value");
            return fromLiteral(value);
        }
        if (file == null) return read(literal, stdin);
        BuildPassphrase result = null;
        try (var input = Files.newInputStream(file)) {
            result = readLine(input, "--native-key-password-file");
            return result;
        } catch (IOException failure) {
            if (result != null) result.close();
            throw new IOException("Cannot read --native-key-password-file");
        }
    }

    static BuildPassphrase fromLiteral(String literal) {
        if (literal == null) return null;
        if (literal.isEmpty()) throw new IllegalArgumentException("--native-key-password must not be empty");
        byte[] bytes = literal.getBytes(StandardCharsets.UTF_8);
        try {
            return new BuildPassphrase(bytes, bytes.length);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    static BuildPassphrase read(String literal, InputStream input) throws IOException {
        if (literal != null && input != null)
            throw new IllegalArgumentException("Choose only one native passphrase source");
        return input == null ? fromLiteral(literal) : readLine(input, "--native-key-password-stdin");
    }

    private static BuildPassphrase readLine(InputStream input, String flag) throws IOException {
        // Leave stdin open. Allow a single terminal LF or CRLF, preserving all other whitespace.
        byte[] bytes = new byte[LIMIT + 3];
        char[] chars = new char[LIMIT];
        try {
            int length = input.readNBytes(bytes, 0, bytes.length);
            if (length > 0 && bytes[length - 1] == '\n') {
                length--;
                if (length > 0 && bytes[length - 1] == '\r') length--;
            }
            if (length == 0 || length > LIMIT)
                throw new IllegalArgumentException(flag + " requires 1 to 4096 UTF-8 bytes");
            for (int i = 0; i < length; i++)
                if (bytes[i] == 0 || bytes[i] == '\r' || bytes[i] == '\n')
                    throw new IllegalArgumentException(flag + " requires a single line without NUL");
            var result = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes, 0, length),
                CharBuffer.wrap(chars), true);
            if (result.isError()) result.throwException();
            return new BuildPassphrase(bytes, length);
        } catch (CharacterCodingException malformed) {
            throw new IllegalArgumentException(flag + " requires valid UTF-8");
        } catch (IOException failure) {
            throw new IOException("Cannot read " + flag);
        } finally {
            Arrays.fill(chars, '\0');
            Arrays.fill(bytes, (byte) 0);
        }
    }

    byte[] material() {
        if (material == null) throw new IllegalStateException("Build input is closed");
        return material;
    }

    @Override public void close() {
        if (material != null) {
            Arrays.fill(material, (byte) 0);
            material = null;
        }
    }

    @Override public String toString() { return "[redacted]"; }
}
