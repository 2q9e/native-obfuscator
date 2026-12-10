package dev.nativeobfuscator;

import com.google.gson.Gson;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

final class ReleaseManifest {
    private static final int FORMAT_VERSION = 1;
    private static final int MAX_ARTIFACTS = 128;
    private static final int MAX_NAME_BYTES = 255;
    static final int MAX_MANIFEST_BYTES = 256 * 1024;
    private static final long MAX_RELEASE_BYTES = 16L * 1024 * 1024 * 1024;

    private ReleaseManifest() {}

    record Artifact(String name, long bytes, String sha256) {
        ArtifactAttestation.Result identity() { return new ArtifactAttestation.Result(bytes, sha256); }
    }
    private record Document(int formatVersion, List<Artifact> artifacts) {}
    private record VersionedDocument(int formatVersion, long sequence, List<Artifact> artifacts) {}
    record Inventory(Map<String, Artifact> artifacts, Long sequence) {}
    private record Input(Path path, long bytes) {}

    static String create(List<Path> jars, Long sequence) throws IOException {
        var artifacts = new ArrayList<Artifact>();
        for (var entry : inputs(jars).entrySet()) {
            var digest = digest(entry.getValue());
            artifacts.add(new Artifact(entry.getKey(), digest.bytes(), digest.sha256()));
        }
        Object document = sequence == null ? new Document(FORMAT_VERSION, artifacts)
            : new VersionedDocument(2, sequence, artifacts);
        return new Gson().toJson(document) + "\n";
    }

    static void verify(Path manifest, List<Path> jars) throws IOException {
        Map<String, Artifact> expected = read(manifest).artifacts();
        Map<String, Input> supplied = inputs(jars);
        if (!expected.keySet().equals(supplied.keySet())) {
            var missing = expected.keySet().stream().filter(name -> !supplied.containsKey(name)).toList();
            var extra = supplied.keySet().stream().filter(name -> !expected.containsKey(name)).toList();
            throw new IOException("Release artifact set differs: missing " + missing + ", extra " + extra);
        }

        for (var artifact : expected.values()) {
            Input input = supplied.get(artifact.name());
            if (input.bytes() != artifact.bytes())
                throw new IOException("Release artifact length differs: " + artifact.name());
            if (!digest(input).sha256().equals(artifact.sha256()))
                throw new IOException("Release artifact SHA-256 differs: " + artifact.name());
        }
    }

    private static ArtifactAttestation.Result digest(Input input) throws IOException {
        var result = ArtifactAttestation.digest(input.path());
        if (result.bytes() != input.bytes()) throw new IOException("Artifact size changed: " + input.path());
        return result;
    }

    private static Map<String, Input> inputs(List<Path> jars) throws IOException {
        if (jars.isEmpty() || jars.size() > MAX_ARTIFACTS)
            throw new IOException("A release manifest requires 1 to " + MAX_ARTIFACTS + " artifacts");
        var inputs = new TreeMap<String, Input>();
        var names = new HashSet<String>();
        long total = 0;
        for (Path path : jars) {
            String name = path.getFileName() == null ? "" : path.getFileName().toString();
            checkName(name, names);
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
                throw new IOException("Release artifact must be a regular, non-symlink file: " + path);
            long bytes = Files.size(path);
            Archive.checkFileSize(bytes);
            total = addBytes(total, bytes);
            inputs.put(name, new Input(path, bytes));
        }
        return inputs;
    }

    private static void checkName(String name, Set<String> names) throws IOException {
        if (name.length() <= 4 || name.length() > MAX_NAME_BYTES
                || !name.regionMatches(true, name.length() - 4, ".jar", 0, 4)
                || !StandardCharsets.UTF_8.newEncoder().canEncode(name)
                || name.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES
                || name.codePoints().anyMatch(ReleaseManifest::unsafeNameCharacter))
            throw new IOException("Release artifact names must be plain JAR basenames");
        if (!names.add(name.toLowerCase(Locale.ROOT)))
            throw new IOException("Duplicate release artifact name: " + name);
    }

    private static boolean unsafeNameCharacter(int ch) {
        int type = Character.getType(ch);
        return Character.isISOControl(ch) || type == Character.FORMAT
            || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR
            || "<>:\"/\\|?*".indexOf(ch) >= 0;
    }

    private static long addBytes(long total, long bytes) throws IOException {
        if (bytes < 0 || bytes > MAX_RELEASE_BYTES - total)
            throw new IOException("Release artifacts exceed the total size limit");
        return total + bytes;
    }

    static Inventory read(Path path) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Release manifest must be a regular, non-symlink file: " + path);
        String json;
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(MAX_MANIFEST_BYTES + 1);
            if (bytes.length > MAX_MANIFEST_BYTES) throw new IOException("Release manifest exceeds size limit");
            json = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        }
        try (var reader = new JsonReader(new StringReader(json))) {
            reader.setStrictness(Strictness.STRICT);
            reader.beginObject();
            var fields = new HashSet<String>();
            Map<String, Artifact> artifacts = null;
            String version = null;
            Long sequence = null;
            while (reader.hasNext()) {
                String field = reader.nextName();
                if (!fields.add(field)) throw new IOException("Duplicate release manifest field: " + field);
                switch (field) {
                    case "formatVersion" -> {
                        if (reader.peek() != JsonToken.NUMBER)
                            throw new IOException("Unsupported release manifest format version");
                        version = reader.nextString();
                    }
                    case "sequence" -> {
                        if (reader.peek() != JsonToken.NUMBER) throw new IOException("Invalid release sequence");
                        sequence = sequence(reader.nextString());
                    }
                    case "artifacts" -> artifacts = readArtifacts(reader);
                    default -> throw new IOException("Unknown release manifest field");
                }
            }
            reader.endObject();
            if (artifacts == null || reader.peek() != JsonToken.END_DOCUMENT)
                throw new IOException("Incomplete release manifest or trailing data");
            if (!(Integer.toString(FORMAT_VERSION).equals(version) && sequence == null
                    || "2".equals(version) && sequence != null))
                throw new IOException("Unsupported release manifest version or missing release sequence");
            return new Inventory(artifacts, sequence);
        } catch (IllegalStateException | IllegalArgumentException invalid) {
            throw new IOException("Invalid release manifest JSON", invalid);
        }
    }

    static long sequence(String value) {
        if (value.matches("[1-9][0-9]{0,18}")) {
            try {
                return Long.parseLong(value);
            } catch (NumberFormatException invalid) {
                // Report the same range error for values above Long.MAX_VALUE.
            }
        }
        throw new IllegalArgumentException("Release sequence must be a positive signed 64-bit integer");
    }

    private static Map<String, Artifact> readArtifacts(JsonReader reader) throws IOException {
        var artifacts = new TreeMap<String, Artifact>();
        var names = new HashSet<String>();
        long total = 0;
        reader.beginArray();
        while (reader.hasNext()) {
            if (artifacts.size() == MAX_ARTIFACTS) throw new IOException("Too many release manifest artifacts");
            Artifact artifact = readArtifact(reader);
            checkName(artifact.name(), names);
            total = addBytes(total, artifact.bytes());
            artifacts.put(artifact.name(), artifact);
        }
        reader.endArray();
        if (artifacts.isEmpty()) throw new IOException("No artifacts in release manifest");
        return artifacts;
    }

    private static Artifact readArtifact(JsonReader reader) throws IOException {
        var fields = new HashMap<String, String>();
        reader.beginObject();
        while (reader.hasNext()) {
            String field = reader.nextName();
            JsonToken type = switch (field) {
                case "name", "sha256" -> JsonToken.STRING;
                case "bytes" -> JsonToken.NUMBER;
                default -> throw new IOException("Unknown release artifact field");
            };
            if (reader.peek() != type || fields.putIfAbsent(field, reader.nextString()) != null)
                throw new IOException("Invalid or duplicate release artifact field: " + field);
        }
        reader.endObject();
        if (fields.size() != 3) throw new IOException("Incomplete release artifact record");
        String size = fields.get("bytes");
        String hash = fields.get("sha256");
        if (!size.matches("0|[1-9][0-9]{0,18}") || !hash.matches("[0-9a-f]{64}"))
            throw new IOException("Invalid release artifact length or SHA-256");
        try {
            long bytes = Long.parseLong(size);
            Archive.checkFileSize(bytes);
            return new Artifact(fields.get("name"), bytes, hash);
        } catch (NumberFormatException invalid) {
            throw new IOException("Invalid release artifact length", invalid);
        }
    }
}
