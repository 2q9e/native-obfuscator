package dev.nativeobfuscator.translate;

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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.MethodInsnNode;

import static org.objectweb.asm.Opcodes.INVOKESTATIC;

/** An explicit, local developer mapping from verified Java signatures to trusted C functions. */
public final class CustomIntrinsics {
    public static final CustomIntrinsics EMPTY = new CustomIntrinsics(Map.of(), "", null);

    private static final int MAX_CONFIG_BYTES = 64 * 1024;
    private static final int MAX_SOURCE_BYTES = 512 * 1024;
    private static final int MAX_MAPPINGS = 128;
    private static final int MAX_SIGNATURE_LENGTH = 512;
    private static final int MAX_JVM_SLOTS = 255;
    private static final int MAX_ARRAY_DIMENSIONS = 255;
    private static final Pattern SOURCE_NAME = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9_.-]{0,123}\\.c");
    private static final Pattern C_IDENTIFIER = Pattern.compile("[A-Za-z][A-Za-z0-9_]{0,62}");
    private static final Set<String> C_KEYWORDS = Set.of("auto", "break", "case", "char", "const", "continue",
        "default", "do", "double", "else", "enum", "extern", "float", "for", "goto", "if", "inline",
        "int", "long", "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct",
        "switch", "typedef", "union", "unsigned", "void", "volatile", "while");
    private static final String JVM_NAME = "[A-Za-z_$][A-Za-z0-9_$]*";
    private static final Pattern METHOD_PREFIX = Pattern.compile(JVM_NAME + "(?:/" + JVM_NAME + ")*#" + JVM_NAME + "\\(");
    private static final Pattern PREPROCESSOR = Pattern.compile("#|%:|\\?\\?[=/]|\\\\\\h*[\\r\\n]|\\b(?:_Pragma|__pragma)\\b");

    record Mapping(String function, boolean jniEnv) {}

    private final Map<String, Mapping> mappings;
    private final String source;
    private final byte[] fingerprint;

    private CustomIntrinsics(Map<String, Mapping> mappings, String source, byte[] fingerprint) {
        this.mappings = Map.copyOf(mappings);
        this.source = source;
        this.fingerprint = fingerprint;
    }

    public static CustomIntrinsics load(Path configuration) throws IOException {
        Path path = configuration.toAbsolutePath().normalize();
        byte[] configBytes = readRegular(path, MAX_CONFIG_BYTES, "Custom intrinsic configuration");
        String cName = null;
        Map<String, Mapping> mappings = null;
        var seen = new HashSet<String>();
        try (var reader = new JsonReader(new StringReader(utf8(configBytes)))) {
            reader.setStrictness(Strictness.STRICT);
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                if (!seen.add(name)) throw new IOException("Duplicate custom intrinsic configuration field: " + name);
                switch (name) {
                    case "source" -> {
                        if (reader.peek() != JsonToken.STRING) throw new IOException("Custom intrinsic source must be a string");
                        cName = reader.nextString();
                    }
                    case "mappings" -> mappings = readMappings(reader);
                    default -> throw new IOException("Unknown custom intrinsic configuration field: " + name);
                }
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT) throw new IOException("Unexpected data after custom intrinsic configuration");
        } catch (IllegalStateException invalid) {
            throw new IOException("Invalid custom intrinsic configuration", invalid);
        }
        if (cName == null || !SOURCE_NAME.matcher(cName).matches())
            throw new IOException("Custom intrinsic source must name a sibling .c file");
        if (mappings == null || mappings.isEmpty()) throw new IOException("At least one custom intrinsic mapping is required");

        byte[] sourceBytes = readRegular(path.resolveSibling(cName), MAX_SOURCE_BYTES, "Custom intrinsic source");
        String c = utf8(sourceBytes);
        if (c.isBlank() || c.indexOf(0) >= 0) throw new IOException("Custom intrinsic source must be nonempty UTF-8 C text");
        if (PREPROCESSOR.matcher(c).find())
            throw new IOException("Custom intrinsic source must be self-contained and cannot use preprocessor tokens");

        var checked = new StringBuilder(c.length() + mappings.size() * 128).append(c).append('\n');
        mappings.forEach((key, mapping) -> {
            String descriptor = key.substring(key.indexOf('('));
            Type[] arguments = Type.getArgumentTypes(descriptor);
            checked.append("_Static_assert(_Generic(&").append(mapping.function()).append(", ")
                .append(jniType(Type.getReturnType(descriptor))).append(" (*)(");
            if (mapping.jniEnv()) checked.append("JNIEnv *");
            else if (arguments.length == 0) checked.append("void");
            for (int i = 0; i < arguments.length; i++) {
                if (i > 0 || mapping.jniEnv()) checked.append(", ");
                checked.append(jniType(arguments[i]));
            }
            // JVM class names in descriptors can include characters with meaning in a C literal.
            String diagnostic = key.replaceAll("[^A-Za-z0-9_$#()/;\\[\\]]", "_");
            checked.append("): 1, default: 0), \"Custom intrinsic signature mismatch for ").append(diagnostic).append("\");\n");
        });
        return new CustomIntrinsics(mappings, checked.toString(), fingerprint(configBytes, sourceBytes));
    }

    public String source() {
        return source;
    }

    public byte[] fingerprint() {
        return fingerprint == null ? null : fingerprint.clone();
    }

    Mapping mapping(MethodInsnNode call) {
        if (call.getOpcode() != INVOKESTATIC) return null;
        return mappings.get(call.owner + "#" + call.name + call.desc);
    }

    private static String jniType(Type type) {
        if (type.getSort() != Type.ARRAY) return MethodCompiler.jni(type);
        Type element = type.getElementType();
        if (type.getDimensions() != 1 || element.getSort() == Type.OBJECT) return "jobjectArray";
        return MethodCompiler.jni(element) + "Array";
    }

    private static Map<String, Mapping> readMappings(JsonReader reader) throws IOException {
        var entries = new LinkedHashMap<String, Mapping>();
        reader.beginObject();
        while (reader.hasNext()) {
            if (entries.size() == MAX_MAPPINGS) throw new IOException("Too many custom intrinsic mappings");
            String method = reader.nextName();
            if (method.length() > MAX_SIGNATURE_LENGTH) throw new IOException("Custom intrinsic signature exceeds size limit");
            validateSignature(method);
            Mapping mapping = readMapping(reader);
            String function = mapping.function();
            if (!C_IDENTIFIER.matcher(function).matches() || C_KEYWORDS.contains(function))
                throw new IOException("Invalid custom intrinsic C identifier: " + function);
            if (entries.putIfAbsent(method, mapping) != null)
                throw new IOException("Duplicate custom intrinsic signature: " + method);
        }
        reader.endObject();
        return entries;
    }

    private static void validateSignature(String method) throws IOException {
        var prefix = METHOD_PREFIX.matcher(method);
        if (!prefix.lookingAt()) throw invalidSignature(method);
        int cursor = prefix.end();
        int slots = 0;
        while (cursor < method.length() && method.charAt(cursor) != ')') {
            char kind = method.charAt(cursor);
            cursor = fieldEnd(method, cursor);
            slots += kind == 'J' || kind == 'D' ? 2 : 1;
        }
        int result = cursor + 1;
        if (result >= method.length()) throw invalidSignature(method);
        int end = method.charAt(result) == 'V' ? result + 1 : fieldEnd(method, result);
        if (end != method.length()) throw invalidSignature(method);
        if (slots > MAX_JVM_SLOTS) throw new IOException("Custom intrinsic method exceeds JVM argument slots: " + method);
    }

    private static int fieldEnd(String method, int start) throws IOException {
        int cursor = start;
        while (cursor < method.length() && method.charAt(cursor) == '[') cursor++;
        if (cursor - start > MAX_ARRAY_DIMENSIONS)
            throw new IOException("Custom intrinsic type exceeds JVM array dimensions: " + method);
        if (cursor == method.length()) throw invalidSignature(method);
        char kind = method.charAt(cursor++);
        if ("ZBCSIJFD".indexOf(kind) >= 0) return cursor;
        if (kind != 'L') throw invalidSignature(method);

        int component = cursor;
        for (; cursor < method.length(); cursor++) {
            char ch = method.charAt(cursor);
            if (ch == '/' || ch == ';') {
                if (cursor == component) throw invalidSignature(method);
                if (ch == ';') return cursor + 1;
                component = cursor + 1;
            } else if (ch == '.' || ch == '[' || ch == 0) {
                throw invalidSignature(method);
            }
        }
        throw invalidSignature(method);
    }

    private static IOException invalidSignature(String method) {
        return new IOException("Invalid custom intrinsic method signature: " + method);
    }

    private static Mapping readMapping(JsonReader reader) throws IOException {
        if (reader.peek() == JsonToken.STRING) return new Mapping(reader.nextString(), false);
        if (reader.peek() != JsonToken.BEGIN_OBJECT)
            throw new IOException("Custom intrinsic mapping must be a function name or an object");
        String function = null;
        Boolean jniEnv = null;
        reader.beginObject();
        while (reader.hasNext()) {
            String field = reader.nextName();
            switch (field) {
                case "function" -> {
                    if (function != null) throw new IOException("Duplicate custom intrinsic mapping field: " + field);
                    if (reader.peek() != JsonToken.STRING) throw new IOException("Custom intrinsic function must be a string");
                    function = reader.nextString();
                }
                case "jniEnv" -> {
                    if (jniEnv != null) throw new IOException("Duplicate custom intrinsic mapping field: " + field);
                    if (reader.peek() != JsonToken.BOOLEAN) throw new IOException("Custom intrinsic jniEnv must be a boolean");
                    jniEnv = reader.nextBoolean();
                }
                default -> throw new IOException("Unknown custom intrinsic mapping field: " + field);
            }
        }
        reader.endObject();
        if (function == null || jniEnv == null)
            throw new IOException("Custom intrinsic mapping object requires function and jniEnv");
        return new Mapping(function, jniEnv);
    }

    private static byte[] readRegular(Path path, int limit, String label) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
            throw new IOException(label + " must be a regular file: " + path);
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(limit + 1);
            if (bytes.length > limit) throw new IOException(label + " exceeds byte limit");
            return bytes;
        }
    }

    private static String utf8(byte[] bytes) throws IOException {
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
    }

    private static byte[] fingerprint(byte[] config, byte[] source) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            digest.update("Native Obfuscator custom intrinsic v1".getBytes(StandardCharsets.US_ASCII));
            digest.update(ByteBuffer.allocate(8).putInt(config.length).putInt(source.length).array());
            digest.update(config);
            return digest.digest(source);
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("JDK cannot fingerprint custom intrinsics", unavailable);
        }
    }
}
