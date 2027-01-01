package dev.nativeobfuscator;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.google.gson.stream.MalformedJsonException;
import java.io.EOFException;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

final class PackagedClassMapping {
    private static final Pattern TOKEN = Pattern.compile("[\\p{javaJavaIdentifierPart}./]+");
    private static final Set<String> PROPERTIES = Set.of("properties", "factories", "components", "handlers", "schemas");
    private static final Set<String> CONFIGURATION = Set.of("xml", "yaml", "yml", "imports", "jsp", "jspx", "tld");
    private static final int MAX_JSON_BYTES = 16 * 1024 * 1024;
    private static final int CONSTANT_CLASS = 7;
    private static final int CONSTANT_STRING = 8;
    private static final int CONSTANT_NAME_AND_TYPE = 12;

    private PackagedClassMapping() {}

    static Map<String, byte[]> resources(Map<String, byte[]> files, Set<String> internalNames, Set<String> binaryNames,
                                         Map<String, String> renamedEntries) throws IOException {
        var layerPaths = SpringBootLayers.paths(files);
        var names = new HashSet<>(internalNames);
        names.addAll(binaryNames);
        var updated = new LinkedHashMap<String, byte[]>();
        for (var entry : files.entrySet()) {
            String path = entry.getKey();
            if (layerPaths.contains(path)) {
                byte[] rewritten = SpringBootLayers.rename(entry.getValue(), renamedEntries);
                if (rewritten != entry.getValue()) updated.put(path, rewritten);
            } else if (path.endsWith(".class") && ApplicationArchives.nestedClassPath(path) == null) {
                checkOuterClass(path, entry.getValue(), names);
            } else {
                String extension = path.substring(path.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
                boolean properties = PROPERTIES.contains(extension);
                if (extension.equals("json")) {
                    checkJson(path, entry.getValue(), names);
                } else if (properties || CONFIGURATION.contains(extension)) {
                    String source = new String(entry.getValue(), StandardCharsets.UTF_8);
                    checkText(path, source, names);
                    if (properties) checkProperties(path, source, names);
                }
            }
        }
        return updated;
    }

    private static void checkProperties(String entry, String source, Set<String> names) throws IOException {
        var properties = new Properties();
        try {
            properties.load(new StringReader(source));
        } catch (IllegalArgumentException invalid) {
            throw new IOException("Cannot inspect packaged application configuration " + entry, invalid);
        }
        for (var property : properties.entrySet()) {
            checkText(entry, (String) property.getKey(), names);
            checkText(entry, (String) property.getValue(), names);
        }
    }

    private static void checkJson(String entry, byte[] data, Set<String> names) throws IOException {
        if (data.length > MAX_JSON_BYTES) throw new IOException("Packaged JSON exceeds 16 MiB: " + entry);
        try {
            String source = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
            checkText(entry, source, names);
            try (var reader = new JsonReader(new StringReader(source))) {
                reader.setStrictness(Strictness.STRICT);
                reader.setNestingLimit(128);
                if (reader.peek() == JsonToken.END_DOCUMENT) throw new EOFException();
                while (reader.peek() != JsonToken.END_DOCUMENT) {
                    switch (reader.peek()) {
                        case BEGIN_ARRAY -> reader.beginArray();
                        case END_ARRAY -> reader.endArray();
                        case BEGIN_OBJECT -> reader.beginObject();
                        case END_OBJECT -> reader.endObject();
                        case NAME -> checkText(entry, reader.nextName(), names);
                        case STRING -> checkText(entry, reader.nextString(), names);
                        case NUMBER, BOOLEAN, NULL -> reader.skipValue();
                        default -> throw new MalformedJsonException("Unexpected JSON token");
                    }
                }
            }
        } catch (CharacterCodingException | MalformedJsonException | EOFException | IllegalStateException invalid) {
            throw new IOException("Cannot inspect packaged application configuration " + entry, invalid);
        }
    }

    private static void checkOuterClass(String entry, byte[] bytes, Set<String> names) throws IOException {
        var declaredTypes = new HashSet<String>();
        try {
            var reader = ClassEntry.read(entry, bytes);
            var chars = new char[reader.getMaxStringLength()];
            for (int index = 1; index < reader.getItemCount(); index++) {
                int offset = reader.getItem(index);
                if (offset == 0) continue;
                switch (reader.readByte(offset - 1)) {
                    case CONSTANT_CLASS, CONSTANT_STRING -> checkText(entry, reader.readUTF8(offset, chars), names);
                    case CONSTANT_NAME_AND_TYPE -> checkText(entry, reader.readUTF8(offset + 2, chars), names);
                    default -> { }
                }
            }
            // A field or method declaration names its types through a UTF-8 descriptor that need not be
            // reachable from any CONSTANT_Class or CONSTANT_NameAndType (e.g. an unused, uninitialized
            // field). Visit declarations so such a type still blocks a rename of the launcher (#17).
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
                    collectDescriptorType(Type.getType(descriptor), declaredTypes);
                    return null;
                }

                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                    for (Type argument : Type.getArgumentTypes(descriptor)) collectDescriptorType(argument, declaredTypes);
                    collectDescriptorType(Type.getReturnType(descriptor), declaredTypes);
                    return null;
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_FRAMES | ClassReader.SKIP_DEBUG);
        } catch (RuntimeException invalid) {
            throw new IOException("Cannot inspect packaged launcher class " + entry, invalid);
        }
        for (String type : declaredTypes) checkText(entry, type, names);
    }

    private static void collectDescriptorType(Type type, Set<String> out) {
        while (type.getSort() == Type.ARRAY) type = type.getElementType();
        if (type.getSort() == Type.OBJECT) out.add(type.getInternalName());
    }

    private static void checkText(String entry, String source, Set<String> names) throws IOException {
        var tokens = TOKEN.matcher(source);
        while (tokens.find()) {
            String name = tokens.group();
            if (name.startsWith("/")) name = name.substring(1);
            if (name.endsWith(".class")) name = name.substring(0, name.length() - ".class".length());
            if (names.contains(name) || name.startsWith("L") && names.contains(name.substring(1)))
                throw new IOException("Class map changes a name referenced by packaged entry " + entry + ": " + name);
        }
    }
}
