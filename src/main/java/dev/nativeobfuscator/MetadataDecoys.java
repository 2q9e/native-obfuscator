package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.objectweb.asm.Attribute;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;

final class MetadataDecoys {
    private static final String MIXIN = "Lorg/spongepowered/asm/mixin/Mixin;";
    private static final byte[] DOMAIN = "dev.nativeobfuscator.metadata-decoys.v1\0"
        .getBytes(StandardCharsets.US_ASCII);
    private static final String[] ADJECTIVES = {
        "Crooked", "Crumbly", "Feral", "Lopsided", "Mossy", "Murmuring",
        "Soggy", "Sleepy", "Squeaky", "Velvet", "Wobbly", "Unlicensed"
    };
    private static final String[] OBJECTS = {
        "Anvil", "Axolotl", "Badger", "Biscuit", "Cobbler", "Gasket",
        "Marmalade", "Pancake", "Saucer", "Sprocket", "Teapot", "Turnip"
    };
    // Attribute-name suffixes so the decoy marker reads like ordinary framework metadata rather than a
    // fixed, tool-identifying string an analyst can grep out in one pass.
    private static final String[] SUFFIXES = {
        "Metadata", "Attributes", "Descriptor", "Info", "Table", "Manifest"
    };
    private static final long NAME_SALT = 0x6b1e3f7a52c9d84fL;
    private static final int MAX_SOURCE_FILE_BYTES = 224;
    private static final int ATTRIBUTE_HEADER_BYTES = 3;
    private static final int MAX_ATTRIBUTE_BYTES = 256;

    private MetadataDecoys() {}

    static byte[] apply(String entry, byte[] bytes, long seed) throws IOException {
        try {
            var reader = new ClassReader(bytes);
            var node = new ClassNode();
            reader.accept(node, 0);
            if (!eligible(node)) return bytes;

            byte[] key = classKey(entry, seed);
            String sourceFile = sourceFile(key);
            byte[] payload = payload(key);
            node.sourceFile = sourceFile;
            var attributes = node.attrs == null ? new ArrayList<Attribute>() : new ArrayList<>(node.attrs);
            attributes.add(new MetadataAttribute(attributeName(seed), payload));
            node.attrs = attributes;

            var writer = new ClassWriter(reader, 0);
            node.accept(writer);
            return writer.toByteArray();
        } catch (RuntimeException failure) {
            throw new IOException("Cannot add metadata decoys to " + entry, failure);
        }
    }

    private static boolean eligible(ClassNode node) {
        int specialForms = Opcodes.ACC_INTERFACE | Opcodes.ACC_ENUM | Opcodes.ACC_RECORD | Opcodes.ACC_MODULE;
        return (node.access & specialForms) == 0
            && !"module-info".equals(node.name)
            && node.module == null
            && node.recordComponents == null
            && !hasMixin(node.visibleAnnotations)
            && !hasMixin(node.invisibleAnnotations)
            && knownClassAttributes(node.attrs)
            && node.fields.stream().noneMatch(field -> hasAttributes(field.attrs))
            && node.methods.stream().noneMatch(method -> hasAttributes(method.attrs));
    }

    private static boolean hasAttributes(List<Attribute> attributes) {
        return attributes != null && !attributes.isEmpty();
    }

    private static boolean knownClassAttributes(List<Attribute> attributes) {
        return attributes == null || attributes.stream()
            .allMatch(attribute -> MetadataPresentation.LAYOUT_ATTRIBUTE.equals(attribute.type));
    }

    private static boolean hasMixin(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(annotation -> MIXIN.equals(annotation.desc));
    }

    // A per-build attribute name derived from the seed alone, so every protected class in one build
    // carries the same plausible marker (like a real framework stamp) while two builds differ and the
    // name never identifies this tool. Package-private for the decoy test to locate the attribute.
    static String attributeName(long seed) {
        byte[] key = Archive.sha256().digest(ByteBuffer.allocate(Long.BYTES).putLong(seed ^ NAME_SALT).array());
        return word(ADJECTIVES, key[0]) + word(OBJECTS, key[1])
            + SUFFIXES[Byte.toUnsignedInt(key[2]) % SUFFIXES.length];
    }

    private static byte[] classKey(String entry, long seed) {
        var digest = Archive.sha256();
        digest.update(DOMAIN);
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
        digest.update(entry.getBytes(StandardCharsets.UTF_8));
        return digest.digest();
    }

    private static String sourceFile(byte[] key) throws IOException {
        // A plausible per-class source filename with no fixed prefix, so the SourceFile attribute does
        // not announce itself as a generated decoy.
        var name = new StringBuilder()
            .append(word(ADJECTIVES, key[0])).append(word(OBJECTS, key[1])).append(word(OBJECTS, key[2]))
            .append(HexFormat.of().formatHex(key, 3, 9)).append(".java");
        // All parts are ASCII, so the character count is also the encoded byte count.
        if (name.length() > MAX_SOURCE_FILE_BYTES)
            throw new IOException("Generated source file name exceeds its size limit");
        return name.toString();
    }

    private static byte[] payload(byte[] key) throws IOException {
        // Dotted, framework-looking filler with no fixed header string to match on.
        var text = new StringBuilder();
        for (int index = 16; index < key.length; index += 2) {
            if (index > 16) text.append('.');
            text.append(word(ADJECTIVES, key[index])).append(word(OBJECTS, key[index + 1]));
        }
        byte[] content = text.toString().getBytes(StandardCharsets.UTF_8);
        if (content.length > MAX_ATTRIBUTE_BYTES - ATTRIBUTE_HEADER_BYTES)
            throw new IOException("Generated metadata decoy exceeds its size limit");
        // Payload format: one version byte, an unsigned two-byte UTF-8 length, then bounded filler text.
        return ByteBuffer.allocate(ATTRIBUTE_HEADER_BYTES + content.length)
            .put((byte) 1).putShort((short) content.length).put(content).array();
    }

    private static String word(String[] words, byte value) {
        return words[Byte.toUnsignedInt(value) % words.length];
    }

    private static final class MetadataAttribute extends Attribute {
        private final byte[] payload;

        MetadataAttribute(String name, byte[] payload) {
            super(name);
            this.payload = payload.clone();
        }

        @Override
        protected ByteVector write(ClassWriter writer, byte[] code, int codeLength, int maxStack, int maxLocals) {
            return new ByteVector(payload.length).putByteArray(payload, 0, payload.length);
        }
    }
}
