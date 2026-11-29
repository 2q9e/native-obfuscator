package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.SplittableRandom;
import java.util.function.Predicate;
import org.objectweb.asm.Attribute;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

final class MetadataPresentation {
    static final String LAYOUT_ATTRIBUTE = "dev.nativeobfuscator.Layout";
    private static final String MIXIN = "Lorg/spongepowered/asm/mixin/Mixin;";
    private static final byte[] DOMAIN = "dev.nativeobfuscator.presentation.v1\0".getBytes(StandardCharsets.US_ASCII);

    private MetadataPresentation() {}

    static byte[] presentClass(String entry, byte[] input, long seed) throws IOException {
        try {
            var reader = new ClassReader(input);
            var node = new ClassNode();
            reader.accept(node, 0);
            if (!eligible(node)) return input;

            byte[] key = classKey(entry, seed);
            var random = new SplittableRandom(ByteBuffer.wrap(key).getLong());
            reorder(node.fields, MetadataPresentation::movableField,
                Comparator.comparing((FieldNode field) -> field.name).thenComparing(field -> field.desc), random.split());
            reorder(node.methods, MetadataPresentation::movableMethod,
                Comparator.comparing((MethodNode method) -> method.name).thenComparing(method -> method.desc), random.split());
            node.attrs = List.of(new LayoutAttribute(key));

            var writer = new ClassWriter(reader, 0);
            node.accept(writer);
            return writer.toByteArray();
        } catch (RuntimeException failure) {
            throw new IOException("Cannot change class metadata presentation in " + entry, failure);
        }
    }

    private static byte[] classKey(String entry, long seed) {
        var digest = Archive.sha256();
        digest.update(DOMAIN);
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
        return digest.digest(entry.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean eligible(ClassNode node) {
        int specialTypes = Opcodes.ACC_INTERFACE | Opcodes.ACC_ENUM | Opcodes.ACC_RECORD | Opcodes.ACC_MODULE;
        return (node.access & specialTypes) == 0
            && !isMixin(node.visibleAnnotations) && !isMixin(node.invisibleAnnotations)
            && node.attrs == null && node.fields.stream().noneMatch(field -> field.attrs != null)
            && node.methods.stream().noneMatch(method -> method.attrs != null);
    }

    private static boolean isMixin(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(annotation -> MIXIN.equals(annotation.desc));
    }

    private static boolean movableField(FieldNode field) {
        return ordinaryPrivate(field.access) && !field.name.equals("serialVersionUID")
            && !field.name.equals("serialPersistentFields")
            && field.visibleAnnotations == null && field.invisibleAnnotations == null
            && field.visibleTypeAnnotations == null && field.invisibleTypeAnnotations == null;
    }

    private static boolean movableMethod(MethodNode method) {
        return ordinaryPrivate(method.access) && !method.name.startsWith("<")
            && (method.access & Opcodes.ACC_NATIVE) == 0
            && method.visibleAnnotations == null && method.invisibleAnnotations == null
            && method.visibleTypeAnnotations == null && method.invisibleTypeAnnotations == null
            && method.visibleParameterAnnotations == null && method.invisibleParameterAnnotations == null;
    }

    private static boolean ordinaryPrivate(int access) {
        return (access & (Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC)) == Opcodes.ACC_PRIVATE;
    }

    private static <T> void reorder(List<T> members, Predicate<T> movable, Comparator<T> order,
                                    SplittableRandom random) {
        var positions = new ArrayList<Integer>();
        var candidates = new ArrayList<T>();
        for (int i = 0; i < members.size(); i++) {
            T member = members.get(i);
            if (movable.test(member)) {
                positions.add(i);
                candidates.add(member);
            }
        }
        if (candidates.size() < 2) return;

        candidates.sort(order);
        for (int i = candidates.size() - 1; i > 0; i--)
            Collections.swap(candidates, i, random.nextInt(i + 1));
        for (int i = 0; i < positions.size(); i++) members.set(positions.get(i), candidates.get(i));
    }

    private static final class LayoutAttribute extends Attribute {
        private final byte[] key;

        LayoutAttribute(byte[] key) {
            super(LAYOUT_ATTRIBUTE);
            this.key = key;
        }

        @Override
        protected ByteVector write(ClassWriter writer, byte[] code, int codeLength, int maxStack, int maxLocals) {
            // One format byte and a fixed-length class tag. The JVM ignores this attribute.
            return new ByteVector(17).putByte(1).putByteArray(key, Long.BYTES, 16);
        }
    }
}
