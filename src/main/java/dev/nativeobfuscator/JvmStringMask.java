package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.SplittableRandom;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassTooLargeException;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodTooLargeException;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;

final class JvmStringMask implements Opcodes {
    private static final String DECODER_NAME = "$nativeobfuscator$string";
    private static final String DECODER_DESCRIPTOR = "(Ljava/lang/String;I)Ljava/lang/String;";
    private static final byte[] DOMAIN = "dev.nativeobfuscator.string-mask.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final Set<String> MOD_ANNOTATIONS = Set.of(
        "Lcpw/mods/fml/common/Mod;", "Lnet/minecraftforge/fml/common/Mod;", "Lnet/neoforged/fml/common/Mod;");
    private static final int U2_MAX = 0xffff;

    private JvmStringMask() {}

    static byte[] apply(String entry, byte[] input, long seed) throws IOException {
        try {
            var node = new ClassNode();
            new ClassReader(input).accept(node, 0);
            if (!eligible(node)) return input;

            String decoder = availableName(node);
            var random = new SplittableRandom(seedForEntry(entry, seed));
            boolean changed = false;
            for (var method : node.methods) {
                if (method.name.startsWith("<") || method.maxStack == U2_MAX
                    || (method.access & (ACC_NATIVE | ACC_ABSTRACT)) != 0) continue;
                boolean methodChanged = false;
                for (var instruction : method.instructions.toArray()) {
                    if (!(instruction instanceof LdcInsnNode literal) || !(literal.cst instanceof String text)
                        || text.isEmpty()) continue;
                    int key = (short) random.nextInt(1, U2_MAX + 1);
                    String encoded = mask(text, key);
                    if (encoded == null) continue;
                    literal.cst = encoded;
                    var push = new IntInsnNode(SIPUSH, key);
                    method.instructions.insert(literal, push);
                    method.instructions.insert(push,
                        new MethodInsnNode(INVOKESTATIC, node.name, decoder, DECODER_DESCRIPTOR, false));
                    methodChanged = true;
                }
                if (methodChanged) {
                    // The replacement needs one extra stack slot until its static call returns.
                    method.maxStack++;
                    changed = true;
                }
            }
            if (!changed) return input;

            // Rebuild the constant pool so literals unused after rewriting do not survive in it.
            var writer = new ClassWriter(0);
            node.accept(writer);
            writeDecoder(writer, decoder);
            return writer.toByteArray();
        } catch (ClassTooLargeException | MethodTooLargeException limit) {
            return input;
        } catch (RuntimeException failure) {
            throw new IOException("Cannot mask JVM string literals in " + entry, failure);
        }
    }

    private static boolean eligible(ClassNode node) {
        int specialTypes = ACC_INTERFACE | ACC_ENUM | ACC_RECORD | ACC_MODULE;
        return (node.version & U2_MAX) >= V1_8 && (node.access & specialTypes) == 0
            && node.methods.size() < U2_MAX && node.attrs == null
            && !loaderAnnotation(node.visibleAnnotations) && !loaderAnnotation(node.invisibleAnnotations)
            && node.fields.stream().noneMatch(field -> field.attrs != null)
            && node.methods.stream().noneMatch(method -> method.attrs != null
                || method.name.startsWith(DECODER_NAME) && method.desc.equals(DECODER_DESCRIPTOR)
                    && (method.access & ACC_SYNTHETIC) != 0);
    }

    private static boolean loaderAnnotation(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(annotation -> MOD_ANNOTATIONS.contains(annotation.desc)
            || annotation.desc.startsWith("Lorg/spongepowered/asm/mixin/"));
    }

    private static String availableName(ClassNode node) {
        var names = new HashSet<String>();
        for (var method : node.methods) names.add(method.name);
        String candidate = DECODER_NAME;
        for (int suffix = 1; names.contains(candidate); suffix++) candidate = DECODER_NAME + suffix;
        return candidate;
    }

    private static long seedForEntry(String entry, long seed) {
        var digest = Archive.sha256();
        digest.update(DOMAIN);
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
        return ByteBuffer.wrap(digest.digest(entry.getBytes(StandardCharsets.UTF_8))).getLong();
    }

    private static String mask(String value, int key) {
        char[] encoded = value.toCharArray();
        int bytes = 0;
        for (int index = 0; index < encoded.length; index++) {
            char unit = (char) (encoded[index] ^ key);
            bytes += unit >= 1 && unit <= 0x7f ? 1 : unit <= 0x7ff ? 2 : 3;
            if (bytes > U2_MAX) return null;
            encoded[index] = unit;
        }
        return new String(encoded);
    }

    private static void writeDecoder(ClassWriter writer, String name) {
        var method = writer.visitMethod(ACC_PRIVATE | ACC_STATIC | ACC_SYNTHETIC, name, DECODER_DESCRIPTOR, null, null);
        var loop = new Label();
        var done = new Label();
        method.visitCode();
        method.visitVarInsn(ALOAD, 0);
        method.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C", false);
        method.visitVarInsn(ASTORE, 2);
        method.visitInsn(ICONST_0);
        method.visitVarInsn(ISTORE, 3);
        method.visitLabel(loop);
        method.visitFrame(F_APPEND, 2, new Object[] {"[C", INTEGER}, 0, null);
        method.visitVarInsn(ILOAD, 3);
        method.visitVarInsn(ALOAD, 2);
        method.visitInsn(ARRAYLENGTH);
        method.visitJumpInsn(IF_ICMPGE, done);
        method.visitVarInsn(ALOAD, 2);
        method.visitVarInsn(ILOAD, 3);
        method.visitVarInsn(ALOAD, 2);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(CALOAD);
        method.visitVarInsn(ILOAD, 1);
        method.visitInsn(IXOR);
        method.visitInsn(I2C);
        method.visitInsn(CASTORE);
        method.visitIincInsn(3, 1);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitFrame(F_SAME, 0, null, 0, null);
        method.visitTypeInsn(NEW, "java/lang/String");
        method.visitInsn(DUP);
        method.visitVarInsn(ALOAD, 2);
        method.visitMethodInsn(INVOKESPECIAL, "java/lang/String", "<init>", "([C)V", false);
        method.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "intern", "()Ljava/lang/String;", false);
        method.visitInsn(ARETURN);
        method.visitMaxs(4, 4);
        method.visitEnd();
    }
}
