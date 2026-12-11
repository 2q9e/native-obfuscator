package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassTooLargeException;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.MethodTooLargeException;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;

final class JvmStringMask implements Opcodes {
    private static final String LEGACY_DECODER_NAME = "$nativeobfuscator$string";
    private static final Pattern DECODER_NAME = Pattern.compile("\\$[0-9a-f]{16}");
    private static final int STEP = 0x9e3779b9;
    private static final int MIX_FIRST = 0x85ebca6b;
    private static final int MIX_SECOND = 0xc2b2ae35;
    private static final String DECODER_DESCRIPTOR = "(Ljava/lang/String;I)Ljava/lang/String;";
    private static final String BOOTSTRAP_DESCRIPTOR = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
        + "Ljava/lang/Class;Ljava/lang/String;I)Ljava/lang/String;";
    private static final Handle STRING_CONCAT = new Handle(H_INVOKESTATIC, "java/lang/invoke/StringConcatFactory",
        "makeConcatWithConstants", "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
        + "Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false);
    private static final byte[] DOMAIN = "dev.nativeobfuscator.string-mask.v2\0".getBytes(StandardCharsets.US_ASCII);
    private static final Set<String> MOD_ANNOTATIONS = Set.of(
        "Lcpw/mods/fml/common/Mod;", "Lnet/minecraftforge/fml/common/Mod;", "Lnet/neoforged/fml/common/Mod;");
    private static final int U2_MAX = 0xffff;

    private JvmStringMask() {}

    static byte[] apply(String entry, byte[] input, long seed) throws IOException {
        try {
            var node = new ClassNode();
            new ClassReader(input).accept(node, 0);
            if (!eligible(node)) return input;

            var random = new SplittableRandom(seedForEntry(entry, seed));
            String decoder = availableName(node, random);
            boolean interfaceOwner = (node.access & ACC_INTERFACE) != 0;
            boolean supportsBootstrap = (node.version & U2_MAX) >= V11 && node.methods.size() < U2_MAX - 1;
            Handle bootstrap = new Handle(H_INVOKESTATIC, node.name, decoder, BOOTSTRAP_DESCRIPTOR, interfaceOwner);
            boolean changed = false;
            boolean bootstrapUsed = false;
            for (var method : node.methods) {
                if (method.name.startsWith("<") || (method.access & (ACC_NATIVE | ACC_ABSTRACT)) != 0
                    || (interfaceOwner && (method.access & (ACC_SYNTHETIC | ACC_BRIDGE)) != 0)) continue;
                boolean needsStackSlot = false;
                for (var instruction : method.instructions.toArray()) {
                    if (supportsBootstrap && instruction instanceof InvokeDynamicInsnNode concat
                        && STRING_CONCAT.equals(concat.bsm)) {
                        bootstrapUsed |= maskConcat(concat, bootstrap, random);
                    }
                    if (method.maxStack == U2_MAX || !(instruction instanceof LdcInsnNode literal) || !(literal.cst instanceof String text)
                        || text.isEmpty()) continue;
                    int key = random.nextInt();
                    String encoded = mask(text, key);
                    if (encoded == null) continue;
                    literal.cst = encoded;
                    var push = new LdcInsnNode(key);
                    method.instructions.insert(literal, push);
                    method.instructions.insert(push,
                        new MethodInsnNode(INVOKESTATIC, node.name, decoder, DECODER_DESCRIPTOR, interfaceOwner));
                    needsStackSlot = true;
                }
                if (needsStackSlot) {
                    // The replacement needs one extra stack slot until its static call returns.
                    method.maxStack++;
                    changed = true;
                }
            }
            if (!changed && !bootstrapUsed) return input;

            // Rebuild the constant pool so literals unused after rewriting do not survive in it.
            var writer = new ClassWriter(0);
            node.accept(writer);
            writeDecoder(writer, decoder);
            if (bootstrapUsed) writeBootstrap(writer, node.name, decoder, interfaceOwner);
            return writer.toByteArray();
        } catch (ClassTooLargeException | MethodTooLargeException limit) {
            return input;
        } catch (RuntimeException failure) {
            throw new IOException("Cannot mask JVM string literals in " + entry, failure);
        }
    }

    private static boolean maskConcat(InvokeDynamicInsnNode concat, Handle bootstrap, SplittableRandom random) {
        boolean changed = false;
        for (int i = 0; i < concat.bsmArgs.length; i++) {
            if (!(concat.bsmArgs[i] instanceof String text) || text.isEmpty()) continue;
            int key = random.nextInt();
            String encoded = mask(text, key);
            if (encoded == null) continue;
            // The JVM resolves the text before invoking the original StringConcatFactory bootstrap.
            concat.bsmArgs[i] = new ConstantDynamic("text", "Ljava/lang/String;", bootstrap, encoded, key);
            changed = true;
        }
        return changed;
    }

    private static boolean eligible(ClassNode node) {
        int version = node.version & U2_MAX;
        int specialTypes = ACC_ANNOTATION | ACC_ENUM | ACC_RECORD | ACC_MODULE;
        // Private interface methods require Java 9. Limit the new coverage to Kotlin interfaces.
        return version >= V1_8 && (node.access & specialTypes) == 0
            && ((node.access & ACC_INTERFACE) == 0
                || (version >= V9 && (kotlinMetadata(node.visibleAnnotations) || kotlinMetadata(node.invisibleAnnotations))))
            && node.methods.size() < U2_MAX && node.attrs == null
            && !loaderAnnotation(node.visibleAnnotations) && !loaderAnnotation(node.invisibleAnnotations)
            && node.fields.stream().noneMatch(field -> field.attrs != null)
            && node.methods.stream().noneMatch(method -> method.attrs != null
                || method.desc.equals(DECODER_DESCRIPTOR) && (method.access & (ACC_STATIC | ACC_SYNTHETIC)) ==
                    (ACC_STATIC | ACC_SYNTHETIC) && (method.name.startsWith(LEGACY_DECODER_NAME)
                        || DECODER_NAME.matcher(method.name).matches()));
    }

    private static boolean kotlinMetadata(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(annotation -> "Lkotlin/Metadata;".equals(annotation.desc));
    }

    private static boolean loaderAnnotation(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(annotation -> MOD_ANNOTATIONS.contains(annotation.desc)
            || annotation.desc.startsWith("Lorg/spongepowered/asm/mixin/"));
    }

    private static String availableName(ClassNode node, SplittableRandom random) {
        var names = new HashSet<String>();
        for (var method : node.methods) names.add(method.name);
        String candidate;
        do {
            candidate = "$" + HexFormat.of().toHexDigits(random.nextLong());
        } while (names.contains(candidate));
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
        int state = key;
        for (int index = 0; index < encoded.length; index++) {
            state += STEP;
            int mixed = state;
            mixed = (mixed ^ (mixed >>> 16)) * MIX_FIRST;
            mixed = (mixed ^ (mixed >>> 13)) * MIX_SECOND;
            mixed ^= mixed >>> 16;
            char unit = (char) (encoded[index] ^ mixed);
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
        method.visitVarInsn(ILOAD, 1);
        method.visitLdcInsn(STEP);
        method.visitInsn(IADD);
        method.visitVarInsn(ISTORE, 1);
        method.visitVarInsn(ALOAD, 2);
        method.visitVarInsn(ILOAD, 3);
        method.visitVarInsn(ALOAD, 2);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(CALOAD);
        method.visitVarInsn(ILOAD, 1);
        xorShift(method, 16);
        method.visitLdcInsn(MIX_FIRST);
        method.visitInsn(IMUL);
        xorShift(method, 13);
        method.visitLdcInsn(MIX_SECOND);
        method.visitInsn(IMUL);
        xorShift(method, 16);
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
        method.visitMaxs(6, 4);
        method.visitEnd();
    }

    private static void writeBootstrap(ClassWriter writer, String owner, String decoder, boolean interfaceOwner) {
        var method = writer.visitMethod(ACC_PRIVATE | ACC_STATIC | ACC_SYNTHETIC, decoder, BOOTSTRAP_DESCRIPTOR, null, null);
        method.visitCode();
        method.visitVarInsn(ALOAD, 3);
        method.visitVarInsn(ILOAD, 4);
        method.visitMethodInsn(INVOKESTATIC, owner, decoder, DECODER_DESCRIPTOR, interfaceOwner);
        method.visitInsn(ARETURN);
        method.visitMaxs(2, 5);
        method.visitEnd();
    }

    private static void xorShift(MethodVisitor method, int shift) {
        method.visitInsn(DUP);
        method.visitIntInsn(BIPUSH, shift);
        method.visitInsn(IUSHR);
        method.visitInsn(IXOR);
    }
}
