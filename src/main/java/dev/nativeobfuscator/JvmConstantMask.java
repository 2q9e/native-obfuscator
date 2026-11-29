package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.SplittableRandom;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassTooLargeException;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodTooLargeException;
import org.objectweb.asm.commons.CodeSizeEvaluator;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import static org.objectweb.asm.Opcodes.*;

final class JvmConstantMask {
    private static final byte[] DOMAIN = "dev.nativeobfuscator.jvm-constant.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final int CLASS_FILE_LIMIT = 65_535;
    // Two wide constant loads and one XOR can replace a one-byte literal load.
    private static final int MAX_GROWTH_PER_SITE = 6;
    private static final Set<String> LOADER_ANNOTATIONS = Set.of(
        "Lorg/spongepowered/asm/mixin/Mixin;",
        "Lcpw/mods/fml/common/Mod;",
        "Lnet/minecraftforge/fml/common/Mod;",
        "Lnet/neoforged/fml/common/Mod;");

    private JvmConstantMask() {}

    static byte[] apply(String entry, byte[] input, long seed) throws IOException {
        try {
            var reader = new ClassReader(input);
            var node = new ClassNode();
            reader.accept(node, 0);
            if (!eligible(node)) return input;

            var digest = Archive.sha256();
            digest.update(DOMAIN);
            digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
            byte[] classKey = digest.digest(entry.getBytes(StandardCharsets.UTF_8));
            var random = new SplittableRandom(ByteBuffer.wrap(classKey).getLong());
            int poolRemaining = CLASS_FILE_LIMIT - reader.getItemCount();
            boolean changed = false;
            for (var method : node.methods) {
                if (poolRemaining < 2 || !eligible(method)) continue;
                int used = mask(method, random.split(), poolRemaining);
                poolRemaining -= used;
                changed |= used != 0;
            }
            if (!changed) return input;
            // All attributes are known, so the writer can drop unused original literals.
            var writer = new ClassWriter(0);
            node.accept(writer);
            return writer.toByteArray();
        } catch (ClassTooLargeException | MethodTooLargeException limit) {
            // Branch expansion can introduce extra frames and constant-pool entries.
            return input;
        } catch (RuntimeException invalid) {
            throw new IOException("Cannot mask JVM constants in " + entry, invalid);
        }
    }

    private static boolean eligible(ClassNode node) {
        return (node.access & (ACC_MODULE | ACC_ANNOTATION | ACC_SYNTHETIC)) == 0
            && !loaderAnnotation(node.visibleAnnotations) && !loaderAnnotation(node.invisibleAnnotations)
            && node.attrs == null && node.fields.stream().noneMatch(field -> field.attrs != null)
            && node.methods.stream().noneMatch(method -> method.attrs != null)
            && (node.recordComponents == null || node.recordComponents.stream().noneMatch(component -> component.attrs != null));
    }

    private static boolean loaderAnnotation(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(annotation -> LOADER_ANNOTATIONS.contains(annotation.desc));
    }

    private static boolean eligible(MethodNode method) {
        if ((method.access & (ACC_ABSTRACT | ACC_NATIVE | ACC_SYNTHETIC | ACC_BRIDGE)) != 0
            || method.name.startsWith("<") || method.maxStack >= CLASS_FILE_LIMIT
            || method.visibleAnnotations != null || method.invisibleAnnotations != null
            || method.visibleTypeAnnotations != null || method.invisibleTypeAnnotations != null
            || method.visibleParameterAnnotations != null || method.invisibleParameterAnnotations != null) return false;
        for (var instruction : method.instructions) {
            if (instruction.getOpcode() == JSR || instruction.getOpcode() == RET) return false;
        }
        return true;
    }

    private static int mask(MethodNode method, SplittableRandom random, int poolBudget) {
        var size = new CodeSizeEvaluator(null);
        method.accept(size);
        int remainingSites = (CLASS_FILE_LIMIT - size.getMaxSize()) / MAX_GROWTH_PER_SITE;
        int poolUsed = 0;
        int extraStack = 0;
        for (var instruction = method.instructions.getFirst(); instruction != null && remainingSites > 0;) {
            var next = instruction.getNext();
            Number value = literal(instruction);
            if (value != null) {
                boolean wide = value instanceof Long;
                int slots = wide ? 2 : 1;
                if (poolBudget - poolUsed >= slots * 2 && method.maxStack <= CLASS_FILE_LIMIT - slots) {
                    method.instructions.insertBefore(instruction, masked(value, random));
                    method.instructions.remove(instruction);
                    extraStack = Math.max(extraStack, slots);
                    poolUsed += slots * 2;
                    remainingSites--;
                }
            }
            instruction = next;
        }
        method.maxStack += extraStack;
        return poolUsed;
    }

    private static Number literal(AbstractInsnNode instruction) {
        int opcode = instruction.getOpcode();
        if (opcode >= ICONST_M1 && opcode <= ICONST_5) return opcode - ICONST_0;
        if (opcode == BIPUSH || opcode == SIPUSH) return ((IntInsnNode) instruction).operand;
        if (opcode == LCONST_0 || opcode == LCONST_1) return (long) (opcode - LCONST_0);
        if (instruction instanceof LdcInsnNode ldc && (ldc.cst instanceof Integer || ldc.cst instanceof Long))
            return (Number) ldc.cst;
        return null;
    }

    private static InsnList masked(Number value, SplittableRandom random) {
        var instructions = new InsnList();
        if (value instanceof Long wide) {
            long mask;
            do { mask = random.nextLong(); } while (mask == 0 || mask == wide);
            instructions.add(new LdcInsnNode(mask));
            instructions.add(new LdcInsnNode(mask ^ wide));
            instructions.add(new InsnNode(LXOR));
        } else {
            int literal = value.intValue();
            int mask;
            do { mask = random.nextInt(); } while (mask == 0 || mask == literal);
            instructions.add(new LdcInsnNode(mask));
            instructions.add(new LdcInsnNode(mask ^ literal));
            instructions.add(new InsnNode(IXOR));
        }
        return instructions;
    }
}
