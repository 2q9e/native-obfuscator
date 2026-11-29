package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassTooLargeException;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodTooLargeException;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;

import static org.objectweb.asm.Opcodes.*;

final class JvmBranchLayout {
    private static final byte[] DOMAIN = "dev.nativeobfuscator.jvm-branch.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final Set<String> MOD_ANNOTATIONS = Set.of(
        "Lcpw/mods/fml/common/Mod;", "Lnet/minecraftforge/fml/common/Mod;", "Lnet/neoforged/fml/common/Mod;");

    private JvmBranchLayout() {}

    static byte[] apply(String entry, byte[] input, long seed) throws IOException {
        try {
            var reader = new ClassReader(input);
            var node = new ClassNode();
            reader.accept(node, 0);
            if (!eligible(node)) return input;

            var digest = Archive.sha256();
            digest.update(DOMAIN);
            digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
            var random = new SplittableRandom(ByteBuffer.wrap(digest.digest(entry.getBytes(StandardCharsets.UTF_8))).getLong());
            boolean changed = false;
            for (var method : node.methods) {
                if (!eligible(method)) continue;
                var instructions = method.instructions.toArray();
                var targets = labelTargets(instructions);
                var incoming = incomingEdges(method, instructions, targets);
                for (var instruction : instructions) {
                    if (!(instruction instanceof JumpInsnNode branch)) continue;
                    int inverse = inverse(branch.getOpcode());
                    if (inverse == -1 || annotated(branch)) continue;
                    var arms = matchingArms(branch, targets, incoming);
                    if (arms == null || changed && !random.nextBoolean()) continue;
                    branch.setOpcode(inverse);
                    method.instructions.set(arms.left(), arms.right().clone(Map.of()));
                    method.instructions.set(arms.right(), arms.left().clone(Map.of()));
                    changed = true;
                }
            }
            if (!changed) return input;
            // Branch targets and stack effects stay the same. Keep the original pool and frames.
            var writer = new ClassWriter(reader, 0);
            node.accept(writer);
            return writer.toByteArray();
        } catch (ClassTooLargeException | MethodTooLargeException limit) {
            return input;
        } catch (RuntimeException invalid) {
            throw new IOException("Cannot change JVM branches in " + entry, invalid);
        }
    }

    private record Arms(AbstractInsnNode left, AbstractInsnNode right) {}

    private static Arms matchingArms(JumpInsnNode branch, Map<LabelNode, AbstractInsnNode> targets,
                                     Map<AbstractInsnNode, Integer> incoming) {
        var left = after(branch);
        var right = targets.get(branch.label);
        Number leftValue = literal(left);
        Number rightValue = literal(right);
        if (leftValue == null || rightValue == null || leftValue.getClass() != rightValue.getClass()
            || leftValue.equals(rightValue) || annotated(left) || annotated(right)) return null;
        if (incoming.getOrDefault(left, 0) != 0 || incoming.getOrDefault(right, 0) != 1) return null;

        var exit = after(left);
        if (exit == null || after(exit) != right) return null;
        var tail = after(right);
        if (exit instanceof JumpInsnNode jump && jump.getOpcode() == GOTO) {
            // The first arm jumps over exactly the second literal load to their common successor.
            if (tail == null || targets.get(jump.label) != tail) return null;
        } else {
            // A direct return is also common in Java source. Its two arms need the same return type.
            int opcode = exit.getOpcode();
            if (opcode < IRETURN || opcode > DRETURN || tail == null || tail.getOpcode() != opcode) return null;
        }
        return new Arms(left, right);
    }

    private static AbstractInsnNode after(AbstractInsnNode instruction) {
        if (instruction == null) return null;
        var next = instruction.getNext();
        while (next != null && next.getOpcode() < 0) next = next.getNext();
        return next;
    }

    private static Map<LabelNode, AbstractInsnNode> labelTargets(AbstractInsnNode[] instructions) {
        var result = new IdentityHashMap<LabelNode, AbstractInsnNode>();
        AbstractInsnNode executable = null;
        for (int i = instructions.length - 1; i >= 0; i--) {
            var instruction = instructions[i];
            if (instruction instanceof LabelNode label) result.put(label, executable);
            else if (instruction.getOpcode() >= 0) executable = instruction;
        }
        return result;
    }

    private static Map<AbstractInsnNode, Integer> incomingEdges(MethodNode method, AbstractInsnNode[] instructions,
                                                               Map<LabelNode, AbstractInsnNode> targets) {
        var result = new IdentityHashMap<AbstractInsnNode, Integer>();
        for (var handler : method.tryCatchBlocks) countTarget(handler.handler, targets, result);
        for (var instruction : instructions) {
            if (instruction instanceof JumpInsnNode jump) {
                countTarget(jump.label, targets, result);
            } else if (instruction instanceof TableSwitchInsnNode table) {
                countTarget(table.dflt, targets, result);
                for (var label : table.labels) countTarget(label, targets, result);
            } else if (instruction instanceof LookupSwitchInsnNode lookup) {
                countTarget(lookup.dflt, targets, result);
                for (var label : lookup.labels) countTarget(label, targets, result);
            }
        }
        return result;
    }

    private static void countTarget(LabelNode label, Map<LabelNode, AbstractInsnNode> targets,
                                    Map<AbstractInsnNode, Integer> result) {
        var target = targets.get(label);
        if (target != null) result.merge(target, 1, Integer::sum);
    }

    private static Number literal(AbstractInsnNode instruction) {
        if (instruction == null) return null;
        int opcode = instruction.getOpcode();
        if (opcode >= ICONST_M1 && opcode <= ICONST_5) return opcode - ICONST_0;
        if (opcode == BIPUSH || opcode == SIPUSH) return ((IntInsnNode) instruction).operand;
        if (opcode == LCONST_0 || opcode == LCONST_1) return (long) (opcode - LCONST_0);
        if (opcode >= FCONST_0 && opcode <= FCONST_2) return (float) (opcode - FCONST_0);
        if (opcode == DCONST_0 || opcode == DCONST_1) return (double) (opcode - DCONST_0);
        if (instruction instanceof LdcInsnNode ldc && ldc.cst instanceof Number value) return value;
        return null;
    }

    private static int inverse(int opcode) {
        return switch (opcode) {
            case IFEQ -> IFNE;
            case IFNE -> IFEQ;
            case IFLT -> IFGE;
            case IFGE -> IFLT;
            case IFGT -> IFLE;
            case IFLE -> IFGT;
            case IF_ICMPEQ -> IF_ICMPNE;
            case IF_ICMPNE -> IF_ICMPEQ;
            case IF_ICMPLT -> IF_ICMPGE;
            case IF_ICMPGE -> IF_ICMPLT;
            case IF_ICMPGT -> IF_ICMPLE;
            case IF_ICMPLE -> IF_ICMPGT;
            case IF_ACMPEQ -> IF_ACMPNE;
            case IF_ACMPNE -> IF_ACMPEQ;
            case IFNULL -> IFNONNULL;
            case IFNONNULL -> IFNULL;
            default -> -1;
        };
    }

    private static boolean eligible(ClassNode node) {
        return (node.access & (ACC_MODULE | ACC_ANNOTATION | ACC_SYNTHETIC)) == 0
            && !loaderAnnotation(node.visibleAnnotations) && !loaderAnnotation(node.invisibleAnnotations)
            && node.attrs == null && node.fields.stream().noneMatch(field -> field.attrs != null)
            && node.methods.stream().noneMatch(method -> method.attrs != null)
            && (node.recordComponents == null || node.recordComponents.stream().noneMatch(component -> component.attrs != null));
    }

    private static boolean loaderAnnotation(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream().anyMatch(annotation ->
            MOD_ANNOTATIONS.contains(annotation.desc) || annotation.desc.startsWith("Lorg/spongepowered/asm/mixin/"));
    }

    private static boolean eligible(MethodNode method) {
        if ((method.access & (ACC_ABSTRACT | ACC_NATIVE | ACC_SYNTHETIC | ACC_BRIDGE)) != 0
            || method.name.startsWith("<") || method.visibleAnnotations != null || method.invisibleAnnotations != null
            || method.visibleTypeAnnotations != null || method.invisibleTypeAnnotations != null
            || method.visibleParameterAnnotations != null || method.invisibleParameterAnnotations != null) return false;
        for (var instruction : method.instructions) {
            if (instruction.getOpcode() == JSR || instruction.getOpcode() == RET) return false;
        }
        return true;
    }

    private static boolean annotated(AbstractInsnNode instruction) {
        return instruction.visibleTypeAnnotations != null || instruction.invisibleTypeAnnotations != null;
    }
}
