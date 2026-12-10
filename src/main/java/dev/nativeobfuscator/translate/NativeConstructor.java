package dev.nativeobfuscator.translate;

import java.util.IdentityHashMap;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicVerifier;

import static org.objectweb.asm.Opcodes.*;

/** Moves a constructor suffix after the JVM has initialized its receiver and assigned final fields. */
public final class NativeConstructor {
    public static final String NAME = "<init>";
    public static final String HELPER = "$$native$construct";

    private NativeConstructor() {}

    public record Plan(MethodNode body, AbstractInsnNode firstMoved) {
        public void rewrite(ClassNode owner, MethodNode original) {
            for (var instruction = firstMoved; instruction != null;) {
                var next = instruction.getNext();
                original.instructions.remove(instruction);
                instruction = next;
            }
            original.tryCatchBlocks.clear();
            original.localVariables = null;
            original.visibleLocalVariableAnnotations = null;
            original.invisibleLocalVariableAnnotations = null;
            original.instructions.add(new VarInsnNode(ALOAD, 0));
            int slot = 1;
            for (Type argument : Type.getArgumentTypes(original.desc)) {
                original.instructions.add(new VarInsnNode(argument.getOpcode(ILOAD), slot));
                slot += argument.getSize();
            }
            original.instructions.add(new MethodInsnNode(INVOKESPECIAL, owner.name, HELPER, original.desc, false));
            original.instructions.add(new InsnNode(RETURN));
            original.maxStack = Math.max(original.maxStack, slot);
            owner.methods.add(owner.methods.indexOf(original) + 1,
                new MethodNode(ACC_PRIVATE | ACC_NATIVE | ACC_SYNTHETIC, HELPER, original.desc, null, null));
        }
    }

    public static Plan plan(ClassNode owner, MethodNode constructor) throws MethodCompiler.Unsupported {
        if (!constructor.name.equals(NAME) || (constructor.access & (ACC_STATIC | ACC_NATIVE | ACC_ABSTRACT)) != 0
                || (owner.access & (ACC_INTERFACE | ACC_ENUM | ACC_RECORD)) != 0)
            throw unsupported("requires a regular instance constructor");
        if (owner.methods.stream().anyMatch(m -> m.name.equals(HELPER) && m.desc.equals(constructor.desc)))
            throw unsupported("reserved helper already exists");

        var instructions = constructor.instructions.toArray();
        if (instructions.length == 0 || instructions.length > 12000)
            throw unsupported("empty constructor or instruction limit exceeded");
        var indices = new IdentityHashMap<AbstractInsnNode, Integer>();
        for (int i = 0; i < instructions.length; i++) indices.put(instructions[i], i);
        int initialized = initializer(owner, instructions);
        int first = firstMoved(owner, instructions, initialized);
        if (first >= instructions.length) throw unsupported("no instructions follow receiver initialization and final field writes");
        boolean hasWork = false;
        for (int i = first; i < instructions.length; i++) {
            int opcode = instructions[i].getOpcode();
            if (opcode >= 0 && opcode != RETURN && opcode != NOP) hasWork = true;
        }
        if (!hasWork) throw unsupported("no constructor work remains after the split");
        checkBoundary(owner, constructor, instructions, indices, first);

        var body = new MethodNode(ACC_PRIVATE | ACC_SYNTHETIC, HELPER, constructor.desc, null, null);
        var labels = new IdentityHashMap<LabelNode, LabelNode>();
        for (int i = first; i < instructions.length; i++)
            if (instructions[i] instanceof LabelNode label) labels.put(label, new LabelNode());
        for (int i = first; i < instructions.length; i++) {
            var instruction = instructions[i];
            if (!(instruction instanceof FrameNode || instruction instanceof LineNumberNode))
                body.instructions.add(instruction.clone(labels));
        }
        for (var handler : constructor.tryCatchBlocks)
            body.tryCatchBlocks.add(new TryCatchBlockNode(labels.get(handler.start), labels.get(handler.end),
                labels.get(handler.handler), handler.type));
        body.maxStack = constructor.maxStack;
        body.maxLocals = constructor.maxLocals;
        return new Plan(body, instructions[first]);
    }

    private static int initializer(ClassNode owner, AbstractInsnNode[] instructions) throws MethodCompiler.Unsupported {
        boolean receiver = false;
        for (int i = 0; i < instructions.length; i++) {
            var instruction = instructions[i];
            int opcode = instruction.getOpcode();
            if (opcode < 0) continue;
            if (!receiver) {
                if (!(instruction instanceof VarInsnNode load) || opcode != ALOAD || load.var != 0)
                    throw unsupported("requires a straight receiver and argument setup before the constructor call");
                receiver = true;
            } else if (instruction instanceof MethodInsnNode call && opcode == INVOKESPECIAL && call.name.equals(NAME)
                    && (call.owner.equals(owner.name) || call.owner.equals(owner.superName))) {
                return i;
            } else if (instruction instanceof VarInsnNode load && opcode >= ILOAD && opcode <= ALOAD && load.var > 0) {
                continue;
            } else if (instruction instanceof LdcInsnNode constant
                    && (constant.cst instanceof Integer || constant.cst instanceof Float
                        || constant.cst instanceof Long || constant.cst instanceof Double)) {
                continue;
            } else if (!(opcode >= ACONST_NULL && opcode <= SIPUSH)) {
                throw unsupported("constructor call arguments require direct loads or literal values");
            }
        }
        throw unsupported("cannot identify the receiver initialization call");
    }

    private static int firstMoved(ClassNode owner, AbstractInsnNode[] instructions, int initializer) {
        int first = initializer + 1;
        for (int i = first; i < instructions.length; i++) {
            if (instructions[i] instanceof FieldInsnNode field && field.getOpcode() == PUTFIELD) {
                var declaration = JvmBridges.declaredField(owner, field);
                if (declaration != null && (declaration.access & ACC_FINAL) != 0) first = i + 1;
            }
        }
        return first;
    }

    private static void checkBoundary(ClassNode owner, MethodNode constructor, AbstractInsnNode[] instructions,
            IdentityHashMap<AbstractInsnNode, Integer> indices, int first) throws MethodCompiler.Unsupported {
        for (int i = 0; i < first; i++) {
            var instruction = instructions[i];
            int opcode = instruction.getOpcode();
            if (instruction instanceof JumpInsnNode || instruction instanceof TableSwitchInsnNode
                    || instruction instanceof LookupSwitchInsnNode || instruction instanceof FrameNode
                    || opcode >= ISTORE && opcode <= ASTORE || opcode == IINC || opcode == RET
                    || opcode >= IRETURN && opcode <= RETURN || opcode == ATHROW
                    || opcode == MONITORENTER || opcode == MONITOREXIT)
                throw unsupported("the retained prefix must be straight and cannot change local variables or hold a monitor");
        }
        for (int i = first; i < instructions.length; i++) {
            var instruction = instructions[i];
            if (instruction instanceof JumpInsnNode jump) requireMoved(indices, jump.label, first);
            if (instruction instanceof TableSwitchInsnNode table) {
                requireMoved(indices, table.dflt, first);
                for (var label : table.labels) requireMoved(indices, label, first);
            }
            if (instruction instanceof LookupSwitchInsnNode lookup) {
                requireMoved(indices, lookup.dflt, first);
                for (var label : lookup.labels) requireMoved(indices, label, first);
            }
        }
        for (var handler : constructor.tryCatchBlocks) {
            requireMoved(indices, handler.start, first);
            requireMoved(indices, handler.end, first);
            requireMoved(indices, handler.handler, first);
        }
        try {
            var frame = new Analyzer<>(new BasicVerifier()).analyze(owner.name, constructor)[first];
            if (frame == null || frame.getStackSize() != 0)
                throw unsupported("requires an empty operand stack at the split");
        } catch (AnalyzerException | RuntimeException failure) {
            throw unsupported("cannot verify the split: " + failure.getMessage());
        }
    }

    private static void requireMoved(IdentityHashMap<AbstractInsnNode, Integer> indices, LabelNode label, int first)
            throws MethodCompiler.Unsupported {
        if (indices.getOrDefault(label, -1) < first)
            throw unsupported("a branch or exception handler crosses the split");
    }

    private static MethodCompiler.Unsupported unsupported(String reason) {
        return new MethodCompiler.Unsupported("constructor extraction: " + reason);
    }
}
