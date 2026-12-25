package dev.nativeobfuscator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;
import org.objectweb.asm.tree.analysis.SimpleVerifier;

/**
 * Opt-in control-flow flattening for ordinary (non-virtualized) methods.
 *
 * <p>Each eligible method is split into basic blocks that are driven by a state variable through a
 * single {@code lookupswitch} dispatch, so the linear order of the source logic is destroyed. The
 * pass is deliberately conservative: a method is flattened only when the result can be proven
 * verifiable, and every flattened method is re-checked with {@link SimpleVerifier}; anything that
 * cannot be proven correct is left exactly as it was. Broken bytecode is therefore never emitted —
 * the worst case is that a method (or a whole class) is returned unchanged.
 */
final class JvmControlFlow {
    private static final int MIN_BLOCKS = 4;
    private static final int MAX_BLOCKS = 2048;
    private static final int MAX_DECOY_BLOCKS = 24;
    private static final int[] DECOY_OPS = {
        Opcodes.IADD, Opcodes.ISUB, Opcodes.IMUL, Opcodes.IOR,
        Opcodes.IAND, Opcodes.IXOR, Opcodes.ISHL, Opcodes.IUSHR,
    };
    private static final Map<LabelNode, LabelNode> EMPTY_LABELS = Map.of();

    private JvmControlFlow() {}

    static byte[] apply(String entry, byte[] input, long seed) throws IOException {
        ClassNode node = new ClassNode();
        try {
            new ClassReader(input).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (RuntimeException unreadable) {
            return input;
        }
        boolean changed = false;
        for (MethodNode method : node.methods) {
            if (!eligible(method)) continue;
            MethodNode original = copyShallow(method);
            Random random = new Random(seed ^ (long) (node.name + "." + method.name + method.desc).hashCode());
            boolean flattened;
            try {
                flattened = flatten(node.name, method, random);
            } catch (Exception failed) {
                restore(method, original);
                continue;
            }
            if (!flattened) continue;
            if (verifies(node, method)) {
                changed = true;
            } else {
                restore(method, original);
            }
        }
        if (!changed) return input;
        try {
            ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
            node.accept(writer);
            return writer.toByteArray();
        } catch (RuntimeException unwritable) {
            // A reference-type merge the writer could not resolve, or any other frame-computation
            // failure: abandon the whole class rather than emit anything unverifiable.
            return input;
        }
    }

    private static boolean eligible(MethodNode method) {
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        if (method.name.equals("<init>") || method.name.equals("<clinit>")) return false;
        if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty()) return false;
        if (method.instructions == null || method.instructions.size() == 0) return false;
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            int op = insn.getOpcode();
            if (op == Opcodes.JSR || op == Opcodes.RET) return false;
            if (insn.getType() == AbstractInsnNode.TABLESWITCH_INSN
                || insn.getType() == AbstractInsnNode.LOOKUPSWITCH_INSN) return false;
        }
        return true;
    }

    private static boolean flatten(String owner, MethodNode method, Random random) throws Exception {
        AbstractInsnNode[] insns = method.instructions.toArray();

        // Stack depth at every instruction, and the category of every local slot, from a type pass
        // over the original method. A block boundary is only safe where the stack is empty, and a
        // local must have one consistent category to be pre-initialised at entry.
        Analyzer<BasicValue> analyzer = new Analyzer<>(new BasicInterpreter());
        Frame<BasicValue>[] frames = analyzer.analyze(owner, method);

        Set<LabelNode> targets = new HashSet<>();
        for (AbstractInsnNode insn : insns)
            if (insn instanceof JumpInsnNode jump) targets.add(jump.label);

        // Split into ordered blocks. A block ends at a jump, a return/throw, or just before a label
        // that is a jump target.
        List<Block> blocks = new ArrayList<>();
        Map<LabelNode, Block> blockByLabel = new HashMap<>();
        Block current = new Block();
        boolean currentHasReal = false;
        for (int i = 0; i < insns.length; i++) {
            AbstractInsnNode insn = insns[i];
            if (insn instanceof LabelNode label && targets.contains(label) && currentHasReal) {
                current.fallsThrough = true;
                blocks.add(current);
                current = new Block();
                currentHasReal = false;
            }
            if (insn instanceof LabelNode label && !blockByLabel.containsKey(label) && current.nodes.isEmpty())
                blockByLabel.put(label, current);
            current.nodes.add(insn);
            int op = insn.getOpcode();
            boolean real = insn.getType() != AbstractInsnNode.LABEL && insn.getType() != AbstractInsnNode.FRAME
                && insn.getType() != AbstractInsnNode.LINE;
            if (real) currentHasReal = true;
            if (insn instanceof JumpInsnNode jump) {
                current.terminator = jump;
                blocks.add(current);
                current = new Block();
                currentHasReal = false;
            } else if (isReturnOrThrow(op)) {
                current.returns = true;
                blocks.add(current);
                current = new Block();
                currentHasReal = false;
            }
        }
        if (currentHasReal) blocks.add(current); // trailing block with no explicit exit: bail below

        if (blocks.size() < MIN_BLOCKS || blocks.size() > MAX_BLOCKS) return false;

        // Map each block's leading label to the block, and require every leader to sit at an empty
        // operand stack (otherwise routing it through the dispatch would drop stack values).
        Map<AbstractInsnNode, Integer> frameIndex = new HashMap<>();
        for (int i = 0; i < insns.length; i++) frameIndex.put(insns[i], i);
        for (Block block : blocks) {
            for (AbstractInsnNode n : block.nodes) {
                if (n instanceof LabelNode label) blockByLabel.putIfAbsent(label, block);
            }
            AbstractInsnNode first = firstReal(block);
            if (first == null) return false;
            Integer idx = frameIndex.get(first);
            if (idx == null || frames[idx] == null) return false;
            if (frames[idx].getStackSize() != 0) return false;
        }
        // Every block must end in a way we can rewrite, and a fall-through/conditional block must
        // have a following block to fall into.
        for (int i = 0; i < blocks.size(); i++) {
            Block block = blocks.get(i);
            boolean conditional = block.terminator != null && block.terminator.getOpcode() != Opcodes.GOTO;
            boolean fall = block.fallsThrough;
            if ((conditional || fall) && i + 1 >= blocks.size()) return false;
            if (block.terminator == null && !block.returns && !block.fallsThrough) return false;
            if (block.terminator != null && block.terminator.label != null
                && !blockByLabel.containsKey(block.terminator.label)) return false;
        }

        // Assign a distinct random state id to each block.
        int[] states = new int[blocks.size()];
        Set<Integer> used = new HashSet<>();
        for (int i = 0; i < blocks.size(); i++) {
            int value;
            do { value = random.nextInt(); } while (!used.add(value));
            states[i] = value;
            blocks.get(i).state = value;
        }

        // Decoy dispatch states: a bounded island of extra blocks no real transition ever targets,
        // so they never execute and cannot change behaviour, but they enlarge and tangle the state
        // machine a person or decompiler has to read. Each decoy transitions only to another decoy.
        int bogusCount = Math.min(blocks.size(), MAX_DECOY_BLOCKS);
        if (blocks.size() + bogusCount > MAX_BLOCKS) bogusCount = 0;
        int[] bogus = new int[bogusCount];
        for (int i = 0; i < bogusCount; i++) {
            int value;
            do { value = random.nextInt(); } while (!used.add(value));
            bogus[i] = value;
        }
        int[] allStates = java.util.Arrays.copyOf(states, states.length + bogusCount);
        System.arraycopy(bogus, 0, allStates, states.length, bogusCount);

        // Store the state through a modular bijection: the slot holds state*odd (mod 2^32) and the
        // dispatch recovers it with the modular inverse. odd*inv == 1 is an arithmetic identity we
        // assert here (int arithmetic is mod 2^32), so there is no hand-proven invariant that could
        // miscompile; if the inverse were ever wrong we degrade to the identity encoding. This keeps
        // the stored successor from being a bare constant an ordinary decompiler can fold to an edge.
        int odd = random.nextInt() | 1;
        int inv = odd;
        for (int k = 0; k < 5; k++) inv *= 2 - odd * inv;
        if (odd * inv != 1) { odd = 1; inv = 1; }

        int stateVar = method.maxLocals;
        LabelNode dispatch = new LabelNode();
        InsnList out = new InsnList();

        // Pre-initialise every used non-parameter local to a default of its single category, so the
        // dispatch head sees a consistent, defined type for each slot.
        preInitialise(method, frames, out);

        // state = block0; fall into dispatch.
        pushInt(out, blocks.get(0).state * odd);
        out.add(new VarInsnNode(Opcodes.ISTORE, stateVar));
        out.add(dispatch);
        out.add(new VarInsnNode(Opcodes.ILOAD, stateVar));
        pushInt(out, inv);
        out.add(new InsnNode(Opcodes.IMUL));
        LookupSwitchInsnNode sw = buildSwitch(allStates);
        out.add(sw);

        for (int i = 0; i < blocks.size(); i++) {
            Block block = blocks.get(i);
            LabelNode blockLabel = new LabelNode();
            block.entry = blockLabel;
            sw.labels.set(switchIndexOf(sw, block.state), blockLabel);
        }
        LabelNode[] bogusLabels = new LabelNode[bogusCount];
        for (int i = 0; i < bogusCount; i++) {
            bogusLabels[i] = new LabelNode();
            sw.labels.set(switchIndexOf(sw, bogus[i]), bogusLabels[i]);
        }
        if (sw.dflt == null) sw.dflt = blocks.get(0).entry;

        for (int i = 0; i < blocks.size(); i++) {
            Block block = blocks.get(i);
            out.add(block.entry);
            List<AbstractInsnNode> body = new ArrayList<>(block.nodes);
            if (block.terminator != null) body.remove(block.terminator); // rewrite the jump
            for (AbstractInsnNode n : body) {
                int type = n.getType();
                if (type == AbstractInsnNode.LABEL || type == AbstractInsnNode.FRAME || type == AbstractInsnNode.LINE)
                    continue; // original labels/frames/line markers are dropped
                // Clone so the original instruction list stays intact for the fall-back path; body
                // instructions reference no labels (jumps terminate their block), so the map is unused.
                out.add(n.clone(EMPTY_LABELS));
            }
            if (block.returns) {
                continue; // return/throw node is kept as part of the body
            }
            if (block.terminator == null) { // fall-through
                setStateAndDispatch(out, blocks.get(i + 1).state, odd, stateVar, dispatch);
            } else if (block.terminator.getOpcode() == Opcodes.GOTO) {
                setStateAndDispatch(out, blockByLabel.get(block.terminator.label).state, odd, stateVar, dispatch);
            } else { // conditional
                LabelNode taken = new LabelNode();
                JumpInsnNode branch = new JumpInsnNode(block.terminator.getOpcode(), taken);
                out.add(branch);
                setStateAndDispatch(out, blocks.get(i + 1).state, odd, stateVar, dispatch); // not taken
                out.add(taken);
                setStateAndDispatch(out, blockByLabel.get(block.terminator.label).state, odd, stateVar, dispatch);
            }
        }

        // Emit the decoy blocks: self-contained, stack-neutral filler (no dependency on method
        // locals or their types, so it always verifies) that transitions to the next decoy state.
        for (int i = 0; i < bogusCount; i++) {
            out.add(bogusLabels[i]);
            pushInt(out, random.nextInt());
            pushInt(out, random.nextInt());
            out.add(new InsnNode(DECOY_OPS[Math.floorMod(random.nextInt(), DECOY_OPS.length)]));
            out.add(new InsnNode(Opcodes.POP));
            setStateAndDispatch(out, bogus[(i + 1) % bogusCount], odd, stateVar, dispatch);
        }

        method.instructions = out;
        method.maxLocals = stateVar + 1;
        method.maxStack = Math.max(method.maxStack, 2);
        return true;
    }

    private static void setStateAndDispatch(InsnList out, int state, int odd, int stateVar, LabelNode dispatch) {
        pushInt(out, state * odd); // store the modular-encoded successor (decoded at the dispatch)
        out.add(new VarInsnNode(Opcodes.ISTORE, stateVar));
        out.add(new JumpInsnNode(Opcodes.GOTO, dispatch));
    }

    private static LookupSwitchInsnNode buildSwitch(int[] states) {
        int[] keys = states.clone();
        java.util.Arrays.sort(keys);
        LabelNode[] labels = new LabelNode[keys.length];
        return new LookupSwitchInsnNode(null, keys, labels);
    }

    private static int switchIndexOf(LookupSwitchInsnNode sw, int state) {
        for (int i = 0; i < sw.keys.size(); i++) if (sw.keys.get(i) == state) return i;
        throw new IllegalStateException("state not in switch");
    }

    private static void preInitialise(MethodNode method, Frame<BasicValue>[] frames, InsnList out) {
        int paramSlots = (method.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
        for (Type t : Type.getArgumentTypes(method.desc)) paramSlots += t.getSize();

        int[] sort = new int[method.maxLocals];
        java.util.Arrays.fill(sort, -1);
        boolean[] conflict = new boolean[method.maxLocals];
        for (Frame<BasicValue> frame : frames) {
            if (frame == null) continue;
            for (int slot = 0; slot < method.maxLocals && slot < frame.getLocals(); slot++) {
                BasicValue value = frame.getLocal(slot);
                if (value == null || value == BasicValue.UNINITIALIZED_VALUE) continue;
                Type type = value.getType();
                if (type == null) continue;
                int s = type.getSort();
                if (sort[slot] == -1) sort[slot] = s;
                else if (sort[slot] != s) conflict[slot] = true;
            }
        }
        for (int slot = paramSlots; slot < method.maxLocals; slot++) {
            if (sort[slot] == -1 || conflict[slot]) continue;
            switch (sort[slot]) {
                case Type.BOOLEAN, Type.CHAR, Type.BYTE, Type.SHORT, Type.INT -> {
                    out.add(new InsnNode(Opcodes.ICONST_0));
                    out.add(new VarInsnNode(Opcodes.ISTORE, slot));
                }
                case Type.FLOAT -> {
                    out.add(new InsnNode(Opcodes.FCONST_0));
                    out.add(new VarInsnNode(Opcodes.FSTORE, slot));
                }
                case Type.LONG -> {
                    out.add(new InsnNode(Opcodes.LCONST_0));
                    out.add(new VarInsnNode(Opcodes.LSTORE, slot));
                }
                case Type.DOUBLE -> {
                    out.add(new InsnNode(Opcodes.DCONST_0));
                    out.add(new VarInsnNode(Opcodes.DSTORE, slot));
                }
                case Type.OBJECT, Type.ARRAY -> {
                    out.add(new InsnNode(Opcodes.ACONST_NULL));
                    out.add(new VarInsnNode(Opcodes.ASTORE, slot));
                }
                default -> { /* void/method/unknown: leave untouched */ }
            }
        }
    }

    private static boolean verifies(ClassNode node, MethodNode method) {
        try {
            Type superType = node.superName == null ? null : Type.getObjectType(node.superName);
            List<Type> interfaces = new ArrayList<>();
            for (String itf : node.interfaces) interfaces.add(Type.getObjectType(itf));
            boolean isInterface = (node.access & Opcodes.ACC_INTERFACE) != 0;
            SimpleVerifier verifier = new SimpleVerifier(
                Opcodes.ASM9, Type.getObjectType(node.name), superType, interfaces, isInterface) {};
            new Analyzer<>(verifier).analyze(node.name, method);
            return true;
        } catch (Throwable unverifiable) {
            // Any failure, including a reference type the verifier cannot resolve without loading:
            // treat the method as not safely flattenable and fall back.
            return false;
        }
    }

    private static AbstractInsnNode firstReal(Block block) {
        for (AbstractInsnNode n : block.nodes) {
            int type = n.getType();
            if (type != AbstractInsnNode.LABEL && type != AbstractInsnNode.FRAME && type != AbstractInsnNode.LINE)
                return n;
        }
        return null;
    }

    private static boolean isReturnOrThrow(int op) {
        return (op >= Opcodes.IRETURN && op <= Opcodes.RETURN) || op == Opcodes.ATHROW;
    }

    private static void pushInt(InsnList out, int value) {
        if (value >= -1 && value <= 5) out.add(new InsnNode(Opcodes.ICONST_0 + value));
        else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) out.add(new IntInsnNode(Opcodes.BIPUSH, value));
        else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) out.add(new IntInsnNode(Opcodes.SIPUSH, value));
        else out.add(new LdcInsnNode(value));
    }

    private static MethodNode copyShallow(MethodNode method) {
        MethodNode copy = new MethodNode();
        copy.instructions = method.instructions;
        copy.maxLocals = method.maxLocals;
        copy.maxStack = method.maxStack;
        copy.tryCatchBlocks = method.tryCatchBlocks;
        return copy;
    }

    private static void restore(MethodNode method, MethodNode original) {
        method.instructions = original.instructions;
        method.maxLocals = original.maxLocals;
        method.maxStack = original.maxStack;
        method.tryCatchBlocks = original.tryCatchBlocks;
    }

    private static final class Block {
        final List<AbstractInsnNode> nodes = new ArrayList<>();
        JumpInsnNode terminator; // last instruction when the block ends in a jump
        boolean returns;         // block ends in a return/throw
        boolean fallsThrough;    // block ends just before a target label
        int state;
        LabelNode entry;
    }
}
