package dev.nativeobfuscator.translate;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;

/** Proves a stack of structured monitors, each with an immutable lock local while held. */
final class MonitorPlan {
    private static final int MAX_DEPTH = 32;

    private MonitorPlan() {}

    static int verify(MethodNode method, Frame<BasicValue>[] frames, ExceptionHandlers handlers)
            throws MethodCompiler.Unsupported {
        var code = method.instructions.toArray();
        if (Arrays.stream(code).noneMatch(i -> i.getOpcode() == MONITORENTER || i.getOpcode() == MONITOREXIT))
            return 0;
        var targets = new HashSet<LabelNode>();
        for (var handler : method.tryCatchBlocks) {
            targets.add(handler.start);
            targets.add(handler.end);
            targets.add(handler.handler);
        }
        for (var instruction : code) {
            if (instruction instanceof JumpInsnNode jump) targets.add(jump.label);
            if (instruction instanceof TableSwitchInsnNode table) {
                targets.add(table.dflt);
                targets.addAll(table.labels);
            }
            if (instruction instanceof LookupSwitchInsnNode lookup) {
                targets.add(lookup.dflt);
                targets.addAll(lookup.labels);
            }
        }
        var states = new ArrayList<List<Integer>>(Collections.nCopies(code.length, null));
        var pending = new ArrayDeque<Integer>();
        enqueue(0, List.of(), states, pending);
        int maxDepth = 0;
        while (!pending.isEmpty()) {
            int index = pending.removeFirst();
            List<Integer> held = states.get(index);
            var instruction = code[index];
            int op = instruction.getOpcode();
            List<Integer> after = held;
            for (int lock : held) {
                if (frames[index] == null || !frames[index].getLocal(lock).isReference())
                    throw unsupported("lock local is not live while held");
                if (instruction instanceof VarInsnNode var && var.getOpcode() >= ISTORE
                    && var.getOpcode() <= ASTORE && (var.var == lock
                        || (var.getOpcode() == LSTORE || var.getOpcode() == DSTORE) && var.var + 1 == lock)
                    || instruction instanceof IincInsnNode increment && increment.var == lock)
                    throw unsupported("lock local is overwritten while held");
            }
            if (op == MONITORENTER) {
                var previous = previousInstruction(instruction, targets);
                if (!(previous instanceof VarInsnNode store) || store.getOpcode() != ASTORE
                    || previousInstruction(store, targets).getOpcode() != DUP)
                    throw unsupported("expected a monitor captured by DUP and ASTORE");
                if (held.size() == MAX_DEPTH) throw unsupported("monitor nesting exceeds " + MAX_DEPTH);
                var locks = new ArrayList<>(held);
                locks.add(store.var);
                after = List.copyOf(locks);
                maxDepth = Math.max(maxDepth, after.size());
            } else if (op == MONITOREXIT) {
                if (held.isEmpty() || !(previousInstruction(instruction, targets) instanceof VarInsnNode load)
                    || load.getOpcode() != ALOAD || load.var != held.getLast())
                    throw unsupported("monitor exit does not load the held lock local");
                after = List.copyOf(held.subList(0, held.size() - 1));
            }
            if (op >= IRETURN && op <= RETURN && !held.isEmpty())
                throw unsupported("method can return with a monitor held");
            if (canThrow(op)) {
                boolean catchAll = false;
                for (var handler : handlers.covering(index)) {
                    enqueue(method.instructions.indexOf(handler.handler), held, states, pending);
                    if (handler.type == null || handler.type.equals("java/lang/Throwable")) {
                        catchAll = true;
                        break;
                    }
                }
                if (!held.isEmpty() && !catchAll && op != MONITOREXIT)
                    throw unsupported("exception can leave the synchronized block without releasing its lock");
            }
            if (instruction instanceof JumpInsnNode jump) {
                enqueue(method.instructions.indexOf(jump.label), after, states, pending);
            } else if (instruction instanceof TableSwitchInsnNode table) {
                enqueue(method.instructions.indexOf(table.dflt), after, states, pending);
                for (var target : table.labels) enqueue(method.instructions.indexOf(target), after, states, pending);
                continue;
            } else if (instruction instanceof LookupSwitchInsnNode lookup) {
                enqueue(method.instructions.indexOf(lookup.dflt), after, states, pending);
                for (var target : lookup.labels) enqueue(method.instructions.indexOf(target), after, states, pending);
                continue;
            }
            if (op != ATHROW && op != GOTO && !(op >= IRETURN && op <= RETURN))
                enqueue(index + 1, after, states, pending);
        }
        for (int i = 0; i < code.length; i++) {
            if (frames[i] != null && states.get(i) == null
                && (code[i].getOpcode() == MONITORENTER || code[i].getOpcode() == MONITOREXIT))
                throw unsupported("monitor in an unproven exception path");
        }
        return maxDepth;
    }

    private static AbstractInsnNode previousInstruction(AbstractInsnNode instruction, HashSet<LabelNode> targets)
            throws MethodCompiler.Unsupported {
        var previous = instruction.getPrevious();
        while (previous != null && previous.getOpcode() < 0) {
            if (previous instanceof FrameNode || previous instanceof LabelNode label && targets.contains(label))
                throw unsupported("lock capture or release crosses a control-flow boundary");
            previous = previous.getPrevious();
        }
        if (previous == null) throw unsupported("lock capture or release has no operand producer");
        return previous;
    }

    private static boolean canThrow(int opcode) {
        return opcode >= 0 && switch (opcode) {
            case NOP, ACONST_NULL, ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5,
                 LCONST_0, LCONST_1, FCONST_0, FCONST_1, FCONST_2, DCONST_0, DCONST_1, BIPUSH, SIPUSH,
                 ILOAD, LLOAD, FLOAD, DLOAD, ALOAD, ISTORE, LSTORE, FSTORE, DSTORE, ASTORE, IINC,
                 DUP, POP, POP2, SWAP, GOTO, IFEQ, IFNE, IFNULL, IFNONNULL,
                 TABLESWITCH, LOOKUPSWITCH, IRETURN, LRETURN, FRETURN, DRETURN, ARETURN, RETURN -> false;
            default -> true;
        };
    }

    private static void enqueue(int index, List<Integer> state, List<List<Integer>> states, ArrayDeque<Integer> pending)
            throws MethodCompiler.Unsupported {
        if (index < 0 || index >= states.size()) throw unsupported("invalid control-flow edge");
        if (states.get(index) == null) {
            states.set(index, state);
            pending.add(index);
        } else if (!states.get(index).equals(state)) {
            throw unsupported("control-flow paths disagree on monitor ownership");
        }
    }

    private static MethodCompiler.Unsupported unsupported(String reason) {
        return new MethodCompiler.Unsupported("explicit monitor ownership is not proven: " + reason);
    }
}
