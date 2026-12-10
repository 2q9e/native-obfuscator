package dev.nativeobfuscator.translate;

import dev.nativeobfuscator.translate.MethodCompiler.Compilation;
import dev.nativeobfuscator.translate.MethodCompiler.Unsupported;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
import java.util.BitSet;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.BasicVerifier;

import static org.objectweb.asm.Opcodes.*;

/** Emits a bounded interpreter for static numeric methods. */
public final class IntegerVm {
    private static final int MAX_TREE_NODES = 1024;
    private static final int MAX_INSTRUCTIONS = 256;
    private static final int MAX_STACK = 64;
    private static final int MAX_LOCALS = 64;

    public enum Mode { STACK, REGISTER, DUAL }

    private enum Op {
        LOAD(0, 1), STORE(1, 0), CONSTANT(0, 1),
        ADD(2, 1), SUBTRACT(2, 1), MULTIPLY(2, 1), AND(2, 1), OR(2, 1), XOR(2, 1),
        SHIFT_LEFT(2, 1), SHIFT_RIGHT(2, 1), SHIFT_UNSIGNED(2, 1), NEGATE(1, 1), RETURN(1, 0),
        DIVIDE(2, 1), REMAINDER(2, 1), INCREMENT(0, 0), TO_BYTE(1, 1), TO_CHAR(1, 1), TO_SHORT(1, 1),
        NOP(0, 0), POP(1, 0), POP2(2, 0), SWAP(2, 2),
        DUP(1, 2), DUP_X1(2, 3), DUP_X2(3, 4), DUP2(2, 4), DUP2_X1(3, 5), DUP2_X2(4, 6),
        JUMP(0, 0), EQ_ZERO(1, 0), NE_ZERO(1, 0), LT_ZERO(1, 0), GE_ZERO(1, 0), GT_ZERO(1, 0), LE_ZERO(1, 0),
        EQ(2, 0), NE(2, 0), LT(2, 0), GE(2, 0), GT(2, 0), LE(2, 0), SWITCH(1, 0), LOAD_PAIR(0, 2), LOAD_PAIR_REVERSED(0, 2),
        LONG_CONSTANT(0, 1), LONG_LOAD(0, 1), LONG_STORE(1, 0), LONG_RETURN(1, 0),
        LONG_ADD(2, 1), LONG_SUBTRACT(2, 1), LONG_MULTIPLY(2, 1), LONG_DIVIDE(2, 1), LONG_REMAINDER(2, 1),
        LONG_AND(2, 1), LONG_OR(2, 1), LONG_XOR(2, 1), LONG_LEFT(2, 1), LONG_RIGHT(2, 1), LONG_UNSIGNED(2, 1),
        LONG_NEGATE(1, 1), LONG_COMPARE(2, 1), INT_TO_LONG(1, 1), LONG_TO_INT(1, 1),
        FLOAT_CONSTANT(0, 1), FLOAT_LOAD(0, 1), FLOAT_STORE(1, 0), FLOAT_RETURN(1, 0),
        DOUBLE_CONSTANT(0, 1), DOUBLE_LOAD(0, 1), DOUBLE_STORE(1, 0), DOUBLE_RETURN(1, 0),
        FLOAT_ADD(2, 1), FLOAT_SUBTRACT(2, 1), FLOAT_MULTIPLY(2, 1), FLOAT_DIVIDE(2, 1), FLOAT_REMAINDER(2, 1),
        DOUBLE_ADD(2, 1), DOUBLE_SUBTRACT(2, 1), DOUBLE_MULTIPLY(2, 1), DOUBLE_DIVIDE(2, 1), DOUBLE_REMAINDER(2, 1),
        FLOAT_NEGATE(1, 1), DOUBLE_NEGATE(1, 1),
        FLOAT_COMPARE_L(2, 1), FLOAT_COMPARE_G(2, 1), DOUBLE_COMPARE_L(2, 1), DOUBLE_COMPARE_G(2, 1),
        INT_TO_FLOAT(1, 1), INT_TO_DOUBLE(1, 1), LONG_TO_FLOAT(1, 1), LONG_TO_DOUBLE(1, 1),
        FLOAT_TO_INT(1, 1), FLOAT_TO_LONG(1, 1), DOUBLE_TO_INT(1, 1), DOUBLE_TO_LONG(1, 1),
        FLOAT_TO_DOUBLE(1, 1), DOUBLE_TO_FLOAT(1, 1);

        final int pops;
        final int pushes;

        Op(int pops, int pushes) {
            this.pops = pops;
            this.pushes = pushes;
        }

        boolean wide() {
            return ordinal() >= LONG_CONSTANT.ordinal();
        }

        boolean floating() {
            return ordinal() >= FLOAT_CONSTANT.ordinal();
        }

        boolean stackPermutation() {
            return ordinal() >= POP.ordinal() && ordinal() <= DUP2_X2.ordinal();
        }

        boolean jumps() {
            return ordinal() >= JUMP.ordinal() && ordinal() <= LE.ordinal();
        }
    }

    private record Instruction(Op op, int operand) {}
    private record SwitchTable(int fallback, int[] keys, int[] targets) {}
    private record Program(List<Instruction> instructions, List<SwitchTable> switches, List<Long> constants) {}
    private record RegisterInstruction(Op op, int destination, int left, int right, int immediate) {}
    private record RegisterProgram(List<RegisterInstruction> instructions, List<SwitchTable> switches, List<Long> constants) {}
    private record Signature(String arguments, char result, int localSlots) {
        boolean floating() { return result == 'F' || result == 'D' || arguments.indexOf('F') >= 0 || arguments.indexOf('D') >= 0; }
        boolean wide() { return floating() || result == 'J' || arguments.indexOf('J') >= 0; }
        char stackResult() { return result == 'J' || result == 'F' || result == 'D' ? result : 'I'; }
    }
    private record State(int depth, long initialized) {}
    private record Verification(int peak, int[] depths) {}

    private IntegerVm() {}

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed) throws Unsupported {
        return compile(owner, method, symbol, seed, Mode.STACK);
    }

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed, Mode mode)
            throws Unsupported {
        if (method == null || method.name == null || method.name.isEmpty() || method.name.startsWith("<")
            || (method.access & ACC_STATIC) == 0
            || (method.access & (ACC_ABSTRACT | ACC_NATIVE | ACC_SYNCHRONIZED)) != 0)
            throw new Unsupported("integer VM requires an ordinary static, unsynchronized bytecode method");
        if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty())
            throw new Unsupported("integer VM does not support exception handlers");

        Signature signature = signature(method.desc);
        if (method.instructions == null || method.maxStack < 0 || method.maxStack > MAX_STACK
            || method.maxLocals < signature.localSlots() || method.maxLocals > MAX_LOCALS)
            throw new Unsupported("invalid or oversized integer VM method limits");

        var source = new ArrayList<AbstractInsnNode>();
        var labels = new IdentityHashMap<LabelNode, Integer>();
        int nodes = 0;
        for (var insn : method.instructions) {
            if (++nodes > MAX_TREE_NODES) throw new Unsupported("integer VM tree node limit exceeded");
            if (insn instanceof LabelNode label) labels.put(label, source.size());
            else if (!(insn instanceof LineNumberNode || insn instanceof FrameNode)) {
                if (source.size() == MAX_INSTRUCTIONS)
                    throw new Unsupported("integer VM instruction limit exceeded");
                source.add(insn);
            }
        }

        var instructions = new ArrayList<Instruction>(source.size());
        var switches = new ArrayList<SwitchTable>();
        var constants = new ArrayList<Long>();
        int switchEntries = 0;
        for (var insn : source) {
            if (insn instanceof TableSwitchInsnNode || insn instanceof LookupSwitchInsnNode) {
                SwitchTable table = switchTable(insn, labels, source.size());
                switchEntries += table.keys().length;
                if (switchEntries > MAX_TREE_NODES) throw new Unsupported("integer VM switch entry limit exceeded");
                instructions.add(new Instruction(Op.SWITCH, switches.size()));
                switches.add(table);
            } else {
                instructions.add(decode(insn, method.maxLocals, labels, source.size(), constants));
            }
        }
        var program = new Program(instructions, switches, constants);
        boolean floating = signature.floating() || instructions.stream().anyMatch(insn -> insn.op().floating());
        boolean wide = signature.wide() || instructions.stream().anyMatch(insn -> insn.op().wide());
        var verified = wide ? verifyTyped(owner, method, source, instructions, signature)
            : verify(program, source, signature.localSlots(), method.maxStack);
        int locals = method.maxLocals;
        if (mode == Mode.REGISTER)
            return new Compilation(emitRegister(symbol, seed, signature, locals + verified.peak() + 1, wide, floating,
                lowerRegisters(program, verified.depths(), locals, verified.peak())), List.of());
        Program optimized = fuse(program, seed ^ symbol.hashCode());
        if (mode == Mode.DUAL) {
            String stack = symbol + "_vm_stack";
            String registers = symbol + "_vm_register";
            return new Compilation(emit(stack, seed, signature, locals, verified.peak(), wide, floating, optimized)
                + emitRegister(registers, seed, signature, locals + verified.peak() + 1, wide, floating,
                    lowerRegisters(program, verified.depths(), locals, verified.peak()))
                + emitDual(symbol, stack, registers, signature), List.of());
        }
        return new Compilation(emit(symbol, seed, signature, locals, verified.peak(), wide, floating, optimized), List.of());
    }

    private static Verification verifyTyped(ClassNode owner, MethodNode method, List<AbstractInsnNode> source,
                                  List<Instruction> instructions, Signature signature) throws Unsupported {
        // Analyze JVM value categories before choosing the VM's one-cell-per-value representation.
        try {
            var frames = new Analyzer<>(new BasicVerifier()).analyze(owner.name, method);
            int peak = 0;
            int[] depths = new int[source.size()];
            boolean returned = false;
            for (int pc = 0; pc < source.size(); pc++) {
                var frame = frames[method.instructions.indexOf(source.get(pc))];
                if (frame == null) throw new Unsupported("integer VM contains unreachable instructions");
                Op op = instructions.get(pc).op();
                int words = 0;
                for (int i = 0; i < frame.getStackSize(); i++) {
                    BasicValue value = frame.getStack(i);
                    if (value != BasicValue.INT_VALUE && value != BasicValue.LONG_VALUE
                            && value != BasicValue.FLOAT_VALUE && value != BasicValue.DOUBLE_VALUE)
                        throw new Unsupported("integer VM stack has incompatible types at control-flow join");
                    words += value.getSize();
                }
                if (words > method.maxStack) throw new Unsupported("integer VM stack exceeds declared maxStack");
                peak = Math.max(peak, frame.getStackSize());
                depths[pc] = frame.getStackSize();
                if (op.stackPermutation()) {
                    for (int i = frame.getStackSize() - op.pops; i < frame.getStackSize(); i++)
                        if (i < 0 || frame.getStack(i).getSize() != 1)
                            throw new Unsupported("integer VM stack permutations require category-1 operands");
                }
                char result = switch (op) {
                    case RETURN -> 'I';
                    case LONG_RETURN -> 'J';
                    case FLOAT_RETURN -> 'F';
                    case DOUBLE_RETURN -> 'D';
                    default -> 0;
                };
                if (result != 0) {
                    if (frame.getStackSize() != 1 || result != signature.stackResult())
                        throw new Unsupported("integer VM return does not match its signature");
                    returned = true;
                }
            }
            if (!returned) throw new Unsupported("integer VM requires a reachable return");
            return new Verification(peak, depths);
        } catch (AnalyzerException failure) {
            throw new Unsupported("integer VM type verification failed: " + failure.getMessage());
        }
    }

    private static Verification verify(Program vm, List<AbstractInsnNode> source, int parameters, int maxStack)
        throws Unsupported {
        var program = vm.instructions();
        if (program.isEmpty()) throw new Unsupported("integer VM requires a reachable IRETURN");
        var states = new State[program.size()];
        var pending = new ArrayDeque<Integer>();
        long arguments = parameters == 64 ? -1L : (1L << parameters) - 1;
        merge(states, pending, 0, new State(0, arguments));
        int peak = 0;
        boolean returned = false;
        while (!pending.isEmpty()) {
            int pc = pending.removeFirst();
            State state = states[pc];
            Instruction insn = program.get(pc);
            Op op = insn.op();
            if (state.depth() < op.pops || (op == Op.RETURN && state.depth() != 1))
                throw new Unsupported("invalid integer VM stack depth at JVM opcode " + source.get(pc).getOpcode());
            int depth = state.depth() - op.pops + op.pushes;
            if (depth > maxStack) throw new Unsupported("integer VM stack exceeds declared maxStack");
            peak = Math.max(peak, depth);

            long initialized = state.initialized();
            if (op == Op.LOAD && (initialized & (1L << insn.operand())) == 0)
                throw new Unsupported("integer VM ILOAD reads an uninitialized local");
            if (op == Op.INCREMENT && (initialized & (1L << (insn.operand() & 0xffff))) == 0)
                throw new Unsupported("integer VM IINC reads an uninitialized local");
            if (op == Op.STORE) initialized |= 1L << insn.operand();

            if (op == Op.RETURN) {
                returned = true;
                continue;
            }
            var next = new State(depth, initialized);
            if (op == Op.SWITCH) {
                SwitchTable table = vm.switches().get(insn.operand());
                merge(states, pending, table.fallback(), next);
                for (int target : table.targets()) merge(states, pending, target, next);
            } else {
                if (op.jumps()) merge(states, pending, insn.operand(), next);
                if (op != Op.JUMP) merge(states, pending, pc + 1, next);
            }
        }
        if (!returned) throw new Unsupported("integer VM requires a reachable IRETURN");
        if (Arrays.stream(states).anyMatch(state -> state == null))
            throw new Unsupported("integer VM contains unreachable instructions");
        return new Verification(peak, Arrays.stream(states).mapToInt(State::depth).toArray());
    }

    private static void merge(State[] states, ArrayDeque<Integer> pending, int pc, State incoming) throws Unsupported {
        if (pc >= states.length) throw new Unsupported("integer VM execution falls past the end of the method");
        State previous = states[pc];
        if (previous != null) {
            if (previous.depth() != incoming.depth())
                throw new Unsupported("inconsistent integer VM stack depth at control-flow join");
            // A local is readable only if it was initialized along every incoming path.
            incoming = new State(incoming.depth(), previous.initialized() & incoming.initialized());
            if (incoming.equals(previous)) return;
        }
        states[pc] = incoming;
        pending.addLast(pc);
    }

    private static SwitchTable switchTable(AbstractInsnNode insn, Map<LabelNode, Integer> labels, int size)
        throws Unsupported {
        LabelNode fallback;
        List<LabelNode> cases;
        int[] keys;
        if (insn instanceof TableSwitchInsnNode dense) {
            long count = (long)dense.max - dense.min + 1;
            if (count < 1 || count > MAX_TREE_NODES || count != dense.labels.size())
                throw new Unsupported("invalid or oversized integer VM tableswitch");
            fallback = dense.dflt;
            cases = dense.labels;
            keys = new int[(int)count];
            for (int i = 0; i < keys.length; i++) keys[i] = dense.min + i;
        } else {
            var sparse = (LookupSwitchInsnNode)insn;
            if (sparse.keys.size() > MAX_TREE_NODES || sparse.keys.size() != sparse.labels.size())
                throw new Unsupported("invalid or oversized integer VM lookupswitch");
            fallback = sparse.dflt;
            cases = sparse.labels;
            keys = new int[sparse.keys.size()];
            for (int i = 0; i < keys.length; i++) {
                keys[i] = sparse.keys.get(i);
                if (i > 0 && keys[i] <= keys[i - 1])
                    throw new Unsupported("integer VM lookupswitch keys must increase");
            }
        }
        int[] targets = new int[keys.length];
        for (int i = 0; i < targets.length; i++) targets[i] = target(labels, cases.get(i), size);
        return new SwitchTable(target(labels, fallback, size), keys, targets);
    }

    private static int target(Map<LabelNode, Integer> labels, LabelNode label, int size) throws Unsupported {
        Integer pc = labels.get(label);
        if (pc == null || pc >= size) throw new Unsupported("invalid integer VM jump target");
        return pc;
    }

    private static BitSet branchTargets(Program program) {
        var entry = new BitSet(program.instructions().size());
        for (var instruction : program.instructions())
            if (instruction.op().jumps()) entry.set(instruction.operand());
        for (var table : program.switches()) {
            entry.set(table.fallback());
            for (int target : table.targets()) entry.set(target);
        }
        return entry;
    }

    private static Program fuse(Program program, long seed) {
        var source = program.instructions();
        var entry = branchTargets(program);
        var random = new SplittableRandom(seed);
        int[] remap = new int[source.size()];
        var fused = new ArrayList<Instruction>(source.size());
        for (int i = 0; i < source.size(); i++) {
            remap[i] = fused.size();
            var first = source.get(i);
            if (first.op() == Op.LOAD && i + 1 < source.size() && !entry.get(i + 1)
                && source.get(i + 1).op() == Op.LOAD) {
                int second = source.get(++i).operand();
                boolean reverse = random.nextBoolean();
                fused.add(reverse
                    ? new Instruction(Op.LOAD_PAIR_REVERSED, second | (first.operand() << 8))
                    : new Instruction(Op.LOAD_PAIR, first.operand() | (second << 8)));
            } else {
                fused.add(first);
            }
        }
        fused.replaceAll(insn -> insn.op().jumps()
            ? new Instruction(insn.op(), remap[insn.operand()]) : insn);
        var tables = new ArrayList<SwitchTable>();
        for (var table : program.switches()) {
            int[] targets = Arrays.stream(table.targets()).map(pc -> remap[pc]).toArray();
            tables.add(new SwitchTable(remap[table.fallback()], table.keys(), targets));
        }
        return new Program(fused, tables, program.constants());
    }

    private static Signature signature(String descriptor) throws Unsupported {
        if (descriptor == null || descriptor.length() < 3 || descriptor.charAt(0) != '('
            || descriptor.charAt(descriptor.length() - 2) != ')')
            throw new Unsupported("numeric VM requires a primitive numeric signature");
        char result = descriptor.charAt(descriptor.length() - 1);
        if ("ZBCSIJFD".indexOf(result) < 0) throw new Unsupported("numeric VM requires a primitive numeric result");
        String arguments = descriptor.substring(1, descriptor.length() - 2);
        int slots = 0;
        for (int i = 0; i < arguments.length(); i++) {
            char argument = arguments.charAt(i);
            if ("IJFD".indexOf(argument) < 0)
                throw new Unsupported("numeric VM requires int, long, float or double arguments");
            slots += parameterSlots(argument);
            if (slots > MAX_LOCALS) throw new Unsupported("integer VM parameter limit exceeded");
        }
        return new Signature(arguments, result, slots);
    }

    private static int parameterSlots(char argument) {
        return argument == 'J' || argument == 'D' ? 2 : 1;
    }

    private static Instruction decode(AbstractInsnNode insn, int locals, Map<LabelNode, Integer> labels, int size,
                                      List<Long> constants) throws Unsupported {
        int opcode = insn.getOpcode();
        return switch (opcode) {
            case ILOAD, ISTORE, LLOAD, LSTORE, FLOAD, FSTORE, DLOAD, DSTORE -> {
                boolean twoSlots = opcode == LLOAD || opcode == LSTORE || opcode == DLOAD || opcode == DSTORE;
                if (!(insn instanceof VarInsnNode local) || local.var < 0 || local.var >= locals - (twoSlots ? 1 : 0))
                    throw new Unsupported("invalid integer VM local index");
                Op op = switch (opcode) {
                    case ILOAD -> Op.LOAD;
                    case ISTORE -> Op.STORE;
                    case LLOAD -> Op.LONG_LOAD;
                    case LSTORE -> Op.LONG_STORE;
                    case FLOAD -> Op.FLOAT_LOAD;
                    case FSTORE -> Op.FLOAT_STORE;
                    case DLOAD -> Op.DOUBLE_LOAD;
                    case DSTORE -> Op.DOUBLE_STORE;
                    default -> throw new AssertionError(opcode);
                };
                yield new Instruction(op, local.var);
            }
            case IINC -> {
                if (!(insn instanceof IincInsnNode increment) || increment.var < 0 || increment.var >= locals)
                    throw new Unsupported("invalid integer VM local index");
                if (increment.incr < Short.MIN_VALUE || increment.incr > Short.MAX_VALUE)
                    throw new Unsupported("invalid integer VM increment operand");
                // Pack the signed wide increment and the local index into one VM operand.
                yield new Instruction(Op.INCREMENT, (increment.incr << 16) | increment.var);
            }
            case BIPUSH, SIPUSH -> {
                int minimum = opcode == BIPUSH ? Byte.MIN_VALUE : Short.MIN_VALUE;
                int maximum = opcode == BIPUSH ? Byte.MAX_VALUE : Short.MAX_VALUE;
                if (!(insn instanceof IntInsnNode immediate) || immediate.operand < minimum || immediate.operand > maximum)
                    throw new Unsupported("invalid integer VM immediate operand");
                yield new Instruction(Op.CONSTANT, immediate.operand);
            }
            case LDC -> {
                if (insn instanceof LdcInsnNode literal) {
                    if (literal.cst instanceof Integer value) yield new Instruction(Op.CONSTANT, value);
                    if (literal.cst instanceof Long value) yield wideConstant(Op.LONG_CONSTANT, constants, value);
                    if (literal.cst instanceof Float value)
                        yield new Instruction(Op.FLOAT_CONSTANT, Float.floatToRawIntBits(value));
                    if (literal.cst instanceof Double value)
                        yield wideConstant(Op.DOUBLE_CONSTANT, constants, Double.doubleToRawLongBits(value));
                }
                throw new Unsupported("numeric VM LDC requires a primitive numeric constant");
            }
            case ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5 ->
                simple(insn, Op.CONSTANT, opcode - ICONST_0);
            case LCONST_0, LCONST_1 -> {
                if (!(insn instanceof InsnNode)) throw new Unsupported("invalid integer VM long constant");
                yield wideConstant(Op.LONG_CONSTANT, constants, opcode - LCONST_0);
            }
            case FCONST_0, FCONST_1, FCONST_2 ->
                simple(insn, Op.FLOAT_CONSTANT, Float.floatToRawIntBits(opcode - FCONST_0));
            case DCONST_0, DCONST_1 -> {
                if (!(insn instanceof InsnNode)) throw new Unsupported("invalid numeric VM double constant");
                yield wideConstant(Op.DOUBLE_CONSTANT, constants, Double.doubleToRawLongBits(opcode - DCONST_0));
            }
            case LADD -> simple(insn, Op.LONG_ADD, 0);
            case LSUB -> simple(insn, Op.LONG_SUBTRACT, 0);
            case LMUL -> simple(insn, Op.LONG_MULTIPLY, 0);
            case LDIV -> simple(insn, Op.LONG_DIVIDE, 0);
            case LREM -> simple(insn, Op.LONG_REMAINDER, 0);
            case LAND -> simple(insn, Op.LONG_AND, 0);
            case LOR -> simple(insn, Op.LONG_OR, 0);
            case LXOR -> simple(insn, Op.LONG_XOR, 0);
            case LSHL -> simple(insn, Op.LONG_LEFT, 0);
            case LSHR -> simple(insn, Op.LONG_RIGHT, 0);
            case LUSHR -> simple(insn, Op.LONG_UNSIGNED, 0);
            case LNEG -> simple(insn, Op.LONG_NEGATE, 0);
            case LCMP -> simple(insn, Op.LONG_COMPARE, 0);
            case I2L -> simple(insn, Op.INT_TO_LONG, 0);
            case L2I -> simple(insn, Op.LONG_TO_INT, 0);
            case LRETURN -> simple(insn, Op.LONG_RETURN, 0);
            case FRETURN -> simple(insn, Op.FLOAT_RETURN, 0);
            case DRETURN -> simple(insn, Op.DOUBLE_RETURN, 0);
            case FADD -> simple(insn, Op.FLOAT_ADD, 0);
            case FSUB -> simple(insn, Op.FLOAT_SUBTRACT, 0);
            case FMUL -> simple(insn, Op.FLOAT_MULTIPLY, 0);
            case FDIV -> simple(insn, Op.FLOAT_DIVIDE, 0);
            case FREM -> simple(insn, Op.FLOAT_REMAINDER, 0);
            case DADD -> simple(insn, Op.DOUBLE_ADD, 0);
            case DSUB -> simple(insn, Op.DOUBLE_SUBTRACT, 0);
            case DMUL -> simple(insn, Op.DOUBLE_MULTIPLY, 0);
            case DDIV -> simple(insn, Op.DOUBLE_DIVIDE, 0);
            case DREM -> simple(insn, Op.DOUBLE_REMAINDER, 0);
            case FNEG -> simple(insn, Op.FLOAT_NEGATE, 0);
            case DNEG -> simple(insn, Op.DOUBLE_NEGATE, 0);
            case FCMPL -> simple(insn, Op.FLOAT_COMPARE_L, 0);
            case FCMPG -> simple(insn, Op.FLOAT_COMPARE_G, 0);
            case DCMPL -> simple(insn, Op.DOUBLE_COMPARE_L, 0);
            case DCMPG -> simple(insn, Op.DOUBLE_COMPARE_G, 0);
            case I2F -> simple(insn, Op.INT_TO_FLOAT, 0);
            case I2D -> simple(insn, Op.INT_TO_DOUBLE, 0);
            case L2F -> simple(insn, Op.LONG_TO_FLOAT, 0);
            case L2D -> simple(insn, Op.LONG_TO_DOUBLE, 0);
            case F2I -> simple(insn, Op.FLOAT_TO_INT, 0);
            case F2L -> simple(insn, Op.FLOAT_TO_LONG, 0);
            case D2I -> simple(insn, Op.DOUBLE_TO_INT, 0);
            case D2L -> simple(insn, Op.DOUBLE_TO_LONG, 0);
            case F2D -> simple(insn, Op.FLOAT_TO_DOUBLE, 0);
            case D2F -> simple(insn, Op.DOUBLE_TO_FLOAT, 0);
            case IADD -> simple(insn, Op.ADD, 0);
            case ISUB -> simple(insn, Op.SUBTRACT, 0);
            case IMUL -> simple(insn, Op.MULTIPLY, 0);
            case IDIV -> simple(insn, Op.DIVIDE, 0);
            case IREM -> simple(insn, Op.REMAINDER, 0);
            case IAND -> simple(insn, Op.AND, 0);
            case IOR -> simple(insn, Op.OR, 0);
            case IXOR -> simple(insn, Op.XOR, 0);
            case ISHL -> simple(insn, Op.SHIFT_LEFT, 0);
            case ISHR -> simple(insn, Op.SHIFT_RIGHT, 0);
            case IUSHR -> simple(insn, Op.SHIFT_UNSIGNED, 0);
            case INEG -> simple(insn, Op.NEGATE, 0);
            case I2B -> simple(insn, Op.TO_BYTE, 0);
            case I2C -> simple(insn, Op.TO_CHAR, 0);
            case I2S -> simple(insn, Op.TO_SHORT, 0);
            case NOP -> simple(insn, Op.NOP, 0);
            case POP -> simple(insn, Op.POP, 0);
            case POP2 -> simple(insn, Op.POP2, 0);
            case SWAP -> simple(insn, Op.SWAP, 0);
            case DUP -> simple(insn, Op.DUP, 0);
            case DUP_X1 -> simple(insn, Op.DUP_X1, 0);
            case DUP_X2 -> simple(insn, Op.DUP_X2, 0);
            case DUP2 -> simple(insn, Op.DUP2, 0);
            case DUP2_X1 -> simple(insn, Op.DUP2_X1, 0);
            case DUP2_X2 -> simple(insn, Op.DUP2_X2, 0);
            case IRETURN -> simple(insn, Op.RETURN, 0);
            case GOTO, IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE,
                    IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE -> {
                if (!(insn instanceof JumpInsnNode jump))
                    throw new Unsupported("invalid integer VM jump instruction");
                int target = target(labels, jump.label, size);
                Op op = switch (opcode) {
                    case GOTO -> Op.JUMP;
                    case IFEQ -> Op.EQ_ZERO;
                    case IFNE -> Op.NE_ZERO;
                    case IFLT -> Op.LT_ZERO;
                    case IFGE -> Op.GE_ZERO;
                    case IFGT -> Op.GT_ZERO;
                    case IFLE -> Op.LE_ZERO;
                    case IF_ICMPEQ -> Op.EQ;
                    case IF_ICMPNE -> Op.NE;
                    case IF_ICMPLT -> Op.LT;
                    case IF_ICMPGE -> Op.GE;
                    case IF_ICMPGT -> Op.GT;
                    case IF_ICMPLE -> Op.LE;
                    default -> throw new AssertionError(opcode);
                };
                yield new Instruction(op, target);
            }
            default -> throw new Unsupported("integer VM does not support JVM opcode " + opcode);
        };
    }

    private static Instruction wideConstant(Op op, List<Long> constants, long value) {
        int index = constants.size();
        constants.add(value);
        return new Instruction(op, index);
    }

    private static Instruction simple(AbstractInsnNode insn, Op op, int operand) throws Unsupported {
        if (!(insn instanceof InsnNode)) throw new Unsupported("invalid integer VM instruction at JVM opcode " + insn.getOpcode());
        return new Instruction(op, operand);
    }

    private static int[] opcodeTags(int count, long seed) {
        var random = new SplittableRandom(seed);
        var tags = new int[count];
        for (int i = 0; i < count; i++) tags[i] = i;
        for (int i = count - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            int tag = tags[i];
            tags[i] = tags[j];
            tags[j] = tag;
        }
        return tags;
    }

    private static RegisterProgram lowerRegisters(Program program, int[] depths, int locals, int peak) {
        var source = program.instructions();
        var lowered = new ArrayList<RegisterInstruction>();
        var entryTargets = branchTargets(program);
        int[] entries = new int[source.size()];
        for (int pc = 0; pc < source.size(); pc++) {
            entries[pc] = lowered.size();
            var instruction = source.get(pc);
            int foldedLeft = -1, foldedRight = -1;
            // A consumer can name a local directly if no branch can enter after its load.
            if (localLoad(instruction.op()) && pc + 1 < source.size() && !entryTargets.get(pc + 1)) {
                var next = source.get(pc + 1);
                if (localLoad(next.op()) && pc + 2 < source.size() && !entryTargets.get(pc + 2)
                        && source.get(pc + 2).op().pops == 2 && !source.get(pc + 2).op().stackPermutation()) {
                    foldedLeft = instruction.operand();
                    foldedRight = next.operand();
                    pc += 2;
                    instruction = source.get(pc);
                } else if (next.op().pops > 0 && !next.op().stackPermutation()) {
                    if (next.op().pops == 1) foldedLeft = instruction.operand();
                    else foldedRight = instruction.operand();
                    instruction = next;
                    pc++;
                }
            }
            Op op = instruction.op();
            int top = locals + depths[pc];
            int base = top - op.pops;
            int left = foldedLeft >= 0 ? foldedLeft : op.pops > 0 ? base : 0;
            int right = foldedRight >= 0 ? foldedRight : op.pops > 1 ? base + 1 : 0;
            int operand = instruction.operand();
            switch (op) {
                case LOAD, LONG_LOAD, FLOAT_LOAD, DOUBLE_LOAD -> move(lowered, top, operand);
                case STORE, LONG_STORE, FLOAT_STORE, DOUBLE_STORE -> move(lowered, operand, left);
                case INCREMENT -> lowered.add(new RegisterInstruction(op, operand & 65535, 0, 0, (short)(operand >>> 16)));
                case NOP, POP, POP2 -> { }
                case SWAP -> {
                    int scratch = locals + peak;
                    move(lowered, scratch, base);
                    move(lowered, base, base + 1);
                    move(lowered, base + 1, scratch);
                }
                case DUP, DUP_X1, DUP_X2 -> duplicateRegisters(lowered, base, top, 1);
                case DUP2, DUP2_X1, DUP2_X2 -> duplicateRegisters(lowered, base, top, 2);
                default -> lowered.add(new RegisterInstruction(op, op.pushes == 0 ? 0 : base, left, right, operand));
            }
        }
        // Some JVM instructions disappear and some expand to a sequence of register moves.
        lowered.replaceAll(insn -> insn.op().jumps()
            ? new RegisterInstruction(insn.op(), insn.destination(), insn.left(), insn.right(), entries[insn.immediate()])
            : insn);
        var switches = new ArrayList<SwitchTable>();
        for (SwitchTable table : program.switches()) {
            int[] targets = Arrays.stream(table.targets()).map(pc -> entries[pc]).toArray();
            switches.add(new SwitchTable(entries[table.fallback()], table.keys(), targets));
        }
        return new RegisterProgram(lowered, switches, program.constants());
    }

    private static boolean localLoad(Op op) {
        return op == Op.LOAD || op == Op.LONG_LOAD || op == Op.FLOAT_LOAD || op == Op.DOUBLE_LOAD;
    }

    private static void move(List<RegisterInstruction> output, int destination, int source) {
        output.add(new RegisterInstruction(Op.LOAD, destination, source, 0, 0));
    }

    private static void duplicateRegisters(List<RegisterInstruction> output, int base, int top, int count) {
        for (int from = top - 1; from >= base; from--) move(output, from + count, from);
        for (int i = 0; i < count; i++) move(output, base + i, top + i);
    }

    private static String emitRegister(String symbol, long seed, Signature signature, int capacity, boolean wide, boolean floating,
                                       RegisterProgram program) {
        int[] tags = opcodeTags(opcodeCount(floating), seed ^ symbol.hashCode());
        var code = new StringBuilder();
        appendSignature(code, symbol, signature);
        code.append(" {\n    (void)env; (void)self;\n    static const volatile uint32_t register_program[][2] = {\n");
        var used = EnumSet.noneOf(Op.class);
        for (var instruction : program.instructions()) {
            used.add(instruction.op());
            // The verified register bound fits in eight bits, including the scratch register.
            int packed = tags[instruction.op().ordinal()] | instruction.destination() << 8
                | instruction.left() << 16 | instruction.right() << 24;
            code.append("        {UINT32_C(").append(Integer.toUnsignedString(packed)).append("), UINT32_C(")
                .append(Integer.toUnsignedString(instruction.immediate())).append(")},\n");
        }
        code.append("    };\n");
        emitSwitches(code, program.switches());
        if (!program.constants().isEmpty()) {
            code.append("    static const volatile uint64_t constants[] = {\n");
            for (long value : program.constants())
                code.append("        UINT64_C(").append(Long.toUnsignedString(value)).append("),\n");
            code.append("    };\n");
        }
        code.append("    ").append(wide ? "uint64_t" : "uint32_t").append(" registers[").append(capacity).append("];\n");
        int local = 0;
        for (int i = 0; i < signature.arguments().length(); i++) {
            char argument = signature.arguments().charAt(i);
            code.append("    registers[").append(local).append("] = ").append(argumentBits(argument, i)).append(";\n");
            local += parameterSlots(argument);
        }
        code.append("""
                for (unsigned pc = 0; pc < sizeof register_program / sizeof register_program[0];) {
                    const volatile uint32_t *instruction = register_program[pc++];
                    uint32_t packed = instruction[0];
                    uint32_t destination = (packed >> 8) & 255U, lhs = (packed >> 16) & 255U, rhs = packed >> 24;
                    (void)destination; (void)lhs; (void)rhs;
                    switch (packed & 255U) {
            """);
        for (Op op : used)
            code.append("        case ").append(tags[op.ordinal()]).append("U: ").append(registerDispatch(op, signature.result())).append('\n');
        return finishInterpreter(code);
    }

    private static String emitDual(String symbol, String stack, String registers, Signature signature) {
        var code = new StringBuilder("#include <stdatomic.h>\n");
        appendSignature(code, symbol, signature);
        var arguments = new StringBuilder("(env, self");
        for (int i = 0; i < signature.arguments().length(); i++) arguments.append(", a").append(i);
        arguments.append(')');
        return code.append(" {\n    static _Atomic uint32_t calls = 0;\n")
            .append("    if (atomic_fetch_add_explicit(&calls, 1U, memory_order_relaxed) & 1U) return ")
            .append(registers).append(arguments).append(";\n    return ")
            .append(stack).append(arguments).append(";\n}\n\n").toString();
    }

    private static void appendSignature(StringBuilder code, String symbol, Signature signature) {
        code.append("static ").append(jniType(signature.result())).append(" JNICALL ").append(symbol)
            .append("(JNIEnv *env, jclass self");
        for (int i = 0; i < signature.arguments().length(); i++)
            code.append(", ").append(jniType(signature.arguments().charAt(i))).append(" a").append(i);
        code.append(')');
    }

    private static String jniType(char descriptor) {
        return switch (descriptor) {
            case 'Z' -> "jboolean";
            case 'B' -> "jbyte";
            case 'C' -> "jchar";
            case 'S' -> "jshort";
            case 'I' -> "jint";
            case 'J' -> "jlong";
            case 'F' -> "jfloat";
            case 'D' -> "jdouble";
            default -> throw new IllegalArgumentException("Unsupported VM descriptor: " + descriptor);
        };
    }

    private static String argumentBits(char descriptor, int number) {
        return switch (descriptor) {
            case 'J' -> "(uint64_t)a" + number;
            case 'F' -> "raw_f_bits(a" + number + ")";
            case 'D' -> "raw_d_bits(a" + number + ")";
            default -> "(uint32_t)a" + number;
        };
    }

    private static int opcodeCount(boolean floating) {
        // Adding floating-point operations must not change the permutation for older integer programs.
        return floating ? Op.values().length : Op.FLOAT_CONSTANT.ordinal();
    }

    private static String emit(String symbol, long seed, Signature signature, int locals, int stack, boolean wide, boolean floating,
                               Program program) {
        Op[] ops = Op.values();
        int[] tags = opcodeTags(opcodeCount(floating), seed ^ symbol.hashCode());
        String word = wide ? "uint64_t" : "uint32_t";
        var code = new StringBuilder();
        appendSignature(code, symbol, signature);
        code.append(" {\n    (void)env; (void)self;\n")
            // Volatile reads preserve the interpreter dispatch under native optimization.
            .append("    static const volatile uint32_t program[][2] = {\n");
        for (var instruction : program.instructions()) {
            code.append("        {").append(tags[instruction.op().ordinal()]).append("U, UINT32_C(")
                .append(Integer.toUnsignedString(instruction.operand())).append(")},\n");
        }
        code.append("    };\n");
        emitSwitches(code, program.switches());
        if (!program.constants().isEmpty()) {
            code.append("    static const volatile uint64_t constants[] = {\n");
            for (long value : program.constants())
                code.append("        UINT64_C(").append(Long.toUnsignedString(value)).append("),\n");
            code.append("    };\n");
        }
        code.append("    ").append(word).append(" stack[").append(stack).append("], locals[")
            .append(Math.max(1, locals)).append("];\n");
        int slot = 0;
        for (int i = 0; i < signature.arguments().length(); i++) {
            char argument = signature.arguments().charAt(i);
            code.append("    locals[").append(slot).append("] = ").append(argumentBits(argument, i)).append(";\n");
            slot += parameterSlots(argument);
        }
        code.append("""
                unsigned sp = 0;
                for (unsigned pc = 0; pc < sizeof program / sizeof program[0];) {
                    uint32_t opcode = program[pc][0];
                    uint32_t operand = program[pc][1];
                    pc++;
                    switch (opcode) {
            """);
        var used = EnumSet.noneOf(Op.class);
        for (var instruction : program.instructions()) used.add(instruction.op());
        for (int n = 0; n < tags.length; n++) {
            Op op = ops[n];
            if (!used.contains(op)) continue;
            code.append("        case ").append(tags[n]).append("U: ");
            if (op.stackPermutation()) {
                int maximum = stack - Math.max(0, op.pushes - op.pops);
                if (maximum < op.pops) throw new IllegalStateException("Permutation exceeds verified VM stack");
                code.append("if (sp < ").append(op.pops).append("U || sp > ").append(maximum)
                    .append("U) goto invalid_vm; ");
            }
            code.append(dispatch(op, word, signature.result())).append('\n');
        }
        return finishInterpreter(code);
    }

    private static String finishInterpreter(StringBuilder code) {
        return code.append("""
                    default: goto invalid_vm;
                    }
                }
            invalid_vm: {
                jclass error = (*env)->FindClass(env, "java/lang/InternalError");
                if (error != NULL) {
                    (*env)->ThrowNew(env, error, "Invalid numeric VM state");
                    (*env)->DeleteLocalRef(env, error);
                }
                return 0;
            }
            }

            """).toString();
    }

    private static void emitSwitches(StringBuilder code, List<SwitchTable> switches) {
        if (switches.isEmpty()) return;
        code.append("    static const volatile uint32_t switches[][4] = {\n");
        int offset = 0;
        for (var table : switches) {
            int count = table.keys().length;
            boolean dense = count != 0 && (long)table.keys()[count - 1] - table.keys()[0] + 1 == count;
            code.append("        {").append(offset).append(", ").append(table.keys().length)
                .append(", ").append(table.fallback()).append(", ").append(dense ? 1 : 0).append("},\n");
            offset += count;
        }
        code.append("    };\n    static const volatile uint32_t cases[][2] = {\n");
        if (offset == 0) code.append("        {0, 0},\n");
        for (var table : switches)
            for (int i = 0; i < table.keys().length; i++)
                code.append("        {UINT32_C(").append(Integer.toUnsignedString(table.keys()[i]))
                    .append("), ").append(table.targets()[i]).append("},\n");
        code.append("    };\n");
    }

    private static String registerDispatch(Op op, char result) {
        return switch (op) {
            case LOAD -> "registers[destination] = registers[lhs]; break;";
            case CONSTANT, FLOAT_CONSTANT -> "registers[destination] = instruction[1]; break;";
            case LONG_CONSTANT, DOUBLE_CONSTANT -> "registers[destination] = constants[instruction[1]]; break;";
            case INCREMENT -> "registers[destination] = (uint32_t)registers[destination] + instruction[1]; break;";
            case ADD -> registerBinary("uint32_t", "left + right");
            case SUBTRACT -> registerBinary("uint32_t", "left - right");
            case MULTIPLY -> registerBinary("uint32_t", "left * right");
            case AND -> registerBinary("uint32_t", "left & right");
            case OR -> registerBinary("uint32_t", "left | right");
            case XOR -> registerBinary("uint32_t", "left ^ right");
            case SHIFT_LEFT -> registerBinary("uint32_t", "left << (right & 31U)");
            case SHIFT_RIGHT -> registerBinary("uint32_t", "sar_i(left, right & 31U)");
            case SHIFT_UNSIGNED -> registerBinary("uint32_t", "left >> (right & 31U)");
            case LONG_ADD -> registerBinary("uint64_t", "left + right");
            case LONG_SUBTRACT -> registerBinary("uint64_t", "left - right");
            case LONG_MULTIPLY -> registerBinary("uint64_t", "left * right");
            case LONG_AND -> registerBinary("uint64_t", "left & right");
            case LONG_OR -> registerBinary("uint64_t", "left | right");
            case LONG_XOR -> registerBinary("uint64_t", "left ^ right");
            case LONG_LEFT -> registerBinary("uint64_t", "left << (right & 63U)");
            case LONG_RIGHT -> registerBinary("uint64_t", "sar_j(left, (unsigned)(right & 63U))");
            case LONG_UNSIGNED -> registerBinary("uint64_t", "left >> (right & 63U)");
            case LONG_COMPARE -> registerBinary("uint64_t", "(uint32_t)((bits_j(left) > bits_j(right)) - (bits_j(left) < bits_j(right)))");
            case DIVIDE -> registerDivision("/", null);
            case REMAINDER -> registerDivision("%", null);
            case LONG_DIVIDE -> registerDivision("/", "UINT64_C(9223372036854775808)");
            case LONG_REMAINDER -> registerDivision("%", "0");
            case NEGATE -> "registers[destination] = UINT32_C(0) - (uint32_t)registers[lhs]; break;";
            case LONG_NEGATE -> "registers[destination] = UINT64_C(0) - registers[lhs]; break;";
            case TO_BYTE -> "registers[destination] = (uint32_t)narrow_i(bits_i(registers[lhs]), 255U, 128U); break;";
            case TO_CHAR -> "registers[destination] = registers[lhs] & 65535U; break;";
            case TO_SHORT -> "registers[destination] = (uint32_t)narrow_i(bits_i(registers[lhs]), 65535U, 32768U); break;";
            case INT_TO_LONG -> "registers[destination] = (uint64_t)(int64_t)bits_i(registers[lhs]); break;";
            case LONG_TO_INT -> "registers[destination] = (uint32_t)registers[lhs]; break;";
            case RETURN -> returningInt(result, "registers[lhs]");
            case LONG_RETURN -> "return bits_j(registers[lhs]);";
            case FLOAT_RETURN -> "return bits_f(registers[lhs]);";
            case DOUBLE_RETURN -> "return bits_d(registers[lhs]);";
            case JUMP -> "pc = instruction[1]; break;";
            case EQ_ZERO -> registerBranch("==", false);
            case NE_ZERO -> registerBranch("!=", false);
            case LT_ZERO -> registerBranch("<", false);
            case GE_ZERO -> registerBranch(">=", false);
            case GT_ZERO -> registerBranch(">", false);
            case LE_ZERO -> registerBranch("<=", false);
            case EQ -> registerBranch("==", true);
            case NE -> registerBranch("!=", true);
            case LT -> registerBranch("<", true);
            case GE -> registerBranch(">=", true);
            case GT -> registerBranch(">", true);
            case LE -> registerBranch("<=", true);
            case SWITCH -> "{ uint32_t operand = instruction[1]; " + switchDispatch("registers[lhs]") + " }";
            default -> {
                if (!op.floating()) throw new IllegalStateException("Stack instruction remained after register lowering: " + op);
                yield "registers[destination] = " + floatingExpression(op, "registers[lhs]", "registers[rhs]") + "; break;";
            }
        };
    }

    private static String registerBinary(String type, String expression) {
        return "{ " + type + " left = registers[lhs], right = registers[rhs]; registers[destination] = "
            + expression + "; break; }";
    }

    private static String registerDivision(String operator, String overflow) {
        boolean wide = overflow != null;
        String type = wide ? "jlong" : "int64_t";
        String bits = wide ? "bits_j" : "bits_i";
        String limit = wide ? "left == INT64_MIN && right == -1 ? " + overflow + " : " : "";
        String result = wide ? "uint64_t" : "uint32_t";
        return "{ " + type + " left = " + bits + "(registers[lhs]), right = " + bits + "(registers[rhs]); "
            + "if (right == 0) { arithmetic_error(env); return 0; } registers[destination] = "
            + limit + "(" + result + ")(left " + operator + " right); break; }";
    }

    private static String registerBranch(String operator, boolean pair) {
        return "if (bits_i(registers[lhs]) " + operator + " " + (pair ? "bits_i(registers[rhs])" : "0")
            + ") pc = instruction[1]; break;";
    }

    private static String switchDispatch(String key) {
        return """
            {
                jint key = bits_i(%s);
                unsigned low = switches[operand][0];
                unsigned count = switches[operand][1];
                pc = switches[operand][2];
                if (switches[operand][3]) {
                    uint32_t index = (uint32_t)key - cases[low][0];
                    if (index < count) pc = cases[low + index][1];
                    break;
                }
                unsigned high = low + count;
                while (low < high) {
                    unsigned mid = low + (high - low) / 2;
                    jint candidate = bits_i(cases[mid][0]);
                    if (candidate == key) { pc = cases[mid][1]; break; }
                    if (candidate < key) low = mid + 1;
                    else high = mid;
                }
                break;
            }""".formatted(key);
    }

    private static String dispatch(Op op, String word, char result) {
        return switch (op) {
            case LOAD, LONG_LOAD, FLOAT_LOAD, DOUBLE_LOAD -> "stack[sp++] = locals[operand]; break;";
            case STORE, LONG_STORE, FLOAT_STORE, DOUBLE_STORE -> "locals[operand] = stack[--sp]; break;";
            case CONSTANT, FLOAT_CONSTANT -> "stack[sp++] = operand; break;";
            case INCREMENT -> "locals[operand & 65535U] = (uint32_t)locals[operand & 65535U] + sar_i(operand, 16U); break;";
            case ADD -> binary("left + right");
            case SUBTRACT -> binary("left - right");
            case MULTIPLY -> binary("left * right");
            case DIVIDE -> division("/");
            case REMAINDER -> division("%");
            case AND -> binary("left & right");
            case OR -> binary("left | right");
            case XOR -> binary("left ^ right");
            case SHIFT_LEFT -> binary("left << (right & 31U)");
            case SHIFT_RIGHT -> binary("sar_i(left, right & 31U)");
            case SHIFT_UNSIGNED -> binary("left >> (right & 31U)");
            case NEGATE -> "stack[sp - 1] = UINT32_C(0) - (uint32_t)stack[sp - 1]; break;";
            case TO_BYTE -> "stack[sp - 1] = (uint32_t)narrow_i(bits_i(stack[sp - 1]), 255U, 128U); break;";
            case TO_CHAR -> "stack[sp - 1] &= 65535U; break;";
            case TO_SHORT -> "stack[sp - 1] = (uint32_t)narrow_i(bits_i(stack[sp - 1]), 65535U, 32768U); break;";
            case NOP -> "break;";
            case POP -> "sp--; break;";
            case POP2 -> "sp -= 2; break;";
            case SWAP -> "{ " + word + " top = stack[sp - 1]; stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = top; break; }";
            case DUP, DUP_X1, DUP_X2 -> duplicate(1, op.pops, word);
            case DUP2, DUP2_X1, DUP2_X2 -> duplicate(2, op.pops, word);
            case RETURN -> returningInt(result, "stack[sp - 1]");
            case JUMP -> "pc = operand; break;";
            case EQ_ZERO -> branch("==", false);
            case NE_ZERO -> branch("!=", false);
            case LT_ZERO -> branch("<", false);
            case GE_ZERO -> branch(">=", false);
            case GT_ZERO -> branch(">", false);
            case LE_ZERO -> branch("<=", false);
            case EQ -> branch("==", true);
            case NE -> branch("!=", true);
            case LT -> branch("<", true);
            case GE -> branch(">=", true);
            case GT -> branch(">", true);
            case LE -> branch("<=", true);
            case LOAD_PAIR -> "stack[sp++] = locals[operand & 255U]; stack[sp++] = locals[operand >> 8]; break;";
            case LOAD_PAIR_REVERSED -> "stack[sp++] = locals[operand >> 8]; stack[sp++] = locals[operand & 255U]; break;";
            case LONG_CONSTANT, DOUBLE_CONSTANT -> "stack[sp++] = constants[operand]; break;";
            case LONG_RETURN -> "return bits_j(stack[sp - 1]);";
            case FLOAT_RETURN -> "return bits_f(stack[sp - 1]);";
            case DOUBLE_RETURN -> "return bits_d(stack[sp - 1]);";
            case LONG_ADD -> longBinary("left + right");
            case LONG_SUBTRACT -> longBinary("left - right");
            case LONG_MULTIPLY -> longBinary("left * right");
            case LONG_DIVIDE -> longDivision("/", "UINT64_C(9223372036854775808)");
            case LONG_REMAINDER -> longDivision("%", "0");
            case LONG_AND -> longBinary("left & right");
            case LONG_OR -> longBinary("left | right");
            case LONG_XOR -> longBinary("left ^ right");
            case LONG_LEFT -> longBinary("left << (right & 63U)");
            case LONG_RIGHT -> longBinary("sar_j(left, (unsigned)(right & 63U))");
            case LONG_UNSIGNED -> longBinary("left >> (right & 63U)");
            case LONG_NEGATE -> "stack[sp - 1] = UINT64_C(0) - stack[sp - 1]; break;";
            case LONG_COMPARE -> longBinary("(uint32_t)((bits_j(left) > bits_j(right)) - (bits_j(left) < bits_j(right)))");
            case INT_TO_LONG -> "stack[sp - 1] = (uint64_t)(int64_t)bits_i(stack[sp - 1]); break;";
            case LONG_TO_INT -> "stack[sp - 1] = (uint32_t)stack[sp - 1]; break;";
            case SWITCH -> switchDispatch("stack[--sp]");
            default -> op.pops == 1
                ? "stack[sp - 1] = " + floatingExpression(op, "stack[sp - 1]", null) + "; break;"
                : longBinary(floatingExpression(op, "left", "right"));
        };
    }

    private static String returningInt(char descriptor, String value) {
        String interpreted = "bits_i(" + value + ")";
        String narrowed = switch (descriptor) {
            case 'Z' -> "(jboolean)((uint32_t)" + value + " & 1U)";
            case 'B' -> "(jbyte)narrow_i(" + interpreted + ", 255U, 128U)";
            case 'C' -> "(jchar)((uint32_t)" + value + " & 65535U)";
            case 'S' -> "(jshort)narrow_i(" + interpreted + ", 65535U, 32768U)";
            default -> interpreted;
        };
        return "return " + narrowed + ";";
    }

    private static String floatingExpression(Op op, String left, String right) {
        String floatLeft = "bits_f(" + left + ")";
        String doubleLeft = "bits_d(" + left + ")";
        String floatRight = "bits_f(" + right + ")";
        String doubleRight = "bits_d(" + right + ")";
        return switch (op) {
            case FLOAT_ADD -> "raw_f_bits(" + floatLeft + " + " + floatRight + ")";
            case FLOAT_SUBTRACT -> "raw_f_bits(" + floatLeft + " - " + floatRight + ")";
            case FLOAT_MULTIPLY -> "raw_f_bits(" + floatLeft + " * " + floatRight + ")";
            case FLOAT_DIVIDE -> "raw_f_bits(" + floatLeft + " / " + floatRight + ")";
            case FLOAT_REMAINDER -> "raw_f_bits(fmodf(" + floatLeft + ", " + floatRight + "))";
            case DOUBLE_ADD -> "raw_d_bits(" + doubleLeft + " + " + doubleRight + ")";
            case DOUBLE_SUBTRACT -> "raw_d_bits(" + doubleLeft + " - " + doubleRight + ")";
            case DOUBLE_MULTIPLY -> "raw_d_bits(" + doubleLeft + " * " + doubleRight + ")";
            case DOUBLE_DIVIDE -> "raw_d_bits(" + doubleLeft + " / " + doubleRight + ")";
            case DOUBLE_REMAINDER -> "raw_d_bits(fmod(" + doubleLeft + ", " + doubleRight + "))";
            // Flipping the sign bit preserves zero and all of the existing NaN bits.
            case FLOAT_NEGATE -> left + " ^ UINT32_C(2147483648)";
            case DOUBLE_NEGATE -> left + " ^ UINT64_C(9223372036854775808)";
            case FLOAT_COMPARE_L, FLOAT_COMPARE_G -> floatingComparison(floatLeft, floatRight, op == Op.FLOAT_COMPARE_G);
            case DOUBLE_COMPARE_L, DOUBLE_COMPARE_G -> floatingComparison(doubleLeft, doubleRight, op == Op.DOUBLE_COMPARE_G);
            case INT_TO_FLOAT -> "raw_f_bits((jfloat)bits_i(" + left + "))";
            case INT_TO_DOUBLE -> "raw_d_bits((jdouble)bits_i(" + left + "))";
            case LONG_TO_FLOAT -> "raw_f_bits((jfloat)bits_j(" + left + "))";
            case LONG_TO_DOUBLE -> "raw_d_bits((jdouble)bits_j(" + left + "))";
            case FLOAT_TO_INT -> "(uint32_t)fp_i(" + floatLeft + ")";
            case FLOAT_TO_LONG -> "(uint64_t)fp_j(" + floatLeft + ")";
            case DOUBLE_TO_INT -> "(uint32_t)fp_i(" + doubleLeft + ")";
            case DOUBLE_TO_LONG -> "(uint64_t)fp_j(" + doubleLeft + ")";
            case FLOAT_TO_DOUBLE -> "raw_d_bits((jdouble)" + floatLeft + ")";
            case DOUBLE_TO_FLOAT -> "raw_f_bits((jfloat)" + doubleLeft + ")";
            default -> throw new IllegalStateException("Unexpected VM numeric operation: " + op);
        };
    }

    private static String floatingComparison(String left, String right, boolean unorderedGreat) {
        return "(uint32_t)(" + left + " < " + right + " ? -1 : " + left + " > " + right + " ? 1 : "
            + left + " == " + right + " ? 0 : " + (unorderedGreat ? "1" : "-1") + ")";
    }

    private static String branch(String operator, boolean pair) {
        if (!pair) return "if (bits_i(stack[--sp]) " + operator + " 0) pc = operand; break;";
        return "{ jint right = bits_i(stack[--sp]); jint left = bits_i(stack[--sp]); "
            + "if (left " + operator + " right) pc = operand; break; }";
    }

    private static String binary(String expression) {
        return "{ uint32_t right = stack[--sp]; uint32_t left = stack[sp - 1]; stack[sp - 1] = "
            + expression + "; break; }";
    }

    private static String division(String operator) {
        // Widen signed operands before division so Integer.MIN_VALUE / -1 can wrap in uint32_t.
        return "{ int64_t right = bits_i(stack[--sp]); int64_t left = bits_i(stack[sp - 1]); "
            + "if (right == 0) { arithmetic_error(env); return 0; } "
            + "stack[sp - 1] = (uint32_t)(left " + operator + " right); break; }";
    }

    private static String longBinary(String expression) {
        return "{ uint64_t right = stack[--sp]; uint64_t left = stack[sp - 1]; stack[sp - 1] = "
            + expression + "; break; }";
    }

    private static String longDivision(String operator, String overflow) {
        return "{ jlong right = bits_j(stack[--sp]); jlong left = bits_j(stack[sp - 1]); "
            + "if (right == 0) { arithmetic_error(env); return 0; } "
            + "stack[sp - 1] = left == INT64_MIN && right == -1 ? " + overflow
            + " : (uint64_t)(left " + operator + " right); break; }";
    }

    private static String duplicate(int count, int affected, String word) {
        // Snapshot the affected suffix before writing either copy.
        var code = new StringBuilder("{ unsigned base = sp - ").append(affected).append("U; ");
        for (int i = 0; i < affected; i++)
            code.append(word).append(" value").append(i).append(" = stack[base + ").append(i).append("U]; ");
        for (int i = 0; i < count; i++)
            code.append("stack[base + ").append(i).append("U] = value").append(affected - count + i).append("; ");
        for (int i = 0; i < affected; i++)
            code.append("stack[base + ").append(count + i).append("U] = value").append(i).append("; ");
        return code.append("sp += ").append(count).append("U; break; }").toString();
    }
}
