package dev.nativeobfuscator.translate;

import dev.nativeobfuscator.translate.MethodCompiler.Compilation;
import dev.nativeobfuscator.translate.MethodCompiler.Unsupported;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
import java.util.BitSet;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.TreeMap;
import org.objectweb.asm.Type;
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
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;

/** Emits a bounded interpreter for verified JVM method bodies. */
public final class IntegerVm {
    private static final int MAX_TREE_NODES = 1024;
    private static final int MAX_INSTRUCTIONS = 256;
    private static final int MAX_STACK = 64;
    private static final int MAX_LOCALS = 64;
    private static final int MAX_SUPERINSTRUCTIONS = 12;
    private static final int MAX_SUPERINSTRUCTION_LENGTH = 5;
    // Extra stack cells the stack interpreter reserves for the transient of inserted junk sequences
    // (each is stack-neutral overall but peaks at most two cells above the insertion depth).
    private static final int JUNK_HEADROOM = 2;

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
        FLOAT_TO_DOUBLE(1, 1), DOUBLE_TO_FLOAT(1, 1),
        VOID_RETURN(0, 0), STATIC_MEMBER(0, 0), ARRAY_ACCESS(0, 0),
        REF_NULL(1, 0), REF_NON_NULL(1, 0), REF_EQ(2, 0), REF_NE(2, 0),
        REF_RETURN(1, 0), RECLAIM_REFERENCES(0, 0), SUPERINSTRUCTION(0, 0);

        final int pops;
        final int pushes;

        Op(int pops, int pushes) {
            this.pops = pops;
            this.pushes = pushes;
        }

        boolean wide() {
            return ordinal() >= LONG_CONSTANT.ordinal() && this != VOID_RETURN;
        }

        boolean floating() {
            return ordinal() >= FLOAT_CONSTANT.ordinal() && ordinal() < VOID_RETURN.ordinal();
        }

        boolean stackPermutation() {
            return ordinal() >= POP.ordinal() && ordinal() <= DUP2_X2.ordinal();
        }

        boolean jumps() {
            return ordinal() >= JUMP.ordinal() && ordinal() <= LE.ordinal() || referenceBranch();
        }

        boolean referenceBranch() {
            return ordinal() >= REF_NULL.ordinal() && ordinal() <= REF_NE.ordinal();
        }

        char returnType() {
            return switch (this) {
                case RETURN -> 'I';
                case LONG_RETURN -> 'J';
                case FLOAT_RETURN -> 'F';
                case DOUBLE_RETURN -> 'D';
                case VOID_RETURN -> 'V';
                case REF_RETURN -> 'A';
                default -> 0;
            };
        }

        boolean canThrow() {
            return switch (this) {
                case DIVIDE, REMAINDER, LONG_DIVIDE, LONG_REMAINDER, STATIC_MEMBER, ARRAY_ACCESS -> true;
                default -> false;
            };
        }
    }

    private record Bytecode(List<AbstractInsnNode> source, Map<LabelNode, Integer> labels) {}
    private record Instruction(Op op, int operand) {}
    private record SwitchTable(int fallback, int[] keys, int[] targets) {}
    private record Program(List<Instruction> instructions, List<SwitchTable> switches, List<Long> constants,
                           Map<Integer, Integer> referenceCleanups, VmExceptions exceptions) {}
    private record StackProgram(Program program, List<List<Instruction>> superinstructions) {}
    private record RegisterInstruction(Op op, int destination, int left, int right, int immediate,
                                       boolean literalRight) {
        RegisterInstruction(Op op, int destination, int left, int right, int immediate) {
            this(op, destination, left, right, immediate, false);
        }

        int tagIndex(Map<Op, Integer> literalTags) {
            return literalRight ? literalTags.get(op) : op.ordinal();
        }
    }
    private record RegisterProgram(List<RegisterInstruction> instructions, List<SwitchTable> switches,
                                   List<Long> constants, VmExceptions exceptions) {}
    /**
     * Encodes the per-instruction header and operand words. The decode key for an instruction is a
     * running fold over every prior encoded word of the program (a self-verifying chain), not the old
     * closed-form {@code base + step*pc}. That removes any per-{@code pc} formula an analyst could
     * solve offline to strip the whole table at once, and it makes the program tamper-evident: altering
     * one virtual instruction changes the chain from that point on, so every later instruction in the
     * method decodes to garbage. The key stays a pure function of {@code pc} (and the fixed table), so
     * it is identical however control flow reaches an instruction -- correct at every branch and join.
     * The chunk cipher ({@code --native-vm-lazy-decrypt}) keeps its own ChaCha scheme; the chain and
     * the cipher are mutually exclusive on a method, so the two never interleave.
     */
    private static final class WordEncoding {
        private final int headerSlot;
        private final int base;
        private final int step;
        private final int operandMask;
        private final VmProgramCipher cipher;
        private final boolean chained;
        private int chain;

        private WordEncoding(int headerSlot, int base, int step, int operandMask, VmProgramCipher cipher) {
            this.headerSlot = headerSlot;
            this.base = base;
            this.step = step;
            this.operandMask = operandMask;
            this.cipher = cipher;
            this.chained = cipher == null;
            this.chain = base;
        }

        static WordEncoding forMethod(long seed, String symbol, boolean lazyDecrypt, int instructions) {
            var random = new SplittableRandom(seed ^ symbol.hashCode() ^ 0x6f381c2b49ad0275L);
            var cipher = lazyDecrypt ? new VmProgramCipher(seed, symbol, instructions) : null;
            return new WordEncoding(random.nextInt(2), random.nextInt(), random.nextInt() | 1, random.nextInt(), cipher);
        }

        // Folds one stored instruction into the running key. Must match the C precompute in appendKeySetup
        // bit for bit: Java int and uint32_t arithmetic both wrap at 32 bits, >>> matches an unsigned >>.
        private static int mix(int chain, int first, int second) {
            int t = Integer.rotateLeft(chain ^ first, 7);
            int c = t * 0x9E3779B1 + second;
            return c ^ (c >>> 15);
        }

        void appendRow(StringBuilder code, int pc, int header, int operand) {
            // Java int and the generated uint32_t arithmetic both wrap at 32 bits.
            int key = chained ? chain : base + step * pc;
            int encodedHeader = header ^ key;
            int encodedOperand = operand ^ Integer.rotateLeft(key, 13) ^ operandMask;
            int first = headerSlot == 0 ? encodedHeader : encodedOperand;
            int second = headerSlot == 0 ? encodedOperand : encodedHeader;
            if (cipher != null) {
                first = cipher.word(pc, 0, first);
                second = cipher.word(pc, 1, second);
            }
            // Advance the chain over the words exactly as written, so the interpreter rebuilds the same key.
            if (chained) chain = mix(chain, first, second);
            code.append("        {").append(cUnsigned(first)).append(", ").append(cUnsigned(second)).append("},\n");
        }

        void appendCipherState(StringBuilder code) {
            if (cipher == null) return;
            cipher.appendParameters(code);
            VmProgramCipher.appendLocals(code);
        }

        // Rebuilds the per-instruction key chain from the stored program once per call, before dispatch.
        void appendKeySetup(StringBuilder code, String table) {
            if (!chained) return;
            String count = "sizeof " + table + " / sizeof " + table + "[0]";
            code.append("    uint32_t vm_key[").append(count).append("];\n")
                .append("    { uint32_t vm_chain = ").append(cUnsigned(base)).append(";\n")
                .append("      for (unsigned vi = 0; vi < ").append(count).append("; vi++) {\n")
                .append("        vm_key[vi] = vm_chain;\n")
                .append("        uint32_t vm_f = ").append(table).append("[vi][0], vm_s = ").append(table).append("[vi][1];\n")
                .append("        uint32_t vm_t = vm_chain ^ vm_f; vm_t = (vm_t << 7) | (vm_t >> 25);\n")
                .append("        vm_chain = vm_t * UINT32_C(2654435761) + vm_s; vm_chain ^= vm_chain >> 15;\n")
                .append("      } }\n");
        }

        void appendKey(StringBuilder code) {
            if (cipher != null) VmProgramCipher.appendChunk(code);
            if (chained)
                code.append("        uint32_t key = vm_key[pc];\n");
            else
                code.append("        uint32_t key = ").append(cUnsigned(base))
                    .append(" + (uint32_t)pc * ").append(cUnsigned(step)).append(";\n");
        }

        String header() { return encodedWord(headerSlot) + " ^ key"; }
        String operand() {
            return encodedWord(1 - headerSlot) + " ^ ((key << 13) | (key >> 19)) ^ " + cUnsigned(operandMask);
        }

        private String encodedWord(int column) {
            return "encoded[" + column + "]" + (cipher == null ? "" : " ^ vm_words[" + column + "]");
        }

        private static String cUnsigned(int value) {
            return "UINT32_C(" + Integer.toUnsignedString(value) + ")";
        }
    }
    private record Signature(List<Type> arguments, char result, int localSlots, boolean instance) {
        boolean floating() {
            return result == 'F' || result == 'D' || arguments.contains(Type.FLOAT_TYPE) || arguments.contains(Type.DOUBLE_TYPE);
        }
        boolean wide() {
            return floating() || result == 'J' || result == 'A' || arguments.contains(Type.LONG_TYPE)
                || arguments.stream().anyMatch(VmArrays::reference);
        }
        char stackResult() { return "ZBCS".indexOf(result) >= 0 ? 'I' : result; }
        int firstArgumentSlot() { return instance ? 1 : 0; }
    }
    private record State(int depth, long initialized) {}
    private record Verification(int peak, int[] depths) {}

    private IntegerVm() {}

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed) throws Unsupported {
        return compile(owner, method, symbol, seed, Mode.STACK);
    }

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed, Mode mode)
            throws Unsupported {
        return compile(owner, method, symbol, seed, mode, null, null);
    }

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed, Mode mode,
                                      Long stringSeed, byte[] stringShare) throws Unsupported {
        return compile(owner, method, symbol, seed, mode, stringSeed, stringShare, ReferenceHierarchy.EMPTY);
    }

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed, Mode mode,
                                      Long stringSeed, byte[] stringShare, ReferenceHierarchy hierarchy) throws Unsupported {
        return compile(owner, method, symbol, seed, mode, stringSeed, stringShare, hierarchy, false);
    }

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed, Mode mode,
                                      Long stringSeed, byte[] stringShare, ReferenceHierarchy hierarchy,
                                      boolean customDynamic) throws Unsupported {
        return compile(owner, method, symbol, seed, mode, stringSeed, stringShare, hierarchy, customDynamic, false);
    }

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed, Mode mode,
                                      Long stringSeed, byte[] stringShare, ReferenceHierarchy hierarchy,
                                      boolean customDynamic, boolean lazyDecrypt) throws Unsupported {
        return compile(owner, method, symbol, seed, mode, stringSeed, stringShare, hierarchy, customDynamic,
            lazyDecrypt, false);
    }

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed, Mode mode,
                                      Long stringSeed, byte[] stringShare, ReferenceHierarchy hierarchy,
                                      boolean customDynamic, boolean lazyDecrypt, boolean rotateDispatch) throws Unsupported {
        if (method == null || method.name == null || method.name.isEmpty() || method.name.startsWith("<")
            || (method.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0)
            throw new Unsupported("integer VM requires an ordinary bytecode method");
        Signature signature = signature(method.desc, (method.access & ACC_STATIC) == 0);
        if (method.instructions == null || method.maxStack < 0 || method.maxStack > MAX_STACK
            || method.maxLocals < signature.localSlots() || method.maxLocals > MAX_LOCALS)
            throw new Unsupported("invalid or oversized integer VM method limits");

        Bytecode bytecode = boundedBytecode(method);
        var members = new VmMembers(owner, method, symbol, stringSeed, stringShare, hierarchy, customDynamic);
        if (bytecode.source().stream().anyMatch(insn -> insn.getOpcode() == NEW)) {
            method = members.rewriteConstructors();
            bytecode = boundedBytecode(method);
        }
        var source = bytecode.source();
        var labels = bytecode.labels();

        var instructions = new ArrayList<Instruction>(source.size());
        var switches = new ArrayList<SwitchTable>();
        var constants = new ArrayList<Long>();
        var arrays = new VmArrays(symbol);
        int switchEntries = 0;
        for (var insn : source) {
            if (insn instanceof TableSwitchInsnNode || insn instanceof LookupSwitchInsnNode) {
                SwitchTable table = switchTable(insn, labels, source.size());
                switchEntries += table.keys().length;
                if (switchEntries > MAX_TREE_NODES) throw new Unsupported("integer VM switch entry limit exceeded");
                instructions.add(new Instruction(Op.SWITCH, switches.size()));
                switches.add(table);
            } else if (VmMembers.handles(insn)) {
                instructions.add(new Instruction(Op.STATIC_MEMBER, members.index(insn)));
            } else if (arrayAccess(insn.getOpcode())) {
                // Resolve access types, including byte versus boolean, using verified JVM operands.
                instructions.add(new Instruction(Op.ARRAY_ACCESS, -1));
            } else {
                instructions.add(decode(insn, method.maxLocals, labels, source.size(), constants));
            }
        }
        var exceptions = VmExceptions.plan(method, source, labels, pc -> instructions.get(pc).op().canThrow(), members);
        arrays.throwableSites(exceptions.throwableSites());
        var program = new Program(instructions, switches, constants, new TreeMap<>(), exceptions);
        boolean floating = signature.floating() || instructions.stream().anyMatch(insn -> insn.op().floating());
        boolean wide = exceptions.present() || signature.wide() || instructions.stream().anyMatch(insn -> insn.op().wide())
            || source.stream().anyMatch(insn -> referenceLocal(insn.getOpcode()));
        var verified = wide || signature.instance() || !method.tryCatchBlocks.isEmpty()
            ? verifyTyped(owner, method, source, program, signature, arrays, members, hierarchy)
            : verify(program, source, signature, method.maxStack);
        int locals = method.maxLocals;
        String helperSource = members.source(signature.instance()) + arrays.source(exceptions.present());
        int protectedLookups = members.protectedLookups();
        if (mode == Mode.REGISTER)
            return new Compilation(helperSource + emitRegister(symbol, seed, signature, locals, locals + verified.peak() + 1, wide, floating,
                lowerRegisters(program, verified.depths(), locals, verified.peak(), members, arrays), members, arrays,
                lazyDecrypt, rotateDispatch),
                members.bridges(), members.protectedStrings(), protectedLookups);
        StackProgram optimized = fuse(program, seed ^ symbol.hashCode());
        if (mode == Mode.DUAL) {
            String stack = symbol + "_vm_stack";
            String registers = symbol + "_vm_register";
            return new Compilation(helperSource + emit(stack, seed, signature, locals, verified.peak() + JUNK_HEADROOM, wide, floating,
                optimized, members, arrays, lazyDecrypt, rotateDispatch)
                + emitRegister(registers, seed, signature, locals, locals + verified.peak() + 1, wide, floating,
                    lowerRegisters(program, verified.depths(), locals, verified.peak(), members, arrays), members, arrays,
                    lazyDecrypt, rotateDispatch)
                + emitDual(symbol, stack, registers, signature), members.bridges(), members.protectedStrings(),
                protectedLookups);
        }
        return new Compilation(helperSource + emit(symbol, seed, signature, locals, verified.peak() + JUNK_HEADROOM, wide, floating, optimized,
            members, arrays, lazyDecrypt, rotateDispatch), members.bridges(), members.protectedStrings(), protectedLookups);
    }

    private static Bytecode boundedBytecode(MethodNode method) throws Unsupported {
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
        return new Bytecode(source, labels);
    }

    private static Verification verifyTyped(ClassNode owner, MethodNode method, List<AbstractInsnNode> source,
                                    Program program, Signature signature, VmArrays arrays, VmMembers members,
                                    ReferenceHierarchy hierarchy) throws Unsupported {
        // Analyze JVM value categories before choosing the VM's one-cell-per-value representation.
        try {
            var frames = new Analyzer<>(new VmArrays.Verifier(owner, hierarchy)).analyze(owner.name, method);
            var instructions = program.instructions();
            int peak = 0;
            int[] depths = new int[source.size()];
            boolean exits = false;
            for (int pc = 0; pc < source.size(); pc++) {
                AbstractInsnNode original = source.get(pc);
                var frame = frames[method.instructions.indexOf(original)];
                if (frame == null) throw new Unsupported("integer VM contains unreachable instructions");
                Op op = instructions.get(pc).op();
                int words = 0;
                for (int i = 0; i < frame.getStackSize(); i++) {
                    BasicValue value = frame.getStack(i);
                    if (value != BasicValue.INT_VALUE && value != BasicValue.LONG_VALUE
                            && value != BasicValue.FLOAT_VALUE && value != BasicValue.DOUBLE_VALUE
                            && !value.isReference())
                        throw new Unsupported("integer VM stack has incompatible types at control-flow join");
                    words += value.getSize();
                }
                if (words > method.maxStack) throw new Unsupported("integer VM stack exceeds declared maxStack");
                peak = Math.max(peak, frame.getStackSize());
                depths[pc] = frame.getStackSize();
                Op normalized = normalizePermutation(op, frame);
                if (normalized != op) instructions.set(pc, new Instruction(normalized, 0));
                if (op == Op.ARRAY_ACCESS) {
                    instructions.set(pc, new Instruction(op, arrays.index(original, frame)));
                } else if (op == Op.STATIC_MEMBER) {
                    int binding = instructions.get(pc).operand();
                    members.verify(binding, frame, words);
                    if (members.returnsReference(binding)) arrays.producer();
                }
                char result = op.returnType();
                if (result != 0) {
                    if (result != signature.stackResult())
                        throw new Unsupported("integer VM return does not match its signature");
                    exits = true;
                }
                if (original.getOpcode() == ATHROW) exits = true;
            }
            if (!exits) throw new Unsupported("integer VM requires a reachable return or throw");
            if (arrays.producesReferences()) {
                BitSet targets = backwardTargets(program);
                for (int pc = targets.nextSetBit(0); pc >= 0; pc = targets.nextSetBit(pc + 1)) {
                    var frame = frames[method.instructions.indexOf(source.get(pc))];
                    program.referenceCleanups().put(pc, arrays.roots(frame));
                }
            }
            return new Verification(peak, depths);
        } catch (AnalyzerException failure) {
            throw new Unsupported("integer VM type verification failed: " + failure.getMessage());
        }
    }

    private static boolean arrayAccess(int opcode) {
        return opcode == ARRAYLENGTH || opcode == NEWARRAY
            || opcode >= IALOAD && opcode <= SALOAD || opcode >= IASTORE && opcode <= SASTORE;
    }

    private static boolean referenceLocal(int opcode) {
        return opcode == ALOAD || opcode == ASTORE || opcode == ACONST_NULL;
    }

    private static Op normalizePermutation(Op op, Frame<BasicValue> frame) {
        // BasicVerifier checks JVM word categories. Each verified value occupies one VM cell.
        return switch (op) {
            case POP2 -> valueSize(frame, 0) == 2 ? Op.POP : op;
            case DUP_X2 -> valueSize(frame, 1) == 2 ? Op.DUP_X1 : op;
            case DUP2 -> valueSize(frame, 0) == 2 ? Op.DUP : op;
            case DUP2_X1 -> valueSize(frame, 0) == 2 ? Op.DUP_X1 : op;
            case DUP2_X2 -> {
                if (valueSize(frame, 0) == 2)
                    yield valueSize(frame, 1) == 2 ? Op.DUP_X1 : Op.DUP_X2;
                yield valueSize(frame, 2) == 2 ? Op.DUP2_X1 : op;
            }
            default -> op;
        };
    }

    private static int valueSize(Frame<BasicValue> frame, int fromTop) {
        return frame.getStack(frame.getStackSize() - 1 - fromTop).getSize();
    }

    private static Verification verify(Program vm, List<AbstractInsnNode> source, Signature signature, int maxStack)
        throws Unsupported {
        var program = vm.instructions();
        if (program.isEmpty()) throw new Unsupported("integer VM requires a reachable return");
        var states = new State[program.size()];
        var pending = new ArrayDeque<Integer>();
        int parameters = signature.localSlots();
        long arguments = parameters == 64 ? -1L : (1L << parameters) - 1;
        merge(states, pending, 0, new State(0, arguments));
        int peak = 0;
        boolean returned = false;
        while (!pending.isEmpty()) {
            int pc = pending.removeFirst();
            State state = states[pc];
            Instruction insn = program.get(pc);
            Op op = insn.op();
            char result = op.returnType();
            // A return consumes its result (if any) and discards the rest of the frame.
            if (state.depth() < op.pops)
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

            if (result != 0) {
                if (result != signature.stackResult())
                    throw new Unsupported("integer VM return does not match its signature");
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
        if (!returned) throw new Unsupported("integer VM requires a reachable return");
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
        program.exceptions().markEntryTargets(entry);
        return entry;
    }

    private static BitSet backwardTargets(Program program) {
        var entry = new BitSet(program.instructions().size());
        for (int pc = 0; pc < program.instructions().size(); pc++) {
            Instruction instruction = program.instructions().get(pc);
            if (instruction.op().jumps() && instruction.operand() <= pc) entry.set(instruction.operand());
            if (instruction.op() == Op.SWITCH) {
                SwitchTable table = program.switches().get(instruction.operand());
                if (table.fallback() <= pc) entry.set(table.fallback());
                for (int target : table.targets())
                    if (target <= pc) entry.set(target);
            }
        }
        program.exceptions().markBackwardTargets(entry);
        return entry;
    }

    private static StackProgram fuse(Program program, long seed) {
        var source = program.instructions();
        var entry = branchTargets(program);
        var random = new SplittableRandom(seed);
        // Junk draws from a separate stream so adding it does not shift the fusion decisions above.
        var junkRandom = new SplittableRandom(seed ^ 0x2f1b9a7c6d85e03bL);
        int[] remap = new int[source.size()];
        var fused = new ArrayList<Instruction>(source.size());
        var superinstructions = new ArrayList<List<Instruction>>();
        for (int i = 0; i < source.size(); i++) {
            remap[i] = fused.size();
            Integer cleanup = program.referenceCleanups().get(i);
            if (cleanup != null) fused.add(new Instruction(Op.RECLAIM_REFERENCES, cleanup));
            var first = source.get(i);
            int end = superinstructions.size() < MAX_SUPERINSTRUCTIONS
                ? superinstructionEnd(program, entry, i, random) : i;
            if (end > i) {
                fused.add(new Instruction(Op.SUPERINSTRUCTION, superinstructions.size()));
                superinstructions.add(List.copyOf(source.subList(i, end)));
                i = end - 1;
            } else if (first.op() == Op.LOAD && i + 1 < source.size() && !entry.get(i + 1)
                && !program.referenceCleanups().containsKey(i + 1)
                && source.get(i + 1).op() == Op.LOAD) {
                int second = source.get(++i).operand();
                boolean reverse = random.nextBoolean();
                fused.add(reverse
                    ? new Instruction(Op.LOAD_PAIR_REVERSED, second | (first.operand() << 8))
                    : new Instruction(Op.LOAD_PAIR, first.operand() | (second << 8)));
            } else {
                fused.add(first);
            }
            // Insert a dead, stack-neutral computation between this instruction and the next, but only
            // where this one falls through (so the junk is reachable and runs) and never before the
            // last instruction. A branch to i+1 resolves to remap[i+1], which lands past the junk, so
            // only the fall-through path executes it. Junk is seeded, so the build stays reproducible.
            // Raised from one-in-three to one-in-two fall-through sites: more dead stack-neutral
            // sequences interleave the real program, so a larger share of the virtual instruction
            // stream is reachable-but-inert code a reader must execute or prove dead. Still seeded, so
            // the build stays reproducible, and still only on fall-through paths so semantics are intact.
            Op tail = source.get(i).op();
            if (i + 1 < source.size() && tail != Op.JUMP && tail.returnType() == 0 && junkRandom.nextInt(2) == 0)
                appendJunk(fused, junkRandom);
        }
        fused.replaceAll(insn -> insn.op().jumps()
            ? new Instruction(insn.op(), remap[insn.operand()]) : insn);
        var tables = new ArrayList<SwitchTable>();
        for (var table : program.switches()) {
            int[] targets = Arrays.stream(table.targets()).map(pc -> remap[pc]).toArray();
            tables.add(new SwitchTable(remap[table.fallback()], table.keys(), targets));
        }
        var exceptions = program.exceptions().remap(pc -> remap[pc] + (program.referenceCleanups().containsKey(pc) ? 1 : 0),
            pc -> remap[pc]);
        return new StackProgram(new Program(fused, tables, program.constants(), Map.of(), exceptions), superinstructions);
    }

    // Non-throwing integer binary ops used to build junk that resembles real arithmetic.
    private static final Op[] JUNK_BINARY = {Op.ADD, Op.SUBTRACT, Op.MULTIPLY, Op.AND, Op.OR, Op.XOR,
        Op.SHIFT_LEFT, Op.SHIFT_RIGHT, Op.SHIFT_UNSIGNED};

    /**
     * Appends a dead, stack-neutral integer computation to the program stream. Each form pushes
     * values, combines them and pops the result, so its net stack effect is zero and its transient
     * peak is at most {@link #JUNK_HEADROOM} cells above the insertion depth (which is why the stack
     * interpreter reserves that many extra cells). Every op is non-throwing and low-ordinal, so it
     * always has an emitted handler, and the result is discarded, so a devirtualizer must prove the
     * value unused to strip it. This is the "inserted instructions" dimension of instruction
     * diversity: it inflates the program, breaks instruction-count and opcode-frequency fingerprints,
     * and (with the chained key) perturbs every later instruction's decode.
     */
    private static void appendJunk(List<Instruction> fused, SplittableRandom random) {
        Op binary = JUNK_BINARY[random.nextInt(JUNK_BINARY.length)];
        switch (random.nextInt(5)) {
            case 0 -> fused.add(new Instruction(Op.NOP, 0));
            case 1 -> {
                fused.add(new Instruction(Op.CONSTANT, random.nextInt()));
                fused.add(new Instruction(Op.POP, 0));
            }
            case 2 -> {
                fused.add(new Instruction(Op.CONSTANT, random.nextInt()));
                fused.add(new Instruction(Op.NEGATE, 0));
                fused.add(new Instruction(Op.POP, 0));
            }
            case 3 -> {
                fused.add(new Instruction(Op.CONSTANT, random.nextInt()));
                fused.add(new Instruction(Op.CONSTANT, random.nextInt()));
                fused.add(new Instruction(binary, 0));
                fused.add(new Instruction(Op.POP, 0));
            }
            default -> {
                fused.add(new Instruction(Op.CONSTANT, random.nextInt()));
                fused.add(new Instruction(Op.DUP, 0));
                fused.add(new Instruction(binary, 0));
                fused.add(new Instruction(Op.POP, 0));
            }
        }
    }

    private static int superinstructionEnd(Program program, BitSet entry, int start, SplittableRandom random) {
        var instructions = program.instructions();
        int end = start;
        int firstArithmetic = -1;
        while (end < instructions.size() && end - start < MAX_SUPERINSTRUCTION_LENGTH) {
            if (end != start && (entry.get(end) || program.referenceCleanups().containsKey(end))) break;
            Op op = instructions.get(end).op();
            if (superinstructionArithmetic(op)) {
                if (firstArithmetic < 0) firstArithmetic = end;
            }
            else if (!localLoad(op) && switch (op) {
                case CONSTANT, LONG_CONSTANT, FLOAT_CONSTANT, DOUBLE_CONSTANT,
                     STORE, LONG_STORE, FLOAT_STORE, DOUBLE_STORE -> false;
                default -> true;
            }) break;
            end++;
        }
        int minimumEnd = Math.max(start + 3, firstArithmetic + 1);
        return firstArithmetic >= 0 && end >= minimumEnd ? random.nextInt(minimumEnd, end + 1) : start;
    }

    private static boolean superinstructionArithmetic(Op op) {
        return switch (op) {
            case ADD, SUBTRACT, MULTIPLY, AND, OR, XOR, SHIFT_LEFT, SHIFT_RIGHT, SHIFT_UNSIGNED,
                 NEGATE, TO_BYTE, TO_CHAR, TO_SHORT, INCREMENT, LONG_ADD, LONG_SUBTRACT, LONG_MULTIPLY,
                 LONG_AND, LONG_OR, LONG_XOR, LONG_LEFT, LONG_RIGHT, LONG_UNSIGNED, LONG_NEGATE,
                 LONG_COMPARE, INT_TO_LONG, LONG_TO_INT -> true;
            default -> false;
        };
    }

    private static Signature signature(String descriptor, boolean instance) throws Unsupported {
        if (descriptor == null || descriptor.length() < 3 || descriptor.charAt(0) != '(')
            throw new Unsupported("numeric VM requires a valid JVM method signature");
        var arguments = new ArrayList<Type>();
        int slots = instance ? 1 : 0;
        int position = 1;
        while (position < descriptor.length() && descriptor.charAt(position) != ')') {
            int next = descriptorEnd(descriptor, position, false);
            Type type = Type.getType(descriptor.substring(position, next));
            // boolean/byte/char/short arguments are int-sized on the JVM stack and are marshalled as
            // their JNI primitive, widened into an int cell on entry, exactly like an int argument.
            if (!VmArrays.reference(type) && "ZBCSIJFD".indexOf(descriptor.charAt(position)) < 0)
                throw new Unsupported("numeric VM requires a primitive or reference argument");
            arguments.add(type);
            slots += type.getSize();
            if (slots > MAX_LOCALS) throw new Unsupported("integer VM parameter limit exceeded");
            position = next;
        }
        if (position >= descriptor.length() || descriptorEnd(descriptor, position + 1, true) != descriptor.length())
            throw new Unsupported("numeric VM requires a valid JVM return descriptor");
        char result = descriptor.charAt(position + 1);
        if (result == '[' || result == 'L') result = 'A';
        return new Signature(arguments, result, slots, instance);
    }

    private static int descriptorEnd(String descriptor, int start, boolean allowVoid) throws Unsupported {
        int i = start;
        while (i < descriptor.length() && descriptor.charAt(i) == '[') i++;
        if (i >= descriptor.length() || i - start > 255)
            throw new Unsupported("numeric VM requires a valid JVM type descriptor");
        char type = descriptor.charAt(i);
        if ("ZBCSIJFD".indexOf(type) >= 0 || (allowVoid && i == start && type == 'V')) return i + 1;
        if (type == 'L') {
            int end = descriptor.indexOf(';', i + 1);
            if (end > i + 1) {
                String name = descriptor.substring(i + 1, end);
                if (name.indexOf('.') < 0 && name.indexOf('[') < 0) return end + 1;
            }
        }
        throw new Unsupported("numeric VM requires a valid JVM type descriptor");
    }

    private static Instruction decode(AbstractInsnNode insn, int locals, Map<LabelNode, Integer> labels, int size,
                                      List<Long> constants) throws Unsupported {
        int opcode = insn.getOpcode();
        return switch (opcode) {
            case ILOAD, ISTORE, LLOAD, LSTORE, FLOAD, FSTORE, DLOAD, DSTORE, ALOAD, ASTORE -> {
                boolean twoSlots = opcode == LLOAD || opcode == LSTORE || opcode == DLOAD || opcode == DSTORE;
                if (!(insn instanceof VarInsnNode local) || local.var < 0 || local.var >= locals - (twoSlots ? 1 : 0))
                    throw new Unsupported("invalid integer VM local index");
                Op op = switch (opcode) {
                    case ILOAD -> Op.LOAD;
                    case ISTORE -> Op.STORE;
                    case LLOAD, ALOAD -> Op.LONG_LOAD;
                    case LSTORE, ASTORE -> Op.LONG_STORE;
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
            case ACONST_NULL -> simple(insn, Op.CONSTANT, 0);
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
            case ARETURN -> simple(insn, Op.REF_RETURN, 0);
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
            case RETURN -> simple(insn, Op.VOID_RETURN, 0);
            case IRETURN -> simple(insn, Op.RETURN, 0);
            case GOTO, IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE, IFNULL, IFNONNULL, IF_ACMPEQ, IF_ACMPNE,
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
                    case IFNULL -> Op.REF_NULL;
                    case IFNONNULL -> Op.REF_NON_NULL;
                    case IF_ACMPEQ -> Op.REF_EQ;
                    case IF_ACMPNE -> Op.REF_NE;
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

    // Ops whose handler body is a key-dependent MBA expression, so a second tag for the same op can
    // carry a different-looking (but semantically identical) handler. Aliasing one of these spreads
    // its occurrences across unrelated opcodes, defeating an opcode-frequency census of the virtual
    // program. Ops with a fixed body (branches, loads, returns, division) are excluded: a second
    // byte-identical handler would simply be re-clustered by a reader, buying nothing.
    private static final EnumSet<Op> ALIASABLE = EnumSet.of(
        Op.ADD, Op.SUBTRACT, Op.MULTIPLY, Op.AND, Op.OR, Op.XOR,
        Op.SHIFT_LEFT, Op.SHIFT_RIGHT, Op.SHIFT_UNSIGNED, Op.INCREMENT,
        Op.LONG_ADD, Op.LONG_SUBTRACT, Op.LONG_MULTIPLY, Op.LONG_AND, Op.LONG_OR, Op.LONG_XOR,
        Op.LONG_LEFT, Op.LONG_RIGHT, Op.LONG_UNSIGNED);

    // Perturbs the method key for an alias handler so its MBA form differs from the primary handler's.
    private static final long ALIAS_SALT = 0x5bd1e995a1c2f3e7L;

    // The most extra tags one op may take. A hotter op earns more, so even a dominant operation's
    // frequency is spread thin across unrelated opcodes rather than merely halved. Raised from 3: a hot
    // op now fans out across up to six handlers (primary + five aliases), each a distinct MBA form, so a
    // frequency census over the virtual stream sees six unrelated low-count opcodes instead of one spike.
    // Still bounded by the 8-bit tag space in assignAliases (256 - next), so the ceiling is never crossed.
    private static final int MAX_ALIASES = 5;

    // Assigns each hot, aliasable op a run of extra tag indices starting at {@code base}: an op used n
    // times takes min(n-1, MAX_ALIASES) of them, bounded so the whole tag space stays inside the 8-bit
    // opcode range. The returned slots, with the op's primary tag, are round-robined over the op's
    // occurrences by the caller, so every slot is reached and every alias handler stays live.
    private static EnumMap<Op, int[]> assignAliases(EnumSet<Op> used, EnumMap<Op, Integer> frequency, int base) {
        var aliases = new EnumMap<Op, int[]>(Op.class);
        int next = base;
        for (Op op : used) {
            int count = Math.min(frequency.getOrDefault(op, 0) - 1, MAX_ALIASES);
            count = Math.min(count, 256 - next);
            if (!ALIASABLE.contains(op) || count <= 0) continue;
            int[] slots = new int[count];
            for (int i = 0; i < count; i++) slots[i] = next++;
            aliases.put(op, slots);
        }
        return aliases;
    }

    private static int aliasTagCount(EnumMap<Op, int[]> aliases) {
        return aliases.values().stream().mapToInt(slots -> slots.length).sum();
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

    private static RegisterProgram lowerRegisters(Program program, int[] depths, int locals, int peak,
                                                  VmMembers members, VmArrays arrays) {
        var source = program.instructions();
        var lowered = new ArrayList<RegisterInstruction>();
        var entryTargets = branchTargets(program);
        int[] entries = new int[source.size()];
        int[] faultLocations = new int[source.size()];
        int[] foldedLeft = new int[source.size()], foldedRight = new int[source.size()];
        Arrays.fill(foldedLeft, -1);
        Arrays.fill(foldedRight, -1);
        int literalConsumer = -1;
        for (int pc = 0; pc < source.size(); pc++) {
            entries[pc] = lowered.size();
            Integer cleanup = program.referenceCleanups().get(pc);
            if (cleanup != null) lowered.add(new RegisterInstruction(Op.RECLAIM_REFERENCES, 0, 0, 0, cleanup));
            var instruction = source.get(pc);
            if (localLoad(instruction.op())) {
                int consumer = registerLoadConsumer(program, depths, entryTargets, pc, instruction.operand());
                if (consumer >= 0) {
                    int base = depths[consumer] - source.get(consumer).op().pops;
                    (depths[pc] == base ? foldedLeft : foldedRight)[consumer] = instruction.operand();
                    continue;
                }
            }
            Op op = instruction.op();
            if (op == Op.CONSTANT && instruction.operand() >= Byte.MIN_VALUE && instruction.operand() <= Byte.MAX_VALUE
                    && pc + 1 < source.size() && !entryTargets.get(pc + 1)
                    && !program.referenceCleanups().containsKey(pc + 1)
                    && registerImmediateRight(source.get(pc + 1).op())) {
                literalConsumer = pc + 1;
                continue;
            }
            int top = locals + depths[pc];
            int base = top - op.pops;
            int left = foldedLeft[pc] >= 0 ? foldedLeft[pc] : op.pops > 0 ? base : 0;
            boolean literalRight = pc == literalConsumer;
            int right = literalRight ? source.get(pc - 1).operand() & 255
                : foldedRight[pc] >= 0 ? foldedRight[pc] : op.pops > 1 ? base + 1 : 0;
            int operand = instruction.operand();
            if (program.exceptions().covers(pc)) faultLocations[pc] = lowered.size();
            int destination = op.pushes == 0 ? 0 : base;
            // The store consumes the only copy of the result. Keep its own entry when
            // control can enter there or when the producer needs a distinct fault state.
            if (op.pushes == 1 && !op.canThrow() && !op.stackPermutation() && pc + 1 < source.size()
                    && !entryTargets.get(pc + 1) && !program.referenceCleanups().containsKey(pc + 1)) {
                var next = source.get(pc + 1);
                if (localStore(next.op())) {
                    destination = next.operand();
                    pc++;
                }
            }
            switch (op) {
                case LOAD, LONG_LOAD, FLOAT_LOAD, DOUBLE_LOAD -> move(lowered, destination, operand);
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
                case STATIC_MEMBER -> lowered.add(new RegisterInstruction(op, top - members.site(operand).pops(), 0, 0, operand));
                case ARRAY_ACCESS -> lowered.add(new RegisterInstruction(op, top - arrays.site(operand).pops(), 0, 0, operand));
                default -> lowered.add(new RegisterInstruction(op, destination, left, right, operand, literalRight));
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
        return new RegisterProgram(lowered, switches, program.constants(),
            program.exceptions().remap(pc -> faultLocations[pc], pc -> entries[pc]));
    }

    private static int registerLoadConsumer(Program program, int[] depths, BitSet entryTargets, int load, int local) {
        var source = program.instructions();
        int slot = depths[load];
        // The consumer can read the local if the loaded value stays in its slot and
        // execution cannot enter, leave, or observe the stack before it gets there.
        for (int pc = load + 1; pc < source.size(); pc++) {
            if (entryTargets.get(pc) || program.referenceCleanups().containsKey(pc)) break;
            var instruction = source.get(pc);
            Op op = instruction.op();
            if (op.stackPermutation()) break;
            if (depths[pc] - op.pops <= slot) return pc;
            if (op.jumps() || op == Op.SWITCH || op.canThrow() || op.returnType() != 0
                    || (localStore(op) && instruction.operand() == local)
                    || (op == Op.INCREMENT && (instruction.operand() & 65535) == local)) break;
        }
        return -1;
    }

    private static boolean localLoad(Op op) {
        return op == Op.LOAD || op == Op.LONG_LOAD || op == Op.FLOAT_LOAD || op == Op.DOUBLE_LOAD;
    }

    private static boolean localStore(Op op) {
        return op == Op.STORE || op == Op.LONG_STORE || op == Op.FLOAT_STORE || op == Op.DOUBLE_STORE;
    }

    private static boolean registerImmediateRight(Op op) {
        return switch (op) {
            case ADD, SUBTRACT, MULTIPLY, AND, OR, XOR, SHIFT_LEFT, SHIFT_RIGHT, SHIFT_UNSIGNED,
                 LONG_LEFT, LONG_RIGHT, LONG_UNSIGNED -> true;
            default -> false;
        };
    }

    private static void move(List<RegisterInstruction> output, int destination, int source) {
        output.add(new RegisterInstruction(Op.LOAD, destination, source, 0, 0));
    }

    private static void duplicateRegisters(List<RegisterInstruction> output, int base, int top, int count) {
        for (int from = top - 1; from >= base; from--) move(output, from + count, from);
        for (int i = 0; i < count; i++) move(output, base + i, top + i);
    }

    private static String emitRegister(String symbol, long seed, Signature signature, int locals, int capacity,
                                       boolean wide, boolean floating,
                                       RegisterProgram program, VmMembers members, VmArrays arrays, boolean lazyDecrypt,
                                       boolean rotateDispatch) {
        VmExceptions exceptions = program.exceptions();
        String uncaught = failureReturn(signature.result());
        String onFailure = exceptions.failure(uncaught);
        boolean referenceBranches = program.instructions().stream().anyMatch(insn -> insn.op().referenceBranch());
        int ordinaryTags = opcodeCount(floating, signature.result(), members.present(), arrays.present(), referenceBranches,
            arrays.tracking());
        long mba = seed ^ ((long) symbol.hashCode() * 0x9e3779b97f4a7c15L);
        var literalTags = new EnumMap<Op, Integer>(Op.class);
        var used = EnumSet.noneOf(Op.class);
        var frequency = new EnumMap<Op, Integer>(Op.class);
        for (var instruction : program.instructions()) {
            if (instruction.literalRight())
                literalTags.putIfAbsent(instruction.op(), ordinaryTags + literalTags.size());
            else {
                used.add(instruction.op());
                frequency.merge(instruction.op(), 1, Integer::sum);
            }
        }
        // Opcode aliasing: an arithmetic op used more than once gets extra tags whose handlers carry
        // different MBA forms, so its occurrences fan out across unrelated opcodes and a frequency
        // census over the virtual stream no longer identifies the operation. The op's occurrences
        // round-robin over its primary and alias tags, so every tag is reached and every handler is live.
        int aliasBase = ordinaryTags + literalTags.size();
        var aliasTags = assignAliases(used, frequency, aliasBase);
        int[] tags = opcodeTags(aliasBase + aliasTagCount(aliasTags), seed ^ symbol.hashCode());
        int[] chosenTag = new int[program.instructions().size()];
        var aliasCursor = new EnumMap<Op, Integer>(Op.class);
        for (int pc = 0; pc < program.instructions().size(); pc++) {
            var instruction = program.instructions().get(pc);
            int index = instruction.tagIndex(literalTags);
            int[] slots = instruction.literalRight() ? null : aliasTags.get(instruction.op());
            if (slots != null) {
                int slot = (aliasCursor.merge(instruction.op(), 1, Integer::sum) - 1) % (slots.length + 1);
                if (slot > 0) index = slots[slot - 1];
            }
            chosenTag[pc] = tags[index];
        }
        var handlerDispatch = rotateDispatch ? VmDispatch.forMethod(seed, symbol, tags.length,
            Arrays.stream(chosenTag)) : VmDispatch.FIXED;
        var encoding = WordEncoding.forMethod(seed, symbol, lazyDecrypt, program.instructions().size());
        var code = new StringBuilder();
        handlerDispatch.appendIncludes(code);
        appendSignature(code, symbol, signature);
        code.append(" {\n    (void)env; (void)self;\n    static const volatile uint32_t register_program[][2] = {\n");
        for (int pc = 0; pc < program.instructions().size(); pc++) {
            var instruction = program.instructions().get(pc);
            // Each register index, or a signed byte literal in the right field, fits in eight bits.
            int packed = chosenTag[pc] | instruction.destination() << 8
                | instruction.left() << 16 | instruction.right() << 24;
            encoding.appendRow(code, pc, packed, instruction.immediate());
        }
        code.append("    };\n");
        encoding.appendCipherState(code);
        emitSwitches(code, program.switches(), mba);
        code.append(exceptions.tables(program.instructions().size(), mba));
        appendConstants(code, program.constants(), mba);
        code.append("    ").append(wide ? "uint64_t" : "uint32_t").append(" registers[").append(capacity).append("];\n");
        if (members.present()) code.append(members.setup(signature.instance()));
        code.append(arrays.setup(signature.arguments(), uncaught));
        if (signature.instance() && wide) code.append("    registers[0] = (uint64_t)(uintptr_t)self;\n");
        int local = signature.firstArgumentSlot();
        for (int i = 0; i < signature.arguments().size(); i++) {
            Type argument = signature.arguments().get(i);
            code.append("    registers[").append(local).append("] = ").append(argumentBits(argument, i)).append(";\n");
            local += argument.getSize();
        }
        handlerDispatch.appendLocals(code);
        encoding.appendKeySetup(code, "register_program");
        code.append(decoy(mba, 0, false)).append(decoy(mba, 1, false));
        code.append("""
                for (unsigned pc = 0; pc < sizeof register_program / sizeof register_program[0];) {
            """);
        if (exceptions.present()) code.append("        unsigned fault_pc = pc;\n");
        encoding.appendKey(code);
        code.append("        const volatile uint32_t *encoded = register_program[pc++];\n")
            .append("        uint32_t packed = ").append(encoding.header()).append(";\n");
        code.append("""
                    uint32_t destination = (packed >> 8) & 255U, lhs = (packed >> 16) & 255U, rhs = packed >> 24;
                    (void)destination; (void)lhs; (void)rhs;
            """);
        handlerDispatch.appendSwitch(code, "packed & 255U");
        for (Op op : used) {
            String body = switch (op) {
                case STATIC_MEMBER -> members.registerDispatch(capacity, onFailure,
                    arrays.trackResult("registers[destination]"));
                case ARRAY_ACCESS -> arrays.registerDispatch(capacity, onFailure);
                case RECLAIM_REFERENCES -> arrays.reclaim("registers", "registers + " + locals, "immediate",
                    members.present());
                default -> registerDispatch(op, signature.result(), onFailure, "registers[rhs]", mba);
            };
            handlerDispatch.appendHandler(code, tags[op.ordinal()]);
            if (decoyAt(mba, op.ordinal())) code.append(decoy(mba, op.ordinal() + 7, false));
            if (op.jumps() || usesDataOperand(op))
                code.append("{ uint32_t immediate = ").append(encoding.operand()).append("; ").append(body).append(" }\n");
            else code.append(body).append('\n');
            int[] aliasSlots = aliasTags.get(op);
            if (aliasSlots != null)
                for (int i = 0; i < aliasSlots.length; i++) {
                    String aliasBody = registerDispatch(op, signature.result(), onFailure, "registers[rhs]",
                        mba ^ (ALIAS_SALT * (i + 1)));
                    handlerDispatch.appendHandler(code, tags[aliasSlots[i]]);
                    if (op.jumps() || usesDataOperand(op))
                        code.append("{ uint32_t immediate = ").append(encoding.operand()).append("; ").append(aliasBody).append(" }\n");
                    else code.append(aliasBody).append('\n');
                }
        }
        for (var literal : literalTags.entrySet()) {
            handlerDispatch.appendHandler(code, tags[literal.getValue()]);
            if (decoyAt(mba, literal.getValue())) code.append(decoy(mba, literal.getValue() + 61, false));
            // Sign-extend the byte as uint32_t so arithmetic still wraps at JVM int width.
            code.append(registerDispatch(literal.getKey(), signature.result(), onFailure, "((rhs ^ 128U) - 128U)", mba))
                .append('\n');
        }
        for (int phantom : handlerDispatch.phantomTags()) {
            handlerDispatch.appendHandler(code, phantom);
            code.append(registerPhantom(mba, phantom, wide)).append('\n');
        }
        return finishInterpreter(code, handlerDispatch, uncaught, exceptions.dispatch(members, arrays, uncaught,
            "registers[" + locals + "]", "", mba));
    }

    private static String emitDual(String symbol, String stack, String registers, Signature signature) {
        var code = new StringBuilder("#include <stdatomic.h>\n");
        appendSignature(code, symbol, signature);
        var arguments = new StringBuilder("(env, self");
        for (int i = 0; i < signature.arguments().size(); i++) arguments.append(", a").append(i);
        arguments.append(')');
        code.append(" {\n    static _Atomic uint32_t calls = 0;\n")
            .append("    if (atomic_fetch_add_explicit(&calls, 1U, memory_order_relaxed) & 1U) ");
        if (signature.result() == 'V') {
            code.append(registers).append(arguments).append(";\n    else ")
                .append(stack).append(arguments).append(";\n");
        } else {
            code.append("return ").append(registers).append(arguments).append(";\n    return ")
                .append(stack).append(arguments).append(";\n");
        }
        return code.append("}\n\n").toString();
    }

    private static void appendSignature(StringBuilder code, String symbol, Signature signature) {
        code.append("static ").append(jniType(signature.result())).append(" JNICALL ").append(symbol)
            .append("(JNIEnv *env, ").append(signature.instance() ? "jobject" : "jclass").append(" self");
        for (int i = 0; i < signature.arguments().size(); i++)
            code.append(", ").append(MethodCompiler.jni(signature.arguments().get(i))).append(" a").append(i);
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
            case 'V' -> "void";
            case 'A' -> "jobject";
            default -> throw new IllegalArgumentException("Unsupported VM descriptor: " + descriptor);
        };
    }

    private static String argumentBits(Type type, int number) {
        return switch (type.getSort()) {
            case Type.LONG -> "(uint64_t)a" + number;
            case Type.FLOAT -> "raw_f_bits(a" + number + ")";
            case Type.DOUBLE -> "raw_d_bits(a" + number + ")";
            case Type.ARRAY, Type.OBJECT -> "(uint64_t)(uintptr_t)a" + number;
            default -> "(uint32_t)a" + number;
        };
    }

    private static int opcodeCount(boolean floating, char result, boolean members, boolean arrays, boolean referenceBranches,
                                   boolean cleanup) {
        // Keep the seeded permutations of programs that use the existing opcodes.
        if (cleanup) return Op.RECLAIM_REFERENCES.ordinal() + 1;
        if (result == 'A') return Op.REF_RETURN.ordinal() + 1;
        if (referenceBranches) return Op.REF_RETURN.ordinal();
        if (arrays) return Op.ARRAY_ACCESS.ordinal() + 1;
        if (members) return Op.STATIC_MEMBER.ordinal() + 1;
        if (result == 'V') return Op.VOID_RETURN.ordinal() + 1;
        return floating ? Op.VOID_RETURN.ordinal() : Op.FLOAT_CONSTANT.ordinal();
    }

    private static String emit(String symbol, long seed, Signature signature, int locals, int stack, boolean wide, boolean floating,
                               StackProgram lowered, VmMembers members, VmArrays arrays, boolean lazyDecrypt,
                               boolean rotateDispatch) {
        long mba = seed ^ ((long) symbol.hashCode() * 0x9e3779b97f4a7c15L);
        Program program = lowered.program();
        var superinstructions = lowered.superinstructions();
        VmExceptions exceptions = program.exceptions();
        String uncaught = failureReturn(signature.result());
        String onFailure = exceptions.failure(uncaught);
        Op[] ops = Op.values();
        boolean referenceBranches = program.instructions().stream().anyMatch(insn -> insn.op().referenceBranch());
        int ordinaryTags = opcodeCount(floating, signature.result(), members.present(), arrays.present(), referenceBranches,
            arrays.tracking());
        var used = EnumSet.noneOf(Op.class);
        var frequency = new EnumMap<Op, Integer>(Op.class);
        for (var instruction : program.instructions()) {
            used.add(instruction.op());
            if (instruction.op() != Op.SUPERINSTRUCTION) frequency.merge(instruction.op(), 1, Integer::sum);
        }
        // Opcode aliasing (see the register backend): a repeated arithmetic op gains extra tags with
        // different MBA forms, so an opcode-frequency census over the virtual stream does not
        // fingerprint it. Occurrences round-robin over the primary and alias tags.
        int aliasBase = ordinaryTags + superinstructions.size();
        var aliasTags = assignAliases(used, frequency, aliasBase);
        int[] tags = opcodeTags(aliasBase + aliasTagCount(aliasTags), seed ^ symbol.hashCode());
        int[] chosenTag = new int[program.instructions().size()];
        var aliasCursor = new EnumMap<Op, Integer>(Op.class);
        for (int pc = 0; pc < program.instructions().size(); pc++) {
            var instruction = program.instructions().get(pc);
            int index = stackTagIndex(instruction, ordinaryTags);
            int[] slots = instruction.op() == Op.SUPERINSTRUCTION ? null : aliasTags.get(instruction.op());
            if (slots != null) {
                int slot = (aliasCursor.merge(instruction.op(), 1, Integer::sum) - 1) % (slots.length + 1);
                if (slot > 0) index = slots[slot - 1];
            }
            chosenTag[pc] = tags[index];
        }
        var handlerDispatch = rotateDispatch ? VmDispatch.forMethod(seed, symbol, tags.length,
            Arrays.stream(chosenTag))
            : VmDispatch.FIXED;
        var encoding = WordEncoding.forMethod(seed, symbol, lazyDecrypt, program.instructions().size());
        String word = wide ? "uint64_t" : "uint32_t";
        var code = new StringBuilder();
        handlerDispatch.appendIncludes(code);
        appendSignature(code, symbol, signature);
        code.append(" {\n    (void)env; (void)self;\n")
            // Volatile reads preserve the interpreter dispatch under native optimization.
            .append("    static const volatile uint32_t program[][2] = {\n");
        for (int pc = 0; pc < program.instructions().size(); pc++) {
            var instruction = program.instructions().get(pc);
            boolean combined = instruction.op() == Op.SUPERINSTRUCTION;
            int operand = combined ? 0 : instruction.operand();
            encoding.appendRow(code, pc, chosenTag[pc], operand);
        }
        code.append("    };\n");
        encoding.appendCipherState(code);
        emitSwitches(code, program.switches(), mba);
        code.append(exceptions.tables(program.instructions().size(), mba));
        appendConstants(code, program.constants(), mba);
        code.append("    ").append(word).append(" stack[").append(Math.max(1, stack)).append("], locals[")
            .append(Math.max(1, locals)).append("];\n");
        if (members.present()) code.append(members.setup(signature.instance()));
        code.append(arrays.setup(signature.arguments(), uncaught));
        if (signature.instance() && wide) code.append("    locals[0] = (uint64_t)(uintptr_t)self;\n");
        int slot = signature.firstArgumentSlot();
        for (int i = 0; i < signature.arguments().size(); i++) {
            Type argument = signature.arguments().get(i);
            code.append("    locals[").append(slot).append("] = ").append(argumentBits(argument, i)).append(";\n");
            slot += argument.getSize();
        }
        handlerDispatch.appendLocals(code);
        encoding.appendKeySetup(code, "program");
        code.append(decoy(mba, 0, false)).append(decoy(mba, 1, false));
        code.append("""
                unsigned sp = 0;
                for (unsigned pc = 0; pc < sizeof program / sizeof program[0];) {
            """);
        if (exceptions.present()) code.append("        unsigned fault_pc = pc;\n");
        encoding.appendKey(code);
        code.append("        const volatile uint32_t *encoded = program[pc++];\n")
            .append("        uint32_t opcode = ").append(encoding.header()).append(";\n");
        // Repeated dispatch can amortize decoding at the point of use. The
        // eager path keeps the simpler switch layout for short, acyclic methods.
        boolean eagerOperand = backwardTargets(program).isEmpty() && program.instructions().stream()
            .anyMatch(instruction -> instruction.op().jumps() || stackUsesDataOperand(instruction.op()));
        if (eagerOperand) code.append("        uint32_t operand = ").append(encoding.operand()).append(";\n");
        handlerDispatch.appendSwitch(code, "opcode");
        String decodeOperand = eagerOperand ? "operand" : encoding.operand();
        for (int n = 0; n < ordinaryTags; n++) {
            Op op = ops[n];
            if (!used.contains(op)) continue;
            handlerDispatch.appendHandler(code, tags[n]);
            if (decoyAt(mba, n)) code.append(decoy(mba, n + 7, true));
            if (op.stackPermutation()) {
                int maximum = stack - Math.max(0, op.pushes - op.pops);
                if (maximum < op.pops) throw new IllegalStateException("Permutation exceeds verified VM stack");
                code.append("if (sp < ").append(op.pops).append("U || sp > ").append(maximum)
                    .append("U) goto invalid_vm; ");
            }
            String body = switch (op) {
                case STATIC_MEMBER -> members.stackDispatch(stack, onFailure,
                    arrays.trackResult("stack[sp]"));
                case ARRAY_ACCESS -> arrays.stackDispatch(stack, onFailure);
                case RECLAIM_REFERENCES -> arrays.reclaim("locals", "stack", "operand", members.present());
                default -> dispatch(op, word, signature.result(), onFailure, decodeOperand, mba);
            };
            if (!eagerOperand && stackUsesDataOperand(op))
                code.append("{ uint32_t operand = ").append(decodeOperand).append("; ").append(body).append(" }\n");
            else code.append(body).append('\n');
        }
        for (var entry : aliasTags.entrySet()) {
            Op op = entry.getKey();
            int[] slots = entry.getValue();
            for (int i = 0; i < slots.length; i++) {
                handlerDispatch.appendHandler(code, tags[slots[i]]);
                String body = dispatch(op, word, signature.result(), onFailure, decodeOperand, mba ^ (ALIAS_SALT * (i + 1)));
                if (!eagerOperand && stackUsesDataOperand(op))
                    code.append("{ uint32_t operand = ").append(decodeOperand).append("; ").append(body).append(" }\n");
                else code.append(body).append('\n');
            }
        }
        for (int index = 0; index < superinstructions.size(); index++) {
            handlerDispatch.appendHandler(code, tags[ordinaryTags + index]);
            if (decoyAt(mba, ordinaryTags + index)) code.append(decoy(mba, ordinaryTags + index + 61, true));
            code.append("{\n");
            for (var instruction : superinstructions.get(index)) {
                // The same nonthrowing handler bodies serve both standalone and combined instructions.
                code.append("            do { const uint32_t operand = UINT32_C(")
                    .append(Integer.toUnsignedString(instruction.operand())).append("); (void)operand; ")
                    .append(dispatch(instruction.op(), word, signature.result(), onFailure, "operand", mba)).append(" } while (0);\n");
            }
            code.append("            break;\n        }\n");
        }
        for (int phantom : handlerDispatch.phantomTags()) {
            handlerDispatch.appendHandler(code, phantom);
            code.append(stackPhantom(mba, phantom)).append('\n');
        }
        return finishInterpreter(code, handlerDispatch, uncaught,
            exceptions.dispatch(members, arrays, uncaught, "stack[0]", "sp = 1;", mba));
    }

    private static int stackTagIndex(Instruction instruction, int ordinaryTags) {
        return instruction.op() == Op.SUPERINSTRUCTION ? ordinaryTags + instruction.operand() : instruction.op().ordinal();
    }

    private static String finishInterpreter(StringBuilder code, VmDispatch handlerDispatch, String uncaught,
                                            String exceptionDispatch) {
        handlerDispatch.appendSwitchEnd(code);
        return code.append(exceptionDispatch).append("""
                }
            invalid_vm: {
                jclass error = (*env)->FindClass(env, "java/lang/InternalError");
                if (error != NULL) {
                    (*env)->ThrowNew(env, error, "Invalid numeric VM state");
                    (*env)->DeleteLocalRef(env, error);
                }
                %s
            }
            }

            """.formatted(uncaught)).toString();
    }

    private static String failureReturn(char result) {
        return switch (result) {
            case 'V' -> "return;";
            case 'A' -> "return NULL;";
            default -> "return 0;";
        };
    }

    private static void emitSwitches(StringBuilder code, List<SwitchTable> switches, long mba) {
        if (switches.isEmpty()) return;
        int kk = swKk(mba), kc = swKc(mba), tk = swTk(mba), tc = swTc(mba), fk = swFk(mba), fc = swFc(mba);
        code.append("    static const volatile uint32_t switches[][4] = {\n");
        int offset = 0, s = 0;
        for (var table : switches) {
            int count = table.keys().length;
            boolean dense = count != 0 && (long)table.keys()[count - 1] - table.keys()[0] + 1 == count;
            int fallback = table.fallback() ^ (fk * (s + 1) ^ fc);
            code.append("        {").append(offset).append(", ").append(count)
                .append(", UINT32_C(").append(Integer.toUnsignedString(fallback)).append("), ").append(dense ? 1 : 0).append("},\n");
            offset += count;
            s++;
        }
        code.append("    };\n    static const volatile uint32_t cases[][2] = {\n");
        if (offset == 0) code.append("        {0, 0},\n");
        int row = 0;
        for (var table : switches)
            for (int i = 0; i < table.keys().length; i++) {
                int key = table.keys()[i] ^ (kk * (row + 1) ^ kc);
                int target = table.targets()[i] ^ (tk * (row + 1) ^ tc);
                code.append("        {UINT32_C(").append(Integer.toUnsignedString(key))
                    .append("), UINT32_C(").append(Integer.toUnsignedString(target)).append(")},\n");
                row++;
            }
        code.append("    };\n");
    }

    private static boolean usesDataOperand(Op op) {
        return switch (op) {
            case CONSTANT, FLOAT_CONSTANT, LONG_CONSTANT, DOUBLE_CONSTANT, INCREMENT,
                 SWITCH, STATIC_MEMBER, ARRAY_ACCESS, RECLAIM_REFERENCES -> true;
            default -> false;
        };
    }

    private static boolean stackUsesDataOperand(Op op) {
        return usesDataOperand(op) || localLoad(op) || localStore(op)
            || op == Op.LOAD_PAIR || op == Op.LOAD_PAIR_REVERSED;
    }

    private static String registerDispatch(Op op, char result, String onFailure, String right, long mba) {
        return switch (op) {
            case LOAD -> "registers[destination] = registers[lhs]; break;";
            case CONSTANT, FLOAT_CONSTANT -> "registers[destination] = immediate; break;";
            case LONG_CONSTANT, DOUBLE_CONSTANT -> "registers[destination] = " + constantLoad("immediate", mba) + "; break;";
            case INCREMENT -> "{ uint32_t left = (uint32_t)registers[destination], right = immediate; "
                + "registers[destination] = " + mbaExpr(Op.ADD, mba) + "; break; }";
            case ADD -> registerBinary("uint32_t", right, mbaExpr(Op.ADD, mba));
            case SUBTRACT -> registerBinary("uint32_t", right, mbaExpr(Op.SUBTRACT, mba));
            case MULTIPLY -> registerBinary("uint32_t", right, involve("left * right", false, mba, 1));
            case AND -> registerBinary("uint32_t", right, mbaExpr(Op.AND, mba));
            case OR -> registerBinary("uint32_t", right, mbaExpr(Op.OR, mba));
            case XOR -> registerBinary("uint32_t", right, mbaExpr(Op.XOR, mba));
            case SHIFT_LEFT -> registerBinary("uint32_t", right, involve("left << (right & 31U)", false, mba, 2));
            case SHIFT_RIGHT -> registerBinary("uint32_t", right, involve("sar_i(left, right & 31U)", false, mba, 3));
            case SHIFT_UNSIGNED -> registerBinary("uint32_t", right, involve("left >> (right & 31U)", false, mba, 4));
            case LONG_ADD -> registerBinary("uint64_t", right, mbaExpr(Op.LONG_ADD, mba));
            case LONG_SUBTRACT -> registerBinary("uint64_t", right, mbaExpr(Op.LONG_SUBTRACT, mba));
            case LONG_MULTIPLY -> registerBinary("uint64_t", right, involve("left * right", true, mba, 1));
            case LONG_AND -> registerBinary("uint64_t", right, mbaExpr(Op.LONG_AND, mba));
            case LONG_OR -> registerBinary("uint64_t", right, mbaExpr(Op.LONG_OR, mba));
            case LONG_XOR -> registerBinary("uint64_t", right, mbaExpr(Op.LONG_XOR, mba));
            case LONG_LEFT -> registerBinary("uint64_t", right, involve("left << (right & 63U)", true, mba, 2));
            case LONG_RIGHT -> registerBinary("uint64_t", right, involve("sar_j(left, (unsigned)(right & 63U))", true, mba, 3));
            case LONG_UNSIGNED -> registerBinary("uint64_t", right, involve("left >> (right & 63U)", true, mba, 4));
            case LONG_COMPARE -> registerBinary("uint64_t", right, longCompare());
            case DIVIDE -> registerDivision("/", null, onFailure);
            case REMAINDER -> registerDivision("%", null, onFailure);
            case LONG_DIVIDE -> registerDivision("/", "UINT64_C(9223372036854775808)", onFailure);
            case LONG_REMAINDER -> registerDivision("%", "0", onFailure);
            case NEGATE -> "registers[destination] = vm_bar_i(~(uint32_t)registers[lhs]) + 1U; break;";
            case LONG_NEGATE -> "registers[destination] = vm_bar_j(~registers[lhs]) + UINT64_C(1); break;";
            case TO_BYTE -> "registers[destination] = " + toByteExpr("registers[lhs]") + "; break;";
            case TO_CHAR -> "registers[destination] = " + toCharExpr("registers[lhs]") + "; break;";
            case TO_SHORT -> "registers[destination] = " + toShortExpr("registers[lhs]") + "; break;";
            case INT_TO_LONG -> "registers[destination] = vm_bar_j((uint64_t)(int64_t)bits_i(registers[lhs])); break;";
            case LONG_TO_INT -> "registers[destination] = vm_bar_i((uint32_t)registers[lhs]); break;";
            case RETURN -> returningInt(result, "registers[lhs]");
            case LONG_RETURN -> "return bits_j(registers[lhs]);";
            case FLOAT_RETURN -> "return bits_f(registers[lhs]);";
            case DOUBLE_RETURN -> "return bits_d(registers[lhs]);";
            case REF_RETURN -> "return (jobject)(uintptr_t)registers[lhs];";
            case VOID_RETURN -> "return;";
            case JUMP -> "pc = immediate; break;";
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
            case REF_NULL, REF_NON_NULL -> referenceBranch(op, "registers[lhs]", null, "immediate", "");
            case REF_EQ, REF_NE -> referenceBranch(op, "registers[lhs]", "registers[rhs]", "immediate", "");
            case SWITCH -> "{ uint32_t operand = immediate; " + switchDispatch("registers[lhs]", mba) + " }";
            default -> {
                if (!op.floating()) throw new IllegalStateException("Stack instruction remained after register lowering: " + op);
                yield "registers[destination] = " + floatingExpression(op, "registers[lhs]", "registers[rhs]") + "; break;";
            }
        };
    }

    private static String registerBinary(String type, String right, String expression) {
        return "{ " + type + " left = registers[lhs], right = " + right + "; registers[destination] = "
            + expression + "; break; }";
    }

    private static String registerDivision(String operator, String overflow, String onFailure) {
        boolean wide = overflow != null;
        String type = wide ? "jlong" : "int64_t";
        String bits = wide ? "bits_j" : "bits_i";
        String limit = wide ? "left == INT64_MIN && right == -1 ? " + overflow + " : " : "";
        String result = wide ? "uint64_t" : "uint32_t";
        return "{ " + type + " left = " + bits + "(registers[lhs]), right = " + bits + "(registers[rhs]); "
            + "if (" + divisorZero("right") + ") { arithmetic_error(env); " + onFailure + " } registers[destination] = "
            + limit + "(" + result + ")(left " + operator + " right); break; }";
    }

    // A barriered 64-bit signed difference of the two operands. Sign-extending to 64 bits means the
    // subtraction never overflows, so the sign bit is an exact signed comparison for every input, and
    // the volatile barrier stops the compiler from folding it back into a plain relational operator.
    private static String cmpDiff(String a, String b) {
        return "vm_bar_j((uint64_t)((int64_t)(" + a + ") - (int64_t)(" + b + ")))";
    }

    /** An integer branch condition expressed through the sign bit of a barriered difference. */
    private static String cmpCondition(String operator, String left, String right) {
        String forward = cmpDiff(left, right), reverse = cmpDiff(right, left);
        return switch (operator) {
            case "<"  -> "(" + forward + " >> 63)";
            case ">=" -> "((" + forward + " >> 63) ^ UINT64_C(1))";
            case ">"  -> "(" + reverse + " >> 63)";
            case "<=" -> "((" + reverse + " >> 63) ^ UINT64_C(1))";
            case "!=" -> "((" + forward + " | (UINT64_C(0) - " + forward + ")) >> 63)";
            case "==" -> "(((" + forward + " | (UINT64_C(0) - " + forward + ")) >> 63) ^ UINT64_C(1))";
            default -> throw new IllegalStateException("Unexpected comparison operator: " + operator);
        };
    }

    // lcmp as the two barriered 128-bit sign bits that encode a > b and a < b, so the long comparison
    // operators do not appear. Widening to 128 bits keeps the subtraction exact for every int64 input.
    private static String longCompare() {
        String a = "(__int128)bits_j(left)", b = "(__int128)bits_j(right)";
        String greater = "vm_bar_j((uint64_t)((unsigned __int128)(" + b + " - " + a + ") >> 127))";
        String less = "vm_bar_j((uint64_t)((unsigned __int128)(" + a + " - " + b + ") >> 127))";
        return "(uint32_t)(" + greater + " - " + less + ")";
    }

    private static String registerBranch(String operator, boolean pair) {
        String right = pair ? "bits_i(registers[rhs])" : "0";
        return "if (" + cmpCondition(operator, "bits_i(registers[lhs])", right) + ") pc = immediate; break;";
    }

    private static String referenceBranch(Op op, String left, String right, String target, String drop) {
        String condition = right == null ? "(jobject)(uintptr_t)" + left + " == NULL"
            : "(*env)->IsSameObject(env, (jobject)(uintptr_t)" + left + ", (jobject)(uintptr_t)" + right + ")";
        if (op == Op.REF_NON_NULL || op == Op.REF_NE) condition = "!(" + condition + ")";
        return "{ if (" + condition + ") pc = " + target + "; " + drop + "break; }";
    }

    private static String switchDispatch(String key, long mba) {
        int kk = swKk(mba), kc = swKc(mba), tk = swTk(mba), tc = swTc(mba), fk = swFk(mba), fc = swFc(mba);
        return """
            {
                jint key = bits_i(%s);
                unsigned low = switches[operand][0];
                unsigned count = switches[operand][1];
                pc = switches[operand][2] ^ (%FALLBACK%);
                if (switches[operand][3]) {
                    uint32_t index = (uint32_t)key - (cases[low][0] ^ (%KEY_LOW%));
                    if (index < count) pc = cases[low + index][1] ^ (%TARGET_DENSE%);
                    break;
                }
                unsigned high = low + count;
                while (low < high) {
                    unsigned mid = low + (high - low) / 2;
                    jint candidate = bits_i(cases[mid][0] ^ (%KEY_MID%));
                    if (candidate == key) { pc = cases[mid][1] ^ (%TARGET_MID%); break; }
                    if (candidate < key) low = mid + 1;
                    else high = mid;
                }
                break;
            }"""
            .replace("%s", key)
            .replace("%FALLBACK%", swMask(fk, fc, "operand"))
            .replace("%KEY_LOW%", swMask(kk, kc, "low"))
            .replace("%KEY_MID%", swMask(kk, kc, "mid"))
            .replace("%TARGET_DENSE%", swMask(tk, tc, "(low + index)"))
            .replace("%TARGET_MID%", swMask(tk, tc, "mid"));
    }

    private static String dispatch(Op op, String word, char result, String onFailure, String target, long mba) {
        return switch (op) {
            case LOAD, LONG_LOAD, FLOAT_LOAD, DOUBLE_LOAD -> "stack[sp++] = locals[operand]; break;";
            case STORE, LONG_STORE, FLOAT_STORE, DOUBLE_STORE -> "locals[operand] = stack[--sp]; break;";
            case CONSTANT, FLOAT_CONSTANT -> "stack[sp++] = operand; break;";
            case INCREMENT -> "{ uint32_t left = (uint32_t)locals[operand & 65535U], right = sar_i(operand, 16U); "
                + "locals[operand & 65535U] = " + mbaExpr(Op.ADD, mba) + "; break; }";
            case ADD -> binary(mbaExpr(Op.ADD, mba));
            case SUBTRACT -> binary(mbaExpr(Op.SUBTRACT, mba));
            case MULTIPLY -> binary(involve("left * right", false, mba, 1));
            case DIVIDE -> division("/", onFailure);
            case REMAINDER -> division("%", onFailure);
            case AND -> binary(mbaExpr(Op.AND, mba));
            case OR -> binary(mbaExpr(Op.OR, mba));
            case XOR -> binary(mbaExpr(Op.XOR, mba));
            case SHIFT_LEFT -> binary(involve("left << (right & 31U)", false, mba, 2));
            case SHIFT_RIGHT -> binary(involve("sar_i(left, right & 31U)", false, mba, 3));
            case SHIFT_UNSIGNED -> binary(involve("left >> (right & 31U)", false, mba, 4));
            case NEGATE -> "stack[sp - 1] = vm_bar_i(~(uint32_t)stack[sp - 1]) + 1U; break;";
            case TO_BYTE -> "stack[sp - 1] = " + toByteExpr("stack[sp - 1]") + "; break;";
            case TO_CHAR -> "stack[sp - 1] = " + toCharExpr("stack[sp - 1]") + "; break;";
            case TO_SHORT -> "stack[sp - 1] = " + toShortExpr("stack[sp - 1]") + "; break;";
            case NOP -> "break;";
            case POP -> "sp--; break;";
            case POP2 -> "sp -= 2; break;";
            case SWAP -> "{ " + word + " top = stack[sp - 1]; stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = top; break; }";
            case DUP, DUP_X1, DUP_X2 -> duplicate(1, op.pops, word);
            case DUP2, DUP2_X1, DUP2_X2 -> duplicate(2, op.pops, word);
            case RETURN -> returningInt(result, "stack[sp - 1]");
            case VOID_RETURN -> "return;";
            case JUMP -> "pc = " + target + "; break;";
            case EQ_ZERO -> branch("==", false, target);
            case NE_ZERO -> branch("!=", false, target);
            case LT_ZERO -> branch("<", false, target);
            case GE_ZERO -> branch(">=", false, target);
            case GT_ZERO -> branch(">", false, target);
            case LE_ZERO -> branch("<=", false, target);
            case EQ -> branch("==", true, target);
            case NE -> branch("!=", true, target);
            case LT -> branch("<", true, target);
            case GE -> branch(">=", true, target);
            case GT -> branch(">", true, target);
            case LE -> branch("<=", true, target);
            case REF_NULL, REF_NON_NULL -> referenceBranch(op, "stack[sp - 1]", null, target, "sp--; ");
            case REF_EQ, REF_NE -> referenceBranch(op, "stack[sp - 2]", "stack[sp - 1]", target, "sp -= 2; ");
            case LOAD_PAIR -> "stack[sp++] = locals[operand & 255U]; stack[sp++] = locals[operand >> 8]; break;";
            case LOAD_PAIR_REVERSED -> "stack[sp++] = locals[operand >> 8]; stack[sp++] = locals[operand & 255U]; break;";
            case LONG_CONSTANT, DOUBLE_CONSTANT -> "stack[sp++] = " + constantLoad("operand", mba) + "; break;";
            case LONG_RETURN -> "return bits_j(stack[sp - 1]);";
            case FLOAT_RETURN -> "return bits_f(stack[sp - 1]);";
            case DOUBLE_RETURN -> "return bits_d(stack[sp - 1]);";
            case REF_RETURN -> "return (jobject)(uintptr_t)stack[sp - 1];";
            case LONG_ADD -> longBinary(mbaExpr(Op.LONG_ADD, mba));
            case LONG_SUBTRACT -> longBinary(mbaExpr(Op.LONG_SUBTRACT, mba));
            case LONG_MULTIPLY -> longBinary(involve("left * right", true, mba, 1));
            case LONG_DIVIDE -> longDivision("/", "UINT64_C(9223372036854775808)", onFailure);
            case LONG_REMAINDER -> longDivision("%", "0", onFailure);
            case LONG_AND -> longBinary(mbaExpr(Op.LONG_AND, mba));
            case LONG_OR -> longBinary(mbaExpr(Op.LONG_OR, mba));
            case LONG_XOR -> longBinary(mbaExpr(Op.LONG_XOR, mba));
            case LONG_LEFT -> longBinary(involve("left << (right & 63U)", true, mba, 2));
            case LONG_RIGHT -> longBinary(involve("sar_j(left, (unsigned)(right & 63U))", true, mba, 3));
            case LONG_UNSIGNED -> longBinary(involve("left >> (right & 63U)", true, mba, 4));
            case LONG_NEGATE -> "stack[sp - 1] = vm_bar_j(~stack[sp - 1]) + UINT64_C(1); break;";
            case LONG_COMPARE -> longBinary(longCompare());
            case INT_TO_LONG -> "stack[sp - 1] = vm_bar_j((uint64_t)(int64_t)bits_i(stack[sp - 1])); break;";
            case LONG_TO_INT -> "stack[sp - 1] = vm_bar_i((uint32_t)stack[sp - 1]); break;";
            case SWITCH -> switchDispatch("stack[--sp]", mba);
            default -> op.pops == 1
                ? "stack[sp - 1] = " + floatingExpression(op, "stack[sp - 1]", null) + "; break;"
                : longBinary(floatingExpression(op, "left", "right"));
        };
    }

    // Decoy handler bodies are drawn from the same generators as the live handlers (mbaExpr / involve,
    // the real left/right binding and the real register- and sp-relative access) so a static reader
    // cannot cluster the phantoms by a shared template and discard them in one pass, as it could when
    // every decoy was the same expression with only a different constant. No program row ever carries a
    // phantom tag, so these never execute; only their compiled shape has to pass for a real handler.
    private static String registerPhantom(long mba, int tag, boolean wide) {
        long salt = (mba ^ (tag * 0x9e3779b97f4a7c15L)) * 0xc2b2ae3d27d4eb4fL;
        String type = wide ? "uint64_t" : "uint32_t";
        Op[] pool = wide
            ? new Op[] {Op.LONG_ADD, Op.LONG_SUBTRACT, Op.LONG_AND, Op.LONG_OR, Op.LONG_XOR}
            : new Op[] {Op.ADD, Op.SUBTRACT, Op.AND, Op.OR, Op.XOR};
        int shape = (int) Long.remainderUnsigned(salt >>> 1, pool.length + 3);
        String expr = shape < pool.length ? mbaExpr(pool[shape], salt)
            : switch (shape - pool.length) {
                case 0 -> involve("left * right", wide, salt, 1);
                case 1 -> involve(wide ? "left << (right & 63U)" : "left << (right & 31U)", wide, salt, 2);
                default -> involve(wide ? "sar_j(left, (unsigned)(right & 63U))" : "sar_i(left, right & 31U)", wide, salt, 3);
            };
        return "{ " + type + " left = registers[lhs], right = registers[rhs]; registers[destination] = "
            + expr + "; break; }";
    }

    private static String stackPhantom(long mba, int tag) {
        long salt = (mba ^ (tag * 0x9e3779b97f4a7c15L)) * 0xc2b2ae3d27d4eb4fL;
        Op[] pool = {Op.ADD, Op.SUBTRACT, Op.AND, Op.OR, Op.XOR};
        int shape = (int) Long.remainderUnsigned(salt >>> 1, pool.length + 2);
        if (shape == pool.length + 1)
            // A unary narrowing body, matching the shape of the real conversion handlers.
            return "stack[sp - 1] = " + toByteExpr("stack[sp - 1]") + "; break;";
        String expr = shape < pool.length ? mbaExpr(pool[shape], salt) : involve("left * right", false, salt, 1);
        return "{ uint32_t right = stack[sp - 1]; uint32_t left = stack[sp - 2]; stack[sp - 1] = "
            + expr + "; break; }";
    }

    // Integer narrowing without a readable mask or helper call: shift the low byte or
    // half-word to the top and back through an optimization barrier, so the result is the
    // exact sign- or zero-extended value but clang cannot fold it to a plain and/movsx.
    private static String toByteExpr(String word) {
        return "sar_i(vm_bar_i((uint32_t)" + word + " << 24U), 24U)";
    }

    private static String toShortExpr(String word) {
        return "sar_i(vm_bar_i((uint32_t)" + word + " << 16U), 16U)";
    }

    private static String toCharExpr(String word) {
        return "(vm_bar_i((uint32_t)" + word + " << 16U) >> 16U)";
    }

    private static String returningInt(char descriptor, String value) {
        String interpreted = "bits_i(" + value + ")";
        String narrowed = switch (descriptor) {
            case 'Z' -> "(jboolean)((uint32_t)" + value + " & 1U)";
            case 'B' -> "(jbyte)" + toByteExpr(value);
            case 'C' -> "(jchar)" + toCharExpr(value);
            case 'S' -> "(jshort)" + toShortExpr(value);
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

    // fcmpl/fcmpg without the readable "< ? -1 : > ? 1 : == ? 0 : fallback" ladder. The ordered
    // result is the barriered difference of the greater-than and less-than predicates, which is
    // -1, 1 or 0 for every ordered pair and 0 for +0 vs -0 (IEEE equal); a NaN on either side is
    // detected by self-inequality and overrides to the unordered fallback (+1 for g, -1 for l).
    // This keeps the exact IEEE comparison semantics, including NaN and signed zero, without any
    // sign-bit reinterpretation that would mishandle them.
    private static String floatingComparison(String left, String right, boolean unorderedGreat) {
        String ordered = "vm_bar_i((uint32_t)((jint)(" + left + " > " + right + ") - (jint)(" + left + " < " + right + ")))";
        String unordered = "(" + left + " != " + left + ") | (" + right + " != " + right + ")";
        return "(uint32_t)((" + unordered + ") ? " + (unorderedGreat ? "1" : "-1") + " : (jint)" + ordered + ")";
    }

    private static String branch(String operator, boolean pair, String target) {
        if (!pair) return "{ jint value = bits_i(stack[--sp]); "
            + "if (" + cmpCondition(operator, "value", "0") + ") pc = " + target + "; break; }";
        return "{ jint right = bits_i(stack[--sp]); jint left = bits_i(stack[--sp]); "
            + "if (" + cmpCondition(operator, "left", "right") + ") pc = " + target + "; break; }";
    }

    /**
     * Rewrites an add/subtract/bitwise handler as a mixed boolean-arithmetic (MBA) identity that is
     * exact over fixed-width two's-complement integers but no longer reads as its plain operator. Each
     * intermediate is passed through {@code vm_bar_i}/{@code vm_bar_j} so the native compiler cannot fold
     * the identity back. The form is chosen per method from the seed, so every build differs. Non-MBA
     * operators never reach this method.
     */
    private static String mbaExpr(Op op, long mba) {
        boolean wide = op.wide();
        String bar = wide ? "vm_bar_j" : "vm_bar_i";
        String two = wide ? "UINT64_C(2)" : "2U";
        String one = wide ? "UINT64_C(1)" : "1U";
        int base = op.ordinal() * 4;
        String and = mbaLeaf('&', wide, mba, base + 1);
        String or = mbaLeaf('|', wide, mba, base + 2);
        String xor = mbaLeaf('^', wide, mba, base + 3);
        // Each arm is an exact identity over modular (wrap-around) unsigned arithmetic; the pick is
        // taken modulo the arm count so a wider pool only enlarges the space of handler shapes a
        // devirtualizer must recognise, never changes the computed value. The complement forms
        // (case 3+) use that ~x == -x - 1 so, e.g., left - ~right - 1 == left + right (mod 2^n).
        return switch (op) {
            case ADD, LONG_ADD -> switch (mbaPick(mba, op.ordinal(), 5)) {
                case 0 -> xor + " + " + two + " * " + and;
                case 1 -> or + " + " + and;
                case 2 -> two + " * " + or + " - " + xor;
                case 3 -> "left - " + bar + "(~right) - " + one;
                default -> "right - " + bar + "(~left) - " + one;
            };
            case SUBTRACT, LONG_SUBTRACT -> switch (mbaPick(mba, op.ordinal(), 4)) {
                case 0 -> xor + " - " + two + " * " + bar + "(~left & right)";
                case 1 -> bar + "(left & ~right) - " + bar + "(~left & right)";
                case 2 -> bar + "(left ^ ~right) + " + two + " * " + bar + "(left & ~right) + " + one;
                default -> "left + " + bar + "(~right) + " + one;
            };
            case AND, LONG_AND -> switch (mbaPick(mba, op.ordinal(), 4)) {
                case 0 -> or + " - " + xor;
                case 1 -> "~" + bar + "(~left | ~right)";
                case 2 -> "right - " + bar + "(~left & right)";
                default -> "left - " + bar + "(left & ~right)";
            };
            case OR, LONG_OR -> switch (mbaPick(mba, op.ordinal(), 4)) {
                case 0 -> and + " + " + xor;
                case 1 -> "~" + bar + "(~left & ~right)";
                case 2 -> "left + " + bar + "(~left & right)";
                default -> "right + " + bar + "(left & ~right)";
            };
            case XOR, LONG_XOR -> switch (mbaPick(mba, op.ordinal(), 4)) {
                case 0 -> or + " - " + and;
                case 1 -> bar + "(left & ~right) | " + bar + "(~left & right)";
                case 2 -> "left + right - " + two + " * " + and;
                default -> bar + "(left & ~right) + " + bar + "(~left & right)";
            };
            default -> throw new IllegalStateException("No MBA rewrite for VM operation: " + op);
        };
    }

    /**
     * A barriered {@code left & right} / {@code left | right} / {@code left ^ right} leaf, expanded one MBA
     * level deeper about half the time (chosen from the key) so the handler's mixed boolean-arithmetic has
     * varying depth instead of a single recognizable layer. Both layers are exact and barriered.
     */
    private static String mbaLeaf(char opc, boolean wide, long mba, int salt) {
        String bar = wide ? "vm_bar_j" : "vm_bar_i";
        long h = (mba ^ (salt * 0x9e3779b97f4a7c15L)) * 0xff51afd7ed558ccdL;
        if ((h >>> 63) == 0) return bar + "(left " + opc + " right)";
        return switch (opc) {
            case '&' -> bar + "(" + bar + "(left | right) - " + bar + "(left ^ right))";
            case '|' -> bar + "(" + bar + "(left & right) + " + bar + "(left ^ right))";
            default -> bar + "(" + bar + "(left | right) - " + bar + "(left & right))";
        };
    }

    private static int mbaPick(long mba, int salt, int count) {
        long h = (mba ^ (salt * 0x9e3779b97f4a7c15L)) * 0xc2b2ae3d27d4eb4fL;
        return (int) Long.remainderUnsigned(h >>> 1, count);
    }

    /**
     * Wraps an exact result in a per-method barriered identity so the operator stays hidden in handlers
     * that have no cheap MBA identity (multiply and the shifts). One of five forms is chosen from the key:
     * {@code (x ^ K) ^ K}, {@code (x + K) - K}, {@code (x - K) + K}, the double complement {@code ~(~x)},
     * or the nested subtraction {@code K - (K - x)}. The barrier stops the native compiler from
     * cancelling the wrapper back to {@code x}.
     */
    private static String involve(String expr, boolean wide, long mba, int salt) {
        String bar = wide ? "vm_bar_j" : "vm_bar_i";
        long k = (mba ^ (salt * 0x9e3779b97f4a7c15L)) * 0xc2b2ae3d27d4eb4fL;
        String kc = wide ? "UINT64_C(" + Long.toUnsignedString(k) + ")" : Integer.toUnsignedString((int) k) + "U";
        return switch ((int) Long.remainderUnsigned(k >>> 1, 5)) {
            case 0 -> bar + "((" + expr + ") ^ " + kc + ") ^ " + kc;
            case 1 -> bar + "((" + expr + ") + " + kc + ") - " + kc;
            case 2 -> bar + "((" + expr + ") - " + kc + ") + " + kc;
            case 3 -> "~" + bar + "(~(" + expr + "))";
            default -> bar + "(" + kc + " - " + bar + "(" + kc + " - (" + expr + ")))";
        };
    }

    /**
     * Emits one decoy: an {@code if} interleaved between handlers whose condition reads the running decoy
     * state ({@code vm_decoy}), which starts at zero and changes as earlier decoys fire, so the branch
     * genuinely varies at run time instead of being a constant opaque predicate a native compiler or an
     * SMT solver folds to a dead branch on sight. Both the guarded body and the sink it writes live in
     * {@code vm_decoy}, a volatile array declared {@code __attribute__((unused))} that the method result
     * never reads: the volatile write stops link-time pruning, and because nothing observes the array
     * either outcome of the branch is behaviour-preserving, which frees the predicate to be a real-looking
     * condition rather than a disguised constant. The predicate shape, its constants and the body are all
     * drawn from the key, so no two decoys share a shape and the class cannot be filtered by one signature.
     * When {@code state} is set (decoys placed inside the dispatch loop) the body also folds in the live
     * {@code sp} and {@code pc}, so it reads like real handler work; it still only touches the sink.
     */
    private static String decoy(long key, int salt, boolean state) {
        long h = (key ^ (salt * 0x9e3779b97f4a7c15L)) * 0xff51afd7ed558ccdL;
        String d1 = Integer.toUnsignedString((int) (h * 0x9e3779b9L) | 1) + "U";
        String d2 = Integer.toUnsignedString((int) (h >>> 12) | 1) + "U";
        String d3 = Integer.toUnsignedString((int) (h >>> 20)) + "U";
        String d4 = Integer.toUnsignedString((int) (h >>> 28) | 1) + "U";
        String g = "vm_decoy[" + (h & 7) + "]";
        // The predicate reads the running decoy state, which starts at zero and changes as earlier
        // decoys fire, so it genuinely varies at run time instead of being a constant opaque
        // predicate a solver folds to a dead branch. Either outcome only touches the isolated
        // volatile sink the method result never reads, so the branch is behaviour-preserving
        // whichever way it goes. The shape varies per method and per decoy by key and salt.
        String pred = switch ((int) ((((key * 0xc2b2ae3d27d4eb4fL) >>> 5) + salt) % 10)) {
            case 0 -> "(vm_bar_i(" + g + " * " + d1 + ") & 6U) >= 4U";
            case 1 -> "((vm_bar_i(" + g + " + " + d2 + ") >> 3) & 5U) == 1U";
            case 2 -> "(vm_bar_i((" + g + " ^ " + d3 + ") * " + d1 + ") & 12U) != 0U";
            case 3 -> "((vm_bar_i(" + g + " * " + g + " + " + d2 + ") >> 2) & 3U) > 1U";
            case 4 -> "(vm_bar_i(" + g + " - " + d1 + ") & 9U) == 8U";
            case 5 -> "((vm_bar_i(" + g + " | " + d3 + ") + " + d2 + ") & 7U) < 3U";
            case 6 -> "(vm_bar_i((" + g + " + " + d1 + ") * " + d4 + ") & 20U) == 16U";
            case 7 -> "((vm_bar_i(" + g + " ^ " + d4 + ") >> 4) & 3U) == 2U";
            case 8 -> "(vm_bar_i(" + g + " * " + d3 + " + " + d4 + ") & 24U) > 8U";
            default -> "((vm_bar_i((" + g + " | " + d1 + ") - " + d2 + ") + " + d4 + ") & 15U) < 5U";
        };
        String s = "vm_decoy[" + ((h >>> 8) & 7) + "]";
        String a = state ? "(" + s + " ^ (uint32_t)sp ^ (uint32_t)pc)" : s;
        String body = switch ((int) ((h >>> 2) & 7)) {
            case 0 -> s + " += vm_bar_i(" + a + " ^ " + d1 + ") * " + d2;
            case 1 -> s + " ^= vm_bar_i(" + a + " + " + d1 + ") - " + d2;
            case 2 -> s + " = vm_bar_i(" + a + " * " + d1 + ") ^ " + d2;
            case 3 -> s + " -= vm_bar_i(" + a + " | " + d1 + ") + " + d2;
            case 4 -> s + " += vm_bar_i(" + a + " - " + d2 + ") ^ " + d4;
            case 5 -> s + " ^= vm_bar_i(" + a + " * " + d4 + ") + " + d1;
            case 6 -> s + " = vm_bar_i((" + a + " ^ " + d4 + ") + " + d2 + ") * " + d1;
            default -> s + " += vm_bar_i(" + a + " + " + d4 + ") ^ " + d2;
        };
        return "        if (" + pred + ") " + body + ";\n";
    }

    /** True for roughly half the handlers (by key and opcode index) that receive an interleaved decoy.
     * Raised from one-in-three: more handlers carry an opaque-predicate-guarded dead path, so the ratio of
     * decoy-bearing to plain handlers is less informative and more of the interpreter is junk a reader
     * must prove dead. Which handlers are chosen still varies per build by key, so the set is not fixed. */
    private static boolean decoyAt(long key, int index) {
        long h = (key ^ ((index + 1) * 0x9e3779b97f4a7c15L)) * 0xc2b2ae3d27d4eb4fL;
        return (h >>> 61) % 2 == 0;
    }

    // The long/double constant pool is stored masked, not in the clear: each slot is xored with a
    // per-method keystream value so no literal is readable in the binary's data. The load handlers
    // recompute the mask from the runtime slot index, which the compiler cannot fold away.
    private static long constantK1(long mba) {
        return (mba * 0x9e3779b97f4a7c15L) | 1L;
    }

    private static long constantK2(long mba) {
        return (mba ^ 0xc2b2ae3d27d4eb4fL) * 0xff51afd7ed558ccdL;
    }

    private static void appendConstants(StringBuilder code, List<Long> constants, long mba) {
        if (constants.isEmpty()) return;
        long k1 = constantK1(mba), k2 = constantK2(mba);
        code.append("    static const volatile uint64_t constants[] = {\n");
        for (int i = 0; i < constants.size(); i++) {
            long masked = constants.get(i) ^ (k1 * ((long) i + 1L) ^ k2);
            code.append("        UINT64_C(").append(Long.toUnsignedString(masked)).append("),\n");
        }
        code.append("    };\n");
    }

    /** The decrypting load of a masked long/double constant at runtime slot {@code idx}. */
    private static String constantLoad(String idx, long mba) {
        String k1 = "UINT64_C(" + Long.toUnsignedString(constantK1(mba)) + ")";
        String k2 = "UINT64_C(" + Long.toUnsignedString(constantK2(mba)) + ")";
        return "constants[" + idx + "] ^ (" + k1 + " * ((uint64_t)" + idx + " + 1U) ^ " + k2 + ")";
    }

    // Per-method masks for the switch tables: case keys, case targets and the per-table fallback target
    // are each stored xored with K*(row+1)^C so neither the switched values nor the control-flow targets
    // appear in the clear. The dispatcher decrypts with the runtime row/table index, which cannot fold.
    private static int swKk(long mba) { return (int) ((mba * 0x9e3779b1L) | 1L); }
    private static int swKc(long mba) { return (int) (mba >>> 11); }
    private static int swTk(long mba) { return (int) ((mba * 0x85ebca77L) | 1L); }
    private static int swTc(long mba) { return (int) (mba >>> 23); }
    private static int swFk(long mba) { return (int) ((mba * 0xc2b2ae3dL) | 1L); }
    private static int swFc(long mba) { return (int) (mba >>> 5); }

    /** C expression {@code K * (idx + 1U) ^ C} for a switch-table mask, with baked unsigned constants. */
    private static String swMask(int k, int c, String idx) {
        return "UINT32_C(" + Integer.toUnsignedString(k) + ") * (" + idx + " + 1U) ^ UINT32_C(" + Integer.toUnsignedString(c) + ")";
    }

    private static String binary(String expression) {
        return "{ uint32_t right = stack[--sp]; uint32_t left = stack[sp - 1]; stack[sp - 1] = "
            + expression + "; break; }";
    }

    // The divisor zero-test, expressed through the sign bit of (right | -right), which is set for every
    // value but zero. Barriered so the native compiler cannot fold it back to a plain right == 0, which
    // would re-expose the division handlers as a clean, recognizable landmark among the obfuscated ones.
    // Unsigned negation keeps it exact and defined for every operand, INT64_MIN included.
    private static String divisorZero(String var) {
        return "(vm_bar_j((uint64_t)(" + var + ") | (UINT64_C(0) - (uint64_t)(" + var + "))) >> 63) == 0U";
    }

    private static String division(String operator, String onFailure) {
        // Widen signed operands before division so Integer.MIN_VALUE / -1 can wrap in uint32_t.
        return "{ int64_t right = bits_i(stack[--sp]); int64_t left = bits_i(stack[sp - 1]); "
            + "if (" + divisorZero("right") + ") { arithmetic_error(env); " + onFailure + " } "
            + "stack[sp - 1] = (uint32_t)(left " + operator + " right); break; }";
    }

    private static String longBinary(String expression) {
        return "{ uint64_t right = stack[--sp]; uint64_t left = stack[sp - 1]; stack[sp - 1] = "
            + expression + "; break; }";
    }

    private static String longDivision(String operator, String overflow, String onFailure) {
        return "{ jlong right = bits_j(stack[--sp]); jlong left = bits_j(stack[sp - 1]); "
            + "if (" + divisorZero("right") + ") { arithmetic_error(env); " + onFailure + " } "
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
