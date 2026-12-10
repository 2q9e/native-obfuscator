package dev.nativeobfuscator.translate;

import dev.nativeobfuscator.translate.MethodCompiler.Compilation;
import dev.nativeobfuscator.translate.MethodCompiler.Unsupported;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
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
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import static org.objectweb.asm.Opcodes.*;

/** Emits a bounded interpreter for static integer methods. */
public final class IntegerVm {
    private static final int MAX_TREE_NODES = 1024;
    private static final int MAX_INSTRUCTIONS = 256;
    private static final int MAX_STACK = 64;
    private static final int MAX_LOCALS = 64;

    private enum Op {
        LOAD(0, 1), STORE(1, 0), CONSTANT(0, 1),
        ADD(2, 1), SUBTRACT(2, 1), MULTIPLY(2, 1), AND(2, 1), OR(2, 1), XOR(2, 1),
        SHIFT_LEFT(2, 1), SHIFT_RIGHT(2, 1), SHIFT_UNSIGNED(2, 1), NEGATE(1, 1), RETURN(1, 0),
        DIVIDE(2, 1), REMAINDER(2, 1), INCREMENT(0, 0), TO_BYTE(1, 1), TO_CHAR(1, 1), TO_SHORT(1, 1),
        NOP(0, 0), POP(1, 0), POP2(2, 0), SWAP(2, 2),
        DUP(1, 2), DUP_X1(2, 3), DUP_X2(3, 4), DUP2(2, 4), DUP2_X1(3, 5), DUP2_X2(4, 6),
        JUMP(0, 0), EQ_ZERO(1, 0), NE_ZERO(1, 0), LT_ZERO(1, 0), GE_ZERO(1, 0), GT_ZERO(1, 0), LE_ZERO(1, 0),
        EQ(2, 0), NE(2, 0), LT(2, 0), GE(2, 0), GT(2, 0), LE(2, 0);

        final int pops;
        final int pushes;

        Op(int pops, int pushes) {
            this.pops = pops;
            this.pushes = pushes;
        }
    }

    private record Instruction(Op op, int operand) {}
    private record State(int depth, long initialized) {}

    private IntegerVm() {}

    public static Compilation compile(ClassNode owner, MethodNode method, String symbol, long seed) throws Unsupported {
        if (method == null || method.name == null || method.name.isEmpty() || method.name.startsWith("<")
            || (method.access & ACC_STATIC) == 0
            || (method.access & (ACC_ABSTRACT | ACC_NATIVE | ACC_SYNCHRONIZED)) != 0)
            throw new Unsupported("integer VM requires an ordinary static, unsynchronized bytecode method");
        if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty())
            throw new Unsupported("integer VM does not support exception handlers");

        int parameters = parameterCount(method.desc);
        if (method.instructions == null || method.maxStack < 0 || method.maxStack > MAX_STACK
            || method.maxLocals < parameters || method.maxLocals > MAX_LOCALS)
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

        var program = new ArrayList<Instruction>(source.size());
        for (var insn : source) program.add(decode(insn, method.maxLocals, labels, source.size()));
        int peak = verify(program, source, parameters, method.maxStack);
        return new Compilation(emit(symbol, seed, parameters, method.maxLocals, peak, program), List.of());
    }

    private static int verify(List<Instruction> program, List<AbstractInsnNode> source, int parameters, int maxStack)
        throws Unsupported {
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
            if (op.ordinal() >= Op.JUMP.ordinal()) merge(states, pending, insn.operand(), next);
            if (op != Op.JUMP) merge(states, pending, pc + 1, next);
        }
        if (!returned) throw new Unsupported("integer VM requires a reachable IRETURN");
        if (Arrays.stream(states).anyMatch(state -> state == null))
            throw new Unsupported("integer VM contains unreachable instructions");
        return peak;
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

    private static int parameterCount(String descriptor) throws Unsupported {
        if (descriptor == null || !descriptor.startsWith("(") || !descriptor.endsWith(")I"))
            throw new Unsupported("integer VM requires an (I...)I descriptor");
        int parameters = descriptor.length() - 3;
        if (parameters > MAX_LOCALS) throw new Unsupported("integer VM parameter limit exceeded");
        for (int i = 1; i <= parameters; i++) {
            if (descriptor.charAt(i) != 'I') throw new Unsupported("integer VM requires an (I...)I descriptor");
        }
        return parameters;
    }

    private static Instruction decode(AbstractInsnNode insn, int locals, Map<LabelNode, Integer> labels, int size)
        throws Unsupported {
        int opcode = insn.getOpcode();
        return switch (opcode) {
            case ILOAD, ISTORE -> {
                if (!(insn instanceof VarInsnNode local) || local.var < 0 || local.var >= locals)
                    throw new Unsupported("invalid integer VM local index");
                yield new Instruction(opcode == ILOAD ? Op.LOAD : Op.STORE, local.var);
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
                if (!(insn instanceof LdcInsnNode literal) || !(literal.cst instanceof Integer value))
                    throw new Unsupported("integer VM LDC requires an integer constant");
                yield new Instruction(Op.CONSTANT, value);
            }
            case ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5 ->
                simple(insn, Op.CONSTANT, opcode - ICONST_0);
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
                Integer target = labels.get(jump.label);
                if (target == null || target >= size) throw new Unsupported("invalid integer VM jump target");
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

    private static String emit(String symbol, long seed, int parameters, int locals, int stack,
                               List<Instruction> instructions) {
        Op[] ops = Op.values();
        int[] tags = opcodeTags(ops.length, seed ^ symbol.hashCode());
        var code = new StringBuilder("static jint JNICALL ").append(symbol).append("(JNIEnv *env, jclass self");
        for (int i = 0; i < parameters; i++) code.append(", jint a").append(i);
        code.append(") {\n    (void)env; (void)self;\n")
            // Volatile reads preserve the interpreter dispatch under native optimization.
            .append("    static const volatile uint32_t program[][2] = {\n");
        for (var instruction : instructions) {
            code.append("        {").append(tags[instruction.op().ordinal()]).append("U, UINT32_C(")
                .append(Integer.toUnsignedString(instruction.operand())).append(")},\n");
        }
        code.append("    };\n    uint32_t stack[").append(stack).append("], locals[")
            .append(Math.max(1, locals)).append("];\n");
        for (int i = 0; i < parameters; i++) {
            code.append("    locals[").append(i).append("] = (uint32_t)a").append(i).append(";\n");
        }
        code.append("""
                unsigned sp = 0;
                for (unsigned pc = 0; pc < sizeof program / sizeof program[0];) {
                    uint32_t opcode = program[pc][0];
                    uint32_t operand = program[pc][1];
                    pc++;
                    switch (opcode) {
            """);
        for (var op : ops) {
            code.append("        case ").append(tags[op.ordinal()]).append("U: ").append(dispatch(op)).append('\n');
        }
        return code.append("""
                    default: return 0;
                    }
                }
                return 0;
            }

            """).toString();
    }

    private static String dispatch(Op op) {
        return switch (op) {
            case LOAD -> "stack[sp++] = locals[operand]; break;";
            case STORE -> "locals[operand] = stack[--sp]; break;";
            case CONSTANT -> "stack[sp++] = operand; break;";
            case INCREMENT -> "locals[operand & 65535U] += sar_i(operand, 16U); break;";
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
            case NEGATE -> "stack[sp - 1] = UINT32_C(0) - stack[sp - 1]; break;";
            case TO_BYTE -> "stack[sp - 1] = (uint32_t)narrow_i(bits_i(stack[sp - 1]), 255U, 128U); break;";
            case TO_CHAR -> "stack[sp - 1] &= 65535U; break;";
            case TO_SHORT -> "stack[sp - 1] = (uint32_t)narrow_i(bits_i(stack[sp - 1]), 65535U, 32768U); break;";
            case NOP -> "break;";
            case POP -> "sp--; break;";
            case POP2 -> "sp -= 2; break;";
            case SWAP -> "{ uint32_t top = stack[sp - 1]; stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = top; break; }";
            case DUP, DUP_X1, DUP_X2 -> duplicate(1, op.pops);
            case DUP2, DUP2_X1, DUP2_X2 -> duplicate(2, op.pops);
            case RETURN -> "return bits_i(stack[sp - 1]);";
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
        };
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

    private static String duplicate(int count, int affected) {
        // Shift the affected suffix up to make a gap, then copy the relocated top words into it.
        return "{ uint32_t *start = stack + sp - " + affected + "; "
            + "memmove(start + " + count + ", start, " + affected + " * sizeof *start); "
            + "memcpy(start, stack + sp, " + count + " * sizeof *start); sp += " + count + "; break; }";
    }
}
