package dev.nativeobfuscator.translate;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;

/** Moves a closed constructor expression, with its original evaluation order, into a JVM bridge. */
record ConstructorExpression(MethodInsnNode constructor, List<AbstractInsnNode> arguments,
                             List<Integer> sourceLocals, Type[] parameterTypes, int localSlots,
                             boolean keepsResult, LabelNode allocationSite) {
    private static final int ARGUMENT_INSTRUCTION_LIMIT = 128;

    private record Capture(Type type, int slot) {}
    private record Allocation(TypeInsnNode instruction, int argumentBase, int aliases, LabelNode site) {}

    static ConstructorExpression plan(TypeInsnNode allocation, MethodNode method, Frame<BasicValue>[] frames,
                                      ReferenceHierarchy hierarchy) throws MethodCompiler.Unsupported {
        var boundaries = new HashSet<LabelNode>();
        for (var range : method.tryCatchBlocks) {
            boundaries.add(range.start);
            boundaries.add(range.end);
            boundaries.add(range.handler);
        }
        var incoming = new HashMap<LabelNode, List<Integer>>();
        for (var instruction : method.instructions) {
            int index = method.instructions.indexOf(instruction);
            for (LabelNode target : branchTargets(instruction)) {
                incoming.computeIfAbsent(target, ignored -> new ArrayList<>()).add(index);
            }
        }
        var branchLabels = new HashMap<LabelNode, LabelNode>();
        var branchAllocations = new HashMap<LabelNode, Allocation>();
        var stackMaps = new ArrayList<FrameNode>();
        var allocationSite = new LabelNode();
        int first = method.instructions.indexOf(allocation);
        AbstractInsnNode duplicate = nextExecutable(allocation, boundaries);
        boolean keepsResult = duplicate != null && duplicate.getOpcode() == DUP;
        int allocationValues = keepsResult ? 2 : 1;
        int prefix = frames[first].getStackSize();
        var allocations = new ArrayDeque<Allocation>();
        allocations.push(new Allocation(allocation, prefix + allocationValues, allocationValues, allocationSite));
        var captures = new LinkedHashMap<Integer, Capture>();
        var arguments = new ArrayList<AbstractInsnNode>();
        int slots = 0;
        int argumentInstructions = 0;
        if (keepsResult) requireNoTargets(allocation, duplicate, incoming);
        AbstractInsnNode previous = keepsResult ? duplicate : allocation;
        AbstractInsnNode instruction = keepsResult ? nextExecutable(duplicate, boundaries) : duplicate;
        while (instruction != null) {
            int index = method.instructions.indexOf(instruction);
            Frame<BasicValue> frame = frames[index];
            if (frame == null) throw unsupported("unreachable instruction in argument region");
            Allocation active = allocations.peek();
            boolean hasStackMap = false;
            for (var marker = previous.getNext(); marker != instruction; marker = marker.getNext()) {
                if (!(marker instanceof LabelNode label) || !incoming.containsKey(label)) continue;
                if (branchAllocations.get(label) != active)
                    throw unsupported("argument region has an external or unproven branch target");
                arguments.add(branchLabels.get(label));
                if (!hasStackMap) {
                    FrameNode stackMap = stackMap(frame, prefix, allocations,
                        originalStack(previous, instruction), hierarchy);
                    arguments.add(stackMap);
                    stackMaps.add(stackMap);
                    hasStackMap = true;
                }
            }
            int argumentDepth = frame.getStackSize() - active.argumentBase();
            if (matchingConstructor(active.instruction(), instruction)) {
                var constructor = (MethodInsnNode) instruction;
                if (argumentDepth != Type.getArgumentCount(constructor.desc))
                    throw unsupported("constructor stack includes values outside its arguments");
                if (allocations.size() > 1) {
                    argumentInstructions = countArguments(argumentInstructions, 1);
                    arguments.add(instruction.clone(null));
                    allocations.pop();
                    previous = instruction;
                    instruction = nextExecutable(instruction, boundaries);
                    continue;
                }
                for (LabelNode target : branchLabels.keySet()) {
                    if (method.instructions.indexOf(target) >= index
                        || incoming.get(target).stream().anyMatch(source -> source <= first || source >= index))
                        throw unsupported("branch crosses the constructor argument region");
                }
                var parameters = captures.values().stream().map(Capture::type).toArray(Type[]::new);
                for (FrameNode stackMap : stackMaps)
                    for (Type parameter : parameters) stackMap.local.add(frameType(parameter));
                return new ConstructorExpression(constructor, arguments, List.copyOf(captures.keySet()), parameters,
                    slots, keepsResult, allocationSite);
            }
            if (instruction instanceof TypeInsnNode nested && nested.getOpcode() == NEW) {
                AbstractInsnNode nestedDuplicate = nextExecutable(nested, boundaries);
                if (nestedDuplicate == null || nestedDuplicate.getOpcode() != DUP)
                    throw unsupported("expected DUP after nested NEW");
                requireNoTargets(nested, nestedDuplicate, incoming);
                argumentInstructions = countArguments(argumentInstructions, 2);
                var nestedSite = new LabelNode();
                arguments.add(nestedSite);
                arguments.add(nested.clone(null));
                arguments.add(nestedDuplicate.clone(null));
                allocations.push(new Allocation(nested, frame.getStackSize() + 2, 2, nestedSite));
                previous = nestedDuplicate;
                instruction = nextExecutable(nestedDuplicate, boundaries);
                continue;
            }
            argumentInstructions = countArguments(argumentInstructions, 1);
            int operands = consumedOperands(instruction, frame);
            if (operands < 0) throw unsupported("unsupported argument opcode " + instruction.getOpcode());
            if (operands > argumentDepth)
                throw unsupported("argument consumes a value below the expression stack");
            if (!(instruction instanceof VarInsnNode load)) {
                for (LabelNode target : branchTargets(instruction)) {
                    if (method.instructions.indexOf(target) <= index)
                        throw unsupported("only forward branches are supported");
                    Allocation source = branchAllocations.putIfAbsent(target, active);
                    if (source != null && source != active)
                        throw unsupported("branches to the same target cross allocation boundaries");
                    branchLabels.computeIfAbsent(target, ignored -> new LabelNode());
                }
                arguments.add(instruction.clone(branchLabels));
            } else {
                slots = capture(load, frame, captures, arguments, slots);
            }
            previous = instruction;
            instruction = nextExecutable(instruction, boundaries);
        }
        throw unsupported("missing matching constructor");
    }

    private static int capture(VarInsnNode load, Frame<BasicValue> frame,
                               Map<Integer, Capture> captures, List<AbstractInsnNode> arguments, int slots)
            throws MethodCompiler.Unsupported {
        Type type = switch (load.getOpcode()) {
            case ILOAD -> Type.INT_TYPE;
            case LLOAD -> Type.LONG_TYPE;
            case FLOAD -> Type.FLOAT_TYPE;
            case DLOAD -> Type.DOUBLE_TYPE;
            case ALOAD -> frame.getLocal(load.var).getType();
            default -> throw new AssertionError("Unexpected constructor argument load");
        };
        if (BasicInterpreter.NULL_TYPE.equals(type)) {
            arguments.add(new InsnNode(ACONST_NULL));
            return slots;
        }
        if (type == null) throw unsupported("local argument type is unknown");
        Capture capture = captures.get(load.var);
        if (capture == null) {
            capture = new Capture(type, slots);
            slots += type.getSize();
            if (slots > 255) throw unsupported("captured locals exceed the JVM method parameter limit");
            captures.put(load.var, capture);
        } else if (!capture.type.equals(type)) {
            throw unsupported("local argument changed type inside the expression");
        }
        arguments.add(new VarInsnNode(load.getOpcode(), capture.slot));
        return slots;
    }

    private static List<LabelNode> branchTargets(AbstractInsnNode instruction) {
        if (instruction instanceof JumpInsnNode jump) return List.of(jump.label);
        if (instruction instanceof TableSwitchInsnNode table) {
            var targets = new ArrayList<>(table.labels);
            targets.add(table.dflt);
            return targets;
        }
        if (instruction instanceof LookupSwitchInsnNode lookup) {
            var targets = new ArrayList<>(lookup.labels);
            targets.add(lookup.dflt);
            return targets;
        }
        return List.of();
    }

    private static void requireNoTargets(AbstractInsnNode from, AbstractInsnNode to,
                                         Map<LabelNode, List<Integer>> incoming) throws MethodCompiler.Unsupported {
        for (var marker = from.getNext(); marker != to; marker = marker.getNext())
            if (marker instanceof LabelNode label && incoming.containsKey(label))
                throw unsupported("allocation and DUP must remain in the same basic block");
    }

    private static List<Object> originalStack(AbstractInsnNode previous, AbstractInsnNode instruction) {
        for (var marker = previous.getNext(); marker != instruction; marker = marker.getNext())
            if (marker instanceof FrameNode frame) return frame.stack;
        return null;
    }

    private static FrameNode stackMap(Frame<BasicValue> frame, int prefix, ArrayDeque<Allocation> allocations,
                                      List<Object> originalStack, ReferenceHierarchy hierarchy)
            throws MethodCompiler.Unsupported {
        int height = frame.getStackSize();
        if (height < allocations.peek().argumentBase())
            throw unsupported("branch consumes a value below the expression stack");
        if (originalStack != null && originalStack.size() != height) originalStack = null;
        Object[] stack = new Object[height - prefix];
        for (Allocation active : allocations) {
            for (int i = active.argumentBase() - active.aliases(); i < active.argumentBase(); i++) {
                // Each uninitialized value must name the corresponding NEW in the copied code.
                if (allocations.size() > 1 && (originalStack == null || !isAllocationSite(originalStack.get(i), active.instruction())))
                    throw unsupported("nested allocation is not confirmed by the original stack map");
                stack[i - prefix] = active.site();
            }
        }
        for (int i = prefix; i < height; i++) {
            if (stack[i - prefix] != null) continue;
            Type type = frame.getStack(i).getType();
            if (type == null) throw unsupported("branch target has an unknown argument type");
            Object slot = BasicInterpreter.NULL_TYPE.equals(type) ? NULL : frameType(type);
            if (type.getSort() == Type.OBJECT || type.getSort() == Type.ARRAY) {
                Object declared = originalStack == null ? null : originalStack.get(i);
                if (!slot.equals(declared)) {
                    Type expected = declared instanceof String reference ? Type.getObjectType(reference) : null;
                    if (expected == null || (!MethodCompiler.referenceSubtype(type, expected) && !hierarchy.proves(type, expected)))
                        throw unsupported("branch reference type is not confirmed by the original stack map");
                }
                // Keep deliberate widenings from the original JVM verifier frame.
                slot = declared;
            }
            stack[i - prefix] = slot;
        }
        return new FrameNode(F_NEW, 0, new Object[0], stack.length, stack);
    }

    private static boolean isAllocationSite(Object slot, TypeInsnNode allocation) {
        if (!(slot instanceof LabelNode label)) return false;
        AbstractInsnNode instruction = label.getNext();
        while (instruction != null && instruction.getOpcode() < 0) instruction = instruction.getNext();
        return instruction == allocation;
    }

    private static Object frameType(Type type) {
        return switch (type.getSort()) {
            case Type.LONG -> LONG;
            case Type.DOUBLE -> DOUBLE;
            case Type.FLOAT -> FLOAT;
            case Type.OBJECT, Type.ARRAY -> type.getInternalName();
            default -> INTEGER;
        };
    }

    private static int countArguments(int count, int added) throws MethodCompiler.Unsupported {
        if (count + added > ARGUMENT_INSTRUCTION_LIMIT)
            throw unsupported("argument region exceeds " + ARGUMENT_INSTRUCTION_LIMIT + " instructions");
        return count + added;
    }

    private static AbstractInsnNode nextExecutable(AbstractInsnNode current, Set<LabelNode> boundaries)
            throws MethodCompiler.Unsupported {
        var next = current.getNext();
        while (next != null && next.getOpcode() < 0) {
            if (!(next instanceof FrameNode || next instanceof LineNumberNode || next instanceof LabelNode label && !boundaries.contains(label)))
                throw unsupported("argument region crosses a control-flow or exception boundary");
            next = next.getNext();
        }
        return next;
    }

    static boolean matchingConstructor(TypeInsnNode allocation, AbstractInsnNode instruction) {
        return instruction instanceof MethodInsnNode call && call.getOpcode() == INVOKESPECIAL && !call.itf
            && call.name.equals("<init>") && call.owner.equals(allocation.desc)
            && Type.getReturnType(call.desc).equals(Type.VOID_TYPE);
    }

    private static int consumedOperands(AbstractInsnNode instruction, Frame<BasicValue> frame) {
        return switch (instruction.getOpcode()) {
            case ACONST_NULL, ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5,
                 LCONST_0, LCONST_1, FCONST_0, FCONST_1, FCONST_2, DCONST_0, DCONST_1, BIPUSH, SIPUSH,
                 ILOAD, LLOAD, FLOAD, DLOAD, ALOAD, GETSTATIC, GOTO -> 0;
            case LDC -> {
                var constant = (LdcInsnNode) instruction;
                yield constant.cst instanceof Number || JvmBridges.linkedConstantType(constant) != null ? 0 : -1;
            }
            case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE, IFNULL, IFNONNULL, TABLESWITCH, LOOKUPSWITCH,
                 NEWARRAY, ANEWARRAY, DUP, POP, GETFIELD, PUTSTATIC, INEG, LNEG, FNEG, DNEG, CHECKCAST, INSTANCEOF, ARRAYLENGTH,
                 I2L, I2F, I2D, L2I, L2F, L2D, F2I, F2L, F2D, D2I, D2L, D2F, I2B, I2C, I2S -> 1;
            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE, IF_ACMPEQ, IF_ACMPNE,
                 IADD, ISUB, IMUL, IDIV, IREM, LADD, LSUB, LMUL, LDIV, LREM,
                 FADD, FSUB, FMUL, FDIV, FREM, DADD, DSUB, DMUL, DDIV, DREM,
                 LCMP, FCMPL, FCMPG, DCMPL, DCMPG, IAND, IOR, IXOR, LAND, LOR, LXOR, ISHL, ISHR, IUSHR, LSHL, LSHR, LUSHR,
                 IALOAD, LALOAD, FALOAD, DALOAD, AALOAD, BALOAD, CALOAD, SALOAD, PUTFIELD -> 2;
            case IASTORE, LASTORE, FASTORE, DASTORE, AASTORE, BASTORE, CASTORE, SASTORE -> 3;
            case DUP_X1, SWAP -> 2;
            case POP2, DUP2 -> stackOperands(frame, 2);
            case DUP_X2, DUP2_X1 -> stackOperands(frame, 3);
            case DUP2_X2 -> stackOperands(frame, 4);
            case MULTIANEWARRAY -> ((MultiANewArrayInsnNode) instruction).dims;
            case INVOKESTATIC, INVOKEVIRTUAL, INVOKEINTERFACE, INVOKESPECIAL -> {
                var call = (MethodInsnNode) instruction;
                yield call.name.startsWith("<") ? -1 : Type.getArgumentCount(call.desc)
                    + (call.getOpcode() == INVOKESTATIC ? 0 : 1);
            }
            case INVOKEDYNAMIC -> {
                var call = (InvokeDynamicInsnNode) instruction;
                yield JvmBridges.supportsDynamic(call) ? Type.getArgumentCount(call.desc) : -1;
            }
            default -> -1;
        };
    }

    private static int stackOperands(Frame<BasicValue> frame, int slots) {
        // ASM counts a long or double as one stack value, even though the opcode uses two slots.
        int top = frame.getStackSize();
        int start = top;
        while (slots > 0 && start > 0) slots -= frame.getStack(--start).getSize();
        return slots == 0 ? top - start : -1;
    }

    private static MethodCompiler.Unsupported unsupported(String reason) {
        return new MethodCompiler.Unsupported("object allocation requires a closed constructor expression: " + reason);
    }
}
