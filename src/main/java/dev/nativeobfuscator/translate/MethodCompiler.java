package dev.nativeobfuscator.translate;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.IntFunction;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

import static dev.nativeobfuscator.translate.NativeStrings.Lookup.*;
import static org.objectweb.asm.Opcodes.*;

/** Lowers verified stack frames to per-instruction C statements. */
public final class MethodCompiler {
    private static final Type OBJECT_TYPE = Type.getObjectType("java/lang/Object");
    private static final Type CLONEABLE_TYPE = Type.getObjectType("java/lang/Cloneable");
    private static final Type SERIALIZABLE_TYPE = Type.getObjectType("java/io/Serializable");

    private enum ReferenceResult { UNTRACKED, OWNED, FRAMED }

    private record MemberLookup(boolean field, boolean statik, String name, String descriptor) {
        static MemberLookup method(MethodInsnNode insn) {
            return new MemberLookup(false, insn.getOpcode() == INVOKESTATIC, insn.name, insn.desc);
        }

        static MemberLookup field(FieldInsnNode insn) {
            boolean statik = insn.getOpcode() == GETSTATIC || insn.getOpcode() == PUTSTATIC;
            return new MemberLookup(true, statik, insn.name, insn.desc);
        }
    }

    private static final class CallLookups {
        private static final int MAX_SLOTS = 32;
        private final BitSet candidates = new BitSet();
        private final StringBuilder declarations = new StringBuilder();
        private final Map<MemberLookup, Integer> occurrences = new java.util.HashMap<>();
        private final Map<String, Integer> literalOccurrences = new java.util.HashMap<>();
        private final Map<String, Integer> literals = new java.util.HashMap<>();
        private final Map<MemberLookup, String> shared = new java.util.HashMap<>();
        private int slots;
        private int protectedStrings;
        private final NativeStrings.Linkage linkage;

        CallLookups(ClassNode owner, MethodNode method, Map<LabelNode, Integer> backEdges,
                    String symbol, Long stringSeed, byte[] stringShare) {
            linkage = new NativeStrings.Linkage(owner.name + "#" + method.name + method.desc, symbol, stringSeed, stringShare);
            // Include the instruction interval covered by each backward transfer.
            backEdges.forEach((target, source) -> candidates.set(method.instructions.indexOf(target), source + 1));
            for (var insn : method.instructions) {
                if (insn instanceof LdcInsnNode constant) {
                    String text = JvmBridges.stringLiteral(constant);
                    if (text != null) literalOccurrences.merge(text, 1, Integer::sum);
                } else if (insn instanceof FieldInsnNode field && field.owner.equals(owner.name))
                    occurrences.merge(MemberLookup.field(field), 1, Integer::sum);
                else if (insn instanceof MethodInsnNode call && call.owner.equals(owner.name))
                    occurrences.merge(MemberLookup.method(call), 1, Integer::sum);
            }
        }

        String memberSlot(int instructionIndex, MemberLookup member) {
            String existing = shared.get(member);
            if (existing != null) return existing;
            if (slots >= MAX_SLOTS || !candidates.get(instructionIndex) && occurrences.getOrDefault(member, 0) < 2)
                return null;
            slots++;
            String name = (member.field() ? "cached_field_" : "cached_method_") + instructionIndex;
            String type = member.field() ? "jfieldID" : "jmethodID";
            line(declarations, type + " " + name + " = NULL;");
            shared.put(member, name);
            return name;
        }

        String slot(int instructionIndex) {
            return slot(instructionIndex, "jmethodID", "cached_method_", "NULL");
        }

        String intrinsicSlot(int instructionIndex) {
            return slot(instructionIndex, "jboolean", "intrinsic_ready_", "JNI_FALSE");
        }

        String stringSlot(int instructionIndex, String text) {
            Integer existing = literals.get(text);
            if (existing != null) return "pinned_strings[" + existing + "]";
            if (literals.size() >= MAX_SLOTS || !candidates.get(instructionIndex)
                && literalOccurrences.getOrDefault(text, 0) < 2) return null;
            int slot = literals.size();
            literals.put(text, slot);
            return "pinned_strings[" + slot + "]";
        }

        private String slot(int instructionIndex, String type, String prefix, String initialValue) {
            if (slots >= MAX_SLOTS || !candidates.get(instructionIndex)) return null;
            slots++;
            String name = prefix + instructionIndex;
            line(declarations, type + " " + name + " = " + initialValue + ";");
            return name;
        }
    }

    private MethodCompiler() {}

    public static final class Unsupported extends Exception {
        public Unsupported(String message) { super(message); }
    }

    @FunctionalInterface
    public interface WrappingOperation {
        String lower(int instructionIndex, int opcode, String left, String right);
    }

    public static String compile(ClassNode owner, MethodNode method, String symbol) throws Unsupported {
        return compile(owner, method, symbol, "", null);
    }

    public record Compilation(String code, List<MethodNode> bridges, int protectedStrings, int protectedLookups) {
        public Compilation {
            bridges = List.copyOf(bridges);
        }

        public Compilation(String code, List<MethodNode> bridges) {
            this(code, bridges, 0, 0);
        }

        public Compilation(String code, List<MethodNode> bridges, int protectedStrings) {
            this(code, bridges, protectedStrings, 0);
        }
    }

    public static String compile(ClassNode owner, MethodNode method, String symbol,
                                 String methodAttribute, WrappingOperation wrappingOperation) throws Unsupported {
        return compile(owner, method, symbol, methodAttribute, wrappingOperation, null, ReferenceHierarchy.EMPTY, null, null,
            null, CustomIntrinsics.EMPTY).code();
    }

    public static Compilation compileWithBridges(ClassNode owner, MethodNode method, String symbol,
                                                 String methodAttribute, WrappingOperation wrappingOperation) throws Unsupported {
        return compileWithBridges(owner, method, symbol, methodAttribute, wrappingOperation, ReferenceHierarchy.EMPTY);
    }

    public static Compilation compileWithBridges(ClassNode owner, MethodNode method, String symbol,
                                                 String methodAttribute, WrappingOperation wrappingOperation,
                                                 ReferenceHierarchy hierarchy) throws Unsupported {
        return compileWithBridges(owner, method, symbol, methodAttribute, wrappingOperation, hierarchy, null);
    }

    public static Compilation compileWithBridges(ClassNode owner, MethodNode method, String symbol,
                                                 String methodAttribute, WrappingOperation wrappingOperation,
                                                 ReferenceHierarchy hierarchy, Long flowSeed) throws Unsupported {
        return compileWithBridges(owner, method, symbol, methodAttribute, wrappingOperation, hierarchy, flowSeed, null);
    }

    public static Compilation compileWithBridges(ClassNode owner, MethodNode method, String symbol,
                                                 String methodAttribute, WrappingOperation wrappingOperation,
                                                 ReferenceHierarchy hierarchy, Long flowSeed, Long stringSeed) throws Unsupported {
        return compileWithBridges(owner, method, symbol, methodAttribute, wrappingOperation, hierarchy, flowSeed, stringSeed, null);
    }

    public static Compilation compileWithBridges(ClassNode owner, MethodNode method, String symbol,
                                                 String methodAttribute, WrappingOperation wrappingOperation,
                                                 ReferenceHierarchy hierarchy, Long flowSeed, Long stringSeed,
                                                 byte[] stringShare) throws Unsupported {
        return compileWithBridges(owner, method, symbol, methodAttribute, wrappingOperation, hierarchy, flowSeed,
            stringSeed, stringShare, false);
    }

    public static Compilation compileWithBridges(ClassNode owner, MethodNode method, String symbol,
                                                 String methodAttribute, WrappingOperation wrappingOperation,
                                                 ReferenceHierarchy hierarchy, Long flowSeed, Long stringSeed,
                                                 byte[] stringShare, boolean customDynamic) throws Unsupported {
        return compileWithBridges(owner, method, symbol, methodAttribute, wrappingOperation, hierarchy, flowSeed,
            stringSeed, stringShare, customDynamic, CustomIntrinsics.EMPTY);
    }

    public static Compilation compileWithBridges(ClassNode owner, MethodNode method, String symbol,
                                                 String methodAttribute, WrappingOperation wrappingOperation,
                                                 ReferenceHierarchy hierarchy, Long flowSeed, Long stringSeed,
                                                 byte[] stringShare, boolean customDynamic,
                                                 CustomIntrinsics customIntrinsics) throws Unsupported {
        var bridges = new JvmBridges(owner, method, customDynamic);
        return compile(owner, method, symbol, methodAttribute, wrappingOperation, bridges, hierarchy, flowSeed, stringSeed,
            stringShare, customIntrinsics);
    }

    public static List<MethodNode> rebuildBridges(ClassNode owner, MethodNode method) throws Unsupported {
        return rebuildBridges(owner, method, ReferenceHierarchy.EMPTY);
    }

    public static List<MethodNode> rebuildBridges(ClassNode owner, MethodNode method,
                                                    ReferenceHierarchy hierarchy) throws Unsupported {
        return rebuildBridges(owner, method, hierarchy, null);
    }

    public static List<MethodNode> rebuildBridges(ClassNode owner, MethodNode method,
                                                    ReferenceHierarchy hierarchy, Long stringSeed) throws Unsupported {
        return rebuildBridges(owner, method, hierarchy, stringSeed, false);
    }

    public static List<MethodNode> rebuildBridges(ClassNode owner, MethodNode method,
                                                    ReferenceHierarchy hierarchy, Long stringSeed,
                                                    boolean customDynamic) throws Unsupported {
        if (method.name.equals(NativeInitializer.NAME)) NativeInitializer.check(owner, method);
        // Use the same verified reachability and deterministic naming as native emission.
        boolean rebuild = !method.tryCatchBlocks.isEmpty();
        for (AbstractInsnNode instruction : method.instructions) {
            if (rebuild) break;
            rebuild = JvmBridges.requiresBridge(owner, instruction, customDynamic)
                || instruction instanceof MethodInsnNode call && JvmBridges.supportsCall(call)
                    && java.util.Arrays.stream(Type.getArgumentTypes(call.desc)).anyMatch(MethodCompiler::isNarrow);
        }
        return rebuild ? compileWithBridges(owner, method, "rebuild_bridges", "", null, hierarchy, null, stringSeed,
            null, customDynamic).bridges() : List.of();
    }

    private static boolean usesNonNullFacts(MethodNode method) {
        for (AbstractInsnNode instruction : method.instructions) {
            switch (instruction.getOpcode()) {
                case ARRAYLENGTH, IALOAD, LALOAD, FALOAD, DALOAD, AALOAD, BALOAD, CALOAD, SALOAD,
                     IASTORE, LASTORE, FASTORE, DASTORE, AASTORE, BASTORE, CASTORE, SASTORE,
                     GETFIELD, PUTFIELD, INVOKEVIRTUAL, INVOKESPECIAL, INVOKEINTERFACE, MONITORENTER -> {
                    return true;
                }
                default -> { }
            }
        }
        return false;
    }

    private static Compilation compile(ClassNode owner, MethodNode method, String symbol,
                                  String methodAttribute, WrappingOperation wrappingOperation,
                                  JvmBridges bridges, ReferenceHierarchy hierarchy, Long flowSeed, Long stringSeed,
                                  byte[] stringShare, CustomIntrinsics customIntrinsics) throws Unsupported {
        if (method.name.equals(NativeInitializer.NAME)) NativeInitializer.check(owner, method);
        else if (method.name.startsWith("<") || (method.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0)
            throw new Unsupported("initializer, abstract method, or already native");
        if (method.instructions.size() > 12000 || method.maxLocals > 1024 || method.maxStack > 1024)
            throw new Unsupported("method exceeds translation limits");
        if (!method.tryCatchBlocks.isEmpty() && bridges == null)
            throw new Unsupported("exception handlers require JVM bridges");
        var handlers = ExceptionHandlers.plan(method);
        var verifier = new TypedVerifier(owner, hierarchy);
        final Frame<BasicValue>[] frames;
        try {
            frames = new Analyzer<>(verifier).analyze(owner.name, method);
        } catch (AnalyzerException | RuntimeException e) {
            throw new Unsupported("bytecode verification failed: " + e.getMessage());
        }

        Frame<BasicValue>[] facts = null;
        if (usesNonNullFacts(method)) {
            try {
                facts = new Analyzer<>(new NonNullValues()).analyze(owner.name, method);
            } catch (AnalyzerException unavailable) {
                // Translation remains valid with the ordinary explicit null checks.
            }
        }
        int monitorDepth = MonitorPlan.verify(method, frames, handlers);
        var callbacks = bridges == null ? Map.<AbstractInsnNode, JvmBridges.BoxedCallback>of() : bridges.boxedCallbacks();
        // A boxed value and the callback result stay on the JVM stack in a combined bridge.
        int baseCapacity = referenceCapacity(owner, method, frames, bridges) - 2 * callbacks.size();
        var backEdges = ReferenceLocals.backEdges(method);
        var locals = ReferenceLocals.plan(method, frames, baseCapacity > 2 || handlers.retainsThrowable(), backEdges);
        var lookups = new CallLookups(owner, method, backEdges, symbol, stringSeed, stringShare);
        boolean tracking = locals.tracking();
        var code = new StringBuilder();
        var type = Type.getMethodType(method.desc);
        boolean isStatic = (method.access & ACC_STATIC) != 0;
        code.append("static ").append(methodAttribute).append(jni(type.getReturnType()))
            .append(" JNICALL ").append(symbol)
            .append("(JNIEnv *env, ").append(isStatic ? "jclass" : "jobject").append(" self");
        Type[] args = type.getArgumentTypes();
        for (int i = 0; i < args.length; i++)
            code.append(", ").append(jni(args[i])).append(" a").append(i);
        code.append(") {\n    (void)env; (void)self;\n    Value s[").append(Math.max(1, method.maxStack))
            .append("] = {0}, l[").append(Math.max(1, method.maxLocals)).append("] = {0};\n")
            .append("    (void)s; (void)l;\n");
        line(code, "jclass declaring = " + (isStatic ? "self;" : "NULL;"));
        line(code, "(void)declaring;");
        int capacityOffset = code.length();
        String entryFailure = zeroReturn(type.getReturnType());
        String returnOnFailure = entryFailure;
        if (monitorDepth > 0) {
            line(code, "jobject held_monitors[" + monitorDepth + "];");
            line(code, "unsigned held_count = 0;");
            returnOnFailure = "while (held_count != 0) release_failed_monitor(env, held_monitors[--held_count]); "
                + returnOnFailure;
        }
        String failureReturn = returnOnFailure;
        Supplier<String> uncaught = () -> failureReturn;
        int local = 0;
        if (!isStatic) {
            line(code, "l[0].r = self;");
            local++;
        }
        for (int i = 0; i < args.length; i++) {
            line(code, "l[" + local + "]." + field(args[i]) + " = a" + i + ";");
            local += args[i].getSize();
        }

        AbstractInsnNode[] insns = method.instructions.toArray();
        var targets = new java.util.HashSet<LabelNode>();
        for (TryCatchBlockNode block : method.tryCatchBlocks) targets.add(block.handler);
        for (AbstractInsnNode insn : insns) {
            if (insn instanceof JumpInsnNode jump) targets.add(jump.label);
            if (insn instanceof TableSwitchInsnNode table) {
                targets.add(table.dflt);
                targets.addAll(table.labels);
            }
            if (insn instanceof LookupSwitchInsnNode lookup) {
                targets.add(lookup.dflt);
                targets.addAll(lookup.labels);
            }
        }
        var dispatch = new java.util.LinkedHashMap<LabelNode, Integer>();
        var keys = new java.util.HashSet<Integer>();
        var random = flowSeed == null ? null : new java.util.SplittableRandom(flowSeed ^ symbol.hashCode());
        java.util.function.Function<LabelNode, String> transfer = target -> {
            if (random == null) return "goto " + label(method, target) + ";";
            int key = dispatch.computeIfAbsent(target, ignored -> {
                int value;
                do { value = random.nextInt(); } while (!keys.add(value));
                return value;
            });
            return "{ dispatch_key = UINT32_C(" + Integer.toUnsignedString(key) + "); goto dispatch_jump; }";
        };
        for (int i = 0; i < insns.length; i++) {
            if (frames[i] == null) continue;
            AbstractInsnNode insn = insns[i];
            if (insn instanceof LabelNode label && targets.contains(label)) {
                code.append(label(method, label)).append(": ;\n");
                List<Integer> live = locals.cleanupSlots(label);
                if (live != null) emitLocalCleanup(code, live, stringSeed != null);
            }
            if (insn.getOpcode() >= 0) {
                Supplier<String> failure = handlers.failure(i, uncaught);
                var references = ReferenceResult.UNTRACKED;
                if (tracking) references = failure == uncaught ? ReferenceResult.OWNED : ReferenceResult.FRAMED;
                try {
                    var callback = callbacks.get(insn);
                    if (callback != null) {
                        Frame<BasicValue> frame = frames[i];
                        Type receiver = bridgeReceiver(callback.call().owner, frame.getStack(frame.getStackSize() - 2), hierarchy);
                        MethodNode bridge = bridges.boxedCallback(callback, i, receiver);
                        emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false, lookups, lookups.slot(i));
                        i = method.instructions.indexOf(callback.unbox());
                    } else if (insn.getOpcode() == NEW && bridges != null) {
                        var allocation = (TypeInsnNode) insn;
                        MethodInsnNode constructor = JvmBridges.plainConstructor(allocation);
                        ConstructorExpression expression = null;
                        if (constructor == null) {
                            expression = ConstructorExpression.plan(allocation, method, frames, hierarchy);
                            constructor = expression.constructor();
                        }
                        int end = method.instructions.indexOf(constructor);
                        if (expression == null) {
                            MethodNode bridge = bridges.construct(allocation, constructor, i);
                            // Plain pushes cannot throw or move observable work before NEW.
                            for (int argument = i + 2; argument < end; argument++)
                                emit(code, owner, method, insns[argument], frames[argument], facts == null ? null : facts[argument],
                                    type.getReturnType(), argument,
                                    wrappingOperation, bridges, uncaught, ReferenceResult.UNTRACKED, lookups, transfer,
                                    stringSeed, stringShare, symbol, customIntrinsics, hierarchy);
                            emitCall(code, owner, method, bridge.name, bridge.desc, frames[end], failure, references, true,
                                false, lookups, lookups.slot(i), -2);
                        } else {
                            // The expression bridge captures locals by their common type.
                            // The alternative proof belongs to the outer native frame.
                            for (int argument = i + 1; argument <= end; argument++)
                                if (verifier.joinAssignments.contains(insns[argument]))
                                    throw new Unsupported("constructor expression requires a reference assignment from merged types");
                            MethodNode bridge = bridges.construct(allocation, expression, i);
                            List<Integer> sourceLocals = expression.sourceLocals();
                            emitInvocation(code, owner, method, bridge.name, bridge.desc, failure, references, true,
                                false, lookups, lookups.slot(i), "declaring", frames[i].getStackSize(),
                                argument -> "l[" + sourceLocals.get(argument) + "]", false);
                        }
                        i = end;
                    } else {
                        emit(code, owner, method, insn, frames[i], facts == null ? null : facts[i], type.getReturnType(), i,
                            wrappingOperation, bridges, failure, references, lookups, transfer, stringSeed, stringShare,
                            symbol, customIntrinsics, hierarchy);
                    }
                } catch (Unsupported e) {
                    throw new Unsupported("instruction " + i + " (opcode " + insn.getOpcode() + "): " + e.getMessage());
                }
            }
        }
        for (ExceptionHandlers.Route route : handlers.routes()) {
            if (route.used) emitExceptionRoute(code, owner, method, bridges, handlers, route, returnOnFailure, tracking, transfer, lookups);
        }
        int capacity = baseCapacity + handlers.localReferences() + locals.liveCapacity();
        var setup = new StringBuilder();
        if (capacity > 16)
            line(setup, "if ((*env)->EnsureLocalCapacity(env, " + capacity + ") < 0) { " + entryFailure + " }");
        if (tracking)
            line(setup, "jobject owned[" + capacity + "]; jint owned_count = 0;");
        setup.append(lookups.declarations);
        if (!lookups.literals.isEmpty() || tracking && stringSeed != null)
            line(setup, "jobject pinned_strings[" + Math.max(1, lookups.literals.size()) + "] = {0};");
        if (lookups.protectedStrings != 0)
            line(setup, "jmethodID string_intern = NULL;");
        if (!dispatch.isEmpty()) {
            line(setup, "volatile uint32_t dispatch_key;");
            line(code, zeroReturn(type.getReturnType()));
            code.append("dispatch_jump: switch (dispatch_key) {\n");
            for (var entry : dispatch.entrySet())
                line(code, "case UINT32_C(" + Integer.toUnsignedString(entry.getValue()) + "): goto "
                    + label(method, entry.getKey()) + ";");
            line(code, "default: " + zeroReturn(type.getReturnType()));
            line(code, "}");
        }
        code.insert(capacityOffset, setup);
        code.insert(0, lookups.linkage.declarations());
        return new Compilation(code.append("}\n\n").toString(), bridges == null ? List.of() : bridges.methods(),
            lookups.protectedStrings, lookups.linkage.count());
    }

    private static void emitLocalCleanup(StringBuilder code, List<Integer> live, boolean protectStrings) {
        String pinned = protectStrings ? ", pinned_strings, sizeof pinned_strings / sizeof pinned_strings[0]" : ", NULL, 0";
        if (live.isEmpty()) {
            line(code, "reclaim_locals(env, owned, &owned_count, l, s, NULL, 0" + pinned + ");");
            return;
        }
        String slots = live.stream().map(String::valueOf).collect(Collectors.joining(", "));
        line(code, "{ static const uint16_t live[] = {" + slots + "};");
        line(code, "reclaim_locals(env, owned, &owned_count, l, s, live, " + live.size() + pinned + "); }");
    }

    private static void emitExceptionRoute(StringBuilder code, ClassNode owner, MethodNode method,
                                           JvmBridges bridges, ExceptionHandlers handlers, ExceptionHandlers.Route route,
                                           String uncaught, boolean tracking, java.util.function.Function<LabelNode, String> transfer,
                                           CallLookups lookups) {
        MethodNode matcher = bridges.catchException(route.start, route.handlers);
        code.append(route.label()).append(": {\n");
        line(code, "jthrowable caught = (*env)->ExceptionOccurred(env);");
        line(code, "if (caught == NULL) { " + uncaught + " }");
        line(code, "(*env)->ExceptionClear(env);");
        Supplier<String> failure = () -> uncaught;
        ensureDeclaringClass(code, owner, method, failure, lookups);
        String lookup = lookups.linkage.lookup(STATIC_METHOD, matcher.name, matcher.desc);
        line(code, "jmethodID match = " + lookup + ";");
        pending(code, failure);
        line(code, "jint handler = match_exception(env, declaring, caught, match);");
        pending(code, failure);
        line(code, "switch (handler) {");
        for (int i = 0; i < route.handlers.size(); i++) {
            LabelNode target = route.handlers.get(i).handler;
            // A POP or store into an unread slot cannot observe the throwable.
            String entry = handlers.discards(target)
                ? "(*env)->DeleteLocalRef(env, caught); s[0].r = NULL;"
                : "s[0].r = caught;" + (tracking ? " remember_local(owned, &owned_count, caught, declaring);" : "");
            line(code, "case " + i + ": " + entry + " " + transfer.apply(target));
        }
        line(code, "default: (*env)->Throw(env, caught); " + uncaught);
        line(code, "}");
        line(code, "}");
    }

    private static void emit(StringBuilder code, ClassNode owner, MethodNode method, AbstractInsnNode insn,
                             Frame<BasicValue> frame, Frame<BasicValue> facts, Type result, int instructionIndex,
                             WrappingOperation wrappingOperation, JvmBridges bridges,
                             Supplier<String> failure, ReferenceResult references, CallLookups lookups,
                             java.util.function.Function<LabelNode, String> transfer, Long stringSeed, byte[] stringShare,
                             String symbol, CustomIntrinsics customIntrinsics, ReferenceHierarchy hierarchy) throws Unsupported {
        int depth = frame.getStackSize();
        String out = "s[" + depth + "]";
        String a = "s[" + (depth - 1) + "]";
        String b = "s[" + (depth - 2) + "]";
        int op = insn.getOpcode();
        switch (op) {
            case NOP -> {}
            case POP -> startOfSlots(frame, depth, 1);
            case POP2 -> startOfSlots(frame, depth, 2);
            case ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5 ->
                line(code, out + ".i = " + (op - ICONST_0) + ";");
            case LCONST_0, LCONST_1 -> line(code, out + ".j = " + (op - LCONST_0) + ";");
            case FCONST_0, FCONST_1, FCONST_2 -> line(code, out + ".f = " + (op - FCONST_0) + ".0f;");
            case DCONST_0, DCONST_1 -> line(code, out + ".d = " + (op - DCONST_0) + ".0;");
            case ACONST_NULL -> line(code, out + ".r = NULL;");
            case BIPUSH, SIPUSH -> line(code, out + ".i = " + ((IntInsnNode) insn).operand + ";");
            case LDC -> {
                var constant = (LdcInsnNode) insn;
                Type type = bridges == null ? JvmBridges.linkedConstantType(constant) : bridges.constantType(constant);
                String text = stringSeed == null ? null : JvmBridges.stringLiteral(constant);
                if (text != null && (constant.cst instanceof String || (owner.version & 0xffff) >= V21)) {
                    lookups.protectedStrings++;
                    var literal = NativeStrings.encode(text, owner.name + "#" + method.name + method.desc,
                        symbol, instructionIndex, stringSeed, stringShare);
                    line(code, "{");
                    line(code, literal.declaration());
                    String cache = lookups.stringSlot(instructionIndex, text);
                    if (cache == null) {
                        emitReferenceResult(code, out + ".r", literal.call(), failure, references);
                    } else {
                        // Pin one local for this invocation. The ordinary cleanup plan only
                        // tracks transient handles and must leave the cached handle alive.
                        line(code, "if (" + cache + " == NULL) {");
                        line(code, "jobject decoded = " + literal.call() + ";");
                        pending(code, failure);
                        line(code, cache + " = decoded;");
                        line(code, "}");
                        line(code, out + ".r = " + cache + ";");
                    }
                    line(code, "}");
                } else if (type == null) {
                    constant(code, out, constant.cst);
                } else {
                    if (bridges == null) throw new Unsupported("constant requires JVM linkage");
                    MethodNode bridge = bridges.linkedConstant(constant, instructionIndex, type);
                    emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false,
                        lookups, lookups.slot(instructionIndex));
                }
            }
            case ILOAD, LLOAD, FLOAD, DLOAD, ALOAD ->
                line(code, out + " = l[" + ((VarInsnNode) insn).var + "];");
            case ISTORE, LSTORE, FSTORE, DSTORE, ASTORE ->
                line(code, "l[" + ((VarInsnNode) insn).var + "] = " + a + ";");
            case IINC -> {
                IincInsnNode increment = (IincInsnNode) insn;
                String slot = "l[" + increment.var + "].i";
                line(code, slot + " = bits_i((uint32_t)" + slot + " + (uint32_t)(" + increment.incr + "));");
            }
            case DUP -> duplicate(code, frame, 1, 0);
            case DUP_X1 -> duplicate(code, frame, 1, 1);
            case DUP_X2 -> duplicate(code, frame, 1, 2);
            case DUP2 -> duplicate(code, frame, 2, 0);
            case DUP2_X1 -> duplicate(code, frame, 2, 1);
            case DUP2_X2 -> duplicate(code, frame, 2, 2);
            case SWAP -> {
                startOfSlots(frame, depth, 1);
                startOfSlots(frame, depth - 1, 1);
                line(code, "{ Value tmp = " + a + "; " + a + " = " + b + "; " + b + " = tmp; }");
            }
            case ARRAYLENGTH -> {
                Type array = frame.getStack(depth - 1).getType();
                if (array == null || (array.getSort() != Type.ARRAY && !isNull(array)))
                    throw new Unsupported("array length requires a proven array type");
                if (!NonNullValues.at(facts, depth - 1)) nullCheck(code, a + ".r", failure);
                line(code, a + ".i = (*env)->GetArrayLength(env, (jarray)" + a + ".r);");
                pending(code, failure);
            }
            case IALOAD, LALOAD, FALOAD, DALOAD, AALOAD, BALOAD, CALOAD, SALOAD,
                 IASTORE, LASTORE, FASTORE, DASTORE, AASTORE, BASTORE, CASTORE, SASTORE ->
                arrayAccess(code, insn, frame, facts, failure, references);
            case GETFIELD, PUTFIELD, GETSTATIC, PUTSTATIC ->
                fieldAccess(code, owner, method, (FieldInsnNode)insn, frame, facts, failure, instructionIndex, bridges,
                    references, lookups, hierarchy);
            case INVOKESTATIC, INVOKEVIRTUAL, INVOKESPECIAL, INVOKEINTERFACE ->
                methodCall(code, owner, method, (MethodInsnNode)insn, frame, facts, failure, instructionIndex, bridges,
                    references, lookups, customIntrinsics, hierarchy);
            case IADD, ISUB, IMUL, IAND, IOR, IXOR, LADD, LSUB, LMUL, LAND, LOR, LXOR -> {
                boolean wide = op == LADD || op == LSUB || op == LMUL || op == LAND || op == LOR || op == LXOR;
                String f = wide ? ".j" : ".i";
                String u = wide ? "uint64_t" : "uint32_t";
                String arithmetic = switch (op) {
                    case IADD, LADD -> "+";
                    case ISUB, LSUB -> "-";
                    case IMUL, LMUL -> "*";
                    case IAND, LAND -> "&";
                    case IOR, LOR -> "|";
                    default -> "^";
                };
                String left = "(" + u + ")" + b + f;
                String right = "(" + u + ")" + a + f;
                String expression = wrappingOperation == null ? null
                    : wrappingOperation.lower(instructionIndex, op, left, right);
                if (expression == null) expression = left + " " + arithmetic + " " + right;
                line(code, b + f + " = bits_" + f.charAt(1) + "(" + expression + ");");
            }
            case INEG -> line(code, a + ".i = bits_i(0U - (uint32_t)" + a + ".i);");
            case LNEG -> line(code, a + ".j = bits_j(UINT64_C(0) - (uint64_t)" + a + ".j);");
            case ISHL, ISHR, IUSHR, LSHL, LSHR, LUSHR -> {
                boolean wide = op == LSHL || op == LSHR || op == LUSHR;
                char f = wide ? 'j' : 'i';
                int width = wide ? 64 : 32;
                String bits = "(uint" + width + "_t)" + b + "." + f;
                String shift = "((uint32_t)" + a + ".i & " + (width - 1) + "U)";
                String expression = switch (op) {
                    case ISHR, LSHR -> "sar_" + f + "(" + bits + ", " + shift + ")";
                    case ISHL, LSHL -> bits + " << " + shift;
                    default -> bits + " >> " + shift;
                };
                line(code, b + "." + f + " = bits_" + f + "(" + expression + ");");
            }
            case IDIV, IREM, LDIV, LREM -> {
                boolean wide = op == LDIV || op == LREM;
                boolean mod = op == IREM || op == LREM;
                String f = wide ? ".j" : ".i";
                String low = wide ? "INT64_MIN" : "INT32_MIN";
                line(code, "if (" + a + f + " == 0) { arithmetic_error(env); " + failure.get() + " }");
                line(code, b + f + " = (" + b + f + " == " + low + " && " + a + f + " == -1) ? "
                    + (mod ? "0" : low) + " : " + b + f + (mod ? " % " : " / ") + a + f + ";");
            }
            case FADD, FSUB, FMUL, FDIV, DADD, DSUB, DMUL, DDIV -> {
                boolean wide = op == DADD || op == DSUB || op == DMUL || op == DDIV;
                String f = wide ? ".d" : ".f";
                String operator = switch (op) {
                    case FADD, DADD -> "+";
                    case FSUB, DSUB -> "-";
                    case FMUL, DMUL -> "*";
                    default -> "/";
                };
                line(code, b + f + " = " + b + f + " " + operator + " " + a + f + ";");
            }
            case FREM -> line(code, b + ".f = fmodf(" + b + ".f, " + a + ".f);");
            case DREM -> line(code, b + ".d = fmod(" + b + ".d, " + a + ".d);");
            case FNEG -> line(code, a + ".f = -" + a + ".f;");
            case DNEG -> line(code, a + ".d = -" + a + ".d;");
            case I2L -> line(code, a + ".j = " + a + ".i;");
            case I2F -> line(code, a + ".f = (jfloat)" + a + ".i;");
            case I2D -> line(code, a + ".d = (jdouble)" + a + ".i;");
            case L2I -> line(code, a + ".i = bits_i((uint32_t)" + a + ".j);");
            case L2F -> line(code, a + ".f = (jfloat)" + a + ".j;");
            case L2D -> line(code, a + ".d = (jdouble)" + a + ".j;");
            case F2D -> line(code, a + ".d = " + a + ".f;");
            case D2F -> line(code, a + ".f = (jfloat)" + a + ".d;");
            case F2I, D2I -> line(code, a + ".i = fp_i(" + a + (op == F2I ? ".f" : ".d") + ");");
            case F2L, D2L -> line(code, a + ".j = fp_j(" + a + (op == F2L ? ".f" : ".d") + ");");
            case I2B -> line(code, a + ".i = narrow_i(" + a + ".i, 255U, 128U);");
            case I2S -> line(code, a + ".i = narrow_i(" + a + ".i, 65535U, 32768U);");
            case I2C -> line(code, a + ".i = (jint)((uint32_t)" + a + ".i & 65535U);");
            case LCMP, FCMPL, FCMPG, DCMPL, DCMPG -> {
                String f = op == LCMP ? ".j" : (op == FCMPL || op == FCMPG ? ".f" : ".d");
                String otherwise = op == LCMP ? "0" : "((" + b + f + " == " + a + f + ") ? 0 : "
                    + (op == FCMPG || op == DCMPG ? "1" : "-1") + ")";
                line(code, b + ".i = (" + b + f + " < " + a + f + ") ? -1 : ("
                    + b + f + " > " + a + f + ") ? 1 : " + otherwise + ";");
            }
            case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE ->
                jump(code, transfer, insn, a + ".i " + compare(op - IFEQ) + " 0");
            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE ->
                jump(code, transfer, insn, b + ".i " + compare(op - IF_ICMPEQ) + " " + a + ".i");
            case IFNULL, IFNONNULL ->
                jump(code, transfer, insn, a + ".r " + (op == IFNULL ? "==" : "!=") + " NULL");
            case IF_ACMPEQ, IF_ACMPNE -> {
                String left = b + ".r";
                String right = a + ".r";
                // Different non-null handles may still refer to the same Java object.
                String same = "(" + left + " == " + right + " || (" + left + " != NULL && " + right
                    + " != NULL && (*env)->IsSameObject(env, " + left + ", " + right + ")))";
                jump(code, transfer, insn, (op == IF_ACMPNE ? "!" : "") + same);
            }
            case GOTO -> jump(code, transfer, insn, null);
            case TABLESWITCH -> {
                TableSwitchInsnNode table = (TableSwitchInsnNode) insn;
                line(code, "switch (" + a + ".i) {");
                for (int i = 0; i < table.labels.size(); i++)
                    line(code, "case " + ((long) table.min + i) + ": " + transfer.apply(table.labels.get(i)));
                line(code, "default: " + transfer.apply(table.dflt) + " }");
            }
            case LOOKUPSWITCH -> {
                LookupSwitchInsnNode lookup = (LookupSwitchInsnNode) insn;
                line(code, "switch (" + a + ".i) {");
                for (int i = 0; i < lookup.keys.size(); i++)
                    line(code, "case " + lookup.keys.get(i) + ": " + transfer.apply(lookup.labels.get(i)));
                line(code, "default: " + transfer.apply(lookup.dflt) + " }");
            }
            case RETURN -> line(code, "return;");
            case IRETURN -> {
                String value = switch (result.getSort()) {
                    case Type.BOOLEAN -> "(jboolean)((uint32_t)" + a + ".i & 1U)";
                    case Type.BYTE -> "(jbyte)narrow_i(" + a + ".i, 255U, 128U)";
                    case Type.SHORT -> "(jshort)narrow_i(" + a + ".i, 65535U, 32768U)";
                    case Type.CHAR -> "(jchar)((uint32_t)" + a + ".i & 65535U)";
                    default -> a + ".i";
                };
                line(code, "return " + value + ";");
            }
            case LRETURN, FRETURN, DRETURN, ARETURN -> line(code, "return " + a + "." + field(result) + ";");
            case NEW -> throw new Unsupported("object allocation requires uninitialized-object tracking");
            case NEWARRAY, ANEWARRAY, MULTIANEWARRAY -> {
                Type type = arrayAllocationType(insn);
                if (op == NEWARRAY && hasSmallConstantLength(insn)) {
                    String call = "(*env)->New" + suffix(arrayComponent(type)) + "Array(env, " + a + ".i)";
                    emitReferenceResult(code, a + ".r", call, failure, references);
                } else {
                    if (bridges == null) throw new Unsupported("array allocation requires a JVM bridge");
                    MethodNode bridge = bridges.allocateArray(insn, instructionIndex, type);
                    emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false,
                        lookups, lookups.slot(instructionIndex));
                }
            }
            case CHECKCAST, INSTANCEOF -> {
                var check = (TypeInsnNode) insn;
                boolean object = check.desc.equals("java/lang/Object");
                boolean declaringClass = check.desc.equals(owner.name);
                Type receiver = frame.getStack(depth - 1).getType();
                if (op == INSTANCEOF && object) {
                    line(code, a + ".i = " + a + ".r != NULL;");
                } else if (op == INSTANCEOF && declaringClass) {
                    ensureDeclaringClass(code, owner, method, failure, lookups);
                    // JNI returns true for null, whereas JVM instanceof always returns false.
                    line(code, a + ".i = " + a + ".r != NULL && (*env)->IsInstanceOf(env, " + a + ".r, declaring);");
                    pending(code, failure);
                } else if (op == INSTANCEOF && isPrimitiveArray(check.desc)) {
                    // Primitive array classes have no application-loader linkage or class initializer.
                    line(code, "if (" + a + ".r == NULL) {");
                    line(code, "    " + a + ".i = 0;");
                    line(code, "} else {");
                    line(code, "    jclass tested = " + lookups.linkage.lookup(CLASS, check.desc, null) + ";");
                    pending(code, failure);
                    line(code, "    " + a + ".i = (*env)->IsInstanceOf(env, " + a + ".r, tested);");
                    line(code, "    (*env)->DeleteLocalRef(env, tested);");
                    pending(code, failure);
                    line(code, "}");
                } else if (!(op == CHECKCAST && isIdentityCast(owner, check, receiver))) {
                    if (bridges == null) throw new Unsupported("reference type resolution requires a JVM bridge");
                    MethodNode bridge = bridges.typeCheck(check, instructionIndex);
                    emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false,
                        lookups, lookups.slot(instructionIndex));
                }
            }
            case ATHROW -> {
                if (bridges == null) throw new Unsupported("explicit throw requires a JVM bridge");
                MethodNode bridge = bridges.throwException(instructionIndex);
                emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false,
                    lookups, lookups.slot(instructionIndex));
                line(code, zeroReturn(result));
            }
            case MONITORENTER -> {
                if (!NonNullValues.at(facts, depth - 1)) nullCheck(code, a + ".r", failure);
                line(code, "if ((*env)->MonitorEnter(env, " + a + ".r) != JNI_OK) { " + failure.get() + " }");
                line(code, "held_monitors[held_count++] = " + a + ".r;");
            }
            case MONITOREXIT -> {
                line(code, "if ((*env)->MonitorExit(env, " + a + ".r) != JNI_OK) { " + failure.get() + " }");
                line(code, "--held_count;");
            }
            case INVOKEDYNAMIC -> {
                var dynamic = (InvokeDynamicInsnNode) insn;
                if (bridges == null || !bridges.supportsInvokeDynamic(dynamic))
                    throw new Unsupported("dynamic call-site linkage is not verified for this bootstrap: "
                        + dynamic.bsm.getOwner() + "." + dynamic.bsm.getName()
                        + " with " + dynamic.bsmArgs.length + " static arguments");
                MethodNode bridge = bridges.dynamic(dynamic, instructionIndex);
                emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false,
                    lookups, lookups.slot(instructionIndex));
            }
            default -> throw new Unsupported("unsupported operation");
        }
    }


    private static final class ReferenceValue extends BasicValue {
        // Null means that a merge exceeded the limit. Keep using the common type, but do
        // not add alternatives back on a later merge, including on loop backedges.
        private final Set<Type> alternatives;

        ReferenceValue(Type type, Set<Type> alternatives) {
            super(type);
            this.alternatives = alternatives;
        }

        @Override public boolean equals(Object other) {
            return other instanceof ReferenceValue reference && getType().equals(reference.getType())
                && java.util.Objects.equals(alternatives, reference.alternatives);
        }

        @Override public int hashCode() {
            return 31 * getType().hashCode() + java.util.Objects.hashCode(alternatives);
        }
    }

    /** Typed stack frames plus the sites where a reference was widened across a control-flow join. */
    record TypedFrames(Frame<BasicValue>[] frames, Set<AbstractInsnNode> joinAssignments) {}

    /**
     * Runs the same typed verification the native translator uses, exposing the frames and the join
     * widenings so other translators (the VM constructor rewriter) can plan from exact reference types.
     */
    static TypedFrames analyzeTyped(ClassNode owner, MethodNode method, ReferenceHierarchy hierarchy) throws Unsupported {
        var verifier = new TypedVerifier(owner, hierarchy);
        try {
            Frame<BasicValue>[] frames = new Analyzer<>(verifier).analyze(owner.name, method);
            return new TypedFrames(frames, verifier.joinAssignments);
        } catch (AnalyzerException | RuntimeException e) {
            throw new Unsupported("bytecode verification failed: " + e.getMessage());
        }
    }

    /** Keeps exact descriptor types without loading application classes into the tool VM. */
    private static final class TypedVerifier extends BasicVerifier {
        private static final int MAX_REFERENCE_ALTERNATIVES = 16;
        private final ClassNode owner;
        private final ReferenceHierarchy hierarchy;
        private final Set<AbstractInsnNode> joinAssignments = new HashSet<>();

        TypedVerifier(ClassNode owner, ReferenceHierarchy hierarchy) {
            super(ASM9);
            this.owner = owner;
            this.hierarchy = hierarchy;
        }

        @Override public BasicValue naryOperation(AbstractInsnNode instruction, List<? extends BasicValue> values)
                throws AnalyzerException {
            Type[] parameters;
            Type receiver = null;
            ArrayList<BasicValue> checked = null;
            int start = 0;
            if (instruction instanceof MethodInsnNode call) {
                boolean constructor = call.getOpcode() == INVOKESPECIAL && call.name.equals("<init>");
                if (!constructor && !JvmBridges.supportsCall(call)) return super.naryOperation(instruction, values);
                parameters = Type.getArgumentTypes(call.desc);
                if (call.getOpcode() != INVOKESTATIC) receiver = Type.getObjectType(call.owner);
                if (call.getOpcode() == INVOKESPECIAL && (constructor || JvmBridges.usesCallBridge(owner, call))) {
                    start = 1;
                    if (!constructor) {
                        validateSpecialCall(call, values.getFirst());
                        // BasicVerifier expects the named owner. The JVM requires the caller type,
                        // which was checked above and will be used in the bridge descriptor.
                        checked = new ArrayList<>(values);
                        checked.set(0, newValue(receiver));
                    }
                }
            } else if (instruction instanceof InvokeDynamicInsnNode dynamic) {
                parameters = Type.getArgumentTypes(dynamic.desc);
            } else {
                return super.naryOperation(instruction, values);
            }
            int firstArgument = receiver == null ? 0 : 1;
            for (int i = start; i < values.size(); i++) {
                Type expected = i < firstArgument ? receiver : parameters[i - firstArgument];
                BasicValue value = values.get(i);
                // Direct JNI calls pass reference handles unchanged, so a proof for every
                // incoming type is sufficient even when the common frame type is too broad.
                BasicValue operand = widenReference(instruction, value, expected);
                if (operand == value) continue;
                if (checked == null) checked = new ArrayList<>(values);
                checked.set(i, operand);
            }
            BasicValue result = super.naryOperation(instruction, checked == null ? values : checked);
            if (instruction instanceof MethodInsnNode call && primitiveArrayClone(call))
                return newValue(Type.getType(call.owner));
            return result;
        }

        private BasicValue widenReference(AbstractInsnNode instruction, BasicValue value, Type expected) {
            if (value.isReference() && isReferenceType(expected) && !referenceSubtype(value.getType(), expected)) {
                if (hierarchy.proves(value.getType(), expected)) return newValue(expected);
                if (provesAlternatives(value, expected, hierarchy)) {
                    joinAssignments.add(instruction);
                    return newValue(expected);
                }
            }
            return value;
        }

        private void validateSpecialCall(MethodInsnNode call, BasicValue receiver) throws AnalyzerException {
            boolean validTarget = call.itf ? owner.interfaces.contains(call.owner)
                : call.owner.equals(owner.name) || hierarchy.provesSuperclass(owner.superName, call.owner);
            if (!validTarget)
                throw new AnalyzerException(call, "invokespecial target is not a proven superclass or direct superinterface");
            Type caller = Type.getObjectType(owner.name);
            if (!receiver.isReference()
                || (!referenceSubtype(receiver.getType(), caller) && !hierarchy.proves(receiver.getType(), caller)))
                throw new AnalyzerException(call, "invokespecial receiver is not assignable to the caller class");
        }
        @Override public BasicValue newValue(Type type) {
            if (type != null && isReferenceType(type)) return new ReferenceValue(type, Set.of(type));
            if (isNarrow(type)) return new BasicValue(type);
            return super.newValue(type);
        }
        @Override public BasicValue copyOperation(AbstractInsnNode insn, BasicValue value) throws AnalyzerException {
            if ((insn.getOpcode() == ILOAD || insn.getOpcode() == ISTORE) && isNarrow(value.getType())) return value;
            return super.copyOperation(insn, value);
        }
        @Override public BasicValue newOperation(AbstractInsnNode insn) throws AnalyzerException {
            BasicValue result = super.newOperation(insn);
            int opcode = insn.getOpcode();
            if (opcode >= ICONST_M1 && opcode <= ICONST_5) return integralConstant(opcode - ICONST_0);
            if (opcode == BIPUSH || opcode == SIPUSH) return integralConstant(((IntInsnNode) insn).operand);
            if (insn instanceof LdcInsnNode constant && constant.cst instanceof Integer number) return integralConstant(number);
            return result;
        }
        @Override public BasicValue unaryOperation(AbstractInsnNode insn, BasicValue value) throws AnalyzerException {
            if (insn instanceof FieldInsnNode field) {
                if (insn.getOpcode() == PUTSTATIC) value = widenReference(insn, value, Type.getType(field.desc));
                if (insn.getOpcode() == GETFIELD) value = widenReference(insn, value, Type.getObjectType(field.owner));
            }
            BasicValue result = super.unaryOperation(insn, value);
            return switch (insn.getOpcode()) {
                case I2B -> newValue(Type.BYTE_TYPE);
                case I2C -> newValue(Type.CHAR_TYPE);
                case I2S -> newValue(Type.SHORT_TYPE);
                default -> result;
            };
        }
        @Override public BasicValue binaryOperation(AbstractInsnNode insn, BasicValue left, BasicValue right) throws AnalyzerException {
            if (insn.getOpcode() == PUTFIELD) {
                var field = (FieldInsnNode) insn;
                left = widenReference(insn, left, Type.getObjectType(field.owner));
                right = widenReference(insn, right, Type.getType(field.desc));
            }
            BasicValue result = super.binaryOperation(insn, left, right);
            return switch (insn.getOpcode()) {
                case BALOAD -> newValue(Type.getType("[Z").equals(left.getType()) ? Type.BOOLEAN_TYPE : Type.BYTE_TYPE);
                case CALOAD -> newValue(Type.CHAR_TYPE);
                case SALOAD -> newValue(Type.SHORT_TYPE);
                default -> result;
            };
        }
        @Override public void returnOperation(AbstractInsnNode insn, BasicValue value, BasicValue expected)
                throws AnalyzerException {
            if (insn.getOpcode() == ARETURN && expected != null) value = widenReference(insn, value, expected.getType());
            super.returnOperation(insn, value, expected);
        }
        @Override public BasicValue ternaryOperation(AbstractInsnNode insn, BasicValue array, BasicValue index,
                                                    BasicValue value) throws AnalyzerException {
            // BasicVerifier checks array-store indices by equality against INT_VALUE.
            // Narrow integer values use the same JVM int stack category.
            if (isNarrow(index.getType())) index = BasicValue.INT_VALUE;
            return super.ternaryOperation(insn, array, index, value);
        }
        private BasicValue integralConstant(int value) {
            if (value == 0 || value == 1) return newValue(Type.BOOLEAN_TYPE);
            if (value == (byte) value) return newValue(Type.BYTE_TYPE);
            if (value == (short) value) return newValue(Type.SHORT_TYPE);
            if (value == (char) value) return newValue(Type.CHAR_TYPE);
            return BasicValue.INT_VALUE;
        }
        @Override protected boolean isArrayValue(BasicValue value) {
            return value.getType() != null && (value.getType().getSort() == Type.ARRAY || isNull(value.getType()));
        }
        @Override protected BasicValue getElementValue(BasicValue value) throws AnalyzerException {
            Type type = value.getType();
            if (type != null && isNull(type)) return value;
            if (type != null && type.getSort() == Type.ARRAY) {
                Type component = arrayComponent(type);
                if (value instanceof ReferenceValue reference && reference.alternatives != null) {
                    var elements = new HashSet<Type>();
                    for (Type alternative : reference.alternatives) elements.add(arrayComponent(alternative));
                    return new ReferenceValue(component, Set.copyOf(elements));
                }
                return new ReferenceValue(component, null);
            }
            throw new AnalyzerException(null, "array operand requires a proven array type");
        }
        @Override protected boolean isSubTypeOf(BasicValue value, BasicValue expected) {
            if (value.equals(expected)) return true;
            if (isStackInt(value.getType()) && isStackInt(expected.getType())) return true;
            if (value.isReference() && expected.isReference()) {
                if (isNull(value.getType())) return true;
                return referenceSubtype(value.getType(), expected.getType());
            }
            return false;
        }
        @Override public BasicValue merge(BasicValue left, BasicValue right) {
            if (left.equals(right)) return left;
            if (isStackInt(left.getType()) && isStackInt(right.getType())) return BasicValue.INT_VALUE;
            if (left.isReference() && right.isReference()) {
                if (isNull(left.getType())) return right;
                if (isNull(right.getType())) return left;
                Type common = mergeReferenceTypes(left.getType(), right.getType(), hierarchy);
                if (left instanceof ReferenceValue first && first.alternatives != null
                    && right instanceof ReferenceValue second && second.alternatives != null) {
                    var joined = new HashSet<>(first.alternatives);
                    joined.addAll(second.alternatives);
                    if (joined.size() <= MAX_REFERENCE_ALTERNATIVES)
                        return new ReferenceValue(common, Set.copyOf(joined));
                }
                return new ReferenceValue(common, null);
            }
            return BasicValue.UNINITIALIZED_VALUE;
        }
    }

    private static boolean hasSmallConstantLength(AbstractInsnNode allocation) {
        // An adjacent push with no intervening label supplies the size on every path to NEWARRAY.
        // Keep variable and negative sizes in the JVM, which supplies the original allocation errors.
        var push = allocation.getPrevious();
        if (push == null) return false;
        int opcode = push.getOpcode();
        return (opcode >= ICONST_0 && opcode <= ICONST_5)
            || ((opcode == BIPUSH || opcode == SIPUSH) && ((IntInsnNode) push).operand >= 0);
    }

    private static Type arrayAllocationType(AbstractInsnNode insn) throws Unsupported {
        if (insn instanceof MultiANewArrayInsnNode multi) return Type.getType(multi.desc);
        if (insn instanceof TypeInsnNode reference) return Type.getType("[" + Type.getObjectType(reference.desc).getDescriptor());
        int element = ((IntInsnNode) insn).operand;
        return switch (element) {
            case T_BOOLEAN -> Type.getType("[Z");
            case T_CHAR -> Type.getType("[C");
            case T_FLOAT -> Type.getType("[F");
            case T_DOUBLE -> Type.getType("[D");
            case T_BYTE -> Type.getType("[B");
            case T_SHORT -> Type.getType("[S");
            case T_INT -> Type.getType("[I");
            case T_LONG -> Type.getType("[J");
            default -> throw new Unsupported("invalid primitive array type " + element);
        };
    }

    private static boolean isNarrow(Type type) {
        return type != null && type.getSort() >= Type.BOOLEAN && type.getSort() <= Type.SHORT;
    }

    private static boolean isStackInt(Type type) {
        return Type.INT_TYPE.equals(type) || isNarrow(type);
    }

    static boolean referenceSubtype(Type actual, Type expected) {
        if (actual.equals(expected) || isNull(actual)) return true;
        if (expected.equals(OBJECT_TYPE)) return true;
        if (actual.getSort() == Type.ARRAY) {
            if (expected.getSort() != Type.ARRAY)
                return expected.equals(CLONEABLE_TYPE) || expected.equals(SERIALIZABLE_TYPE);
            Type left = arrayComponent(actual);
            Type right = arrayComponent(expected);
            if (isReferenceType(left) && isReferenceType(right))
                return referenceSubtype(left, right);
        }
        return false;
    }

    private static boolean provesAlternatives(BasicValue value, Type expected, ReferenceHierarchy hierarchy) {
        if (!(value instanceof ReferenceValue reference) || reference.alternatives == null
            || reference.alternatives.size() < 2) return false;
        for (Type candidate : reference.alternatives)
            if (!referenceSubtype(candidate, expected) && !hierarchy.proves(candidate, expected)) return false;
        return true;
    }

    private static Type bridgeParameter(Type expected, BasicValue value, ReferenceHierarchy hierarchy) {
        Type actual = value.getType();
        if (!isReferenceType(expected) || referenceSubtype(actual, expected)) return expected;
        return bridgeType(expected, value, hierarchy);
    }

    private static Type bridgeReceiver(String owner, BasicValue value, ReferenceHierarchy hierarchy) {
        return bridgeType(Type.getObjectType(owner), value, hierarchy);
    }

    private static Type bridgeType(Type expected, BasicValue value, ReferenceHierarchy hierarchy) {
        Type actual = value.getType();
        // Preserve the original narrower descriptor whenever it is sufficient, including
        // the reference required by JVM protected-access checks on the receiver.
        if (provesAlternatives(value, expected, hierarchy)
            && !referenceSubtype(actual, expected) && !hierarchy.proves(actual, expected)) return expected;
        return actual;
    }

    private static Type mergeReferenceTypes(Type left, Type right, ReferenceHierarchy hierarchy) {
        if (left.equals(right) || isNull(right)) return left;
        if (isNull(left)) return right;
        if (left.getSort() == Type.OBJECT && right.getSort() == Type.OBJECT)
            return Type.getObjectType(hierarchy.commonSuperclass(left.getInternalName(), right.getInternalName()));
        if (left.getSort() == Type.ARRAY && right.getSort() == Type.ARRAY) {
            Type leftComponent = arrayComponent(left);
            Type rightComponent = arrayComponent(right);
            // Reference array covariance preserves the merged component type.
            if (isReferenceType(leftComponent) && isReferenceType(rightComponent))
                return Type.getType("[" + mergeReferenceTypes(leftComponent, rightComponent, hierarchy).getDescriptor());
        }
        if (referenceSubtype(left, right)) return right;
        if (referenceSubtype(right, left)) return left;
        return OBJECT_TYPE;
    }

    private static Type arrayComponent(Type array) {
        return Type.getType(array.getDescriptor().substring(1));
    }

    private static boolean isReferenceType(Type type) {
        return type.getSort() == Type.ARRAY || type.getSort() == Type.OBJECT;
    }

    private static boolean isNull(Type type) {
        return type != null && type.equals(BasicInterpreter.NULL_TYPE);
    }

    private static void ensureDeclaringClass(StringBuilder code, ClassNode owner, MethodNode method,
                                             Supplier<String> failure, CallLookups lookups) {
        if ((method.access & ACC_STATIC) != 0) return;
        // This local reference belongs to the native invocation and survives its JVM callbacks.
        line(code, "if (declaring == NULL) {");
        line(code, "declaring = " + lookups.linkage.lookup(CLASS, owner.name, null) + ";");
        pending(code, failure);
        line(code, "}");
    }

    private static void pending(StringBuilder code, Supplier<String> failure) {
        line(code, "if ((*env)->ExceptionCheck(env)) { " + failure.get() + " }");
    }

    private static void nullCheck(StringBuilder code, String reference, Supplier<String> failure) {
        line(code, "if (" + reference + " == NULL) { null_error(env); " + failure.get() + " }");
    }

    private static boolean isPrimitiveArray(String descriptor) {
        int dimensions = 0;
        while (dimensions < descriptor.length() && descriptor.charAt(dimensions) == '[') dimensions++;
        return dimensions > 0 && dimensions <= 255 && dimensions == descriptor.length() - 1
            && "ZCBSIFJD".indexOf(descriptor.charAt(dimensions)) >= 0;
    }

    private static boolean isIdentityCast(ClassNode owner, TypeInsnNode check, Type receiver) {
        return check.desc.equals("java/lang/Object") || (check.desc.equals(owner.name)
            && (isNull(receiver) || Type.getObjectType(owner.name).equals(receiver)))
            || (isPrimitiveArray(check.desc) && referenceSubtype(receiver, Type.getType(check.desc)));
    }

    private static boolean primitiveArrayClone(MethodInsnNode call) {
        return call.getOpcode() == INVOKEVIRTUAL && !call.itf && call.name.equals("clone")
            && call.desc.equals("()Ljava/lang/Object;") && isPrimitiveArray(call.owner);
    }

    private static int referenceCapacity(ClassNode owner, MethodNode method, Frame<BasicValue>[] frames, JvmBridges bridges) {
        int produced = 0;
        for (AbstractInsnNode instruction : method.instructions) {
            int opcode = instruction.getOpcode();
            if (opcode == AALOAD || opcode == NEW || JvmBridges.arrayAllocation(opcode)) produced++;
            else if (opcode == CHECKCAST) {
                Frame<BasicValue> frame = frames[method.instructions.indexOf(instruction)];
                if (frame != null && !isIdentityCast(owner, (TypeInsnNode) instruction,
                    frame.getStack(frame.getStackSize() - 1).getType())) produced++;
            }
            else if (instruction instanceof LdcInsnNode constant) {
                Type type = bridges == null ? JvmBridges.linkedConstantType(constant) : bridges.constantType(constant);
                if (type != null) produced++;
            }
            else if (instruction instanceof InvokeDynamicInsnNode) produced++;
            else if (instruction instanceof FieldInsnNode member
                && (member.getOpcode() == GETFIELD || member.getOpcode() == GETSTATIC)) {
                Type type = Type.getType(member.desc);
                if (type.getSort() == Type.ARRAY || type.getSort() == Type.OBJECT) produced++;
            } else if (instruction instanceof MethodInsnNode member) {
                Type type = Type.getReturnType(member.desc);
                if (type.getSort() == Type.ARRAY || type.getSort() == Type.OBJECT) produced++;
            }
        }
        // One declaring-class lookup and one exception helper may coexist with the
        // bounded reference results. Small methods use JNI's guaranteed 16 slots.
        return produced + 2;
    }

    private static void emitReferenceResult(StringBuilder code, String destination, String call,
                                            Supplier<String> failure, ReferenceResult references) {
        emitReferenceResult(code, destination, call, failure, references, references == ReferenceResult.FRAMED ? 1 : 0);
    }

    private static void emitReferenceResult(StringBuilder code, String destination, String call,
                                            Supplier<String> failure, ReferenceResult references, int frameCapacity) {
        String retain = "remember_local(owned, &owned_count, " + destination + ", declaring);";
        if (frameCapacity == 0) {
            line(code, destination + " = " + call + ";");
            pending(code, failure);
            if (references == ReferenceResult.OWNED) line(code, retain);
            return;
        }
        // Drop temporaries from failed calls before resuming in a handler. On success
        // only the result escapes the frame, including when the call returns an input handle.
        line(code, "{");
        line(code, "if ((*env)->PushLocalFrame(env, " + frameCapacity + ") < 0) { " + failure.get() + " }");
        line(code, "jobject result = " + call + ";");
        line(code, "if ((*env)->ExceptionCheck(env)) { (void)(*env)->PopLocalFrame(env, NULL); "
            + failure.get() + " }");
        line(code, destination + " = (*env)->PopLocalFrame(env, result);");
        if (references != ReferenceResult.UNTRACKED) line(code, retain);
        pending(code, failure);
        line(code, "}");
    }

    private static String stack(int index) { return "s[" + index + "]"; }

    private static void arrayAccess(StringBuilder code, AbstractInsnNode insn, Frame<BasicValue> frame, Frame<BasicValue> facts,
                                    Supplier<String> failure, ReferenceResult references) throws Unsupported {
        int op = insn.getOpcode();
        boolean store = op >= IASTORE && op <= SASTORE;
        int base = frame.getStackSize() - (store ? 3 : 2);
        Type array = frame.getStack(base).getType();
        if (isNull(array)) {
            line(code, "null_error(env); " + failure.get());
            return;
        }
        if (array == null || array.getSort() != Type.ARRAY)
            throw new Unsupported("array access requires an exact array descriptor (including byte versus boolean)");
        Type element = arrayComponent(array);
        String kind = switch (element.getSort()) {
            case Type.BOOLEAN -> "Boolean";
            case Type.BYTE -> "Byte";
            case Type.CHAR -> "Char";
            case Type.SHORT -> "Short";
            case Type.INT -> "Int";
            case Type.LONG -> "Long";
            case Type.FLOAT -> "Float";
            case Type.DOUBLE -> "Double";
            case Type.OBJECT, Type.ARRAY -> "Object";
            default -> throw new Unsupported("unsupported array element descriptor");
        };
        int expected = switch (element.getSort()) {
            case Type.BOOLEAN, Type.BYTE -> BALOAD;
            case Type.CHAR -> CALOAD;
            case Type.SHORT -> SALOAD;
            case Type.INT -> IALOAD;
            case Type.LONG -> LALOAD;
            case Type.FLOAT -> FALOAD;
            case Type.DOUBLE -> DALOAD;
            default -> AALOAD;
        };
        if (op != expected + (store ? IASTORE - IALOAD : 0))
            throw new Unsupported("array opcode disagrees with element descriptor " + array.getDescriptor());
        String ref = stack(base) + ".r", index = stack(base + 1) + ".i";
        if (!NonNullValues.at(facts, base)) nullCheck(code, ref, failure);
        line(code, "{ jsize length = (*env)->GetArrayLength(env, (jarray)" + ref + ");");
        pending(code, failure);
        line(code, "if (" + index + " < 0 || " + index + " >= length) { bounds_error(env, " + index + ", length); " + failure.get() + " }");
        if (kind.equals("Object")) {
            if (store)
                line(code, "(*env)->SetObjectArrayElement(env, (jobjectArray)" + ref + ", " + index + ", " + stack(base + 2) + ".r);");
            else emitReferenceResult(code, ref, "(*env)->GetObjectArrayElement(env, (jobjectArray)" + ref + ", " + index + ")",
                failure, references);
        } else {
            String arrayType = "j" + kind.toLowerCase(Locale.ROOT) + "Array";
            line(code, jni(element) + " element;");
            if (store) {
                line(code, "element = " + narrowed(element, stack(base + 2) + "." + field(element)) + ";");
                line(code, "(*env)->Set" + kind + "ArrayRegion(env, (" + arrayType + ")" + ref + ", " + index + ", 1, &element);");
            } else {
                line(code, "(*env)->Get" + kind + "ArrayRegion(env, (" + arrayType + ")" + ref + ", " + index + ", 1, &element);");
                pending(code, failure);
                line(code, stack(base) + "." + field(element) + " = element;");
            }
        }
        if (store || !isReferenceType(element)) pending(code, failure);
        line(code, "}");
    }

    static String narrowed(Type type, String expression) {
        return switch (type.getSort()) {
            case Type.BOOLEAN -> "(jboolean)((uint32_t)(" + expression + ") & 1U)";
            case Type.BYTE -> "(jbyte)narrow_i(" + expression + ", 255U, 128U)";
            case Type.CHAR -> "(jchar)((uint32_t)(" + expression + ") & 65535U)";
            case Type.SHORT -> "(jshort)narrow_i(" + expression + ", 65535U, 32768U)";
            default -> expression;
        };
    }

    static String suffix(Type type) {
        return switch (type.getSort()) {
            case Type.VOID -> "Void";
            case Type.BOOLEAN -> "Boolean";
            case Type.BYTE -> "Byte";
            case Type.CHAR -> "Char";
            case Type.SHORT -> "Short";
            case Type.INT -> "Int";
            case Type.LONG -> "Long";
            case Type.FLOAT -> "Float";
            case Type.DOUBLE -> "Double";
            default -> "Object";
        };
    }

    private static void fieldAccess(StringBuilder code, ClassNode owner, MethodNode method, FieldInsnNode insn,
                                    Frame<BasicValue> frame, Frame<BasicValue> facts, Supplier<String> failure,
                                    int instructionIndex, JvmBridges bridges,
                                    ReferenceResult references, CallLookups lookups, ReferenceHierarchy hierarchy) throws Unsupported {
        boolean statik = insn.getOpcode() == GETSTATIC || insn.getOpcode() == PUTSTATIC;
        boolean store = insn.getOpcode() == PUTFIELD || insn.getOpcode() == PUTSTATIC;
        int depth = frame.getStackSize();
        FieldNode declaration = JvmBridges.declaredField(owner, insn);
        if (declaration != null) {
            if (statik != ((declaration.access & ACC_STATIC) != 0))
                throw new Unsupported("field staticness disagrees with opcode");
            if (store && (declaration.access & ACC_FINAL) != 0)
                throw new Unsupported("writes to final fields require JVM initializer checks");
        }
        Type type = Type.getType(insn.desc);
        if (JvmBridges.usesFieldBridge(declaration)) {
            if (bridges == null) throw new Unsupported("symbolic and volatile field operations require a JVM bridge");
            Type receiver = statik ? null : bridgeReceiver(insn.owner, frame.getStack(depth - (store ? 2 : 1)), hierarchy);
            Type value = store ? bridgeParameter(type, frame.getStack(depth - 1), hierarchy) : null;
            MethodNode bridge = bridges.field(insn, instructionIndex, receiver, value);
            emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false,
                lookups, lookups.slot(instructionIndex));
            return;
        }
        int receiverIndex = depth - (store ? 2 : 1);
        String receiver = statik ? "declaring" : stack(receiverIndex) + ".r";
        if (!statik && !NonNullValues.at(facts, receiverIndex)) nullCheck(code, receiver, failure);
        line(code, "{");
        ensureDeclaringClass(code, owner, method, failure, lookups);
        String lookup = lookups.linkage.lookup(statik ? STATIC_FIELD : FIELD, insn.name, insn.desc) + ";";
        emitMemberLookup(code, "jfieldID", lookup, lookups.memberSlot(instructionIndex, MemberLookup.field(insn)), failure);
        String api = (store ? "Set" : "Get") + (statik ? "Static" : "") + suffix(type) + "Field";
        String call = "(*env)->" + api + "(env, " + receiver + ", member" +
            (store ? ", " + narrowed(type, stack(depth - 1) + "." + field(type)) : "") + ")";
        String destination = stack(depth - (statik ? 0 : 1)) + "." + field(type);
        if (!store && isReferenceType(type)) {
            emitReferenceResult(code, destination, call, failure, references);
        } else {
            line(code, store ? call + ";" : destination + " = " + call + ";");
            pending(code, failure);
        }
        line(code, "}");
    }

    private static void methodCall(StringBuilder code, ClassNode owner, MethodNode method, MethodInsnNode insn,
                                   Frame<BasicValue> frame, Frame<BasicValue> facts, Supplier<String> failure,
                                   int instructionIndex, JvmBridges bridges,
                                    ReferenceResult references, CallLookups lookups, CustomIntrinsics customIntrinsics,
                                    ReferenceHierarchy hierarchy) throws Unsupported {
        if (insn.name.startsWith("<")) throw new Unsupported("constructor calls require uninitialized-object tracking");
        if (primitiveArrayClone(insn)) {
            primitiveArrayClone(code, frame, facts, failure, references, lookups, instructionIndex);
            return;
        }
        if (insn.getOpcode() == INVOKEVIRTUAL && !insn.itf && insn.owner.equals("java/lang/String")
            && (insn.name.equals("length") && insn.desc.equals("()I")
                || insn.name.equals("isEmpty") && insn.desc.equals("()Z"))) {
            String slot = stack(frame.getStackSize() - 1);
            Type receiver = frame.getStack(frame.getStackSize() - 1).getType();
            // String is final, so these calls cannot dispatch to application code.
            if (Type.getType(String.class).equals(receiver) || isNull(receiver)) {
                if (!NonNullValues.at(facts, frame.getStackSize() - 1)) nullCheck(code, slot + ".r", failure);
                line(code, slot + ".i = (*env)->GetStringLength(env, (jstring)" + slot + ".r)"
                    + (insn.name.equals("isEmpty") ? " == 0;" : ";"));
                pending(code, failure);
                return;
            }
        }
        // Use the JVM bridge for charAt and hashCode. It preserves the JDK's
        // bounds exception details and the receiver's cached hash.
        if (insn.getOpcode() == INVOKEVIRTUAL && !insn.itf && insn.owner.equals("java/lang/String")
            && insn.name.equals("equals") && insn.desc.equals("(Ljava/lang/Object;)Z")) {
            int receiverIndex = frame.getStackSize() - 2;
            String slot = stack(receiverIndex);
            Type receiver = frame.getStack(receiverIndex).getType();
            // String is final, so this call cannot dispatch to application code.
            if (Type.getType(String.class).equals(receiver) || isNull(receiver)) {
                if (!NonNullValues.at(facts, receiverIndex)) nullCheck(code, slot + ".r", failure);
                line(code, slot + ".i = string_equals(env, (jstring)" + slot + ".r, "
                    + stack(receiverIndex + 1) + ".r);");
                pending(code, failure);
                return;
            }
        }
        if (insn.getOpcode() == INVOKEVIRTUAL && !insn.itf && insn.owner.equals("java/lang/Object")
            && insn.name.equals("getClass") && insn.desc.equals("()Ljava/lang/Class;")) {
            int receiverIndex = frame.getStackSize() - 1;
            String slot = stack(receiverIndex) + ".r";
            if (!NonNullValues.at(facts, receiverIndex)) nullCheck(code, slot, failure);
            emitReferenceResult(code, slot, "(*env)->GetObjectClass(env, " + slot + ")", failure, references);
            return;
        }
        MethodNode declaration = JvmBridges.declaredMethod(owner, insn);
        boolean statik = insn.getOpcode() == INVOKESTATIC;
        boolean symbolic = declaration == null || JvmBridges.usesCallBridge(owner, insn);
        Type[] parameters = Type.getArgumentTypes(insn.desc);
        if (!symbolic) {
            if (insn.itf || insn.getOpcode() == INVOKEINTERFACE)
                throw new Unsupported("interface method resolution is not verified");
            if (statik != ((declaration.access & ACC_STATIC) != 0))
                throw new Unsupported("call staticness disagrees with opcode");
        }
        // A Java bridge can pass the complete int-stack value through the original invocation.
        if (symbolic || bridges != null && unprovenNarrowArgument(parameters, frame) >= 0) {
            if (bridges == null || !JvmBridges.supportsCall(insn))
                throw new Unsupported("call resolution requires a JVM bridge");
            int firstArgument = frame.getStackSize() - parameters.length;
            Type receiver = statik ? null
                : bridgeReceiver(insn.owner, frame.getStack(firstArgument - 1), hierarchy);
            if (insn.getOpcode() == INVOKESPECIAL) receiver = Type.getObjectType(owner.name);
            for (int i = 0; i < parameters.length; i++)
                parameters[i] = bridgeParameter(parameters[i], frame.getStack(firstArgument + i), hierarchy);
            MethodNode bridge = bridges.call(insn, instructionIndex, receiver, parameters);
            var custom = insn.owner.equals(owner.name) ? null : customIntrinsics.mapping(insn);
            String intrinsic = custom == null ? integerIntrinsic(insn, firstArgument) : null;
            String guard = null;
            if (intrinsic == null) {
                var lowering = custom == null
                    ? PrimitiveIntrinsics.lower(insn, stack(firstArgument), stack(firstArgument + 1),
                        stack(firstArgument + 2))
                    : customIntrinsic(custom, firstArgument, insn.desc);
                if (lowering != null) {
                    intrinsic = lowering.code();
                    guard = lowering.guard();
                }
            }
            String ready = intrinsic == null ? null : lookups.intrinsicSlot(instructionIndex);
            if (ready != null) {
                line(code, "if (" + ready + (guard == null ? "" : " && " + guard) + ") {");
                if (custom == null) intrinsic.lines().forEach(statement -> line(code, "    " + statement));
                else emitCustomIntrinsic(code, intrinsic, Type.getReturnType(insn.desc), firstArgument,
                    custom.jniEnv(), references, failure);
                line(code, "} else {");
            }
            // The first successful call at each loop site performs JVM linkage and class initialization.
            emitCall(code, owner, method, bridge.name, bridge.desc, frame, failure, references, true, false,
                lookups, ready == null ? lookups.slot(instructionIndex) : null);
            if (ready != null) {
                line(code, "    " + ready + " = JNI_TRUE;");
                line(code, "}");
            }
            return;
        }
        boolean nonNull = !statik && NonNullValues.at(facts, frame.getStackSize() - parameters.length - 1);
        emitCall(code, owner, method, insn.name, insn.desc, frame, failure, references, statik,
            !statik && (declaration.access & ACC_PRIVATE) != 0,
            lookups, lookups.memberSlot(instructionIndex, MemberLookup.method(insn)), 0, nonNull);
    }

    private static void primitiveArrayClone(StringBuilder code, Frame<BasicValue> frame, Frame<BasicValue> facts,
                                            Supplier<String> failure, ReferenceResult references, CallLookups lookups,
                                            int instructionIndex) {
        int receiver = frame.getStackSize() - 1;
        String value = stack(receiver) + ".r";
        if (!NonNullValues.at(facts, receiver)) nullCheck(code, value, failure);
        line(code, "{");
        String cache = lookups.slot(instructionIndex);
        line(code, "jmethodID member" + (cache == null ? ";" : " = " + cache + ";"));
        line(code, cache == null ? "{" : "if (member == NULL) {");
        // Primitive array classes introduce no application linkage. Object.clone copies
        // the JVM array itself and can reuse the bootstrap method ID in later iterations.
        line(code, "jclass declaring = " + lookups.linkage.lookup(CLASS, "java/lang/Object", null) + ";");
        pending(code, failure);
        line(code, "member = " + lookups.linkage.lookup(METHOD, "clone", "()Ljava/lang/Object;") + ";");
        line(code, "(*env)->DeleteLocalRef(env, declaring);");
        pending(code, failure);
        if (cache != null) line(code, cache + " = member;");
        line(code, "}");
        emitReferenceResult(code, value, "(*env)->CallObjectMethodA(env, " + value + ", member, NULL)", failure, references);
        line(code, "}");
    }

    private static PrimitiveIntrinsics.Lowering customIntrinsic(CustomIntrinsics.Mapping mapping,
                                                               int firstArgument, String descriptor) {
        Type[] parameters = Type.getArgumentTypes(descriptor);
        var call = new StringBuilder(mapping.function()).append('(');
        var guards = new ArrayList<String>();
        if (mapping.jniEnv()) call.append("env");
        for (int i = 0; i < parameters.length; i++) {
            if (i > 0 || mapping.jniEnv()) call.append(", ");
            Type type = parameters[i];
            String value = stack(firstArgument + i) + "." + field(type);
            String argument = narrowed(type, value);
            // A bridge can forward noncanonical int-stack values that the JNI ABI would truncate.
            if (isNarrow(type)) guards.add(value + " == " + argument);
            call.append(argument);
        }
        return new PrimitiveIntrinsics.Lowering(call.append(')').toString(),
            guards.isEmpty() ? null : String.join(" && ", guards));
    }

    private static void emitCustomIntrinsic(StringBuilder code, String call, Type result, int firstArgument,
                                            boolean jniEnv, ReferenceResult references, Supplier<String> failure) {
        String destination = stack(firstArgument) + "." + field(result);
        if (jniEnv && isReferenceType(result)) {
            emitReferenceResult(code, destination, call, failure, references, 16);
            return;
        }
        if (jniEnv) line(code, "    if ((*env)->PushLocalFrame(env, 16) < 0) { " + failure.get() + " }");
        // Hooks without a JNIEnv can return borrowed handles. Their original ownership stays intact.
        line(code, "    " + (result.getSort() == Type.VOID ? call : destination + " = " + narrowed(result, call)) + ";");
        if (jniEnv) {
            line(code, "    jboolean intrinsic_pending = (*env)->ExceptionCheck(env);");
            line(code, "    (void)(*env)->PopLocalFrame(env, NULL);");
            line(code, "    if (intrinsic_pending) { " + failure.get() + " }");
        }
    }

    private static String integerIntrinsic(MethodInsnNode call, int firstArgument) {
        if (call.getOpcode() != INVOKESTATIC || call.itf) return null;
        boolean wide = call.owner.equals("java/lang/Long");
        if (!wide && !call.owner.equals("java/lang/Integer")) return null;
        String type = wide ? "J" : "I";
        String slot = stack(firstArgument);
        String value = wide ? "(uint64_t)" + slot + ".j" : "(uint32_t)" + slot + ".i";
        if (call.desc.equals("(" + type + ")I")) {
            String suffix = wide ? "ll" : "";
            int bits = wide ? 64 : 32;
            String count = switch (call.name) {
                case "bitCount" -> "__builtin_popcount" + suffix + "(" + value + ")";
                // The C builtins require nonzero input. Java defines the zero case as the bit width.
                case "numberOfLeadingZeros" -> value + " == 0 ? " + bits + " : __builtin_clz" + suffix + "(" + value + ")";
                case "numberOfTrailingZeros" -> value + " == 0 ? " + bits + " : __builtin_ctz" + suffix + "(" + value + ")";
                default -> null;
            };
            if (count != null) return slot + ".i = " + count + ";";
        }
        if (!wide && call.name.equals("toUnsignedLong") && call.desc.equals("(I)J"))
            return slot + ".j = (jlong)" + value + ";";

        String destination = wide ? slot + ".j = bits_j(" : slot + ".i = bits_i(";
        if (call.name.equals("reverseBytes") && call.desc.equals("(" + type + ")" + type))
            return destination + "__builtin_bswap" + (wide ? "64" : "32") + "(" + value + "));";
        if (call.desc.equals("(" + type + "I)" + type)
            && (call.name.equals("rotateLeft") || call.name.equals("rotateRight"))) {
            String distance = "(uint32_t)" + stack(firstArgument + 1) + ".i";
            if (call.name.equals("rotateRight")) distance = "0U - " + distance;
            return destination + (wide ? "rotl_j(" : "rotl_i(") + value + ", " + distance + "));";
        }
        return null;
    }

    private static void emitCall(StringBuilder code, ClassNode owner, MethodNode method, String name, String descriptor,
                                 Frame<BasicValue> frame, Supplier<String> failure, ReferenceResult references,
                                 boolean statik, boolean nonvirtual, CallLookups lookups, String cache) throws Unsupported {
        emitCall(code, owner, method, name, descriptor, frame, failure, references, statik, nonvirtual, lookups, cache, 0);
    }

    private static void emitCall(StringBuilder code, ClassNode owner, MethodNode method, String name, String descriptor,
                                 Frame<BasicValue> frame, Supplier<String> failure, ReferenceResult references,
                                 boolean statik, boolean nonvirtual, CallLookups lookups, String cache, int resultOffset) throws Unsupported {
        emitCall(code, owner, method, name, descriptor, frame, failure, references, statik, nonvirtual, lookups, cache, resultOffset, false);
    }

    private static void emitCall(StringBuilder code, ClassNode owner, MethodNode method, String name, String descriptor,
                                 Frame<BasicValue> frame, Supplier<String> failure, ReferenceResult references,
                                 boolean statik, boolean nonvirtual, CallLookups lookups, String cache, int resultOffset, boolean nonNull)
            throws Unsupported {
        Type[] parameters = Type.getArgumentTypes(descriptor);
        int base = frame.getStackSize() - parameters.length - (statik ? 0 : 1);
        int unproven = unprovenNarrowArgument(parameters, frame);
        if (unproven >= 0)
            throw new Unsupported("argument " + (unproven + 1) + " is not proven to fit JNI descriptor " + parameters[unproven]);
        emitInvocation(code, owner, method, name, descriptor, failure, references, statik, nonvirtual, lookups, cache,
            statik ? "declaring" : stack(base) + ".r", base + resultOffset,
            argument -> stack(base + (statik ? 0 : 1) + argument), nonNull);
    }

    private static int unprovenNarrowArgument(Type[] parameters, Frame<BasicValue> frame) {
        // JVM int-stack arguments can contain values the corresponding JNI type would truncate.
        int first = frame.getStackSize() - parameters.length;
        for (int i = 0; i < parameters.length; i++) {
            Type parameter = parameters[i];
            Type actual = frame.getStack(first + i).getType();
            if (isNarrow(parameter) && !parameter.equals(actual) && !Type.BOOLEAN_TYPE.equals(actual)
                && !(Type.SHORT_TYPE.equals(parameter) && Type.BYTE_TYPE.equals(actual)))
                return i;
        }
        return -1;
    }

    private static void emitInvocation(StringBuilder code, ClassNode owner, MethodNode method, String name, String descriptor,
                                       Supplier<String> failure, ReferenceResult references, boolean statik, boolean nonvirtual,
                                       CallLookups lookups, String cache, String receiver, int resultSlot, IntFunction<String> argumentSlot, boolean nonNull) {
        Type returned = Type.getReturnType(descriptor);
        Type[] parameters = Type.getArgumentTypes(descriptor);
        if (!statik && !nonNull) nullCheck(code, receiver, failure);
        line(code, "{");
        ensureDeclaringClass(code, owner, method, failure, lookups);
        String lookup = lookups.linkage.lookup(statik ? STATIC_METHOD : METHOD, name, descriptor) + ";";
        emitMemberLookup(code, "jmethodID", lookup, cache, failure);
        line(code, "jvalue arguments[" + Math.max(1, parameters.length) + "] = {{0}};");
        for (int i = 0; i < parameters.length; i++) {
            Type parameter = parameters[i];
            char member = switch (parameter.getSort()) {
                case Type.BOOLEAN -> 'z'; case Type.BYTE -> 'b'; case Type.CHAR -> 'c'; case Type.SHORT -> 's';
                case Type.INT -> 'i'; case Type.LONG -> 'j'; case Type.FLOAT -> 'f'; case Type.DOUBLE -> 'd'; default -> 'l';
            };
            line(code, "arguments[" + i + "]." + member + " = " + narrowed(parameter, argumentSlot.apply(i) + "." + field(parameter)) + ";");
        }
        String api = "Call" + (statik ? "Static" : nonvirtual ? "Nonvirtual" : "") + suffix(returned) + "MethodA";
        String call = "(*env)->" + api + "(env, " + receiver + (nonvirtual ? ", declaring" : "") + ", member, arguments)";
        String destination = stack(resultSlot) + "." + field(returned);
        if (isReferenceType(returned)) {
            emitReferenceResult(code, destination, call, failure, references);
        } else {
            line(code, returned.getSort() == Type.VOID ? call + ";" : destination + " = " + call + ";");
            pending(code, failure);
        }
        line(code, "}");
    }

    private static void emitMemberLookup(StringBuilder code, String type, String lookup,
                                         String cache, Supplier<String> failure) {
        if (cache == null) {
            line(code, type + " member = " + lookup);
        } else {
            line(code, type + " member = " + cache + ";");
            line(code, "if (member == NULL) {");
            line(code, "    member = " + lookup);
        }
        pending(code, failure);
        if (cache != null) {
            // Cache only a successful lookup while the invocation holds the declaring class.
            line(code, "    " + cache + " = member;");
            line(code, "}");
        }
    }

    private static void duplicate(StringBuilder code, Frame<BasicValue> frame,
                                  int topSlots, int belowSlots) throws Unsupported {
        int depth = frame.getStackSize();
        int top = startOfSlots(frame, depth, topSlots);
        int bottom = startOfSlots(frame, top, belowSlots);
        int count = depth - top;
        line(code, "{ Value copy[" + count + "]; memcpy(copy, &s[" + top + "], sizeof copy);"
            + " memmove(&s[" + (bottom + count) + "], &s[" + bottom + "], "
            + (depth - bottom) + " * sizeof(Value));"
            + " memcpy(&s[" + bottom + "], copy, sizeof copy); }");
    }

    private static int startOfSlots(Frame<BasicValue> frame, int end, int slots) throws Unsupported {
        while (slots > 0 && end > 0) slots -= frame.getStack(--end).getSize();
        if (slots != 0) throw new Unsupported("invalid stack category for duplication");
        return end;
    }

    private static String zeroReturn(Type type) {
        return type.getSort() == Type.VOID ? "return;" : "return (" + jni(type) + ")0;";
    }

    private static void constant(StringBuilder code, String slot, Object value) throws Unsupported {
        if (value instanceof Integer i)
            line(code, slot + ".i = bits_i(UINT32_C(" + Integer.toUnsignedString(i) + "));");
        else if (value instanceof Long l)
            line(code, slot + ".j = bits_j(UINT64_C(" + Long.toUnsignedString(l) + "));");
        else if (value instanceof Float f)
            line(code, slot + ".f = bits_f(UINT32_C(" + Integer.toUnsignedString(Float.floatToRawIntBits(f)) + "));");
        else if (value instanceof Double d)
            line(code, slot + ".d = bits_d(UINT64_C(" + Long.toUnsignedString(Double.doubleToRawLongBits(d)) + "));");
        else throw new Unsupported("constant requires JVM linkage");
    }

    private static void jump(StringBuilder code, java.util.function.Function<LabelNode, String> transfer,
                             AbstractInsnNode node, String condition) {
        line(code, (condition == null ? "" : "if (" + condition + ") ")
            + transfer.apply(((JumpInsnNode) node).label));
    }

    private static String compare(int offset) {
        return switch (offset) {
            case 0 -> "==";
            case 1 -> "!=";
            case 2 -> "<";
            case 3 -> ">=";
            case 4 -> ">";
            case 5 -> "<=";
            default -> throw new IllegalArgumentException();
        };
    }

    private static String label(MethodNode method, LabelNode label) {
        return "b" + method.instructions.indexOf(label);
    }

    private static void line(StringBuilder code, String statement) {
        code.append("    ").append(statement).append('\n');
    }

    static String jni(Type type) {
        return switch (type.getSort()) {
            case Type.VOID -> "void";
            case Type.BOOLEAN -> "jboolean";
            case Type.BYTE -> "jbyte";
            case Type.CHAR -> "jchar";
            case Type.SHORT -> "jshort";
            case Type.INT -> "jint";
            case Type.LONG -> "jlong";
            case Type.FLOAT -> "jfloat";
            case Type.DOUBLE -> "jdouble";
            default -> "jobject";
        };
    }

    private static char field(Type type) {
        return switch (type.getSort()) {
            case Type.LONG -> 'j';
            case Type.FLOAT -> 'f';
            case Type.DOUBLE -> 'd';
            case Type.ARRAY, Type.OBJECT -> 'r';
            default -> 'i';
        };
    }

    public static String runtimeSupport(boolean maskStrings, String keyfoldFn, AntiDebug.SectionNames sec) {
        return maskStrings ? runtimeSupport() + NativeStrings.support(keyfoldFn, sec) : runtimeSupport();
    }

    public static String runtimeSupport() {
        return """
            #include <jni.h>
            #include <stdint.h>
            #include <stdlib.h>
            #include <math.h>
            #include <string.h>
            #include <stdio.h>

            #if defined(__APPLE__) && defined(__MACH__)
            #define NATIVE_CODE_SECTION(name) "__TEXT," name ",regular,pure_instructions"
            #define NATIVE_BINDING_SECTION(name) "__NOBIND," name
            #else
            #define NATIVE_CODE_SECTION(name) name
            #define NATIVE_BINDING_SECTION(name) name
            #endif

            typedef union { jint i; jlong j; jfloat f; jdouble d; jobject r; } Value;

            static inline void remember_local(jobject *owned, jint *size, jobject ref, jclass declaring) {
                if (ref == NULL || ref == declaring) return;
                for (jint i = 0; i < *size; i++) {
                    if (owned[i] == ref) return;
                }
                owned[(*size)++] = ref;
            }

            static inline void reclaim_locals(JNIEnv *env, jobject *owned, jint *size, const Value *locals,
                                              const Value *stack, const uint16_t *live, jint count,
                                              const jobject *pinned, size_t pinned_count) {
                jint kept = 0;
                for (jint i = 0; i < *size; i++) {
                    jobject ref = owned[i];
                    size_t pin = 0;
                    while (pin < pinned_count && pinned[pin] != ref) pin++;
                    if (pin < pinned_count) continue;
                    jint slot = 0;
                    for (; slot < count; slot++) {
                        uint16_t index = live[slot];
                        jobject current = index >= 0x8000U ? stack[index - 0x8000U].r : locals[index].r;
                        if (current == ref) break;
                    }
                    if (slot < count) owned[kept++] = ref;
                    else (*env)->DeleteLocalRef(env, ref);
                }
                *size = kept;
            }

            static inline jint bits_i(uint32_t bits) { jint value; memcpy(&value, &bits, sizeof value); return value; }
            static inline jlong bits_j(uint64_t bits) { jlong value; memcpy(&value, &bits, sizeof value); return value; }
            static inline jfloat bits_f(uint32_t bits) { jfloat value; memcpy(&value, &bits, sizeof value); return value; }
            static inline jdouble bits_d(uint64_t bits) { jdouble value; memcpy(&value, &bits, sizeof value); return value; }
            static inline uint32_t raw_f_bits(jfloat value) { uint32_t bits; memcpy(&bits, &value, sizeof bits); return bits; }
            static inline uint64_t raw_d_bits(jdouble value) { uint64_t bits; memcpy(&bits, &value, sizeof bits); return bits; }

            /* Optimization barrier: forces a value through a register so the compiler cannot fold the
               mixed boolean-arithmetic handler rewrites back into their plain arithmetic operators. */
            static inline uint32_t vm_bar_i(uint32_t x) { __asm__ __volatile__("" : "+r"(x)); return x; }
            static inline uint64_t vm_bar_j(uint64_t x) { __asm__ __volatile__("" : "+r"(x)); return x; }
            /* Volatile sink slots for opaque-predicate decoy code, so the never-taken branches are kept.
               Spreading decoys over several slots keeps them from collapsing to one tell-tale symbol use. */
            static volatile uint32_t vm_decoy[8] __attribute__((unused));

            static inline uint32_t rotl_i(uint32_t x, uint32_t n) {
                return (x << (n & 31U)) | (x >> ((0U - n) & 31U));
            }
            static inline uint64_t rotl_j(uint64_t x, uint32_t n) {
                return (x << (n & 63U)) | (x >> ((0U - n) & 63U));
            }
            static inline uint32_t sar_i(uint32_t x, unsigned n) {
                return (x >> n) | ((UINT32_C(0) - (x >> 31)) ^ ((UINT32_C(0) - (x >> 31)) >> n));
            }
            static inline uint64_t sar_j(uint64_t x, unsigned n) {
                return (x >> n) | ((UINT64_C(0) - (x >> 63)) ^ ((UINT64_C(0) - (x >> 63)) >> n));
            }
            static inline jint narrow_i(jint x, uint32_t mask, uint32_t sign) {
                return bits_i((((uint32_t)x & mask) ^ sign) - sign);
            }
            static inline jint fp_i(jdouble x) {
                if (x != x) return 0;
                if (x >= 0x1p31) return INT32_MAX;
                if (x <= -0x1p31) return INT32_MIN;
                return (jint)x;
            }
            static inline jlong fp_j(jdouble x) {
                if (x != x) return 0;
                if (x >= 0x1p63) return INT64_MAX;
                if (x <= -0x1p63) return INT64_MIN;
                return (jlong)x;
            }
            static inline jint match_exception(JNIEnv *env, jclass declaring, jthrowable caught, jmethodID match) {
                jvalue argument = {.l = caught};
                return (*env)->CallStaticIntMethodA(env, declaring, match, &argument);
            }

            static inline void release_failed_monitor(JNIEnv *env, jobject lock) {
                jthrowable failure = (*env)->ExceptionOccurred(env);
                if (failure != NULL) (*env)->ExceptionClear(env);
                if ((*env)->MonitorExit(env, lock) == JNI_OK && failure != NULL)
                    (*env)->Throw(env, failure);
                if (failure != NULL) (*env)->DeleteLocalRef(env, failure);
            }

            static jboolean string_equals(JNIEnv *env, jstring self, jobject other) {
                if (other == NULL) return JNI_FALSE;
                if ((*env)->IsSameObject(env, self, other)) return JNI_TRUE;
                jclass type = (*env)->GetObjectClass(env, self);
                if (type == NULL) return JNI_FALSE;
                jboolean is_string = (*env)->IsInstanceOf(env, other, type);
                (*env)->DeleteLocalRef(env, type);
                if (!is_string) return JNI_FALSE;
                jsize length = (*env)->GetStringLength(env, self);
                if (length != (*env)->GetStringLength(env, (jstring)other)) return JNI_FALSE;
                jchar left[128], right[128];
                for (jsize offset = 0; offset < length;) {
                    jsize count = length - offset < 128 ? length - offset : 128;
                    (*env)->GetStringRegion(env, self, offset, count, left);
                    if ((*env)->ExceptionCheck(env)) return JNI_FALSE;
                    (*env)->GetStringRegion(env, (jstring)other, offset, count, right);
                    if ((*env)->ExceptionCheck(env)) return JNI_FALSE;
                    if (memcmp(left, right, (size_t)count * sizeof *left) != 0) return JNI_FALSE;
                    offset += count;
                }
                return JNI_TRUE;
            }

            static inline void null_error(JNIEnv *env) {
                jclass error = (*env)->FindClass(env, "java/lang/NullPointerException");
                if (error != NULL) { (*env)->ThrowNew(env, error, ""); (*env)->DeleteLocalRef(env, error); }
            }
            static inline void bounds_error(JNIEnv *env, jint index, jsize length) {
                char message[96];
                snprintf(message, sizeof message, "Index %d out of bounds for length %d", (int)index, (int)length);
                jclass error = (*env)->FindClass(env, "java/lang/ArrayIndexOutOfBoundsException");
                if (error != NULL) { (*env)->ThrowNew(env, error, message); (*env)->DeleteLocalRef(env, error); }
            }
            static inline void arithmetic_error(JNIEnv *env) {
                jclass error = (*env)->FindClass(env, "java/lang/ArithmeticException");
                if (error != NULL) { (*env)->ThrowNew(env, error, "/ by zero"); (*env)->DeleteLocalRef(env, error); }
            }

            """;
    }
}
