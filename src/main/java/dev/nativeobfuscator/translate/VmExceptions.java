package dev.nativeobfuscator.translate;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

/** Preserves JVM exception table order across the VM instruction layouts. */
final class VmExceptions {
    private static final VmExceptions EMPTY = new VmExceptions(Map.of(), List.of());
    private record Route(int matcher, int[] targets) {}

    private final Map<Integer, Integer> sites;
    private final List<Route> routes;

    private VmExceptions(Map<Integer, Integer> sites, List<Route> routes) {
        this.sites = sites;
        this.routes = routes;
    }

    static VmExceptions plan(MethodNode method, List<AbstractInsnNode> source, Map<LabelNode, Integer> labels,
                             IntPredicate canThrow, VmMembers members) throws MethodCompiler.Unsupported {
        if (method.tryCatchBlocks == null || method.tryCatchBlocks.isEmpty()) return EMPTY;
        var table = ExceptionHandlers.plan(method);
        var sites = new TreeMap<Integer, Integer>();
        var routes = new ArrayList<Route>();
        var bindings = new LinkedHashMap<List<TryCatchBlockNode>, Integer>();
        for (int pc = 0; pc < source.size(); pc++) {
            if (!canThrow.test(pc)) continue;
            int index = method.instructions.indexOf(source.get(pc));
            var handlers = table.covering(index);
            if (handlers.isEmpty()) continue;
            Integer binding = bindings.get(handlers);
            if (binding == null) {
                int[] targets = new int[handlers.size()];
                for (int i = 0; i < handlers.size(); i++) {
                    Integer target = labels.get(handlers.get(i).handler);
                    if (target == null || target >= source.size())
                        throw new MethodCompiler.Unsupported("invalid VM exception handler target");
                    targets[i] = target;
                }
                binding = routes.size();
                bindings.put(handlers, binding);
                routes.add(new Route(members.catchBinding(index, handlers), targets));
            }
            sites.put(pc, binding);
        }
        return new VmExceptions(sites, routes);
    }

    boolean present() { return !sites.isEmpty(); }
    boolean covers(int pc) { return sites.containsKey(pc); }
    int throwableSites() { return sites.size(); }

    void markBackwardTargets(BitSet targets) {
        sites.forEach((pc, route) -> {
            for (int target : routes.get(route).targets())
                if (target <= pc) targets.set(target);
        });
    }

    void markEntryTargets(BitSet targets) {
        for (var route : routes)
            for (int target : route.targets()) targets.set(target);
    }

    VmExceptions remap(IntUnaryOperator instructions, IntUnaryOperator handlers) {
        if (!present()) return this;
        var movedSites = new TreeMap<Integer, Integer>();
        sites.forEach((pc, route) -> movedSites.put(instructions.applyAsInt(pc), route));
        var movedRoutes = new ArrayList<Route>(routes.size());
        for (var route : routes) {
            int[] targets = route.targets().clone();
            for (int i = 0; i < targets.length; i++) targets[i] = handlers.applyAsInt(targets[i]);
            movedRoutes.add(new Route(route.matcher(), targets));
        }
        return new VmExceptions(movedSites, movedRoutes);
    }

    // Per-method masks for the exception tables so handler targets, the try-region map and the
    // caught-type matcher are not readable in the clear. The dispatcher decrypts with the runtime
    // program counter, table offset and route index, which the native compiler cannot fold.
    static int siteK(long mba)    { return (int) ((mba * 0x9e3779b1L) | 1L); }
    static int siteC(long mba)    { return (int) (mba >>> 13); }
    static int targetK(long mba)  { return (int) ((mba * 0x85ebca77L) | 1L); }
    static int targetC(long mba)  { return (int) (mba >>> 29); }
    static int matcherK(long mba) { return (int) ((mba * 0xc2b2ae3dL) | 1L); }
    static int matcherC(long mba) { return (int) (mba >>> 17); }

    static String maskExpr(int k, int c, String index) {
        return "UINT32_C(" + Integer.toUnsignedString(k) + ") * " + index + " ^ UINT32_C(" + Integer.toUnsignedString(c) + ")";
    }

    String tables(int programSize, long mba) {
        if (!present()) return "";
        int sk = siteK(mba), sc = siteC(mba), tk = targetK(mba), tc = targetC(mba), mk = matcherK(mba), mc = matcherC(mba);
        var code = new StringBuilder("    static const uint16_t exception_sites[").append(programSize).append("] = {\n");
        for (int pc = 0; pc < programSize; pc++) {
            int route = sites.getOrDefault(pc, -1);
            int value = route < 0 ? 0 : route + 1;
            code.append("        ").append((value ^ (sk * (pc + 1) ^ sc)) & 0xFFFF).append(",\n");
        }
        code.append("    };\n    static const uint32_t exception_routes[][3] = {\n");
        int offset = 0, r = 0;
        for (var route : routes) {
            code.append("        {UINT32_C(").append(Integer.toUnsignedString(route.matcher() ^ (mk * (r + 1) ^ mc)))
                .append("), ").append(offset).append(", ").append(route.targets().length).append("},\n");
            offset += route.targets().length;
            r++;
        }
        code.append("    };\n    static const uint16_t exception_targets[] = {\n");
        int row = 0;
        for (var route : routes)
            for (int target : route.targets()) {
                code.append("        ").append((target ^ (tk * (row + 1) ^ tc)) & 0xFFFF).append(",\n");
                row++;
            }
        return code.append("    };\n").toString();
    }

    String failure(String uncaught) {
        return present() ? "goto vm_exception;" : uncaught;
    }

    String dispatch(VmMembers members, VmArrays arrays, String uncaught, String destination, String depth, long mba) {
        if (!present()) return "";
        return """
                    continue;
                vm_exception: {
                    if (!(*env)->ExceptionCheck(env)) goto invalid_vm;
                    unsigned binding = (uint16_t)(exception_sites[fault_pc] ^ (%6$s));
                    if (binding == 0) { %1$s }
                    jthrowable caught = (*env)->ExceptionOccurred(env);
                    if (caught == NULL) { %1$s }
                    (*env)->ExceptionClear(env);
                    const uint32_t *route = exception_routes[binding - 1];
                    uint32_t matcher = route[0] ^ (%7$s);
                    uint64_t match = (uint64_t)(uintptr_t)caught;
                    if (!%2$s) { %1$s }
                    jint handler = bits_i((uint32_t)match);
                    if (handler < 0 || (uint32_t)handler >= route[2]) {
                        (*env)->Throw(env, caught);
                        %1$s
                    }
                    uint32_t target_index = route[1] + (uint32_t)handler;
                    pc = (uint16_t)(exception_targets[target_index] ^ (%8$s));
                    %3$s = (uint64_t)(uintptr_t)caught;
                    %4$s
                    %5$s
                }
            """.formatted(uncaught, members.catchCall("&match", "matcher"), destination,
            arrays.trackResult(destination), depth,
            maskExpr(siteK(mba), siteC(mba), "(fault_pc + 1U)"),
            maskExpr(matcherK(mba), matcherC(mba), "binding"),
            maskExpr(targetK(mba), targetC(mba), "(target_index + 1U)"));
    }
}
