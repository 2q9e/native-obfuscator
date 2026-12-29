package dev.nativeobfuscator.translate;

import dev.nativeobfuscator.translate.MethodCompiler.Unsupported;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import static org.objectweb.asm.Opcodes.*;

/** Replaces a contiguous allocation and initialization with one typed JVM bridge call. */
record VmConstructors(MethodNode body, int[] originalIndices, Map<AbstractInsnNode, MethodNode> sites,
                      Set<AbstractInsnNode> expressionCalls) {
    static VmConstructors rewrite(ClassNode owner, MethodNode caller, JvmBridges bridges,
                                  ReferenceHierarchy hierarchy) throws Unsupported {
        var body = new MethodNode(caller.access, caller.name, caller.desc, null, null);
        var source = caller.instructions.toArray();
        var labels = new IdentityHashMap<LabelNode, LabelNode>();
        for (var instruction : source)
            if (instruction instanceof LabelNode label) labels.put(label, new LabelNode());

        body.maxStack = caller.maxStack;
        body.maxLocals = caller.maxLocals;
        for (var handler : caller.tryCatchBlocks) {
            LabelNode start = labels.get(handler.start), end = labels.get(handler.end), target = labels.get(handler.handler);
            if (start == null || end == null || target == null)
                throw new Unsupported("invalid VM exception handler range");
            body.tryCatchBlocks.add(new TryCatchBlockNode(start, end, target, handler.type));
        }

        boolean itf = (owner.access & ACC_INTERFACE) != 0;
        var originalIndices = new int[source.length];
        var sites = new IdentityHashMap<AbstractInsnNode, MethodNode>();
        Set<AbstractInsnNode> expressionCalls = Collections.newSetFromMap(new IdentityHashMap<>());
        MethodCompiler.TypedFrames analysis = null;   // computed lazily, only for non-trivial allocations
        for (int i = 0; i < source.length; i++) {
            if (source[i].getOpcode() != NEW) {
                originalIndices[body.instructions.size()] = i;
                body.instructions.add(source[i].clone(labels));
                continue;
            }
            var allocation = (TypeInsnNode) source[i];
            if (allocation.desc.startsWith("["))
                throw new Unsupported("VM object allocation requires a contiguous plain constructor sequence");
            var constructor = JvmBridges.plainConstructor(allocation);
            if (constructor != null) {
                // The matcher stops at labels, frames and line numbers, keeping every branch
                // target and exception boundary outside the matched sequence.
                int end = caller.instructions.indexOf(constructor);
                for (int argument = i + 2; argument < end; argument++) {
                    originalIndices[body.instructions.size()] = argument;
                    body.instructions.add(source[argument].clone(labels));
                }
                // The bridge's descriptor transports narrow constructor arguments as full JVM ints.
                MethodNode bridge = bridges.construct(allocation, constructor, i);
                var call = new MethodInsnNode(INVOKESTATIC, owner.name, bridge.name, bridge.desc, itf);
                originalIndices[body.instructions.size()] = i;
                body.instructions.add(call);
                sites.put(call, bridge);
                i = end;
                continue;
            }
            // Non-trivial allocation: outline the whole constructor expression (method-call, field,
            // arithmetic, nested-NEW and forward-branch arguments) into one JVM bridge, capturing the
            // escaping locals as its parameters. The VM then just loads those locals and calls the
            // bridge, so object construction stays virtualized instead of forcing a native fallback.
            if (analysis == null) analysis = MethodCompiler.analyzeTyped(owner, caller, hierarchy);
            ConstructorExpression expression = ConstructorExpression.plan(allocation, caller, analysis.frames(), hierarchy);
            MethodInsnNode constructorCall = expression.constructor();
            int end = caller.instructions.indexOf(constructorCall);
            // A captured reference whose type was widened across a join cannot be proved as a single
            // bridge parameter type; reject so the method falls back rather than miscompiling.
            for (int argument = i + 1; argument <= end; argument++)
                if (analysis.joinAssignments().contains(source[argument]))
                    throw new Unsupported("VM constructor expression requires a reference assignment from merged types");
            MethodNode bridge = bridges.construct(allocation, expression, i);
            List<Integer> captured = expression.sourceLocals();
            Type[] parameters = expression.parameterTypes();
            for (int p = 0; p < captured.size(); p++) {
                originalIndices[body.instructions.size()] = i;
                body.instructions.add(new VarInsnNode(parameters[p].getOpcode(ILOAD), captured.get(p)));
            }
            var call = new MethodInsnNode(INVOKESTATIC, owner.name, bridge.name, bridge.desc, itf);
            originalIndices[body.instructions.size()] = i;
            body.instructions.add(call);
            sites.put(call, bridge);
            expressionCalls.add(call);
            i = end;
        }
        return new VmConstructors(body, originalIndices, sites, expressionCalls);
    }

    int originalIndex(int index) { return originalIndices[index]; }
}
