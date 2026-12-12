package dev.nativeobfuscator.translate;

import dev.nativeobfuscator.translate.MethodCompiler.Unsupported;
import java.util.IdentityHashMap;
import java.util.Map;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;

import static org.objectweb.asm.Opcodes.*;

/** Replaces a contiguous allocation and initialization with one typed JVM bridge call. */
record VmConstructors(MethodNode body, int[] originalIndices, Map<AbstractInsnNode, MethodNode> sites) {
    static VmConstructors rewrite(ClassNode owner, MethodNode caller, JvmBridges bridges) throws Unsupported {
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

        var originalIndices = new int[source.length];
        var sites = new IdentityHashMap<AbstractInsnNode, MethodNode>();
        for (int i = 0; i < source.length; i++) {
            if (source[i].getOpcode() != NEW) {
                originalIndices[body.instructions.size()] = i;
                body.instructions.add(source[i].clone(labels));
                continue;
            }
            var allocation = (TypeInsnNode) source[i];
            var constructor = JvmBridges.plainConstructor(allocation);
            // The matcher stops at labels, frames and line numbers, keeping every branch
            // target and exception boundary outside the matched sequence.
            if (constructor == null || allocation.desc.startsWith("["))
                throw new Unsupported("VM object allocation requires a contiguous plain constructor sequence");
            int end = caller.instructions.indexOf(constructor);
            for (int argument = i + 2; argument < end; argument++) {
                originalIndices[body.instructions.size()] = argument;
                body.instructions.add(source[argument].clone(labels));
            }
            // The bridge's descriptor transports narrow constructor arguments as full JVM ints.
            MethodNode bridge = bridges.construct(allocation, constructor, i);
            var call = new MethodInsnNode(INVOKESTATIC, owner.name, bridge.name, bridge.desc,
                (owner.access & ACC_INTERFACE) != 0);
            originalIndices[body.instructions.size()] = i;
            body.instructions.add(call);
            sites.put(call, bridge);
            i = end;
        }
        return new VmConstructors(body, originalIndices, sites);
    }

    int originalIndex(int index) { return originalIndices[index]; }
}
