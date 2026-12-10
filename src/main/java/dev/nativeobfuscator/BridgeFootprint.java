package dev.nativeobfuscator;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import static org.objectweb.asm.Opcodes.*;

/** Static inventory of the JVM code a native conversion delegates to generated bridges. */
record BridgeFootprint(int methods, int instructions, Map<String, Integer> operations) {
    static BridgeFootprint measure(List<MethodNode> bridges) {
        var operations = new TreeMap<String, Integer>();
        int instructions = 0;
        for (MethodNode bridge : bridges) {
            if (!bridge.tryCatchBlocks.isEmpty())
                operations.merge("catchEntries", bridge.tryCatchBlocks.size(), Integer::sum);
            for (var instruction : bridge.instructions) {
                int opcode = instruction.getOpcode();
                if (opcode < 0) continue;
                instructions++;
                String operation = switch (opcode) {
                    case INVOKEDYNAMIC -> "dynamicCalls";
                    case INVOKEVIRTUAL, INVOKESPECIAL, INVOKESTATIC, INVOKEINTERFACE ->
                        ((MethodInsnNode) instruction).name.equals("<init>") ? "constructorCalls" : "methodCalls";
                    case GETFIELD, GETSTATIC, PUTFIELD, PUTSTATIC -> "fieldAccesses";
                    case NEW, NEWARRAY, ANEWARRAY, MULTIANEWARRAY -> "allocations";
                    case CHECKCAST, INSTANCEOF -> "typeChecks";
                    case LDC -> "constantLoads";
                    case ATHROW -> "throws";
                    default -> null;
                };
                if (operation != null) operations.merge(operation, 1, Integer::sum);
            }
        }
        return new BridgeFootprint(bridges.size(), instructions, Collections.unmodifiableMap(operations));
    }
}
