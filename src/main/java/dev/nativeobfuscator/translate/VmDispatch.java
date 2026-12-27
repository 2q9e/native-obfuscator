package dev.nativeobfuscator.translate;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.SplittableRandom;
import java.util.stream.IntStream;

/** Emits fixed or invocation-local numeric VM dispatch. */
record VmDispatch(int tagCount, int key, List<Integer> slotTags, List<Integer> phantomTags) {
    static final VmDispatch FIXED = new VmDispatch(0, 0, List.of(), List.of());

    static VmDispatch forMethod(long seed, String symbol, int tagCount, IntStream usedTags) {
        long material = seed ^ 0x4d32b812aff3c07eL;
        for (int i = 0; i < symbol.length(); i++) material = (material ^ symbol.charAt(i)) * 0x100000001b3L;
        var random = new SplittableRandom(material);
        int key = random.nextInt();
        var real = usedTags.distinct().sorted().boxed().toList();
        // Decoy handlers for opcodes this method does not use. They get real labels, join the
        // dispatch table and ride the per-call shuffle exactly like live handlers, but no program
        // row ever carries their tag, so the swap invariant (each tag resolves to its own handler)
        // keeps real dispatch unaffected while a static reader cannot tell which handlers are live.
        var used = new HashSet<>(real);
        var spare = new ArrayList<Integer>();
        for (int tag = 0; tag < tagCount; tag++) if (!used.contains(tag)) spare.add(tag);
        Collections.shuffle(spare, random);
        int phantomCount = spare.isEmpty() ? 0 : Math.min(spare.size(), 2 + random.nextInt(3));
        var phantoms = List.copyOf(spare.subList(0, phantomCount));
        var slotTags = new ArrayList<>(real);
        slotTags.addAll(phantoms);
        Collections.shuffle(slotTags, random);
        return new VmDispatch(tagCount, key, List.copyOf(slotTags), phantoms);
    }

    void appendIncludes(StringBuilder code) {
        if (slotTags.size() > 1) code.append("#include <stdatomic.h>\n");
    }

    void appendLocals(StringBuilder code) {
        if (tagCount == 0) return;
        code.append("    void *vm_dispatch_targets[] = {");
        for (int tag : slotTags) code.append(" &&vm_handler_").append(tag).append(',');
        code.append(" };\n    uint16_t vm_dispatch_slots[").append(tagCount).append("] = {");
        // Slots are stored one-based so tags without a handler default to zero.
        for (int slot = 0; slot < slotTags.size(); slot++)
            code.append(" [").append(slotTags.get(slot)).append("] = ").append(slot + 1).append(',');
        code.append(" };\n");
        if (slotTags.size() == 1) return;
        code.append("    uint16_t vm_dispatch_tags[] = {");
        for (int tag : slotTags) code.append(' ').append(tag).append(',');
        code.append(" };\n")
            .append("""
                    static _Atomic uint32_t vm_dispatch_calls = 0;
                    uint32_t vm_dispatch_state = UINT32_C(%s)
                        + atomic_fetch_add_explicit(&vm_dispatch_calls, 1U, memory_order_relaxed) * UINT32_C(0x85ebca6b);
                    unsigned vm_dispatch_until_swap = 0;
                """.formatted(Integer.toUnsignedString(key)));
    }

    void appendSwitch(StringBuilder code, String tag) {
        if (tagCount == 0) {
            code.append("        switch (").append(tag).append(") {\n");
            return;
        }
        // The switch gives handler breaks their original meaning. Every jump target is a label in this function.
        code.append("""
                    switch (0) {
                    default: {
                        uint32_t vm_dispatch_tag = %s;
                        if (vm_dispatch_tag >= %dU) goto invalid_vm;
                """.formatted(tag, tagCount));
        if (slotTags.size() > 1) appendSwap(code);
        code.append("""
                        unsigned vm_dispatch_slot = vm_dispatch_slots[vm_dispatch_tag];
                        if (vm_dispatch_slot == 0U || vm_dispatch_slot > %dU) goto invalid_vm;
                        goto *vm_dispatch_targets[vm_dispatch_slot - 1U];
                    }
                """.formatted(slotTags.size()));
    }

    private void appendSwap(StringBuilder code) {
        // One relaxed counter update and table initialization per call. Each dispatch checks the
        // countdown; the first dispatch and each time the countdown reaches zero afterward swap two
        // distinct slots. The interval between swaps is not fixed: it is re-derived from the per-call
        // random state on every swap (a value in [9, 40]), so the table mutates on a moving stride
        // rather than a constant period a static or dynamic reader could lock onto. Any strictly
        // positive interval preserves the swap invariant, so this changes only the cadence, never the
        // tag->handler correctness the swap itself maintains.
        code.append("""
                        if (vm_dispatch_until_swap == 0U) {
                            vm_dispatch_state += UINT32_C(0x9e3779b9);
                            uint32_t vm_dispatch_random = vm_dispatch_state;
                            vm_dispatch_random = (vm_dispatch_random ^ (vm_dispatch_random >> 16)) * UINT32_C(0x85ebca6b);
                            vm_dispatch_random = (vm_dispatch_random ^ (vm_dispatch_random >> 13)) * UINT32_C(0xc2b2ae35);
                            vm_dispatch_random ^= vm_dispatch_random >> 16;
                            vm_dispatch_until_swap = 9U + (unsigned)((vm_dispatch_random * UINT32_C(0x2545f491)) >> 27);
                            unsigned first = (vm_dispatch_random & 65535U) %% %dU;
                            unsigned second = (vm_dispatch_random >> 16) %% %dU;
                            second += second >= first;
                            void *target = vm_dispatch_targets[first];
                            vm_dispatch_targets[first] = vm_dispatch_targets[second];
                            vm_dispatch_targets[second] = target;
                            uint16_t tag = vm_dispatch_tags[first];
                            vm_dispatch_tags[first] = vm_dispatch_tags[second];
                            vm_dispatch_tags[second] = tag;
                            vm_dispatch_slots[vm_dispatch_tags[first]] = first + 1U;
                            vm_dispatch_slots[tag] = second + 1U;
                        }
                        --vm_dispatch_until_swap;
                """.formatted(slotTags.size(), slotTags.size() - 1));
    }

    void appendHandler(StringBuilder code, int tag) {
        if (tagCount == 0) code.append("        case ").append(tag).append("U: ");
        else code.append("        vm_handler_").append(tag).append(": ");
    }

    void appendSwitchEnd(StringBuilder code) {
        if (tagCount == 0) code.append("        default: goto invalid_vm;\n");
        code.append("        }\n");
    }
}
