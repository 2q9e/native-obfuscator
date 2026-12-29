package dev.nativeobfuscator;

import dev.nativeobfuscator.translate.ReferenceHierarchy;
import java.io.IOException;
import java.util.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import static org.objectweb.asm.Opcodes.*;

/** Deterministic utility generation. The inventory is a build input, never a JAR resource. */
final class FilePadding {
    record Generation(Map<String, byte[]> classes, Map<String, String> nativeMethods) {}
    private record Reference(String name, int version, PaddingFit.Shape shape) {}
    private record Companion(String owner, String name, String descriptor) {}
    private record Candidate(byte[] bytes, PaddingFit.Shape fit, Map<String, String> selected,
                             List<MethodNode> methods, Companion companion) {}
    private record Fingerprints(String shape, Set<String> bodies, Set<String> retained, boolean unique) {}
    private static final String CALIBRATION_ID = "Runtime0123456789abcdef0123456789abcdef";
    // Derive the calibration package the same way real builds do, so stub-size estimation
    // stays length-accurate as the per-build loader package scheme evolves.
    private static final String CALIBRATION_LOADER = ModuleArchives.runtimePackage(CALIBRATION_ID) + CALIBRATION_ID;
    private static final int MAX_CLASS_ATTEMPTS = 128;
    private static final int MAX_RETAINED_REPETITIONS = 2;
    private static final String[] FIRST = {"Range", "Index", "Window", "Value", "Sample", "Batch", "Buffer", "Sequence", "Bucket", "Interval", "Segment", "Vector", "Stream", "Record", "Block", "Page", "Entry", "Offset", "Count", "Point", "Span", "Grid", "Frame", "Table", "Metric", "Limit", "Bound", "Slice", "Chunk", "Group", "Series", "Scale"};
    private static final String[] LAST = {"Math", "Support", "Operations", "Values", "Policy", "Rules", "Calculator", "Helper", "Summary", "Statistics", "Limits", "Bounds", "Accumulator", "Measure", "Layout", "Sizing", "Mapping", "Reduction", "Counter", "Analysis", "Transform", "Selection", "Search", "Checks", "Model", "State", "Options", "Format", "Ordering", "Projection", "Estimate", "Adapter"};
    private FilePadding() {}

    static Generation generate(Map<String, byte[]> input, int count, long seed) throws IOException {
        return generate(input, count, seed, Set.of());
    }

    static Generation generate(Map<String, byte[]> input, int count, long seed, Set<String> plannedNativeMethods) throws IOException {
        var hierarchy = count > 0 && !plannedNativeMethods.isEmpty()
            ? Protector.referenceHierarchy(input) : ReferenceHierarchy.EMPTY;
        return generate(input, count, seed, plannedNativeMethods, hierarchy);
    }

    static Generation generate(Map<String, byte[]> input, int count, long seed, Set<String> plannedNativeMethods,
                               ReferenceHierarchy hierarchy) throws IOException {
        return generate(input, count, seed, plannedNativeMethods, hierarchy, false);
    }

    static Generation generate(Map<String, byte[]> input, int count, long seed, Set<String> plannedNativeMethods,
                               ReferenceHierarchy hierarchy, boolean customDynamic) throws IOException {
        return generate(input, count, seed, plannedNativeMethods, hierarchy, customDynamic, false);
    }

    static Generation generate(Map<String, byte[]> input, int count, long seed, Set<String> plannedNativeMethods,
                               ReferenceHierarchy hierarchy, boolean customDynamic, boolean outlineConstructors) throws IOException {
        return generate(input, count, seed, plannedNativeMethods, hierarchy, customDynamic, outlineConstructors,
            null, Set.of(), false, Map.of());
    }

    static Generation generate(Map<String, byte[]> input, int count, long seed, Set<String> plannedNativeMethods,
                               ReferenceHierarchy hierarchy, boolean customDynamic, boolean outlineConstructors,
                               Long stringSeed, Set<String> vmMethods, boolean pinDefaultSerialUid,
                               Map<String, String> fabric) throws IOException {
        if (count < 0 || count > 1000) throw new IllegalArgumentException("padding count must be between 0 and 1000");
        var classes = new LinkedHashMap<String, byte[]>();
        var selected = new LinkedHashMap<String, String>();
        if (count == 0) return new Generation(classes, selected);
        var occupied = occupiedPaths(input.keySet());
        var versioned = Protector.versionedClasses(input.keySet());
        var references = new ArrayList<Reference>();
        var fallbackReferences = new ArrayList<Reference>();
        for (var entry : input.entrySet()) {
            if (!entry.getKey().endsWith(".class")) continue;
            var reader = ClassEntry.read(entry.getKey(), entry.getValue());
            String owner = reader.getClassName();
            occupied.add((owner + ".class").toLowerCase(Locale.ROOT));
            if (!entry.getKey().equals(owner + ".class") || owner.equals("module-info")
                    || entry.getKey().startsWith("META-INF/")) continue;
            try {
                var node = new ClassNode();
                reader.accept(node, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                if ((node.access & ACC_INTERFACE) != 0) continue;
                boolean fallback = fabric.containsKey(node.name) || versioned.contains(node.name)
                    || (node.access & (ACC_ABSTRACT | ACC_ENUM | ACC_RECORD)) != 0;
                var planned = new HashSet<String>();
                boolean alreadyNative = false;
                for (MethodNode method : node.methods) {
                    if (!plannedNativeMethods.isEmpty()
                            && plannedNativeMethods.contains(node.name + "#" + method.name + method.desc))
                        planned.add(method.name + method.desc);
                    alreadyNative |= (method.access & ACC_NATIVE) != 0;
                }
                byte[] finalReference = entry.getValue();
                if (!planned.isEmpty())
                    finalReference = Protector.rewriteExpected(finalReference, CALIBRATION_LOADER, 0, planned,
                        hierarchy, stringSeed, customDynamic, outlineConstructors, vmMethods, pinDefaultSerialUid);
                if (!planned.isEmpty() || alreadyNative) {
                    finalReference = DebugMetadata.stripClass(entry.getKey(), finalReference, fabric);
                    node = new ClassNode();
                    new ClassReader(finalReference).accept(node, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                }
                int methods = (int) node.methods.stream().filter(m -> !m.name.startsWith("<")).count();
                int natives = (int) node.methods.stream().filter(m -> (m.access & ACC_NATIVE) != 0).count();
                var pool = fallback && natives == 0 ? fallbackReferences : references;
                pool.add(new Reference(node.name, node.version,
                    new PaddingFit.Shape(finalReference.length, node.fields.size(), methods, natives)));
            } catch (RuntimeException failure) {
                throw new IOException("Cannot inspect padding size reference " + entry.getKey(), failure);
            }
        }
        if (references.isEmpty()) references.addAll(fallbackReferences);
        if (references.isEmpty()) throw new IOException("Padding requires a genuine input class as its version and structure reference");
        var nativeReferences = references.stream().filter(r -> r.shape.natives() > 0).toList();
        List<Reference> pool = nativeReferences.isEmpty() ? references : nativeReferences;
        var random = new Random(seed);
        var shapes = new HashSet<String>();
        var bodies = new HashSet<String>();
        var retainedCounts = new HashMap<String, Integer>();
        var companions = new HashMap<String, Companion>();
        // A shuffled traversal avoids a small sample repeatedly selecting the same class shape.
        var schedule = new ArrayList<>(pool);
        for (int index = 0; index < count; index++) {
            if (index % schedule.size() == 0) Collections.shuffle(schedule, random);
            Reference sample = schedule.get(index % schedule.size());
            String base = sample.name.substring(0, sample.name.lastIndexOf('/') + 1);
            String name = allocateName(base, occupied, random);
            var target = PaddingFit.target(sample.shape, pool.size(), index, count, random);
            Companion previous = index % 3 == 2 ? companions.get(base) : null;
            Candidate best = null;
            for (int retry = 0; retry < MAX_CLASS_ATTEMPTS; retry++) {
                Candidate candidate = fit(name, sample.version, target, previous, random.nextLong());
                var fingerprints = fingerprints(name, candidate);
                if (!fingerprints.unique || shapes.contains(fingerprints.shape) || !Collections.disjoint(bodies, fingerprints.bodies)
                        || fingerprints.retained.stream().anyMatch(body -> retainedCounts.getOrDefault(body, 0) >= MAX_RETAINED_REPETITIONS))
                    continue;
                shapes.add(fingerprints.shape);
                bodies.addAll(fingerprints.bodies);
                fingerprints.retained.forEach(body -> retainedCounts.merge(body, 1, Integer::sum));
                best = candidate;
                break;
            }
            if (best == null) throw new IOException("Unable to diversify utility implementations at the requested structure budget");
            classes.put(name + ".class", best.bytes);
            selected.putAll(best.selected);
            if (best.companion != null) companions.put(base, best.companion);
        }
        return new Generation(Collections.unmodifiableMap(classes), Collections.unmodifiableMap(selected));
    }

    private static Set<String> occupiedPaths(Set<String> paths) {
        var occupied = new HashSet<String>();
        for (String path : paths) {
            String folded = path.toLowerCase(Locale.ROOT);
            occupied.add(folded);
            for (int at = folded.indexOf(".class/"); at >= 0; at = folded.indexOf(".class/", at + 7))
                occupied.add(folded.substring(0, at + 6));
        }
        return occupied;
    }

    private static String allocateName(String base, Set<String> occupied, Random random) throws IOException {
        for (int attempt = 0; attempt < 100_000; attempt++) {
            String leaf = FIRST[random.nextInt(FIRST.length)] + LAST[random.nextInt(LAST.length)];
            if (random.nextInt(4) == 0) leaf = FIRST[random.nextInt(FIRST.length)] + leaf;
            String name = base + leaf;
            if (occupied.add((name + ".class").toLowerCase(Locale.ROOT))) return name;
        }
        throw new IOException("Unable to allocate an unused utility class name");
    }

    private static Candidate fit(String name, int version, PaddingFit.Shape target, Companion previous, long seed)
            throws IOException {
        int javaMethods = target.methods() - target.natives();
        int complexity = Math.clamp(target.bytes() / (javaMethods * 6 + 32), 2, 96);
        var best = create(name, version, target, complexity, previous, seed);
        long score = PaddingFit.distance(target, best.fit);
        int error = target.bytes() - best.fit.bytes();
        int tolerance = Math.max(96, target.bytes() / 12);
        if (Math.abs(error) <= tolerance) return best;

        int adjusted = Math.clamp(complexity + error / (javaMethods * 3), 2, 96);
        if (adjusted != complexity) {
            var candidate = create(name, version, target, adjusted, previous, seed);
            long adjustedScore = PaddingFit.distance(target, candidate.fit);
            if (adjustedScore < score) {
                best = candidate;
                score = adjustedScore;
                complexity = adjusted;
            }
        }
        int remaining = target.bytes() - best.fit.bytes();
        int methods = Math.clamp(target.methods() + (remaining < 0 ? -1 : 1), target.natives() + 1, 64);
        if (methods != target.methods() && Math.abs(remaining) > tolerance) {
            var adjustedShape = new PaddingFit.Shape(target.bytes(), target.fields(), methods, target.natives());
            var candidate = create(name, version, adjustedShape, complexity, previous, seed);
            if (PaddingFit.distance(target, candidate.fit) < score) best = candidate;
        }
        return best;
    }

    private static Fingerprints fingerprints(String owner, Candidate candidate) {
        var shape = new StringBuilder();
        var bodies = new HashSet<String>();
        var retained = new HashSet<String>();
        boolean unique = true;
        for (MethodNode method : candidate.methods) {
            if (method.name.startsWith("<")) continue;
            shape.append(method.desc).append(':');
            boolean nativeMethod = candidate.selected.containsKey(owner + "#" + method.name + method.desc);
            var detail = new StringBuilder(method.desc).append(':');
            var skeleton = new StringBuilder(method.desc).append(':');
            for (AbstractInsnNode instruction : method.instructions) {
                int opcode = instruction.getOpcode();
                if (opcode < 0) continue;
                skeleton.append(opcode).append(',');
                detail.append(opcode).append(',');
                if (instruction instanceof VarInsnNode variable) detail.append(variable.var);
                if (instruction instanceof LdcInsnNode constant) detail.append(constant.cst);
                if (instruction instanceof IntInsnNode operand) detail.append(operand.operand);
                if (instruction instanceof IincInsnNode increment) detail.append(increment.var).append(':').append(increment.incr);
                if (instruction instanceof JumpInsnNode branch) detail.append(method.instructions.indexOf(branch.label));
                if (instruction instanceof MethodInsnNode call) {
                    String invocation = call.owner + "#" + call.name + call.desc;
                    skeleton.append(invocation).append(',');
                    detail.append(invocation);
                }
                detail.append(';');
            }
            shape.append(nativeMethod ? "native" : skeleton).append(';');
            if (method.name.equals("translate")) continue;
            unique &= bodies.add(detail.toString());
            if (!nativeMethod) unique &= retained.add(skeleton.toString());
        }
        return new Fingerprints(shape.toString(), bodies, retained, unique);
    }

    private static Candidate create(String name, int version, PaddingFit.Shape design, int complexity,
                                    Companion previous, long seed) throws IOException {
        var random = new Random(seed);
        var node = new ClassNode();
        node.version = version;
        node.access = ACC_PUBLIC | ACC_SUPER | (random.nextBoolean() ? ACC_FINAL : 0);
        node.name = name;
        node.superName = "java/lang/Object";
        int fieldCount = design.fields();
        for (int i = 0; i < fieldCount; i++) {
            int constant = 2 + random.nextInt(4095);
            String fieldName = FIRST[i % FIRST.length].toLowerCase(java.util.Locale.ROOT) + LAST[i / FIRST.length];
            int access = ACC_PUBLIC | ACC_STATIC | ACC_FINAL;
            if (i == 0 && random.nextBoolean()) {
                node.fields.add(new FieldNode(ACC_PRIVATE, "offset", "J", null, null));
                continue;
            }
            switch (random.nextInt(4)) {
                case 0 -> node.fields.add(new FieldNode(access, fieldName, "J", null, (long) constant));
                case 1 -> node.fields.add(new FieldNode(access, fieldName, "D", null, constant / 10.0));
                case 2 -> node.fields.add(new FieldNode(access, fieldName, "Z", null, constant & 1));
                default -> node.fields.add(new FieldNode(access, fieldName, "I", null, constant));
            }
        }
        MethodNode init = new MethodNode(random.nextBoolean() ? ACC_PUBLIC : ACC_PRIVATE, "<init>", "()V", null, null);
        init.visitCode(); init.visitVarInsn(ALOAD, 0); init.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false); init.visitInsn(RETURN); init.visitMaxs(0, 0); init.visitEnd(); node.methods.add(init);
        var selected = new LinkedHashMap<String, String>();
        Companion companion = null;
        int methods = design.methods();
        int nativeCount = design.natives();
        int utilityOffset = Math.floorMod(seed, 64);
        boolean state = node.fields.stream().anyMatch(f -> f.name.equals("offset"));
        if (state) {
            MethodNode constructor = new MethodNode(ACC_PUBLIC, "<init>", "(J)V", null, null);
            constructor.visitCode(); constructor.visitVarInsn(ALOAD, 0); constructor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
            constructor.visitVarInsn(ALOAD, 0); constructor.visitVarInsn(LLOAD, 1); constructor.visitFieldInsn(PUTFIELD, name, "offset", "J"); constructor.visitInsn(RETURN); end(constructor); node.methods.add(constructor);
        }
        for (int i = 0; i < methods; i++) {
            int family = random.nextInt(3);
            MethodNode method;
            if (i < nativeCount) {
                method = random.nextInt(4) == 0 ? array(family, i, random, 8) : numeric(family, i, random);
            } else {
                if (state && i == nativeCount) {
                    method = new MethodNode(ACC_PUBLIC, "translate", "(J)J", null, null); method.visitCode();
                    method.visitVarInsn(ALOAD, 0); method.visitFieldInsn(GETFIELD, name, "offset", "J"); method.visitVarInsn(LLOAD, 1); method.visitInsn(LADD); method.visitInsn(LRETURN); end(method);
                } else if (previous != null && methods - nativeCount >= 2 && i == methods - 1) {
                    method = boundedResult(previous, i, random);
                } else {
                    method = switch (random.nextInt(4)) {
                        case 0 -> PaddingUtilityBodies.create(utilityOffset + i, random, complexity);
                        case 1 -> otherArray(i, random);
                        default -> array(family, i, random, complexity);
                    };
                }
            }
            String operation = method.name.replaceAll("[0-9]+$", "");
            String[] alternatives = switch (operation) {
                case "project" -> new String[]{"project", "constrain", "clamp", "normalize", "restrict"};
                case "capacity" -> new String[]{"capacity", "reserve", "grow", "allocate", "expand"};
                case "accumulate" -> new String[]{"accumulate", "combine", "aggregate", "reduce", "incorporate"};
                default -> new String[]{operation};
            };
            String baseName = alternatives[random.nextInt(alternatives.length)];
            if (!operation.equals("translate") && random.nextBoolean()) baseName += FIRST[random.nextInt(FIRST.length)];
            method.name = baseName;
            int suffix = 2;
            while (contains(node.methods, method.name, method.desc)) method.name = baseName + suffix++;
            if (i < nativeCount) selected.put(name + "#" + method.name + method.desc, switch (family) { case 0 -> "range"; case 1 -> "collection"; default -> "summary"; });
            else if (companion == null && (method.access & ACC_STATIC) != 0) {
                int result = Type.getReturnType(method.desc).getSort();
                if (result == Type.INT || result == Type.LONG)
                    companion = new Companion(name, method.name, method.desc);
            }
            node.methods.add(method);
        }
        byte[] original = write(node);
        var signatures = new HashSet<String>();
        for (MethodNode m : node.methods) if (selected.containsKey(name + "#" + m.name + m.desc)) signatures.add(m.name + m.desc);
        int stubBytes = Protector.rewriteExpected(original, CALIBRATION_LOADER, 0, signatures).length;
        return new Candidate(original, new PaddingFit.Shape(stubBytes, fieldCount, methods, nativeCount),
            selected, node.methods, companion);
    }

    /** Bound a related utility's result to a caller-facing range. */
    private static MethodNode boundedResult(Companion previous, int index, Random random) {
        MethodNode method = begin("bounded" + index, previous.descriptor);
        int local = 0;
        for (Type argument : Type.getArgumentTypes(previous.descriptor)) {
            method.visitVarInsn(argument.getOpcode(ILOAD), local);
            local += argument.getSize();
        }
        method.visitMethodInsn(INVOKESTATIC, previous.owner, previous.name, previous.descriptor, false);
        boolean wide = Type.getReturnType(previous.descriptor).getSort() == Type.LONG;
        int floor = -random.nextInt(1024);
        int ceiling = 1 + random.nextInt(4096);
        if (random.nextBoolean()) {
            bound(method, "max", floor, wide);
            bound(method, "min", ceiling, wide);
        } else {
            bound(method, "min", ceiling, wide);
            bound(method, "max", floor, wide);
        }
        method.visitInsn(wide ? LRETURN : IRETURN);
        return end(method);
    }

    private static void bound(MethodNode method, String operation, int limit, boolean wide) {
        if (wide) method.visitLdcInsn((long) limit);
        else number(method, limit);
        method.visitMethodInsn(INVOKESTATIC, "java/lang/Math", operation, wide ? "(JJ)J" : "(II)I", false);
    }
    private static boolean contains(List<MethodNode> methods, String name, String descriptor) {
        return methods.stream().anyMatch(method -> method.name.equals(name) && method.desc.equals(descriptor));
    }
    private static byte[] write(ClassNode node) {
        var writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        node.accept(writer); return writer.toByteArray();
    }
    private static MethodNode begin(String name, String desc) {
        var m = new MethodNode(ACC_PUBLIC | ACC_STATIC, name, desc, null, null); m.visitCode(); return m;
    }
    private static MethodNode end(MethodNode m) { m.visitMaxs(0, 0); m.visitEnd(); return m; }
    private static void number(MethodVisitor m, int n) { m.visitLdcInsn(n); }

    /** Range transformations, bounded growth policies, and streaming summary kernels. */
    private static MethodNode numeric(int family, int index, Random r) {
        int variants = 1 + r.nextInt(7);
        if (family == 0) {
            MethodNode m = begin("project" + index, "(III)I");
            // Repeated threshold operations are a piecewise affine range projection.
            for (int step = 0; step < variants; step++) {
                Label upper = new Label(), done = new Label();
                m.visitVarInsn(ILOAD, 0); m.visitVarInsn(ILOAD, 1); m.visitJumpInsn(IF_ICMPGE, upper);
                m.visitVarInsn(ILOAD, 1); m.visitVarInsn(ISTORE, 0); m.visitJumpInsn(GOTO, done);
                m.visitLabel(upper); m.visitVarInsn(ILOAD, 0); m.visitVarInsn(ILOAD, 2); m.visitJumpInsn(IF_ICMPLE, done);
                m.visitVarInsn(ILOAD, 2); m.visitVarInsn(ISTORE, 0); m.visitLabel(done);
                if (step + 1 < variants) {
                    m.visitVarInsn(ILOAD, 0); number(m, r.nextInt(31) - 15); m.visitInsn(IADD); m.visitVarInsn(ISTORE, 0);
                    if (r.nextBoolean()) { m.visitVarInsn(ILOAD, 0); number(m, 1 + r.nextInt(5)); m.visitInsn(IDIV); m.visitVarInsn(ISTORE, 0); }
                }
            }
            m.visitVarInsn(ILOAD, 0); m.visitInsn(IRETURN); return end(m);
        }
        if (family == 1) {
            MethodNode m = begin("capacity" + index, "(III)I");
            // Current capacity, required capacity, ceiling. Arithmetic uses long to avoid overflow.
            m.visitVarInsn(ILOAD, 0); m.visitInsn(I2L); m.visitVarInsn(LSTORE, 3);
            for (int step = 0; step < variants; step++) {
                Label done = new Label();
                m.visitVarInsn(LLOAD, 3); m.visitVarInsn(ILOAD, 1); m.visitInsn(I2L);
                m.visitInsn(LCMP); m.visitJumpInsn(IFGE, done);
                m.visitVarInsn(LLOAD, 3); m.visitVarInsn(LLOAD, 3); number(m, 1 + r.nextInt(3)); m.visitInsn(LSHR); m.visitInsn(LADD);
                m.visitLdcInsn((long) (1 + r.nextInt(16))); m.visitInsn(LADD); m.visitVarInsn(LSTORE, 3); m.visitLabel(done);
            }
            Label cap = new Label(), ret = new Label();
            m.visitVarInsn(LLOAD, 3); m.visitVarInsn(ILOAD, 1); m.visitInsn(I2L); m.visitInsn(LCMP); m.visitJumpInsn(IFGE, cap);
            m.visitVarInsn(ILOAD, 1); m.visitInsn(I2L); m.visitVarInsn(LSTORE, 3); m.visitLabel(cap);
            m.visitVarInsn(LLOAD, 3); m.visitVarInsn(ILOAD, 2); m.visitInsn(I2L); m.visitInsn(LCMP); m.visitJumpInsn(IFLE, ret);
            m.visitVarInsn(ILOAD, 2); m.visitInsn(IRETURN); m.visitLabel(ret); m.visitVarInsn(LLOAD, 3); m.visitInsn(L2I); m.visitInsn(IRETURN); return end(m);
        }
        MethodNode m = begin("accumulate" + index, "(JII)J");
        // Weighted combination of a prior summary, count, and next observed value.
        for (int step = 0; step < variants; step++) {
            m.visitVarInsn(LLOAD, 0); m.visitVarInsn(ILOAD, r.nextBoolean() ? 2 : 3); m.visitInsn(I2L);
            m.visitLdcInsn((long) (1 + r.nextInt(31))); m.visitInsn(LMUL);
            m.visitInsn(r.nextBoolean() ? LADD : LSUB); m.visitVarInsn(LSTORE, 0);
            if (r.nextBoolean()) { m.visitVarInsn(LLOAD, 0); number(m, 1 + r.nextInt(7)); m.visitInsn(LSHR); m.visitVarInsn(LSTORE, 0); }
        }
        m.visitVarInsn(LLOAD, 0); m.visitInsn(LRETURN); return end(m);
    }


    private static MethodNode otherArray(int index, Random r) {
        int kind = r.nextInt(4);
        String descriptor = switch (kind) { case 0 -> "([BI)I"; case 1 -> "([JI)J"; case 2 -> "([DD)D"; case 3 -> "([III)I"; default -> "(II)J"; };
        MethodNode m = begin(switch(kind) { case 0 -> "locate"; case 1 -> "reduce"; case 2 -> "distance"; case 3 -> "lowerBound"; default -> "greatestDivisor"; } + index, descriptor);
        // Compose scale, offset, quantization and saturation policies before the search/reduction.
        for (int stage = 0, stages = 6 + r.nextInt(13); stage < stages; stage++) {
            int operation = r.nextInt(7);
            if (kind == 2) {
                if (operation == 5) { m.visitVarInsn(DLOAD, 1); m.visitInsn(DNEG); m.visitVarInsn(DSTORE, 1); }
                else if (operation == 6) {
                    Label positive = new Label(); m.visitVarInsn(DLOAD, 1); m.visitInsn(DCONST_0); m.visitInsn(DCMPL); m.visitJumpInsn(IFGE, positive);
                    m.visitVarInsn(DLOAD, 1); m.visitInsn(DNEG); m.visitVarInsn(DSTORE, 1); m.visitLabel(positive);
                } else {
                    m.visitVarInsn(DLOAD, 1); m.visitLdcInsn((r.nextInt(10000) + 1) / 100.0);
                    m.visitInsn(switch(operation) { case 0 -> DMUL; case 1 -> DADD; case 2 -> DSUB; case 3 -> DDIV; default -> DREM; }); m.visitVarInsn(DSTORE, 1);
                }
            } else {
                if (operation == 5) { m.visitVarInsn(ILOAD, 1); m.visitInsn(INEG); m.visitVarInsn(ISTORE, 1); }
                else if (operation == 6) {
                    Label positive = new Label(); m.visitVarInsn(ILOAD, 1); m.visitJumpInsn(IFGE, positive);
                    m.visitVarInsn(ILOAD, 1); m.visitInsn(INEG); m.visitVarInsn(ISTORE, 1); m.visitLabel(positive);
                } else {
                    m.visitVarInsn(ILOAD, 1); number(m, 1 + r.nextInt(10000));
                    m.visitInsn(switch(operation) { case 0 -> IAND; case 1 -> IADD; case 2 -> ISUB; case 3 -> IDIV; default -> IREM; }); m.visitVarInsn(ISTORE, 1);
                }
            }
        }
        if (kind == 3) {
            // Lower bound in [from, length), with the key supplied independently.
            m.visitVarInsn(ALOAD, 0); m.visitInsn(ARRAYLENGTH); m.visitVarInsn(ISTORE, 3);
            Label loop = new Label(), done = new Label(), lower = new Label(); m.visitLabel(loop);
            m.visitVarInsn(ILOAD, 2); m.visitVarInsn(ILOAD, 3); m.visitJumpInsn(IF_ICMPGE, done);
            m.visitVarInsn(ILOAD, 2); m.visitVarInsn(ILOAD, 3); m.visitVarInsn(ILOAD, 2); m.visitInsn(ISUB); m.visitInsn(ICONST_2); m.visitInsn(IDIV); m.visitInsn(IADD); m.visitVarInsn(ISTORE, 4);
            m.visitVarInsn(ALOAD, 0); m.visitVarInsn(ILOAD, 4); m.visitInsn(IALOAD); m.visitVarInsn(ILOAD, 1); m.visitJumpInsn(IF_ICMPLT, lower);
            m.visitVarInsn(ILOAD, 4); m.visitVarInsn(ISTORE, 3); m.visitJumpInsn(GOTO, loop); m.visitLabel(lower); m.visitVarInsn(ILOAD, 4); m.visitInsn(ICONST_1); m.visitInsn(IADD); m.visitVarInsn(ISTORE, 2); m.visitJumpInsn(GOTO, loop);
            m.visitLabel(done); m.visitVarInsn(ILOAD, 2); m.visitInsn(IRETURN); return end(m);
        }
        int local = kind == 2 ? 3 : 2;
        m.visitInsn(ICONST_0); m.visitVarInsn(ISTORE, local);
        if (kind > 0) { m.visitInsn(kind == 2 ? DCONST_0 : LCONST_0); m.visitVarInsn(kind == 2 ? DSTORE : LSTORE, local + 1); }
        Label loop = new Label(), done = new Label(), next = new Label(); m.visitLabel(loop);
        m.visitVarInsn(ILOAD, local); m.visitVarInsn(ALOAD, 0); m.visitInsn(ARRAYLENGTH); m.visitJumpInsn(IF_ICMPGE, done);
        if (kind == 0) {
            m.visitVarInsn(ALOAD, 0); m.visitVarInsn(ILOAD, local); m.visitInsn(BALOAD); m.visitVarInsn(ILOAD, 1); m.visitJumpInsn(IF_ICMPNE, next);
            m.visitVarInsn(ILOAD, local); m.visitInsn(IRETURN);
        } else {
            m.visitVarInsn(kind == 2 ? DLOAD : LLOAD, local + 1);
            m.visitVarInsn(ALOAD, 0); m.visitVarInsn(ILOAD, local); m.visitInsn(kind == 2 ? DALOAD : LALOAD);
            if (kind == 2) { m.visitVarInsn(DLOAD, 1); m.visitInsn(DSUB); if (r.nextBoolean()) { m.visitInsn(DUP2); m.visitInsn(DMUL); } }
            else { m.visitVarInsn(ILOAD, 1); number(m, 63); m.visitInsn(IAND); m.visitInsn(LSHR); }
            m.visitInsn(kind == 2 ? DADD : LADD); m.visitVarInsn(kind == 2 ? DSTORE : LSTORE, local + 1);
        }
        m.visitLabel(next); m.visitIincInsn(local, 1 + r.nextInt(3)); m.visitJumpInsn(GOTO, loop); m.visitLabel(done);
        if (kind == 0) { m.visitInsn(ICONST_M1); m.visitInsn(IRETURN); }
        else { m.visitVarInsn(kind == 2 ? DLOAD : LLOAD, local + 1); m.visitInsn(kind == 2 ? DRETURN : LRETURN); }
        return end(m);
    }

    /** Retained Java array routines keep real executable behavior after JNI stubbing. */
    private static MethodNode array(int family, int index, Random r, int complexity) {
        int mode = r.nextInt(6), stride = 1 + r.nextInt(4), threshold = r.nextInt(257) - 128;
        MethodNode m = begin((family == 0 ? "measure" : family == 1 ? "count" : "summarize") + index, "([I)J");
        m.visitInsn(LCONST_0); m.visitVarInsn(LSTORE, 1); m.visitInsn(ICONST_0); m.visitVarInsn(ISTORE, 3);
        Label loop = new Label(), done = new Label(), skip = new Label(); m.visitLabel(loop);
        m.visitVarInsn(ILOAD, 3); m.visitVarInsn(ALOAD, 0); m.visitInsn(ARRAYLENGTH); m.visitJumpInsn(IF_ICMPGE, done);
        m.visitVarInsn(ALOAD, 0); m.visitVarInsn(ILOAD, 3); m.visitInsn(IALOAD); m.visitVarInsn(ISTORE, 4);
        // Compose real per-element projections, making the reduction useful for different domains.
        // Operation order changes bytecode structure, rather than only changing constants.
        for (int stage = 0, stages = 6 + r.nextInt(complexity); stage < stages; stage++) {
            switch (r.nextInt(7)) {
                case 0 -> { m.visitVarInsn(ILOAD, 4); number(m, 1 + r.nextInt(17)); m.visitInsn(IDIV); m.visitVarInsn(ISTORE, 4); }
                case 1 -> { m.visitVarInsn(ILOAD, 4); number(m, r.nextInt(31)); m.visitInsn(IADD); m.visitVarInsn(ISTORE, 4); }
                case 2 -> { m.visitVarInsn(ILOAD, 4); number(m, 1 + r.nextInt(31)); m.visitInsn(IAND); m.visitVarInsn(ISTORE, 4); }
                case 3 -> { Label positive = new Label(); m.visitVarInsn(ILOAD, 4); m.visitJumpInsn(IFGE, positive); m.visitVarInsn(ILOAD, 4); m.visitInsn(INEG); m.visitVarInsn(ISTORE, 4); m.visitLabel(positive); }
                case 4 -> { Label below = new Label(); m.visitVarInsn(ILOAD, 4); number(m, threshold); m.visitJumpInsn(IF_ICMPLE, below); number(m, threshold); m.visitVarInsn(ISTORE, 4); m.visitLabel(below); }
                case 5 -> { m.visitVarInsn(ILOAD, 4); m.visitVarInsn(ILOAD, 3); m.visitInsn(ISUB); m.visitVarInsn(ISTORE, 4); }
                default -> { m.visitVarInsn(ILOAD, 4); number(m, 1 + r.nextInt(5)); m.visitInsn(ISHR); m.visitVarInsn(ISTORE, 4); }
            }
        }
        if (mode == 0 || mode == 1) { m.visitVarInsn(ILOAD, 4); number(m, threshold); m.visitJumpInsn(mode == 0 ? IF_ICMPLT : IF_ICMPGT, skip); }
        m.visitVarInsn(LLOAD, 1);
        if (mode < 2) m.visitInsn(LCONST_1);
        else { m.visitVarInsn(ILOAD, 4); m.visitInsn(I2L); if (mode == 3) { m.visitVarInsn(ILOAD, 4); m.visitInsn(I2L); m.visitInsn(LMUL); } else if (mode == 4) { m.visitLdcInsn((long) (1 + r.nextInt(15))); m.visitInsn(LMUL); } else if (mode == 5) { m.visitVarInsn(ILOAD, 3); m.visitInsn(I2L); m.visitInsn(LMUL); } }
        m.visitInsn(LADD); m.visitVarInsn(LSTORE, 1); m.visitLabel(skip); m.visitIincInsn(3, stride); m.visitJumpInsn(GOTO, loop);
        m.visitLabel(done); m.visitVarInsn(LLOAD, 1); m.visitInsn(LRETURN); return end(m);
    }
}
