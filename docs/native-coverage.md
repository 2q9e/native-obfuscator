# JNI coverage and verification

Native conversion checks operand types before emitting JNI calls. Frame analysis preserves exact array and object descriptors and checks assignments it can prove from bytecode and descriptors. Reference returns, field writes, and bridged calls can also use superclass and interface edges from unversioned class headers in the input JAR and exported `java.*` packages in the tool JDK's `java.base` module. Keep the tool JDK consistent across protection and staged verification so both use the same platform hierarchy. When a bridge relies on this subtype proof, it keeps the operand's original type and executes the symbolic instruction in the JVM. For types outside the input JAR, repeat `--hierarchy-jar PATH` with the runtime dependency JARs in the bytecode's namespace. Use the same options for `protect`, `harden`, `verify`, and `apply`. JSON configurations accept a `hierarchyJar` array of paths. Input headers take precedence. Conflicting dependency definitions and multi-release variants supply no superclass or interface edges. The protected JAR uses the application's existing runtime classpath. A method stays in Java under `--unsupported retain` when the translator cannot prove a required assignment. The default policy fails the build. Diagnostics identify the instruction and reason.

At control-flow joins, frame analysis keeps the nearest common superclass it can
prove from those headers. Joins between reference arrays apply the same rule to
their component types. Array values are assignable to `Cloneable` and
`Serializable`, including when the array element type cannot be resolved.

The verified additions are:

| Operation | Accepted slice | Semantics checked |
| --- | --- | --- |
| Array length | Proven primitive/reference array descriptors | Null checks and length |
| Array loads and stores | All eight primitive element types, reference elements, and arrays containing arrays, with an exact descriptor | Signed byte/short extension, unsigned char extension, boolean low-bit stores, null before bounds before reference-store compatibility, category-2 values |
| Object allocation | Construction with a retained or discarded result. Arguments can include nested construction, array initializers, field accesses, casts, numeric operations, calls, supported dynamic sites, and forward branches with primitive values or reference types confirmed by the original stack map at the targets. | New identity, class initialization order, lazy linkage failures, argument and constructor exceptions, exception-handler dispatch, and bounds on the accepted bytecode region |
| Array allocation | Primitive, reference, and multi-dimensional allocations. An immediately preceding small nonnegative size literal allows primitive allocation directly through JNI. | Component type, zero initialization, negative and zero dimensions, class resolution failures, and repeated allocation in loops |
| Fields | Static and instance fields of primitive or reference type declared by the translated method's class | Null receivers, narrow values, reference identity, final-write rejection, descriptors and staticness |
| Direct calls | Static calls, virtual dispatch, and private calls within the translated method's class. Reference arguments can use proven hierarchy edges or a proof for every incoming type at a join. | Null receivers, virtual overrides, private dispatch on subclass receivers, primitive ABI categories, reference argument identity and interface joins, exception propagation |
| Cross-class static calls | JVM linkage bridges for external static class and interface methods | Lazy initialization of the resolved declaring class, nestmate access, missing methods, exception propagation, full JVM int-stack arguments |
| Built-in numeric calls | After JVM linkage, `Integer` and `Long` bit compression, expansion, unsigned division and remainder, and `Math` and `StrictMath` rounding division, modulus, and full and high products | Zero divisors still use the Java bridge. The native paths preserve `MIN_VALUE / -1`, mixed-width overloads, and unsigned result bits. |
| Cross-class instance calls | External virtual and interface dispatch with a proven receiver type | Overrides, interface defaults, null receivers, and resolution errors before null checks |
| Inherited member references | JVM linkage bridges when the symbolic owner is the translated class and it has no matching declaration | Static and virtual methods, instance and static fields, lazy interface initialization, null receivers, and missing or incompatible member errors |
| Special calls | `invokespecial` to a proven superclass, direct superinterface, or a non-private method declared by the caller, executed in a caller-class bridge | Superclass lookup through an intermediate override, explicit interface-default dispatch, null receivers, linkage errors, and caught exception identity |
| Cross-class fields | Static and instance field reads and writes in JVM linkage bridges | Lazy initialization, nestmate access, reference identity, volatile JVM operations, and resolution errors before null checks |
| Reference returns | Proven object and array return assignments | Receiver and array identity, nulls, covariant arrays, array and call exceptions, and generic bridge dispatch |
| Casts and type tests | Direct `INSTANCEOF` for `Object`, the declaring class, and primitive array types, including multidimensional arrays. Direct casts whose success is proven for `Object` and the declaring class. Other sites use JVM bridges. | Object and array identity, null, cast and linkage errors, and casts in loops without JNI reference accumulation |
| Symbolic constants | String, class, array class, method type, and method handle `LDC` through caller-class JVM bridges | String interning with NUL and supplementary characters, class resolution without initialization, caught missing-class errors, direct handle identity and invocation, and repeated loads in loops |
| Dynamic null constants | Reference and array `ConstantDynamic` sites with the exact JDK `ConstantBootstraps.nullConstant` bootstrap and zero static arguments | Repeated loads, lazy missing-type failure, and retention of primitive and custom-bootstrap sites on Java 21 and 25 |
| Dynamic static-final constants | `LDC` sites using either standard JDK `ConstantBootstraps.getStaticFinal` overload, including declaring-class arguments produced by supported dynamic constants | Primitive and reference values, lazy class initialization, access checks, and repeated linkage failures |
| Dynamic string concatenation | The standard `StringConcatFactory` bootstraps with string or primitive constants | Recipe ordering, null and numeric operands, and reference results from repeated concatenation |
| Dynamic lambda factories | Standard `LambdaMetafactory.metafactory` and `altMetafactory` sites with validated serialization, marker-interface, and bridge-signature arguments | Java and Kotlin captures, bound and constructor references, per-site linkage, malformed bootstrap arguments, bridge dispatch, and matching serialized bytes and restored behavior including marker interfaces |
| Memory ordering | Volatile field reads and writes through JVM bridges, plus synchronized method modifiers preserved at JNI entry | Static and instance volatile publication, class and receiver monitor ownership, reentrant locking, concurrent increments, and monitor release on normal and exceptional exits |
| Explicit throws | JVM `ATHROW` bridge with a proven throwable reference | Original throwable identity, null-to-`NullPointerException` behavior, and local catch or propagation |
| Exception handlers | Forward and backward paths, including cycles that retain the caught throwable | JVM table order, nested handlers, exceptional finally execution, throwable identity, linkage failures, and exception-driven loops |
| JNI references in loops | Verified local and stack slots at normal and exceptional backward targets | Loop-carried identity, aliases, switch backedges, allocation, and object-returning calls that throw within loops |
| Reference equality | Existing JNI identity comparison | Distinct JNI handles referring to the same Java object compare equal |

Every JNI lookup or potentially throwing operation checks for a pending exception before execution continues. Static JNI entries use the class handle supplied by the JVM for declaring-class lookups. Instance entries resolve the declaring class on first use and keep its local handle for the invocation. Acyclic methods keep reference results for the invocation. In cyclic methods, backward targets reclaim owned JNI handles outside the verifier's reference slots. An object-returning JNI operation in a protected range uses a temporary local frame so a failed call releases its temporary references before handler execution. Outside a protected range, it records the result directly after checking for a pending exception, since a failure exits the invocation and releases its JNI references. Exception routing also reserves capacity for each protected operation that can produce a caught throwable. A JVM bridge applies the original exception table order. Native handler code resumes with the original throwable as its sole stack operand. If the handler immediately pops it or stores it into a local slot the method never loads as a reference, the native code releases the caught JNI handle before entering the handler. For methods that may need more than JNI's guaranteed 16 local slots, it reserves capacity with `EnsureLocalCapacity` and propagates allocation failure. The bound includes the handles that can survive cleanup and the reference producers that can execute before the next cleanup. A differential fixture performs 64 reference loads in one invocation. Primitive array loops remain supported. Category-aware stack duplication covers long and double array and field compound assignments. POP, POP2, and SWAP check operand categories explicitly.

The unsupported policy applies to unproven super dispatch, constructor expressions that cross bytecode boundaries or use unsupported operations, explicit monitor patterns outside the proven subset, and dynamic constants or calls outside the enabled bootstrap forms. Direct JNI calls require proof that narrow arguments fit their descriptors. When the proof is unavailable, a JVM bridge preserves the full int-stack value. An ASM fixture passes 257 to a Java method with a byte parameter and observes 257 in its Java body. The native entry ABI assumes ordinary descriptor-range arguments from its Java callers.

For classes with a `Serializable` or `Externalizable` ancestor, or when
ancestry cannot be established, native conversion follows the unsupported
policy when it could change the default
`serialVersionUID`. The UID calculation includes the modifiers of non-private
methods and the presence of a class initializer. A private method remains
eligible when the class already has an initializer for native registration to
reuse. The check follows input and supplied dependency headers, can continue
through trusted `java.base` classfile headers, and recognizes both serialization
interfaces directly. It visits up to 4,096 ancestor types per class and stops a
path at a missing or ambiguous header. The suite tests direct and indirect
subclasses of `RuntimeException` under strict and retain policies, including a
parent supplied through a dependency JAR. Classes with a declared `static final
long serialVersionUID`, records, and enums remain eligible under this check.
The fixture exchanges streams in both directions between the original and
protected builds and compares their bytes.
[Java Serialization Specification](https://docs.oracle.com/en/java/javase/25/docs/specs/serialization/class.html#stream-unique-identifiers)

Structured synchronized blocks can use paired JNI monitor operations. The translator
requires a stable local holding the identical lock, a proven ownership state at
each control-flow join, and a cleanup handler for throwing operations while the
lock is held. It supports up to 32 nested monitors when every path releases
them in reverse order. Tests cover contention, null acquisition, exception
propagation, nested reentry on the same lock, and entry reservation
for a synchronized block that loads 17 local references. Native execution may pin
a virtual thread's carrier while it waits or calls back into Java.

The constructor bridge evaluates the original instructions in order under the
original caller class. Its arguments are captured JVM locals. A constructor
region must contain at most 128 argument instructions and keep its branches
and exception coverage within the expression. Forward conditional branches
and switches can join with primitive values and with reference types that
agree with the original stack map. A nested allocation must leave a result for
the surrounding expression. Its forward branches must stay within the same
active allocation, and each target's original stack map must identify the
matching `NEW` for every live uninitialized value. The differential fixture
checks a conditional and a switch in nested arguments, including initialization
order, reference identity, and the original throwable when an argument fails.
An ASM fixture checks that a branch to an alternate inner constructor past the
first inner constructor stays in Java under the retain policy.
A branch into the expression, a backward edge, an exception boundary inside it,
or an unproven stack type at a branch target can require retention.

External calls, external and volatile fields, inherited member references, type checks, and symbolic constants execute their original JVM instruction in a private synthetic method in the caller class. The bridge and its constants remain visible in bytecode. A bridge can add a Java stack frame. JNI passes narrow primitive arguments as full stack integers to these bridges.

### Measure the generated JVM code

The `eligible` and `selected` JSON records include a `jvmBridges` object.
It counts generated bridge methods, executable JVM instructions, and operations
such as method calls, field accesses, allocations, dynamic call sites, and
exception-table entries. The instruction total includes loads, returns, and
other instructions used to pass values. The operation counts call out sites that
often reveal more about the original method than that plumbing does.

Use the report to compare native candidates and to see where a method marked
as native still delegates behavior to Java. These counts describe the
translation plan before optional JVM passes. They do not include retained
application methods, JNI operations with no Java bridge, registration metadata,
or operations performed by other methods called from a bridge. The counts are
static and do not estimate call frequency or reverse-engineering effort.

Set `--max-jvm-bridge-instructions 0` to select only input methods that need
zero generated JVM bridge instructions. A higher value allows that many per
input method. The grouped JSON key is `selection.maxJvmBridgeInstructions`.
A selected method above the limit follows the unsupported policy. Use
`--unsupported fail` to stop the build or `retain` to leave its original
Java body in place. Use the same limit for staging and verification.
Generated padding and analysis utility methods fall outside this limit.

Native methods can reuse successful JNI method and field lookups within the
same invocation. Repeated references to the same directly resolved member
share a slot, including across branches. Individual lookup sites inside a loop
can also use a slot. The declaring class remains live for the invocation.
Lookups run on first use, and failed lookups are never cached. Native calls and
field accesses still execute at their original bytecode sites. The compiler
reserves at most 32 cache slots per method.

The compiler omits some null checks when data flow proves the value present
on every incoming path. Values from parameters, fields, and calls are treated
as potentially null unless a specific JVM operation establishes otherwise.
Exact calls to `Object.getClass()`, `String.length()`, `String.isEmpty()`,
and `String.equals(Object)` can use JNI directly. Equality compares bounded
UTF-16 regions without acquiring a whole-string buffer. `String.charAt(int)`
and `String.hashCode()` use JVM bridges to preserve the JDK's bounds messages
and cached hash behavior.

For exact `Integer` and `Long` bit operations at eligible loop sites, the
first successful call in each native invocation still runs through Java,
which performs linkage and class initialization. Later iterations at that
site use native rotations, byte reversal, bit counts, zero counts,
`compress`, `expand`, or `Integer.toUnsignedLong`. The readiness marker is local to the invocation
and uses the existing bounded lookup budget. These methods still report a
bridge because the first call needs it.

JNI reference comparisons resolve identical handles and null comparisons
directly. Distinct non-null handles still use `IsSameObject`, since separate
handles can refer to the same Java object.

Additional exact intrinsic sites cover selected integral operations and
floating-point comparisons, classification, bit conversion, adjacent-value
stepping, ULP calculation, and sign handling in `Math`, `StrictMath`,
`Integer`, `Long`, `Float`, and `Double`. The compiler matches the JVM owner,
method and descriptor. Later loop iterations can use the native operation
after the JVM call site succeeds. Floating-point values whose NaN payload
behavior depends on the JVM follow the original Java call.
The integral `Math.clamp` overloads use native comparisons after successful
linkage. Reversed bounds continue through the Java bridge so the JDK supplies
the original exception type and message.
Checked integral intrinsics in `Math` and `StrictMath` also use the original
Java call for overflow, division by zero, and narrowing failures.

The standard JDK record and switch bootstraps used by supported record methods,
type switches, and enum switches execute in generated JVM bridges. The JVM
retains ownership of bootstrap lookup, result caching, and linkage errors.
This includes the standard enum and class descriptor factories used by
`javac` for qualified enum labels. Custom factory bootstraps still follow
the unsupported policy.
String concatenation bridges accept class, method type, method handle, and
supported dynamic constant arguments. They keep the original recipe and
bootstrap instruction in Java, including supported dynamic String recipes.
The JDK's `primitiveClass` and `enumConstant` dynamic constants use bridges, so
lazy resolution, enum initialization, and linkage errors still come from the
JVM. Standard `explicitCast` constants accept numeric, string, type, method
handle, or supported dynamic arguments. The original bootstrap chain runs in the
caller-class bridge, with a limit of eight dynamic constants in a chain and 256
bootstrap arguments across each nested constant tree. String-concatenation
constants can use these nested casts. A `getStaticFinal` anywhere in a concat
argument still follows the unsupported policy.
Chains of exact String-to-String `explicitCast` constants that end in a
literal can use the native decoder on Java 21 or newer class files. Eligible
third-party dynamic constants can also appear inside supported bootstrap chains
when `--allow-custom-invokedynamic` is enabled for the `LDC` site.

Selected static initializers can use a private native helper for primitive
computation with conditional branches, loops, dense and sparse switches, and
primitive stack operations. They can read and write their own private mutable
nonvolatile primitive fields. Registration runs first inside the JVM
initializer. Initializers that write final fields, access fields across classes,
call methods, or use exception handlers remain in Java under the retain policy.

A wrapper `valueOf` followed immediately by an erased instance call, a return cast, and an unbox can share one bridge. The JVM executes the four instructions in their original order. Labelled instruction boundaries keep the calls in separate bridges. Use the same compiler version for staging and verification because the verifier reconstructs the exact bridge bytecode.

Exception tests compare exception classes and observable state, including side effects after a failed JNI operation. Bounds errors include the index and length. Helpful null-pointer and array-store messages and JVM stack frames can differ after conversion.

The concurrent fixture transfers 512 stamps and plain payloads through each of the static and instance volatile channels. A reader-to-writer acknowledgment prevents overwriting an unread payload. Four workers contend on the class and receiver monitors, check ownership during calls, and verify that the outer receiver monitor remains held after the reentrant call returns or throws. They also check exception identity, verify monitor release after each outer call, and compare exact counter totals. The same workers start their JNI reference loops together and check aliases and exception identity across 32,772 iterations. Each stress phase has a 20-second deadline. The fixture compares deterministic outcomes across the original and protected executions while the worker schedule can vary.

Run the standalone differential suite against an installed distribution:

```text
python src/test/native-coverage/verify.py build/install/native-obfuscator --work build/native-coverage --zig /path/to/zig --target all
```

Additional native build flags, including `--profile`, `--seed`, and the matching LLVM tool paths, are forwarded to `protect`. The GitHub Actions runtime matrix executes the cross-built coverage fixture on Windows and Ubuntu x64 and ARM64, including a staged build whose hierarchy proof uses a separate runtime dependency. The optional work directory preserves the original/protected JARs, Java outputs, compiler diagnostics, actual native declarations, operand-check output, and a JSON result. Keep these local artifacts outside release archives.

On November 27, 2026, the JNI coverage suite selected 128 methods and compared 305 output lines and a digest over 20,000 randomized native calls. Thirteen malformed operand checks passed. JDK 25.0.5 ran the Java 21 classfiles with class and JNI verification on Linux ARM64. Zig 0.15.2 packaged all four targets in that run. Linux x64 and both Windows targets were cross-compiled.

On November 21, 2026, the suite passed using JDK 25.0.5 and Java 21 classfiles, Zig 0.15.2, and LLVM 23.1.6. Both the compatibility C path and balanced LLVM path with seed 42 converted 32 methods. Each build matched 126 result, exception, and state lines, including 34 array-bounds, 17 null-pointer, one array-store, and one arithmetic exception, as well as a checksum over 20,000 randomized native calls. Eight malformed operand, stack-category, field, and call cases were rejected before compilation. The suite checks actual native declarations and selection diagnostics and enables `-Xverify:all` and `-Xcheck:jni`. The compatibility run also exercised a Turkish JVM locale.

All four supported targets were built in both runs. Windows x64 executed. Linux x64, Linux ARM64, and Windows ARM64 were cross-built. A separate Windows x64 compatibility run matched all 126 outcomes on JDK 21.0.12. The balanced pass transformed eight sites across six of the 32 methods on each target. The other 26 methods reported zero sites. The local Windows opt driver linked the checked-in pass statically because the installed LLVM distribution lacks dynamic plugin support. Windows dynamic plugin loading remains unverified.
