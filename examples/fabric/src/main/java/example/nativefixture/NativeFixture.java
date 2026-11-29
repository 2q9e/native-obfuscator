package example.nativefixture;

import example.nativefixture.mixin.IdentifierAccessor;
import net.fabricmc.api.ModInitializer;
import net.minecraft.util.Identifier;
import org.slf4j.LoggerFactory;

public final class NativeFixture implements ModInitializer {
    @Override
    public void onInitialize() {
        int result = Kernel.mix(0x7654_3210, 0x1357_9BDF);
        Identifier identifier = Identifier.of("native_fixture", "widened_path");
        IdentifierAccessor accessor = (IdentifierAccessor) (Object) identifier;
        int score = Kernel.identifierScore(identifier, 41);
        Identifier alternate = Identifier.of("native_fixture", "aaa_path");
        int priority = Kernel.identifierPriority(identifier, alternate, 41);
        int fallback = Kernel.identifierPriorityOrDefault(null, alternate, 41, -1);
        var candidates = new Identifier[]{identifier, null, identifier, alternate, identifier, null};
        int registry = Kernel.rankRegistryCandidates(candidates, 41);
        var view = new RegistryView(candidates);
        var scorer = Kernel.registryScorer(41, identifier);
        int alternateScore = scorer.applyAsInt(alternate);
        if (result != 0x3B71_AB69 || score != 28_443_952 || priority != 1030 || fallback != -1
            || registry != 1_115_680 || Kernel.rankRegistryCandidates(new Identifier[0], 41) != 41
            || view.rankPresent(Identifier.of("native_fixture", "widened_path"), 41) != registry
            || view.rankPresent(Identifier.of("native_fixture", "missing"), 41) != 41
            || scorer.applyAsInt(identifier) != score || alternateScore != -28_507_579 || scorer.applyAsInt(null) != -1
            || Kernel.identifierPriorityOrDefault(identifier, alternate, 41, -1) != priority
            || priority != Kernel.identifierPriority(alternate, identifier, 41)
            || Kernel.identifierPriority(identifier, identifier, 41) != 41
            || !"native_fixture".equals(accessor.nativeFixtureNamespace())
            || !"widened_path".equals(identifier.path)) {
            throw new IllegalStateException("Native fixture verification failed");
        }
        long jvmChecksum = JvmFixture.checksum(41);
        if (jvmChecksum != 0xB2A1_90A6_DD7D_1598L || !"fabric-jvm-fixture-\uD83C\uDF0C".equals(JvmFixture.label())) {
            throw new IllegalStateException("Retained JVM fixture verification failed");
        }
        LoggerFactory.getLogger("native-fixture").info(
            "Native fixture passed (kernel = {}, identifier score = {}, priority = {}, fallback = {}, registry = {}, callback = {}, Mixin and access widener active)",
            result, score, priority, fallback, registry, alternateScore);
        LoggerFactory.getLogger("native-fixture").info("Retained JVM fixture passed (checksum = {})", jvmChecksum);
    }
}
