package dev.nativeobfuscator.gradle;

import java.util.List;
import org.gradle.api.Plugin;
import org.gradle.api.Project;
import org.gradle.api.tasks.bundling.Jar;

public final class NativeObfuscatorPlugin implements Plugin<Project> {
    @Override
    public void apply(Project project) {
        var layout = project.getLayout();
        var protect = project.getTasks().register("protectJar", ProtectJar.class, task -> {
            task.setGroup("build");
            task.setDescription("Protect a JAR with Native Obfuscator and verify the result.");
            task.getWorkingDirectory().convention(layout.getProjectDirectory());
            task.getConfigOverlays().convention(List.of());
            task.getOutputJar().convention(layout.getBuildDirectory().file("native-obfuscator/protected.jar"));
        });

        project.getPluginManager().withPlugin("java", plugin -> {
            var jar = project.getTasks().named("jar", Jar.class);
            protect.configure(task -> task.getInputJar().convention(jar.flatMap(Jar::getArchiveFile)));
        });
    }
}
