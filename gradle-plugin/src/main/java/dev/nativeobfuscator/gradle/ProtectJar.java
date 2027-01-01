package dev.nativeobfuscator.gradle;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import javax.inject.Inject;
import org.gradle.api.DefaultTask;
import org.gradle.api.GradleException;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.RegularFile;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.ListProperty;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.InputDirectory;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.Internal;
import org.gradle.api.tasks.Optional;
import org.gradle.api.tasks.OutputFile;
import org.gradle.api.tasks.TaskAction;
import org.gradle.api.tasks.UntrackedTask;
import org.gradle.process.ExecOperations;

@UntrackedTask(because = "Native compilers, environment and files referenced by the CLI configuration affect the output")
public abstract class ProtectJar extends DefaultTask {
    @InputDirectory
    public abstract DirectoryProperty getInstallationDirectory();

    @InputFile
    public abstract RegularFileProperty getConfigFile();

    @InputFiles
    public abstract ListProperty<RegularFile> getConfigOverlays();

    @Input
    @Optional
    public abstract Property<String> getApplicationProfile();

    @InputFile
    public abstract RegularFileProperty getInputJar();

    @OutputFile
    public abstract RegularFileProperty getOutputJar();

    @Internal
    public abstract DirectoryProperty getWorkingDirectory();

    @Inject
    protected abstract ExecOperations getExecOperations();

    @TaskAction
    public void protect() throws IOException {
        Path input = getInputJar().get().getAsFile().toPath();
        Path config = getConfigFile().get().getAsFile().toPath();
        Path output = getOutputJar().get().getAsFile().toPath().toAbsolutePath().normalize();
        var configs = new ArrayList<Path>();
        configs.add(config);
        for (RegularFile overlay : getConfigOverlays().get())
            configs.add(overlay.getAsFile().toPath());
        if (sameFile(input, output))
            throw new GradleException("Native Obfuscator output must differ from the input JAR and configuration");
        for (Path file : configs) {
            if (sameFile(file, output))
                throw new GradleException("Native Obfuscator output must differ from the configuration: " + file);
        }

        Path libraries = getInstallationDirectory().get().getAsFile().toPath().resolve("lib");
        if (!Files.isDirectory(libraries))
            throw new GradleException("Native Obfuscator installation has no lib directory: " + libraries);
        List<File> classpath;
        try (var files = Files.list(libraries)) {
            classpath = files.filter(Files::isRegularFile)
                .filter(file -> file.getFileName().toString().endsWith(".jar"))
                .sorted().map(Path::toFile).toList();
        }
        if (classpath.isEmpty())
            throw new GradleException("Native Obfuscator installation has no CLI libraries: " + libraries);

        Files.createDirectories(output.getParent());
        Path workspace = Files.createTempDirectory(output.getParent(), ".native-obfuscator-gradle-");
        Path candidate = workspace.resolve("protected.jar");
        try {
            getExecOperations().javaexec(spec -> {
                spec.getEnvironment().keySet().removeIf("NATIVE_OBFUSCATOR_KEY"::equalsIgnoreCase);
                spec.workingDir(getWorkingDirectory().get().getAsFile());
                spec.classpath(classpath);
                spec.getMainClass().set("dev.nativeobfuscator.Main");
                spec.args("harden");
                for (Path file : configs) spec.args("--config", file.toString());
                if (getApplicationProfile().isPresent()) spec.args("--application-profile", getApplicationProfile().get());
                spec.args("--input", input.toString(), "--output", candidate.toString());
            }).assertNormalExitValue();
            if (!Files.isRegularFile(candidate))
                throw new GradleException("Native Obfuscator produced no JAR. Check the configuration for workflow.dryRun.");
            Files.move(candidate, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(candidate);
            Files.deleteIfExists(workspace);
        }
    }

    private static boolean sameFile(Path input, Path output) throws IOException {
        return input.toAbsolutePath().normalize().equals(output)
            || Files.exists(output) && Files.isSameFile(input, output);
    }
}
