package example.framemeter.mixin;

import example.framemeter.FrameStats;

import net.minecraft.client.MinecraftClient;
import net.minecraft.client.gui.DrawContext;
import net.minecraft.client.gui.hud.InGameHud;
import net.minecraft.client.render.RenderTickCounter;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(InGameHud.class)
abstract class FrameMeterHudMixin {
    @Unique private long[] nativeFrameMeter$durations;
    @Unique private int nativeFrameMeter$sampleCount;
    @Unique private long nativeFrameMeter$previousFrame;
    @Unique private String nativeFrameMeter$display;

    @Inject(method = "render", at = @At("TAIL"))
    private void nativeFrameMeter$draw(DrawContext context, RenderTickCounter tickCounter, CallbackInfo callback) {
        long now = System.nanoTime();
        long previous = nativeFrameMeter$previousFrame;
        nativeFrameMeter$previousFrame = now;
        long duration = now - previous;
        if (previous == 0 || duration <= 0 || duration > 1_000_000_000L) {
            nativeFrameMeter$sampleCount = 0;
            nativeFrameMeter$display = null;
            return;
        }
        if (nativeFrameMeter$durations == null) {
            nativeFrameMeter$durations = new long[FrameStats.WINDOW_SIZE];
        }
        nativeFrameMeter$durations[nativeFrameMeter$sampleCount++] = duration;
        if (nativeFrameMeter$sampleCount == FrameStats.WINDOW_SIZE) {
            long summary = FrameStats.summarize(nativeFrameMeter$durations);
            nativeFrameMeter$display = (summary >>> 32) + " FPS | 1% low " + (int) summary;
            nativeFrameMeter$sampleCount = 0;
        }
        if (nativeFrameMeter$display != null) {
            MinecraftClient client = MinecraftClient.getInstance();
            int left = context.getScaledWindowWidth() - client.textRenderer.getWidth(nativeFrameMeter$display) - 6;
            context.drawTextWithShadow(client.textRenderer, nativeFrameMeter$display, left, 6, 0xFFFFFFFF);
        }
    }
}
