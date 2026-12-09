#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <jni.h>

static int allocation_failed;
static int pending_exception;
static int local_frames;

static void *fail_allocation(size_t size) {
    (void)size;
    allocation_failed++;
    return NULL;
}

#define malloc fail_allocation
#include "native-strings.inc"
#undef malloc

static jint JNICALL push_frame(JNIEnv *env, jint capacity) {
    (void)env;
    (void)capacity;
    local_frames++;
    return JNI_OK;
}

static jobject JNICALL pop_frame(JNIEnv *env, jobject result) {
    (void)env;
    local_frames--;
    return result;
}

static jclass JNICALL find_class(JNIEnv *env, const char *name) {
    (void)env;
    static struct { int unused; } class_handle;
    return strcmp(name, "java/lang/OutOfMemoryError") == 0 ? (jclass)(void *)&class_handle : NULL;
}

static jint JNICALL throw_new(JNIEnv *env, jclass type, const char *message) {
    (void)env;
    (void)type;
    (void)message;
    pending_exception = 1;
    return JNI_OK;
}

int main(void) {
    // RFC 8439, section 2.3.2. Check the block function independently of Java.
    const uint32_t input[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c,
        0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c,
        1, 0x09000000, 0x4a000000, 0
    };
    const uint32_t expected[] = {
        0xe4e7f110, 0x15593bd1, 0x1fdd0f50, 0xc47120a3,
        0xc7f4d1c7, 0x0368c033, 0x9aaa2204, 0x4e6cd4c3,
        0x466482d2, 0x09aa9f07, 0x05d7c214, 0xa2028bd9,
        0xd19c12b5, 0xb94e16de, 0xe883d0cb, 0x4e3c50a2
    };
    uint32_t output[16];
    chacha_block(input, output);
    for (int i = 0; i < 16; i++) {
        if (output[i] != expected[i]) return 1;
    }

    struct JNINativeInterface_ api = {
        .PushLocalFrame = push_frame,
        .PopLocalFrame = pop_frame,
        .FindClass = find_class,
        .ThrowNew = throw_new
    };
    JNIEnv env = &api;
    const unsigned char sample[260] = {0};
    const uint32_t parameters[11] = {0};
    if (masked_string(&env, sample, sizeof sample, parameters) != NULL
        || allocation_failed != 1 || pending_exception != 1 || local_frames != 0) return 2;
    puts("Native RFC 8439 block and allocation failure passed");
    return 0;
}
