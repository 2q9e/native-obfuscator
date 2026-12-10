#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <jni.h>

static int allocation_failed;
static int pending_exception;
static int local_frames;
static int method_lookups;
static char string_handle;
static char class_handle;
static char method_handle;
static char transient_handle;
static int pinned_deletions;
static int transient_deletions;
static int permit_allocation;
static int plaintext_observed;
static int plaintext_cleared;
static jchar test_buffer[130];

static void *test_allocation(size_t size) {
    if (permit_allocation && size == sizeof test_buffer) return test_buffer;
    allocation_failed++;
    return NULL;
}

static void test_free(void *buffer) {
    if (buffer != test_buffer) return;
    for (size_t i = 0; i < sizeof test_buffer / sizeof *test_buffer; i++)
        if (test_buffer[i] != 0) return;
    plaintext_cleared++;
}

#define malloc test_allocation
#define free test_free
#include "native-strings.inc"
#undef malloc
#undef free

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
    return strcmp(name, "java/lang/OutOfMemoryError") == 0 ? (jclass)(void *)&class_handle : NULL;
}

static jint JNICALL throw_new(JNIEnv *env, jclass type, const char *message) {
    (void)env;
    (void)type;
    (void)message;
    pending_exception = 1;
    return JNI_OK;
}

static jstring JNICALL new_string(JNIEnv *env, const jchar *units, jsize length) {
    (void)env;
    if (units == test_buffer)
        for (jsize i = 0; i < length; i++)
            if (units[i] != 0) plaintext_observed = 1;
    return length == 0 ? (jstring)(void *)&string_handle : NULL;
}

static jclass JNICALL object_class(JNIEnv *env, jobject object) {
    (void)env;
    return object == (jobject)(void *)&string_handle ? (jclass)(void *)&class_handle : NULL;
}

static jmethodID JNICALL method_id(JNIEnv *env, jclass type, const char *name, const char *descriptor) {
    (void)env;
    method_lookups++;
    if (type != (jclass)(void *)&class_handle || strcmp(name, "intern") != 0
        || strcmp(descriptor, "()Ljava/lang/String;") != 0) return NULL;
    return (jmethodID)(void *)&method_handle;
}

static jobject JNICALL call_object(JNIEnv *env, jobject object, jmethodID method, const jvalue *arguments) {
    (void)env;
    return method == (jmethodID)(void *)&method_handle && arguments == NULL ? object : NULL;
}

static jboolean JNICALL exception_check(JNIEnv *env) {
    (void)env;
    return pending_exception ? JNI_TRUE : JNI_FALSE;
}

static void JNICALL delete_ref(JNIEnv *env, jobject ref) {
    (void)env;
    if (ref == (jobject)(void *)&string_handle) pinned_deletions++;
    if (ref == (jobject)(void *)&transient_handle) transient_deletions++;
}

int main(void) {
    (void)string_equals;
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
        .ThrowNew = throw_new,
        .NewString = new_string,
        .GetObjectClass = object_class,
        .GetMethodID = method_id,
        .CallObjectMethodA = call_object,
        .ExceptionCheck = exception_check,
        .DeleteLocalRef = delete_ref
    };
    JNIEnv env = &api;
    const unsigned char sample[260] = {0};
    const uint32_t parameters[11] = {0};
    jmethodID intern = NULL;
    if (masked_string(&env, sample, sizeof sample, parameters, &intern) != NULL
        || allocation_failed != 1 || pending_exception != 1 || local_frames != 0 || intern != NULL) return 2;
    pending_exception = 0;
    permit_allocation = 1;
    if (masked_string(&env, sample, sizeof sample, parameters, &intern) != NULL
        || !plaintext_observed || plaintext_cleared != 1 || local_frames != 0 || intern != NULL) return 5;
    jobject first = masked_string(&env, sample, 0, parameters, &intern);
    jobject second = masked_string(&env, sample, 0, parameters, &intern);
    if (first == NULL || first != second || method_lookups != 1 || local_frames != 0) return 3;
    jobject pinned[] = {first};
    jobject owned[] = {first, (jobject)(void *)&transient_handle};
    jint owner_count = 2;
    reclaim_locals(&env, owned, &owner_count, NULL, NULL, NULL, 0, pinned, 1);
    if (owner_count != 0 || pinned_deletions != 0 || transient_deletions != 1) return 4;
    puts("Native RFC 8439 block, allocation failure, plaintext wipe, intern lookup reuse, and pinned handle cleanup passed");
    return 0;
}
