static jint mapped_mix(jint input, jint salt) {
    uint32_t bits = (uint32_t)input * UINT32_C(17) + (uint32_t)salt;
    jint result;
    memcpy(&result, &bits, sizeof result);
    return result;
}

static jlong mapped_wide(jlong input, jdouble offset) {
    return input * 3 + (jlong)offset;
}

static jint mapped_env(JNIEnv *env, jint input) {
    jclass owner = (*env)->FindClass(env, "IntrinsicFixture");
    if (owner == NULL) return 0;
    jmethodID callback = (*env)->GetStaticMethodID(env, owner, "jniCallback", "(I)I");
    if (callback == NULL) return 0;
    jvalue arguments[] = {{.i = input}};
    return (*env)->CallStaticIntMethodA(env, owner, callback, arguments);
}
