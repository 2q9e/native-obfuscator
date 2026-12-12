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

static jintArray mapped_array(JNIEnv *env, jintArray input, jint index) {
    if ((index & 3) == 1) return input;
    if ((index & 3) != 0) return NULL;

    jclass owner = (*env)->FindClass(env, "IntrinsicFixture");
    if (owner == NULL) return NULL;
    jmethodID callback = (*env)->GetStaticMethodID(env, owner, "jniArray", "([II)[I");
    if (callback == NULL) return NULL;
    jvalue arguments[] = {{.l = input}, {.i = index}};
    jintArray result = (*env)->CallStaticObjectMethodA(env, owner, callback, arguments);
    // A pending exception must take precedence over a non-null local result.
    return (*env)->ExceptionCheck(env) ? (jintArray)owner : result;
}

static jintArray mapped_borrow(jintArray input) {
    return input;
}

static jobject mapped_choose(JNIEnv *env, jobjectArray objects, jobjectArray matrix, jbyte index) {
    return (*env)->NewLocalRef(env, (index & 1) == 0 ? objects : matrix);
}

static jobjectArray mapped_matrix(jobjectArray matrix) {
    return matrix;
}

static void mapped_tick(void) {}

static void mapped_record(JNIEnv *env, jobject marker, jshort index) {
    jclass owner = (*env)->FindClass(env, "IntrinsicFixture");
    if (owner == NULL) return;
    jmethodID callback = (*env)->GetStaticMethodID(env, owner, "jniRecord", "(Ljava/lang/Object;S)V");
    if (callback == NULL) return;
    jvalue arguments[] = {{.l = marker}, {.s = index}};
    (*env)->CallStaticVoidMethodA(env, owner, callback, arguments);
}

static jintArray mapped_broken(void) {
    return NULL;
}
