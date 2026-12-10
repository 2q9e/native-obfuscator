static jint mapped_mix(jint input, jint salt) {
    uint32_t bits = (uint32_t)input * UINT32_C(17) + (uint32_t)salt;
    jint result;
    memcpy(&result, &bits, sizeof result);
    return result;
}

static jlong mapped_wide(jlong input, jdouble offset) {
    return input * 3 + (jlong)offset;
}
