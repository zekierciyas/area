#include <jni.h>

/* Hardened reference: no key, stripped, stack protector on, hidden symbols except the JNI entry. */
JNIEXPORT jint JNICALL Java_dev_area_demo_NativeKey_mix(JNIEnv *env, jclass cls, jint x) {
    char buf[16];
    int sum = 0;
    for (int i = 0; i < 16; i++) {
        buf[i] = (char) (x + i);
    }
    for (int i = 0; i < 16; i++) {
        sum += buf[i] * 31;
    }
    return sum;
}
