#include <jni.h>

/* Hardened reference: no key, stripped, stack protector on, hidden symbols. The native method is
 * registered in JNI_OnLoad, so no exported symbol names the Java class and method. */
static jint mix(JNIEnv *env, jclass cls, jint x) {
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

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass c = (*env)->FindClass(env, "dev/area/demo/NativeKey");
    if (c == NULL) {
        return JNI_ERR;
    }
    JNINativeMethod methods[] = {{"mix", "(I)I", (void *) mix}};
    if ((*env)->RegisterNatives(env, c, methods, 1) != JNI_OK) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
