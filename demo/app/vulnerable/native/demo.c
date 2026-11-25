#include <jni.h>

/* VULNERABLE demo (R08): a fixed key in a native library that keeps its symbols and has no stack
 * protector. The key is fake. */
static const char *KEY = "DEMO-NATIVE-KEY-0001";

JNIEXPORT jstring JNICALL Java_dev_area_demo_NativeKey_key(JNIEnv *env, jclass cls) {
    return (*env)->NewStringUTF(env, KEY);
}
