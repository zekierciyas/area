#include <jni.h>

/* VULNERABLE demo (R08): a fixed key in a native library that keeps its symbols and has no stack
 * protector. The key is fake. */
static const char *KEY = "DEMO-NATIVE-KEY-0001";

JNIEXPORT jstring JNICALL Java_dev_area_demo_NativeKey_key(JNIEnv *env, jclass cls) {
    return (*env)->NewStringUTF(env, KEY);
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* VULNERABLE demo (R11): an unbounded copy of a Java string into a 16 byte buffer. */
JNIEXPORT jint JNICALL Java_dev_area_demo_NativeKey_copy(JNIEnv *env, jclass cls, jstring s) {
    char buf[16];
    const char *in = (*env)->GetStringUTFChars(env, s, 0);
    strcpy(buf, in);
    (*env)->ReleaseStringUTFChars(env, s, in);
    return buf[0];
}

/* VULNERABLE demo (R12): a command line built from a Java string and run. */
JNIEXPORT jint JNICALL Java_dev_area_demo_NativeKey_run(JNIEnv *env, jclass cls, jstring s) {
    char cmd[128];
    const char *in = (*env)->GetStringUTFChars(env, s, 0);
    sprintf(cmd, "ls %s", in);
    (*env)->ReleaseStringUTFChars(env, s, in);
    return system(cmd);
}
