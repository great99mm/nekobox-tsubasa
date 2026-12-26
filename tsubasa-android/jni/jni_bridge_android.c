//go:build android

#ifdef __ANDROID__
#include "jni_bridge.h"
#include "_cgo_export.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

// 全局保存 JavaVM 以及用于自动 DetachCurrentThread 的线程局部键。
static JavaVM* g_vm = NULL;
static pthread_key_t g_detach_key;
static pthread_once_t g_key_once = PTHREAD_ONCE_INIT;

typedef struct {
    pthread_mutex_t mu;
    int closed;
    jobject protector;
    jmethodID mid_protect;
    jobject events;
    jmethodID mid_on_log;
    jmethodID mid_on_state;
} jni_callbacks_t;

static void detach_thread_destructor(void* arg) {
    (void)arg;
    if (g_vm != NULL) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

static void init_detach_key(void) {
    pthread_key_create(&g_detach_key, detach_thread_destructor);
}

// 获取当前线程的 JNIEnv；若 Go 运行时线程尚未附加到 JVM，则自动附加并在线程退出时自动分离。
static JNIEnv* get_jni_env(void) {
    if (g_vm == NULL) {
        return NULL;
    }
    JNIEnv* env = NULL;
    jint rc = (*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6);
    if (rc == JNI_OK) {
        return env;
    }
    if (rc == JNI_EDETACHED) {
        pthread_once(&g_key_once, init_detach_key);
#ifdef __ANDROID__
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) {
            return NULL;
        }
#else
        if ((*g_vm)->AttachCurrentThread(g_vm, (void**)&env, NULL) != JNI_OK) {
            return NULL;
        }
#endif
        pthread_setspecific(g_detach_key, (void*)1);
        return env;
    }
    return NULL;
}

static void clear_exception(JNIEnv* env) {
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
}

static jni_callbacks_t* create_callbacks(JNIEnv* env, jobject protector, jobject events) {
    jni_callbacks_t* cb = (jni_callbacks_t*)calloc(1, sizeof(jni_callbacks_t));
    if (cb == NULL) {
        return NULL;
    }
    pthread_mutex_init(&cb->mu, NULL);

    if (protector != NULL) {
        jclass cls = (*env)->GetObjectClass(env, protector);
        if (cls != NULL) {
            cb->mid_protect = (*env)->GetMethodID(env, cls, "protect", "(J)Z");
            (*env)->DeleteLocalRef(env, cls);
            clear_exception(env);
            if (cb->mid_protect != NULL) {
                cb->protector = (*env)->NewGlobalRef(env, protector);
            }
        }
    }

    if (events != NULL) {
        jclass cls = (*env)->GetObjectClass(env, events);
        if (cls != NULL) {
            cb->mid_on_log = (*env)->GetMethodID(env, cls, "onLog", "(Ljava/lang/String;)V");
            clear_exception(env);
            cb->mid_on_state = (*env)->GetMethodID(env, cls, "onState", "(Ljava/lang/String;)V");
            clear_exception(env);
            (*env)->DeleteLocalRef(env, cls);
            if (cb->mid_on_log != NULL || cb->mid_on_state != NULL) {
                cb->events = (*env)->NewGlobalRef(env, events);
            }
        }
    }

    return cb;
}

static void destroy_callbacks(JNIEnv* env, jni_callbacks_t* cb) {
    if (cb == NULL) {
        return;
    }
    pthread_mutex_lock(&cb->mu);
    cb->closed = 1;
    jobject protector = cb->protector;
    jobject events = cb->events;
    cb->protector = NULL;
    cb->events = NULL;
    pthread_mutex_unlock(&cb->mu);

    if (env != NULL) {
        if (protector != NULL) {
            (*env)->DeleteGlobalRef(env, protector);
        }
        if (events != NULL) {
            (*env)->DeleteGlobalRef(env, events);
        }
    }
    pthread_mutex_destroy(&cb->mu);
    free(cb);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    g_vm = vm;
    pthread_once(&g_key_once, init_detach_key);
    return JNI_VERSION_1_6;
}

int tsubasa_jni_protect(uintptr_t handle_id, int64_t fd) {
    jni_callbacks_t* cb = (jni_callbacks_t*)handle_id;
    if (cb == NULL) {
        return 1;
    }
    pthread_mutex_lock(&cb->mu);
    if (cb->closed || cb->protector == NULL || cb->mid_protect == NULL) {
        pthread_mutex_unlock(&cb->mu);
        return 0;
    }
    jobject protector = cb->protector;
    jmethodID mid = cb->mid_protect;
    pthread_mutex_unlock(&cb->mu);

    JNIEnv* env = get_jni_env();
    if (env == NULL) {
        return 0;
    }
    if ((*env)->PushLocalFrame(env, 16) != 0) {
        clear_exception(env);
        return 0;
    }
    jboolean ok = (*env)->CallBooleanMethod(env, protector, mid, (jlong)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    (*env)->PopLocalFrame(env, NULL);
    return ok == JNI_TRUE ? 1 : 0;
}

static void invoke_string_event(uintptr_t handle_id, int is_state, const char* text) {
    jni_callbacks_t* cb = (jni_callbacks_t*)handle_id;
    if (cb == NULL || text == NULL) {
        return;
    }
    pthread_mutex_lock(&cb->mu);
    if (cb->closed || cb->events == NULL) {
        pthread_mutex_unlock(&cb->mu);
        return;
    }
    jobject events = cb->events;
    jmethodID mid = is_state ? cb->mid_on_state : cb->mid_on_log;
    pthread_mutex_unlock(&cb->mu);
    if (mid == NULL) {
        return;
    }

    JNIEnv* env = get_jni_env();
    if (env == NULL) {
        return;
    }
    // 每次回调独立压栈局部引用帧，避免高频 onLog 导致 LocalReferenceTable 溢出。
    if ((*env)->PushLocalFrame(env, 16) != 0) {
        clear_exception(env);
        return;
    }
    jstring jstr = (*env)->NewStringUTF(env, text);
    if (jstr != NULL && !(*env)->ExceptionCheck(env)) {
        (*env)->CallVoidMethod(env, events, mid, jstr);
        clear_exception(env);
        (*env)->DeleteLocalRef(env, jstr);
    } else {
        clear_exception(env);
    }
    (*env)->PopLocalFrame(env, NULL);
}

void tsubasa_jni_on_log(uintptr_t handle_id, const char* line) {
    invoke_string_event(handle_id, 0, line);
}

void tsubasa_jni_on_state(uintptr_t handle_id, const char* state) {
    invoke_string_event(handle_id, 1, state);
}

static void throw_runtime_exception(JNIEnv* env, const char* message) {
    jclass exCls = (*env)->FindClass(env, "java/lang/RuntimeException");
    if (exCls != NULL) {
        (*env)->ThrowNew(env, exCls, message != NULL ? message : "tsubasa engine error");
        (*env)->DeleteLocalRef(env, exCls);
    }
}

JNIEXPORT void JNICALL Java_com_tsubasa_android_engine_Engine_start(
    JNIEnv* env,
    jclass clazz,
    jstring configJson,
    jlong tunFd,
    jobject protector,
    jobject events
) {
    (void)clazz;
    if (configJson == NULL) {
        throw_runtime_exception(env, "configJson is null");
        return;
    }
    const char* rawConfig = (*env)->GetStringUTFChars(env, configJson, NULL);
    if (rawConfig == NULL) {
        throw_runtime_exception(env, "failed to read configJson");
        return;
    }
    // 复制字符串后立即释放 JNI UTF 缓冲区，避免在阻塞运行期间长期持有 JVM 内存钉扎。
    char* configCopy = strdup(rawConfig);
    (*env)->ReleaseStringUTFChars(env, configJson, rawConfig);
    if (configCopy == NULL) {
        throw_runtime_exception(env, "out of memory copying configJson");
        return;
    }

    jni_callbacks_t* cb = create_callbacks(env, protector, events);
    if (cb == NULL) {
        free(configCopy);
        throw_runtime_exception(env, "out of memory allocating JNI callbacks");
        return;
    }

    char* errMsg = goTsubasaStart(configCopy, (int64_t)tunFd, (uintptr_t)cb);
    free(configCopy);
    // goTsubasaStart 返回前已等待全部 Go 协程退出，此处可安全销毁全局引用。
    destroy_callbacks(env, cb);

    if (errMsg != NULL) {
        throw_runtime_exception(env, errMsg);
        free(errMsg);
    }
}

JNIEXPORT void JNICALL Java_com_tsubasa_android_engine_Engine_stop(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    goTsubasaStop();
}
#endif
