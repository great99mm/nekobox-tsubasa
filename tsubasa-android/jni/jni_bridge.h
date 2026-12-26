#ifndef TSUBASA_JNI_BRIDGE_H
#define TSUBASA_JNI_BRIDGE_H

#include <jni.h>
#include <stdint.h>

// 由 C 层向 Go 层暴露的回调转发接口，内部保证 JNI 线程绑定、局部引用清理与异常吞吐安全。
int tsubasa_jni_protect(uintptr_t handle_id, int64_t fd);
void tsubasa_jni_on_log(uintptr_t handle_id, const char* line);
void tsubasa_jni_on_state(uintptr_t handle_id, const char* state);

#endif // TSUBASA_JNI_BRIDGE_H
