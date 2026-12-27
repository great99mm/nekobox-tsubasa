//go:build android

package main

/*
#cgo LDFLAGS: -llog
#include <stdlib.h>
#include <stdint.h>
#include "jni_bridge.h"
*/
import "C"

import (
	"strings"
	"unsafe"

	"github.com/great99mm/nekobox-tsubasa/tsubasa-android/engine"
)

// jniProtector 将 Go 引擎的 socket 保护请求转发给 Android VpnService.protect。
type jniProtector struct {
	handle C.uintptr_t
}

func (p jniProtector) Protect(fd int64) bool {
	return C.tsubasa_jni_protect(p.handle, C.int64_t(fd)) != 0
}

// jniEvents 将 Go 引擎的日志与连接状态实时转发给 Android Events 回调。
type jniEvents struct {
	handle C.uintptr_t
}

func (e jniEvents) OnLog(line string) {
	cstr := C.CString(cleanModifiedUTF8(line))
	C.tsubasa_jni_on_log(e.handle, cstr)
	C.free(unsafe.Pointer(cstr))
}

func (e jniEvents) OnState(state string) {
	cstr := C.CString(cleanModifiedUTF8(state))
	C.tsubasa_jni_on_state(e.handle, cstr)
	C.free(unsafe.Pointer(cstr))
}

// cleanModifiedUTF8 保证传给 JNI NewStringUTF 的字符串不含非法 UTF-8 字节与嵌入式 NUL。
func cleanModifiedUTF8(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return s
}

//export goTsubasaStart
func goTsubasaStart(configJSON *C.char, tunFd C.int64_t, handle C.uintptr_t) *C.char {
	cfg := C.GoString(configJSON)
	err := engine.Start(cfg, int64(tunFd), jniProtector{handle: handle}, jniEvents{handle: handle})
	if err != nil {
		return C.CString(cleanModifiedUTF8(err.Error()))
	}
	return nil
}

//export goTsubasaStop
func goTsubasaStop() {
	engine.Stop()
}

//export tsubasaSupportsCap312
func tsubasaSupportsCap312() C.int {
	if engine.SupportsCap312() {
		return 1
	}
	return 0
}

//export tsubasaSupportsV313
func tsubasaSupportsV313() C.int {
	if engine.SupportsV313Caps() {
		return 1
	}
	return 0
}

func main() {}
