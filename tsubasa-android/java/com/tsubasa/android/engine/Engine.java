package com.tsubasa.android.engine;

/**
 * Tsubasa Android 原生引擎入口，通过纯 JNI 桥接调用 Go 核心（v1.312.25），
 * 避免与 libcore.aar 的 gomobile 运行时（go.Seq / libgojni.so）产生冲突。
 */
public final class Engine {
    static {
        System.loadLibrary("tsubasajni");
    }

    private Engine() {}

    /**
     * 阻塞启动 Tsubasa 隧道直至调用 {@link #stop()} 或发生致命错误。
     *
     * @param configJson 引擎 JSON 配置
     * @param tunFd      Android VpnService 已分离所有权的 TUN 文件描述符
     * @param protector  出站 socket 保护回调
     * @param events     日志与状态变更事件回调
     */
    public static native void start(String configJson, long tunFd, Protector protector, Events events);

    /**
     * 请求停止当前运行的隧道并等待其释放资源。
     */
    public static native void stop();
}
