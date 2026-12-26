package com.tsubasa.android.engine;

/**
 * Tsubasa 引擎运行事件回调接口。
 */
public interface Events {
    void onLog(String line);

    void onState(String state);
}
