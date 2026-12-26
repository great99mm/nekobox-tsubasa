package com.tsubasa.android.engine;

/**
 * Android VPN 底层 socket 保护回调接口，防止引擎流量回环进入 TUN。
 */
public interface Protector {
    boolean protect(long fd);
}
