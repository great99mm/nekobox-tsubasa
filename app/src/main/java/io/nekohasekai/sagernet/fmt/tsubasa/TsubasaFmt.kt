package io.nekohasekai.sagernet.fmt.tsubasa

import android.util.Base64
import moe.matsuri.nb4a.proxy.config.ConfigBean
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream

/** tsubasa://import/v1/<base64url JSON> 与官方 tsubasa://PASSWORD@HOST:PORT?...#NAME
 *  链接解析/生成及 ConfigBean 持久化适配（保持 Room Schema 不变）。 */

fun parseTsubasa(link: String): TsubasaBean {
    val trimmed = link.trim()
    val v1Prefix = "tsubasa://import/v1/"
    if (trimmed.startsWith(v1Prefix)) {
        // 兼容剪贴板折行空白与缺失的 Base64 填充符
        var payload = trimmed.removePrefix(v1Prefix).filter { !it.isWhitespace() }
        payload = payload.substringBefore('#').substringBefore('?')
        while (payload.length % 4 != 0) payload += "="
        val decoded = try {
            java.util.Base64.getUrlDecoder().decode(payload)
        } catch (e: IllegalArgumentException) {
            java.util.Base64.getDecoder().decode(payload)
        }
        return tsubasaBeanFromJson(JSONObject(String(decoded, Charsets.UTF_8)))
    }
    if (trimmed.startsWith("tsubasa://")) {
        return parseTsubasaStandardUri(trimmed)
    }
    throw IllegalArgumentException("not a tsubasa link")
}

/**
 * 解析官方 tsubasa-tun -link / subscribe 格式：
 * tsubasa://PASSWORD@HOST:PORT?obfs=tls&look=quic&sni=...&hello=browser&ip=...&also=...#NAME
 */
private fun parseTsubasaStandardUri(raw: String): TsubasaBean {
    val withoutScheme = raw.removePrefix("tsubasa://")
    val hashIdx = withoutScheme.indexOf('#')
    val beforeFragment = if (hashIdx >= 0) withoutScheme.substring(0, hashIdx) else withoutScheme
    val rawFragment = if (hashIdx >= 0) withoutScheme.substring(hashIdx + 1) else ""

    val queryIdx = beforeFragment.indexOf('?')
    val authorityAndPath = if (queryIdx >= 0) beforeFragment.substring(0, queryIdx) else beforeFragment
    val rawQuery = if (queryIdx >= 0) beforeFragment.substring(queryIdx + 1) else ""

    val authority = authorityAndPath.substringBefore('/')
    require(authority.isNotEmpty()) { "tsubasa link missing server" }

    val atIdx = authority.lastIndexOf('@')
    val rawPassword = if (atIdx >= 0) authority.substring(0, atIdx) else ""
    val hostPort = if (atIdx >= 0) authority.substring(atIdx + 1) else authority
    require(hostPort.isNotEmpty()) { "tsubasa link missing host:port" }

    val host: String
    val portText: String
    if (hostPort.startsWith("[")) {
        val closeBracket = hostPort.indexOf(']')
        require(closeBracket > 1 && closeBracket + 2 <= hostPort.length && hostPort[closeBracket + 1] == ':') {
            "tsubasa link bad IPv6 host:port"
        }
        host = hostPort.substring(1, closeBracket)
        portText = hostPort.substring(closeBracket + 2)
    } else {
        val colon = hostPort.lastIndexOf(':')
        require(colon > 0) { "tsubasa link server must be host:port" }
        host = hostPort.substring(0, colon)
        portText = hostPort.substring(colon + 1)
    }
    require(host.isNotBlank()) { "tsubasa link missing host" }
    val endpoint = TsubasaPortInput.endpoint(portText)
        ?: throw IllegalArgumentException("tsubasa link bad port")

    val params = linkedMapOf<String, String>()
    if (rawQuery.isNotEmpty()) {
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val key = percentDecode(if (eq >= 0) pair.substring(0, eq) else pair, plusAsSpace = true)
                .lowercase()
            val value = if (eq >= 0) {
                percentDecode(pair.substring(eq + 1), plusAsSpace = true)
            } else {
                ""
            }
            params[key] = value
        }
    }

    var transport = params["transport"].orEmpty().trim().lowercase().ifEmpty { "udp" }
    var look = params["look"].orEmpty().trim().lowercase()
    if (transport == "tcp") {
        // 与上游 v1.312.25 subscribe.go 对齐：旧版 tcp 映射为 udp，look=tls 映射为 quic
        transport = "udp"
        if (look == "tls") look = "quic"
    }
    require(transport in setOf("udp", "faketcp", "faketcp-auto", "auto")) {
        "tsubasa link bad transport: $transport"
    }

    val rawObfs = params["obfs"].orEmpty().trim().lowercase()
    val obfsEnabled: Boolean
    val obfsPrefix: String
    when (rawObfs) {
        "", "none", "false", "0" -> {
            obfsEnabled = false
            obfsPrefix = "none"
        }
        "tls" -> {
            // 与官方 v313.05 反指纹策略对齐：链接中的 obfs=tls 仅表示开启混淆，
            // UDP 传输不再发送固定 17 03 03 TLS 魔数前缀。
            obfsEnabled = true
            obfsPrefix = "none"
        }
        "true", "1" -> {
            obfsEnabled = true
            obfsPrefix = "none"
        }
        else -> throw IllegalArgumentException("tsubasa link bad obfs: $rawObfs")
    }

    val hello = params["hello"].orEmpty().trim().lowercase()
    var sni = params["sni"].orEmpty().trim()
    when (look) {
        "" -> sni = ""
        "quic", "tls" -> {
            require(sni.isNotEmpty()) { "tsubasa link look=$look requires sni" }
            require(!obfsEnabled) { "tsubasa link cannot set both obfs and look=$look" }
        }
        else -> throw IllegalArgumentException("tsubasa link bad look: $look")
    }

    val extra = JSONObject()
    extra.put("transport", if (transport == "faketcp-auto") "auto" else transport)
    extra.put("obfsPrefix", obfsPrefix)
    if (look.isNotEmpty()) {
        extra.put("look", look)
        extra.put("sni", sni)
        if (look == "quic") {
            extra.put("rests", true)
        }
    }
    if (hello.isNotEmpty()) {
        extra.put("hello", hello)
    }

    val also = params["also"].orEmpty().trim()
    if (also.isNotEmpty()) {
        val entries = also.split(',').map { it.trim() }
        require(entries.all { it.isNotEmpty() }) { "tsubasa link bad also parameter" }
        extra.put("also", entries.joinToString(","))
    }

    val ipParam = params["ip"].orEmpty().trim()
    if (ipParam.isNotEmpty()) {
        for (rawCidr in ipParam.split(',')) {
            val cidr = rawCidr.trim()
            if (cidr.isEmpty()) continue
            if (':' in cidr) {
                extra.put("tunAddr6", normalizeTunHostCidr(cidr, isV6 = true))
                extra.put("blockIPv6", false)
            } else {
                extra.put("tunAddr", normalizeTunHostCidr(cidr, isV6 = false))
            }
        }
    }

    val via = params["via"].orEmpty().trim()
    if (via.isNotEmpty()) {
        extra.put("via", via)
    }

    val decodedName = percentDecode(rawFragment, plusAsSpace = false).trim()
    val defaultName = if (':' in host) "[$host]:${endpoint.port}" else "$host:${endpoint.port}"

    return TsubasaBean().apply {
        name = decodedName.ifEmpty { defaultName }
        serverAddress = host
        serverPort = endpoint.port
        password = percentDecode(rawPassword, plusAsSpace = false)
        fec = true
        obfs = obfsEnabled
        paths = 4
        portRange = endpoint.range.orEmpty()
        portHopSeconds = 0
        this.extra = extra.toString()
        initializeDefaultValues()
    }
}

/** 若官方 -multi 链接给出了网段基址（如 10.9.0.0/24），自动偏移为可用主机地址（10.9.0.2/24）。 */
private fun normalizeTunHostCidr(cidr: String, isV6: Boolean): String {
    val slash = cidr.lastIndexOf('/')
    if (slash <= 0) return cidr
    val addr = cidr.substring(0, slash)
    val prefix = cidr.substring(slash + 1).toIntOrNull() ?: return cidr
    if (!isV6 && prefix < 31 && addr.endsWith(".0")) {
        return addr.dropLast(2) + ".2/$prefix"
    }
    if (isV6 && prefix < 127 && addr.endsWith("::")) {
        return "${addr}2/$prefix"
    }
    return cidr
}

private fun percentDecode(input: String, plusAsSpace: Boolean): String {
    if ('%' !in input && (!plusAsSpace || '+' !in input)) return input
    val out = ByteArrayOutputStream(input.length)
    var i = 0
    while (i < input.length) {
        val ch = input[i]
        if (ch == '+' && plusAsSpace) {
            out.write(' '.code)
            i++
        } else if (ch == '%' && i + 2 < input.length) {
            val hi = Character.digit(input[i + 1], 16)
            val lo = Character.digit(input[i + 2], 16)
            if (hi >= 0 && lo >= 0) {
                out.write((hi shl 4) or lo)
                i += 3
            } else {
                out.write(ch.code)
                i++
            }
        } else {
            val bytes = ch.toString().toByteArray(Charsets.UTF_8)
            out.write(bytes)
            i++
        }
    }
    return String(out.toByteArray(), Charsets.UTF_8)
}

private fun JSONObject.extraObject(): JSONObject = when (val value = opt("extra")) {
    is JSONObject -> JSONObject(value.toString())
    is String -> if (value.isBlank()) JSONObject() else JSONObject(value)
    else -> JSONObject()
}

private fun JSONObject.portHopValue(key: String): String? =
    opt(key)?.takeUnless { it === JSONObject.NULL }?.toString()

private fun TsubasaBean.readPortHop(
    json: JSONObject,
    legacy: JSONObject,
    inlineRange: String? = null,
    rejectInvalidRange: Boolean = false,
) {
    // Resolve each field independently. An explicit empty/null top-level range
    // disables hopping rather than falling back to an older representation.
    val rawRange = when {
        json.has("portRange") -> json.portHopValue("portRange")
        legacy.has("portRange") -> legacy.portHopValue("portRange")
        else -> inlineRange
    }
    val range = TsubasaPortInput.range(rawRange)
    if (rejectInvalidRange) require(range != null) { "tsubasa link bad portRange" }
    portRange = range.orEmpty()

    val rawSeconds = if (json.has("portHopSeconds")) json.portHopValue("portHopSeconds")
        else legacy.portHopValue("portHopSeconds")
    portHopSeconds = TsubasaPortInput.hopSeconds(rawSeconds)
    legacy.remove("portRange")
    legacy.remove("portHopSeconds")
}

private fun TsubasaBean.writePortHop(json: JSONObject) {
    json.put("portRange", TsubasaPortInput.range(portRange).orEmpty())
    json.put("portHopSeconds", TsubasaPortInput.hopSeconds(portHopSeconds?.toString()))
}

private fun TsubasaBean.cleanExtra(): String {
    val raw = extra.orEmpty()
    if (raw.isBlank()) return raw
    val obj = JSONObject(raw)
    if (!obj.has("portRange") && !obj.has("portHopSeconds")) return raw
    obj.remove("portRange")
    obj.remove("portHopSeconds")
    return obj.toString()
}

fun tsubasaBeanFromJson(json: JSONObject): TsubasaBean {
    val bean = TsubasaBean()
    bean.name = json.optString("name", "")
    val servers = json.optJSONArray("servers")
    val first = if (servers != null && servers.length() > 0) servers.optString(0) else ""
    val colon = first.lastIndexOf(':')
    require(colon > 0) { "tsubasa link has no server" }
    bean.serverAddress = first.substring(0, colon).trim('[', ']')
    val endpoint = TsubasaPortInput.endpoint(first.substring(colon + 1))
        ?: throw IllegalArgumentException("tsubasa link bad port")
    bean.serverPort = endpoint.port
    bean.password = json.optString("password", "")
    bean.fec = json.optBoolean("fec", true)
    bean.obfs = json.optBoolean("obfs", false)
    bean.paths = json.optInt("paths", 4).coerceIn(1, 16)
    // keep every other engine field verbatim for connect time
    val extra = json.extraObject()
    bean.readPortHop(json, extra, inlineRange = endpoint.range, rejectInvalidRange = true)
    val skip = setOf("v", "name", "servers", "password", "fec", "obfs", "paths",
        "extra", "portRange", "portHopSeconds")
    for (k in json.keys()) if (k !in skip) extra.put(k, json.get(k))
    // extra servers beyond the first ride along too
    if (servers != null && servers.length() > 1) {
        val rest = JSONArray()
        for (i in 1 until servers.length()) rest.put(servers.get(i))
        extra.put("extraServers", rest)
    }
    bean.extra = extra.toString()
    bean.initializeDefaultValues()
    return bean
}

/** Full engine config JSON for Engine.start, servers already resolved to IPs. */
fun TsubasaBean.engineConfigJson(resolvedServers: List<String>): String {
    val json = if (extra.isNullOrBlank()) JSONObject() else JSONObject(extra)
    json.remove("extraServers")
    json.put("name", name ?: "")
    json.put("servers", JSONArray(resolvedServers))
    json.put("password", password ?: "")
    json.put("fec", fec ?: true)
    json.put("obfs", obfs ?: false)
    json.put("paths", paths ?: 4)
    writePortHop(json)
    if (!json.has("fecGen")) json.put("fecGen", 16)
    if (!json.has("fecMin")) json.put("fecMin", 0)
    if (!json.has("fecTarget")) json.put("fecTarget", 0.001)
    if (!json.has("harq")) json.put("harq", true)
    if (!json.has("obfsPrefix")) json.put("obfsPrefix", "none")
    if (!json.has("transport")) json.put("transport", "udp")
    if (!json.has("wireMtu")) json.put("wireMtu", 1452)
    if (!json.has("tunMtu")) json.put("tunMtu", 1380)
    if (!json.has("tunAddr")) json.put("tunAddr", "10.9.0.2/24")
    if (!json.has("tunAddr6")) json.put("tunAddr6", "fd09::2/64")
    if (!json.has("dns")) json.put("dns", JSONArray(listOf("1.1.1.1")))
    if (!json.has("blockIPv6")) json.put("blockIPv6", true)
    if (!json.has("calibrate")) json.put("calibrate", true)
    if (!json.has("pmtu")) json.put("pmtu", true)
    if (!json.has("reorder")) json.put("reorder", true)
    if (!json.has("keepaliveSeconds")) json.put("keepaliveSeconds", 15)
    if (!json.has("hopSeconds")) json.put("hopSeconds", 0)
    if (!json.has("streamsUdp")) json.put("streamsUdp", true)
    // v1.312.25 约束：启用 QUIC look 时强制关闭 obfs，并默认开启空闲 rests 休眠
    if (json.optString("look").equals("quic", ignoreCase = true)) {
        json.put("obfs", false)
        if (!json.has("rests")) json.put("rests", true)
    }
    return json.toString()
}

fun TsubasaBean.extraServers(): List<String> {
    if (extra.isNullOrBlank()) return emptyList()
    val arr = JSONObject(extra).optJSONArray("extraServers") ?: return emptyList()
    return (0 until arr.length()).map { arr.optString(it) }.filter { it.isNotBlank() }
}

fun TsubasaBean.toUri(): String {
    val json = if (extra.isNullOrBlank()) JSONObject() else JSONObject(extra)
    val servers = JSONArray()
    val host = if (serverAddress?.contains(':') == true) "[$serverAddress]" else serverAddress
    servers.put("$host:$serverPort")
    extraServers().forEach { servers.put(it) }
    json.remove("extraServers")
    json.put("v", 1)
    json.put("name", name ?: "")
    json.put("servers", servers)
    json.put("password", password ?: "")
    json.put("fec", fec ?: true)
    json.put("obfs", obfs ?: false)
    json.put("paths", paths ?: 4)
    writePortHop(json)
    val b64 = Base64.encodeToString(
        json.toString().toByteArray(Charsets.UTF_8),
        Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
    )
    return "tsubasa://import/v1/$b64"
}

/** Persist into the existing configBean column: type=2 marks tsubasa. */
fun TsubasaBean.toConfigBean(): ConfigBean {
    val json = JSONObject()
    json.put("serverAddress", serverAddress ?: "")
    json.put("serverPort", serverPort ?: 15300)
    json.put("password", password ?: "")
    json.put("fec", fec ?: true)
    json.put("obfs", obfs ?: false)
    json.put("paths", paths ?: 4)
    writePortHop(json)
    json.put("extra", cleanExtra())
    return ConfigBean().apply {
        initializeDefaultValues()
        type = 2
        config = json.toString()
        name = this@toConfigBean.name
    }
}

fun tsubasaBeanFromConfigBean(cb: ConfigBean): TsubasaBean {
    val json = JSONObject(cb.config ?: "{}")
    return TsubasaBean().apply {
        name = cb.name
        serverAddress = json.optString("serverAddress", "127.0.0.1")
        serverPort = json.optInt("serverPort", 15300)
        password = json.optString("password", "")
        fec = json.optBoolean("fec", true)
        obfs = json.optBoolean("obfs", false)
        paths = json.optInt("paths", 4)
        val legacy = json.extraObject()
        val needsCleanup = legacy.has("portRange") || legacy.has("portHopSeconds")
        readPortHop(json, legacy)
        extra = if (needsCleanup) legacy.toString() else when (val raw = json.opt("extra")) {
            is String -> raw
            is JSONObject -> raw.toString()
            else -> ""
        }
        initializeDefaultValues()
    }
}
