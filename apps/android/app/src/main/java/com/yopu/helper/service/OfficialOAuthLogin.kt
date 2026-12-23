package com.yopu.helper.service

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.security.SecureRandom

/** IDE logins require a registered local callback and an explicitly configured IDE ID. */
internal class OAuthClientConfig(val clientId: String, val redirectUri: String, val clientSecret: String) {
    override fun toString() = "OAuthClientConfig([redacted])"
    fun ideLoginUrl(state: String): String {
        val id = clientId.removePrefix("deveco.")
        return "https://cn.devecostudio.huawei.com/console/DevEcoIDE/apply?port=17840&appid=$id&code=$state"
    }

    fun callback(): URI {
        check(clientId.matches(Regex("[A-Za-z0-9_.-]{1,256}"))) { "此版本尚未配置获批的华为 OAuth 客户端身份，请使用已获授权的版本。" }
        if (clientId.startsWith("deveco.")) {
            check(clientId.matches(Regex("deveco[.][0-9]{1,64}")) && redirectUri == DEFAULT_REDIRECT_URI && clientSecret.isEmpty()) {
                "开发工具登录配置无效，请检查客户端标识和本地回调。"
            }
        }
        val uri = runCatching { URI(redirectUri) }.getOrNull()
        check(uri != null && uri.userInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
            !uri.host.isNullOrBlank() && !uri.rawPath.isNullOrEmpty() && uri.rawPath.length <= 256 &&
            (uri.scheme == "https" || (uri.scheme == "http" && uri.host == "127.0.0.1" && uri.port in 1024..65535))) {
            "请使用已登记的 HTTPS 回调地址，或 http://127.0.0.1:端口/路径；不支持明文远程回调。"
        }
        return uri
    }
}

internal interface OfficialOAuthBackend {
    fun startCallback(port: Int, path: String, state: String)
    fun pollCallback(): String
    fun stopCallback()
    fun openAuthorization(config: OAuthClientConfig, state: String)
    suspend fun exchange(code: String, config: OAuthClientConfig): TokenData
    /** Must check the current configured identity before persisting the token. */
    fun commit(token: TokenData, config: OAuthClientConfig)
}

/** The home and Settings entry points share this controller via AuthService. */
internal class OfficialOAuthLogin(
    private val backend: OfficialOAuthBackend,
    private val elapsedMillis: () -> Long = { System.nanoTime() / 1_000_000 },
    private val timeoutMillis: Long = 180_000,
) {
    private class Session(val config: OAuthClientConfig, val state: String, val deadline: Long, val automatic: Boolean) {
        var exchanging = false
    }
    private var active: Session? = null

    @Synchronized fun begin(config: OAuthClientConfig): String {
        if (active != null && elapsedMillis() >= active!!.deadline) cancel()
        check(active == null) { "已有登录正在进行，请先取消或等待完成。" }
        val callback = config.callback() // Fail before listener/browser side effects.
        val state = ByteArray(32).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val session = Session(config, state, elapsedMillis() + timeoutMillis, callback.scheme == "http")
        active = session
        try {
            if (session.automatic) backend.startCallback(callback.port, callback.rawPath, if (config.clientId.startsWith("deveco.")) "ide:$state" else state)
            backend.openAuthorization(config, state)
        } catch (_: Exception) {
            active = null
            if (session.automatic) try { backend.stopCallback() } catch (_: Exception) { /* no token was committed */ }
            error("无法打开华为授权页或启动本地回调，请检查浏览器与端口后重试。")
        }
        return if (session.automatic) "auto" else "manual"
    }

    @Synchronized fun cancel() {
        val old = active
        active = null // Invalidate in-flight exchange before closing its listener.
        if (old?.automatic == true) try { backend.stopCallback() } catch (_: Exception) { /* session invalidated first */ }
    }

    @Synchronized private fun requireActive(): Session {
        val session = active ?: error("登录已取消，请重新开始。")
        if (elapsedMillis() >= session.deadline) {
            cancel()
            error("登录等待超时，未保存任何新授权，请重新登录。")
        }
        return session
    }

    suspend fun poll(): PollOutcome {
        val pair = synchronized(this) {
            val session = runCatching { requireActive() }.getOrElse { return PollOutcome("error", it.message.orEmpty()) }
            if (!session.automatic || session.exchanging) return PollOutcome("pending", "")
            val raw = try { backend.pollCallback() } catch (_: Exception) {
                cancel(); return PollOutcome("error", "读取登录回调失败，请重新登录。")
            }
            if (raw == "pending") return PollOutcome("pending", "")
            if (!raw.startsWith("ok:") || raw.length <= 3 || raw.length > 8195 || raw.substring(3).any { it.code < 32 || it.code == 127 }) {
                cancel(); return PollOutcome("error", "登录回调已关闭或授权未完成，请重新登录。")
            }
            session.exchanging = true
            try { backend.stopCallback() } catch (_: Exception) {
                cancel(); return PollOutcome("error", "关闭登录回调失败，请重新登录。")
            }
            session to raw.substring(3)
        }
        return exchange(pair.first, pair.second)
    }

    suspend fun submitRedirect(callbackUrl: String): PollOutcome {
        val pair = synchronized(this) {
            val session = requireActive()
            check(!session.automatic && !session.exchanging) { "请通过当前浏览器授权回调完成登录。" }
            val code = redirectedCode(callbackUrl, session.config.redirectUri, session.state)
            session.exchanging = true
            session to code
        }
        return exchange(pair.first, pair.second)
    }

    private suspend fun exchange(session: Session, code: String): PollOutcome {
        return try {
            val token = backend.exchange(code, session.config)
            currentCoroutineContext().ensureActive()
            synchronized(this) {
                check(requireActive() === session) { "登录会话已变化，请重新登录。" }
                backend.commit(token, session.config)
                active = null
            }
            PollOutcome("success", "")
        } catch (e: CancellationException) {
            synchronized(this) { if (active === session) cancel() }
            throw e
        } catch (_: Exception) {
            synchronized(this) { if (active === session) cancel() }
            PollOutcome("error", "华为授权未完成、已超时或会话已变化，未保存新授权。请检查网络、客户端授权权限后重新登录。")
        }
    }

    internal companion object {
        fun redirectedCode(raw: String, expectedRedirect: String, state: String): String {
            check(raw.length in 1..16_384) { "请粘贴本次授权后的完整回调网址，不是单独授权码。" }
            val uri = runCatching { URI(raw.trim()) }.getOrNull()
            val expected = URI(expectedRedirect)
            check(uri != null && uri.scheme == expected.scheme && uri.rawAuthority == expected.rawAuthority &&
                uri.rawPath == expected.rawPath && uri.rawFragment == null && uri.userInfo == null) {
                "回调地址与当前配置不匹配，请复制本次授权后的完整回调网址。"
            }
            val parameters = linkedMapOf<String, String>()
            for (field in uri.rawQuery.orEmpty().split('&')) {
                val item = field.split('=', limit = 2)
                check(item.size == 2) { "授权回调格式不正确。" }
                val key = runCatching { URLDecoder.decode(item[0], "UTF-8") }.getOrNull()
                val value = runCatching { URLDecoder.decode(item[1], "UTF-8") }.getOrNull()
                check(key in setOf("code", "state") && value != null && !parameters.containsKey(key)) { "授权回调包含无效或重复参数。" }
                parameters[key!!] = value
            }
            check(parameters.size == 2 && MessageDigest.isEqual(parameters["state"].orEmpty().toByteArray(), state.toByteArray())) { "授权回调不属于本次登录，请重新授权。" }
            val code = parameters["code"].orEmpty()
            check(code.isNotBlank() && code.length <= 8192 && code.none { it.code < 32 || it.code == 127 }) { "授权码无效。" }
            return code
        }
    }
}
