package com.yopu.helper.service

import java.util.UUID

/**
 * OAuth 登录会话的本地不透明标识。
 *
 * access/refresh token 都可能在官方服务续期时轮换，不能把它们的指纹当作稳定账号；
 * 每次新的授权码登录创建独立会话标识，续期沿用同一标识并加密保存在 token 记录中。
 * 缓存只写该标识的不可逆指纹，不写 token 明文，也不把标识当目录名。
 */
internal object OAuthSessionPolicy {
    fun newSessionId(): String = UUID.randomUUID().toString()

    /** 缺失/遗留会话标识时生成新的；已有标识不因 token 轮换而改变。 */
    fun sessionAfterRefresh(current: String): String =
        current.trim().ifEmpty { newSessionId() }

    // Only the validated IDE ticket contains a stable developer ID. Ordinary
    // OAuth stays scoped to its session, and a session change still aborts installs.
    fun signingFingerprint(client: String, refresh: String, session: String): String {
        if (!client.startsWith("deveco.")) return fingerprint(session)
        val prefix = "ide:$client:"
        if (!refresh.startsWith(prefix)) return ""
        val parts = refresh.removePrefix(prefix).split(':', limit = 2)
        if (parts.size != 2 || !parts[0].matches(Regex("[0-9]{1,64}")) ||
            !parts[1].matches(Regex("[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+"))) return ""
        return ProvisionPolicy.sha256Hex("ide-owner-v1:$client:" + parts[0])
    }

    /** 未登录或没有会话时返回空字符串，不产生可复用的主体指纹。 */
    fun fingerprint(sessionId: String): String {
        val id = sessionId.trim()
        if (id.isEmpty()) return ""
        return ProvisionPolicy.sha256Hex("oauth-session:$id")
    }
}
