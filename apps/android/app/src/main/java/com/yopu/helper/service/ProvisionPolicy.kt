package com.yopu.helper.service

import java.security.MessageDigest

/** 一次签名材料申请的固定快照：从开始到提交全程校验，防止中途切换导致错配。 */
data class RequestSnapshot(
    val principal: String,
    val appId: String,
    val udid: String,
    val bundle: String,
)

/** 已发布版本的缓存状态（由版本元数据与文件完整性共同决定）。 */
data class CachedState(
    val source: String,
    val principal: String,
    val appId: String,
    val certId: String,
    val bundle: String,
    val udid: String,
    val expiresAt: Long,
    val keyReady: Boolean,
    val profileReady: Boolean,
)

/** 在线申请 / 离线导入的账号与复用判定。纯逻辑，可做 JVM 单元测试。 */
object ProvisionPolicy {
    fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun sameCertificateTeam(old: String, current: String): Boolean {
        if (!old.startsWith("ide:") && !current.startsWith("ide:")) return true
        val key = Regex("ide:([0-9]{1,64}):[A-Za-z0-9_.]{1,128}")
        val team = key.matchEntire(old)?.groupValues?.get(1) ?: return false
        return team == key.matchEntire(current)?.groupValues?.get(1)
    }

    /** 开发工具按已验证的用户身份绑定材料，普通 OAuth 按登录会话绑定。 */
    fun principalKeyOf(mode: String, clientId: String, saKeyId: String, sessionFingerprint: String): String =
        if (mode == AUTH_MODE_SERVICE_ACCOUNT) {
            "sa:" + saKeyId.trim()
        } else {
            val session = sessionFingerprint.trim()
            if (session.isEmpty()) "" else "oauth:" + clientId.trim() + ":" + session
        }

    /**
     * 缓存复用门控：来源、主体、appId、设备、包名必须与本次快照一致，
     * 且材料完整、证书已绑定、有效期在未来。任一不符都必须重新申请。
     */
    fun canReuseCache(cached: CachedState, snap: RequestSnapshot, now: Long): Boolean {
        if (cached.source != SOURCE_ONLINE) return false
        if (cached.principal != snap.principal) return false
        if (cached.appId != snap.appId) return false
        if (cached.udid != snap.udid) return false
        if (cached.bundle != snap.bundle) return false
        if (cached.certId.isEmpty()) return false
        if (!cached.keyReady || !cached.profileReady) return false
        if (cached.expiresAt <= now) return false
        return true
    }

    /**
     * 换证重试门控：仅当“复用的正是缓存中的旧证书”，且错误明确指向证书失效时，
     * 才允许换证重试一次。配额 / 设备 / Profile / 网络 / 参数错误一律直接抛出。
     */
    fun shouldRetryWithFreshCert(cachedCertId: String, attemptedCertId: String, error: Throwable): Boolean {
        if (cachedCertId.isEmpty() || attemptedCertId != cachedCertId) return false
        return isCertInvalidError(error)
    }

    /**
     * 错误分类：只有 AGC 返回的业务错误明确点名称证书已撤销/过期/失效时才返回 true。
     * 传输/本地异常、401/403、参数/appId/配额/设备/Profile 错误一律保守返回 false，保留旧材料。
     * 官方具体错误码仍需真实账号验收；未核实的码不会被当作换证依据。
     */
    internal fun isCertInvalidError(e: Throwable): Boolean {
        val failure = e as? AgcException ?: return false
        val code = failure.code.trim()
        if (code.isEmpty() || code in setOf("401", "403", "204144765", "204144764", "204144776", "204144772")) return false
        val msg = failure.message.orEmpty().lowercase()
        val excluded = listOf(
            "timeout", "超时", "network", "网络", "取消", "cancel", "unauthorized", "permission", "权限",
            "quota", "配额", "appid", "app_id", "invalid param", "参数", "bundle", "json", "解析",
            "p7b", "profile", "设备", "device", "certid", "cert_id", "证书 id", "证书id",
        )
        if (excluded.any { msg.contains(it) }) return false
        val certWord = "(?:certificate|cert|证书)"
        val invalidWord = "(?:revoked|expired|invalid|not valid|已撤销|被撤销|吊销|已过期|过期|已失效|失效)"
        return Regex("$certWord.{0,16}$invalidWord|$invalidWord.{0,16}$certWord").containsMatchIn(msg)
    }
}
