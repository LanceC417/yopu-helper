package com.yopu.helper.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** P0-3：快照约束、缓存复用门控与换证分类测试。 */
class ProvisionPolicyTest {
    private val now = 1_700_000_000L
    private val future = now + 30L * 86400L
    private val snap = RequestSnapshot(principal = "sa:KEY-1", appId = "1001", udid = "UDID-1", bundle = "com.example.demo")

    private fun cached() = CachedState(
        source = "online",
        principal = "sa:KEY-1",
        appId = "1001",
        certId = "CERT-1",
        bundle = "com.example.demo",
        udid = "UDID-1",
        expiresAt = future,
        keyReady = true,
        profileReady = true,
    )

    @Test
    fun `principal key separates modes and tokens`() {
        val sa = ProvisionPolicy.principalKeyOf("service_account", "", "KEY-1", "")
        val oauth = ProvisionPolicy.principalKeyOf("oauth", "cid-1", "", "tokfp-1")
        assertNotEquals(sa, oauth)
        // 同 clientId 换号（token 变化）必须视为不同主体，不得跨登录会话复用。
        val sameClientNewToken = ProvisionPolicy.principalKeyOf("oauth", "cid-1", "", "tokfp-2")
        assertNotEquals(oauth, sameClientNewToken)
        assertEquals(oauth, ProvisionPolicy.principalKeyOf("oauth", "cid-1", "", "tokfp-1"))
        // 没有登录会话指纹（未登录/遗留无法识别）不得形成可命中的在线主体。
        assertEquals("", ProvisionPolicy.principalKeyOf("oauth", "cid-1", "", "  "))
    }

    @Test
    fun `cache reuse happy path`() {
        assertTrue(ProvisionPolicy.canReuseCache(cached(), snap, now))
    }

    @Test
    fun `cache reuse rejects principal appId device bundle mismatch`() {
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(principal = "sa:KEY-2"), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(appId = "1002"), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(udid = "UDID-2"), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(bundle = "com.other"), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(source = "imported"), snap, now))
    }

    @Test
    fun `cache reuse rejects expired or incomplete materials`() {
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(expiresAt = now), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(expiresAt = now - 1), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(keyReady = false), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(profileReady = false), snap, now))
        assertFalse(ProvisionPolicy.canReuseCache(cached().copy(certId = ""), snap, now))
    }

    @Test
    fun `retry only on cert invalid with matched cache`() {
        // 生产只接受来自 AGC 业务的显式证书失效错误；合成码仅用于测试正则分类，不声称是官方错误码。
        val certInvalid = AgcException("SYNTHETIC_CERT_REVOKED", "调试证书已吊销 revoked")
        assertTrue(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-1", certInvalid))
        // 尝试的不是缓存证书：不换证。
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-9", certInvalid))
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("", "", certInvalid))
        // 配额 / 设备 / Profile / 网络错误：不换证。
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-1", AgcException("204144765", "配额")))
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-1", AgcException("204144764", "设备")))
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-1", AgcException("401", "unauthorized")))
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-1", IllegalStateException("request timeout")))
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-1", IllegalStateException("profile 申请失败")))
        assertFalse(ProvisionPolicy.shouldRetryWithFreshCert("CERT-1", "CERT-1", IllegalStateException("certificate revoked")))
    }

    @Test
    fun `cert invalid classification`() {
        assertTrue(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_CERT_EXPIRED", "证书已过期 expired")))
        assertTrue(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_CERT_INVALID", "certificate invalid")))
        // 本地异常/传输错误没有 AGC 业务证据；appId、参数和 profile 错误含有 invalid 等词也必须保留旧材料。
        assertFalse(ProvisionPolicy.isCertInvalidError(IllegalStateException("certificate invalid")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_INVALID_APP", "invalid appId for certificate request")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_INVALID_ARG", "invalid parameter certId")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_BAD_BUNDLE", "certificate bundle invalid")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_TIMEOUT", "certificate request timeout")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_PROFILE", "profile invalid for certificate")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("SYNTHETIC_CANCEL", "certificate request cancelled")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("204144772", "已注册")))
        assertFalse(ProvisionPolicy.isCertInvalidError(AgcException("204144776", "设备")))
        assertFalse(ProvisionPolicy.isCertInvalidError(IllegalStateException("配额已满 204144765")))
        assertFalse(ProvisionPolicy.isCertInvalidError(IllegalStateException("connect timeout")))
    }
}
