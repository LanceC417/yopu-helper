package com.yopu.helper.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** P1-06：显式签名来源、互不覆盖与清除后降级。 */
class SigningSourcePolicyTest {
    private val now = 1_700_000_000L
    private fun online() = MaterialSummary(SOURCE_ONLINE, "CERT-O", "com.example.app", "UDID-1", now + 86400, false)
    private fun imported() = MaterialSummary(SOURCE_IMPORTED, "", "", "", now + 172800, false)

    @Test
    fun `imported preference uses imported while retaining online`() {
        val active = SigningSourcePolicy.resolve(SOURCE_IMPORTED, "oauth", online(), imported())
        assertEquals(SOURCE_IMPORTED, active.signingSource)
        assertEquals(now + 172800, active.material?.expiresAt)
    }

    @Test
    fun `explicit switch online changes active and reported expiry without deleting imported`() {
        val active = SigningSourcePolicy.resolve(SOURCE_ONLINE, "oauth", online(), imported())
        assertEquals(SOURCE_ONLINE, active.signingSource)
        assertEquals("CERT-O", active.material?.certId)
        assertEquals(now + 86400, active.material?.expiresAt)
    }

    @Test
    fun `clearing active source falls back only to a complete other version`() {
        assertEquals(SOURCE_ONLINE, SigningSourcePolicy.resolve(SOURCE_IMPORTED, "oauth", online(), null).signingSource)
        val onlineWithoutCache = SigningSourcePolicy.resolve(SOURCE_ONLINE, "oauth", null, imported())
        assertEquals(SOURCE_ONLINE, onlineWithoutCache.signingSource)
        assertNull(onlineWithoutCache.material)
        val none = SigningSourcePolicy.resolve(SOURCE_ONLINE, "oauth", null, null)
        assertEquals(SOURCE_ONLINE, none.signingSource)
        assertNull(none.material)
    }

    @Test
    fun `explicit online preference with retained imported materials requests online instead of signing imported`() {
        val active = SigningSourcePolicy.resolve(SOURCE_ONLINE, "oauth", null, imported())
        assertEquals(SOURCE_ONLINE, active.signingSource)
        assertEquals(SOURCE_ONLINE, active.displaySource)
        assertNull(active.material)
        // 导入摘要仍由调用方保存并展示；resolve 只选择下一次签名来源，不删除任何版本。
        assertEquals(now + 172800, imported().expiresAt)
    }

    @Test
    fun `legacy preference keeps imported precedence and authentication mode is not a source`() {
        assertEquals(SOURCE_IMPORTED, SigningSourcePolicy.resolve("", "service_account", online(), imported()).signingSource)
        assertEquals(SOURCE_ONLINE, SigningSourcePolicy.resolve("", "service_account", online(), null).signingSource)
        val none = SigningSourcePolicy.resolve("", "service_account", null, null)
        assertEquals("service_account", none.displaySource)
        assertNull(none.signingSource)
    }
}
