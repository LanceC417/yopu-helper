package com.yopu.helper.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** OAuth 登录会话：token 轮换不丢主体，重新登录/旧遗留保守隔离。 */
class OAuthSessionPolicyTest {
    @Test
    fun ideOwnerSurvivesReloginButNotAccountOrTeamChanges() {
        val client = "deveco.1007"
        fun owner(ticket: String, session: String) =
            OAuthSessionPolicy.signingFingerprint(client, ticket, session)
        val first = owner("ide:$client:77:a.b.c", "first")
        assertTrue(first.isNotBlank())
        assertEquals(first, owner("ide:$client:77:d.e.f", "second"))
        assertNotEquals(first, owner("ide:$client:78:d.e.f", "second"))
        assertEquals("", owner("ide:deveco.999:77:d.e.f", "second"))
        assertTrue(ProvisionPolicy.sameCertificateTeam("ide:88:com.one", "ide:88:com.two"))
        assertFalse(ProvisionPolicy.sameCertificateTeam("ide:88:com.one", "ide:89:com.one"))
        assertFalse(ProvisionPolicy.sameCertificateTeam("ide:88:com.one", "88"))
    }

    private fun principal(session: String): String =
        ProvisionPolicy.principalKeyOf(AUTH_MODE_OAUTH, "cid-1", "", OAuthSessionPolicy.fingerprint(session))

    @Test
    fun `refresh preserves session principal while new login gets a distinct one`() {
        val firstSession = OAuthSessionPolicy.sessionAfterRefresh("")
        val first = principal(firstSession)
        // access token 与 refresh token 都已轮换，但仍是同一次登录会话。
        val rotated = OAuthSessionPolicy.sessionAfterRefresh(firstSession)
        assertEquals(firstSession, rotated)
        assertEquals(first, principal(rotated))
        assertTrue(first.startsWith("oauth:cid-1:"))
        assertFalse(first.contains(firstSession))

        val newLogin = OAuthSessionPolicy.newSessionId()
        assertNotEquals(firstSession, newLogin)
        assertNotEquals(first, principal(newLogin))
    }

    @Test
    fun `legacy token without session is upgraded once and empty session has no principal`() {
        val upgraded = OAuthSessionPolicy.sessionAfterRefresh("   ")
        assertTrue(upgraded.isNotBlank())
        assertEquals(upgraded, OAuthSessionPolicy.sessionAfterRefresh(upgraded))
        assertEquals("", OAuthSessionPolicy.fingerprint(""))
        assertEquals("", principal(""))
    }
}
