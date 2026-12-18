package com.yopu.helper.service

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AuthorizedAppTest {
    @Test fun readsBothAgcStatusFormatsAndRejectsInvalidStatus() {
        assertEquals(0, agcStatus(JSONObject("""{"ret":{"code":0}}"""))?.getInt("code"))
        assertEquals("403", agcStatus(JSONObject().put("ret", """{"code":"403"}"""))?.getString("code"))
        for (invalid in listOf("{}", "null", "bad-json", """{"code":""}""")) {
            assertThrows(IllegalStateException::class.java) { agcStatus(JSONObject().put("ret", invalid)) }
        }
    }

    @Test fun uniqueAppAndTeamOnly() {
        assertEquals("88", resolveTeam(JSONObject("""{"teams":[{"id":"88"}]}""")))
        for (rows in listOf("[]", """[{"id":"88"},{"id":"77"}]""")) {
            assertThrows(IllegalStateException::class.java) { resolveTeam(JSONObject("""{"teams":$rows}""")) }
        }
        val id = resolveApp(JSONObject("""{"appids":[{"key":"Cadenza","value":"101"}]}"""), "com.linksc.cadenza")
        assertEquals("101", id)
        val brief = JSONObject("""{"appInfos":[{"teamId":"88","appID":"101","packageName":"com.linksc.cadenza"}]}""")
        verifyBrief(brief, "88", id, "com.linksc.cadenza")
        assertThrows(IllegalStateException::class.java) { verifyBrief(brief, "88", id, "com.linksc.yvideo") }
        assertThrows(IllegalStateException::class.java) { verifyBrief(brief, "89", id, "com.linksc.cadenza") }
        assertThrows(IllegalStateException::class.java) { resolveApp(JSONObject("""{"appids":[]}"""), "com.linksc.yvideo") }
    }
}
