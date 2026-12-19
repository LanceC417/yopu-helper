package com.yopu.helper.ui

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class InstallHistoryTest {
    private fun record()=RecentApp("com.example.app","hap-123-456.hap","a".repeat(64),"Phone",1_900_000_000,"b".repeat(64),"c".repeat(64))
    @Test fun roundTripNewBoundRecord() {val row=record();assertEquals(listOf(row),InstallHistory.parse(InstallHistory.encode(listOf(row))));assertTrue(row.canRenew)}
    @Test fun legacyRecordsRetainedWithoutInventingBindings() {
        val row=JSONObject(InstallHistory.encode(listOf(record())).removePrefix("[").removeSuffix("]"));row.remove("inputSha256");row.remove("principalSha256")
        val parsed=InstallHistory.parse(JSONArray().put(row).toString());assertEquals(1,parsed.size);assertFalse(parsed.single().canRenew)
    }
    @Test fun corruptRecordCannotHideOtherValidRecordsOrEscapePrivateDirectory() {
        val good=JSONArray(InstallHistory.encode(listOf(record()))).getJSONObject(0)
        val bad=JSONObject(good.toString()).put("file","../../private.hap")
        val huge=JSONObject(good.toString()).put("expires",Long.MAX_VALUE)
        assertEquals(listOf(record()),InstallHistory.parse(JSONArray().put(bad).put("malformed").put(huge).put(good).toString()))
    }
    @Test fun invalidAndOversizeJsonReturnsNoRecords() {assertTrue(InstallHistory.parse("not JSON").isEmpty());assertTrue(InstallHistory.parse(" ".repeat(256*1024+1)).isEmpty())}
}
