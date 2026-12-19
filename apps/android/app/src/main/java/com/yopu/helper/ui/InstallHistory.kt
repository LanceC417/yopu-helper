package com.yopu.helper.ui

import org.json.JSONArray
import org.json.JSONObject

internal data class RecentApp(
    val bundle: String, val file: String, val device: String, val model: String, val expires: Long,
    val inputSha256: String = "", val principalSha256: String = "",
) {
    val canRenew: Boolean get() = inputSha256.matches(HASH) && principalSha256.matches(HASH)
    companion object { private val HASH=Regex("[a-f0-9]{64}") }
}

/** Old records remain visible but cannot silently acquire new scope/hash bindings. */
internal object InstallHistory {
    fun parse(raw: String): List<RecentApp> {
        if(raw.length>256*1024) return emptyList()
        val rows=runCatching{JSONArray(raw)}.getOrNull() ?: return emptyList()
        return (0 until minOf(rows.length(),30)).mapNotNull { i -> runCatching {
            val row=rows.getJSONObject(i)
            val bundle=row.getString("bundle");val file=row.getString("file");val device=row.getString("device")
            val model=row.getString("model");val expires=row.getLong("expires")
            check(bundle.matches(Regex("[A-Za-z][A-Za-z0-9_]*(?:[.][A-Za-z0-9_]+){2,}")) && bundle.length<=128)
            check(file.matches(Regex("hap-[0-9]+-[0-9]+[.]hap")) && file.length<=128)
            check(device.matches(Regex("[a-f0-9]{64}")) && model.length<=160 && expires in 0..253402300799L)
            val digest=row.optString("inputSha256", "");val principal=row.optString("principalSha256", "")
            check(digest.isEmpty() || digest.matches(Regex("[a-f0-9]{64}")))
            check(principal.isEmpty() || principal.matches(Regex("[a-f0-9]{64}")))
            RecentApp(bundle,file,device,model,expires,digest,principal)
        }.getOrNull() }
    }
    fun encode(rows: List<RecentApp>): String = JSONArray().apply { rows.take(30).forEach { row ->
        put(JSONObject().put("bundle",row.bundle).put("file",row.file).put("device",row.device)
            .put("model",row.model).put("expires",row.expires).put("inputSha256",row.inputSha256).put("principalSha256",row.principalSha256))
    } }.toString()
}
