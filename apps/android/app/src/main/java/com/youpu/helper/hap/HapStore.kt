package com.youpu.helper.hap

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import org.json.JSONObject
import java.io.File
import java.util.zip.ZipFile

data class HapInfo(
    val fileName: String,
    val bundleName: String,
    val versionName: String,
    val versionCode: Long,
    val moduleName: String,
    val deviceTypes: List<String>,
    val fileSize: Long,
)

class HapException(message: String) : Exception(message)

object HapStore {
    private const val MAX_MANIFEST_BYTES = 4 * 1024 * 1024

    /** 把 content:// 的选择结果复制到应用文件目录（内置 hdc 只能访问该沙箱），并解析 module.json。 */
    fun import(context: Context, uri: Uri): Pair<File, HapInfo> {
        val resolver = context.contentResolver
        val displayName = resolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null,
        )?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
        val safeName = File(displayName ?: "app.hap").name
        val fileName = if (safeName.lowercase().endsWith(".hap")) safeName else "$safeName.hap"

        val dir = File(context.filesDir, "hap").apply { mkdirs() }
        val target = File(dir, fileName)
        resolver.openInputStream(uri)?.use { input ->
            target.outputStream().use { output -> input.copyTo(output, 1024 * 1024) }
        } ?: throw HapException("无法读取选择的文件。")

        val info = parse(target)
        return target to info
    }

    fun parse(file: File): HapInfo {
        if (!file.isFile) throw HapException("HAP 文件不存在。")
        if (!file.name.lowercase().endsWith(".hap")) throw HapException("请选择 .hap 文件。")
        if (file.length() <= 0L) throw HapException("HAP 文件为空。")

        try {
            ZipFile(file).use { zip ->
                val entry = zip.getEntry("module.json")
                    ?: throw HapException("不是有效的 HAP：缺少 module.json。")
                if (entry.size > MAX_MANIFEST_BYTES) {
                    throw HapException("HAP 清单异常（module.json 过大）。")
                }
                val text = zip.getInputStream(entry).bufferedReader().use { it.readText() }
                val root = JSONObject(text)
                val app = root.optJSONObject("app") ?: root
                val module = root.optJSONObject("module")
                val bundleName = app.optString("bundleName")
                if (bundleName.isBlank()) throw HapException("HAP 清单缺少 bundleName。")

                val deviceTypes = buildList {
                    module?.optJSONArray("deviceTypes")?.let { array ->
                        for (i in 0 until array.length()) {
                            val value = array.optString(i)
                            if (value.isNotBlank()) add(value)
                        }
                    }
                }

                return HapInfo(
                    fileName = file.name,
                    bundleName = bundleName,
                    versionName = app.optString("versionName", "未知"),
                    versionCode = app.optLong("versionCode", 0L),
                    moduleName = module?.optString("name").orEmpty(),
                    deviceTypes = deviceTypes,
                    fileSize = file.length(),
                )
            }
        } catch (e: HapException) {
            throw e
        } catch (e: Exception) {
            throw HapException("HAP 解析失败：${e.message ?: "文件格式不正确"}")
        }
    }
}
