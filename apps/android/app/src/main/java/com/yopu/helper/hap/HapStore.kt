package com.yopu.helper.hap

import android.content.Context
import android.net.Uri
import com.yopu.helper.service.InstallInputSnapshot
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
    val sha256: String = "",
)

class HapException(message: String) : Exception(message)

object HapStore {
    private const val MAX_MANIFEST_BYTES = 4 * 1024 * 1024

    /** 把 content:// 的选择结果复制到应用文件目录（内置 hdc 只能访问该沙箱），并解析 module.json。
     * 先写 staging 临时文件并解析校验，成功后再以内部唯一 ID（无空格 ASCII，保留 .hap
     * 扩展名）原子落到 hap/ 目录；失败不留残留。返回的 File 恒为内部路径，
     * 后续复制/签名/安装一律使用该内部路径；HapInfo.fileName 保留原始显示名。 */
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
        return importCore(
            hapDir = File(context.filesDir, "hap"),
            stagingDir = File(context.filesDir, "hap-staging"),
            displayName = displayName,
        ) { staging ->
            resolver.openInputStream(uri)?.use { input ->
                staging.outputStream().use { output ->
                    val buffer = ByteArray(128 * 1024)
                    var total = 0L
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > InstallInputSnapshot.MAX_BYTES) {
                            throw HapException("HAP 超过 500 MiB 大小限制。")
                        }
                        output.write(buffer, 0, count)
                    }
                }
            } ?: throw HapException("无法读取选择的文件。")
        }
    }

    /**
     * 与 Android 无关的导入核心，可做 JVM 单元测试。[displayName] 仅用于展示
     * （[HapInfo.fileName]），不参与内部文件命名；内部文件恒为无空格唯一 ID。
     */
    internal fun importCore(
        hapDir: File,
        stagingDir: File,
        displayName: String?,
        writeStaging: (File) -> Unit,
    ): Pair<File, HapInfo> {
        val shown = displayName?.ifEmpty { null } ?: "app.hap"
        stagingDir.mkdirs()
        val staging = File(stagingDir, "${System.nanoTime()}.hap")
        try {
            writeStaging(staging)
            if (!staging.isFile || staging.length() <= 0L) throw HapException("HAP 文件为空。")
            // 先在 staging 上解析，非法文件不进 hap/ 缓存。
            val parsed = parse(staging)

            hapDir.mkdirs()
            val target = nextInternalTarget(hapDir)
            if (!staging.renameTo(target)) {
                staging.copyTo(target, overwrite = true)
                staging.delete()
            }
            return target to parsed.copy(fileName = shown, fileSize = target.length())
        } catch (e: HapException) {
            runCatching { if (staging.exists()) staging.delete() }
            throw e
        } catch (e: Exception) {
            runCatching { if (staging.exists()) staging.delete() }
            throw HapException("HAP 导入失败：${e.message ?: "文件格式不正确"}")
        }
    }

    /** 内部无空格唯一 ID：hap-<millis>-<rand>.hap，已存在则重试。 */
    private fun nextInternalTarget(dir: File): File {
        var candidate = File(dir, "hap-${System.currentTimeMillis()}-${(0..999999).random()}.hap")
        while (candidate.exists()) {
            candidate = File(dir, "hap-${System.currentTimeMillis()}-${(0..999999).random()}.hap")
        }
        return candidate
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
                val text = zip.getInputStream(entry).use { input ->
                    val out=java.io.ByteArrayOutputStream();val buffer=ByteArray(8192)
                    while(true) {val n=input.read(buffer);if(n<0)break;if(out.size()+n>MAX_MANIFEST_BYTES)throw HapException("HAP 清单异常（module.json 过大）。");out.write(buffer,0,n)}
                    out.toString("UTF-8")
                }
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
                    sha256 = InstallInputSnapshot.sha256(file),
                )
            }
        } catch (e: HapException) {
            throw e
        } catch (e: Exception) {
            throw HapException("HAP 解析失败：${e.message ?: "文件格式不正确"}")
        }
    }
}
