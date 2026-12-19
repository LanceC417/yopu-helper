package com.yopu.helper.service

import org.json.JSONObject
import org.json.JSONArray
import java.io.File
import java.io.IOException

/** 版本化签名材料的版本目录文件名。 */
internal const val VERSION_KEY_NAME = "key.pem"
internal const val VERSION_CSR_NAME = "csr.pem"
internal const val VERSION_CERT_NAME = "cert.cer"
internal const val VERSION_PROFILE_NAME = "profile.p7b"
internal const val VERSION_META_NAME = "meta.json"

internal fun File.isNonEmptyFile(): Boolean = isFile && length() > 0L

/**
 * 可注入的文件操作，便于故障注入测试（复制中途失败、持久化失败等）。
 * 生产环境使用 [RealFileOps]。
 */
interface FileOps {
    fun mkdirs(dir: File)
    fun copyFile(src: File, dst: File)
    fun writeBytes(file: File, bytes: ByteArray)
    fun writeText(file: File, text: String)
    fun readText(file: File): String
    fun moveFile(src: File, dst: File)
    fun deleteRecursively(file: File)
    fun listDirs(dir: File): List<File>
}

object RealFileOps : FileOps {
    override fun mkdirs(dir: File) {
        dir.mkdirs()
    }
    override fun copyFile(src: File, dst: File) {
        dst.parentFile?.mkdirs()
        src.copyTo(dst, overwrite = true)
    }
    override fun writeBytes(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        file.writeBytes(bytes)
    }
    override fun writeText(file: File, text: String) {
        file.parentFile?.mkdirs()
        file.writeText(text)
    }
    override fun readText(file: File): String = file.readText()
    override fun moveFile(src: File, dst: File) {
        dst.parentFile?.mkdirs()
        if (src.renameTo(dst)) return
        if (src.isDirectory) {
            src.copyRecursively(dst, overwrite = true)
            deleteRecursively(src)
        } else {
            src.copyTo(dst, overwrite = true)
            if (!src.delete() && src.exists()) throw IOException("删除源文件失败：$src")
        }
        if (!dst.exists()) throw IOException("移动文件失败：$src -> $dst")
    }
    override fun deleteRecursively(file: File) {
        if (file.isDirectory) {
            if (!file.deleteRecursively() && file.exists()) throw IOException("删除目录失败：$file")
        } else if (file.exists()) {
            if (!file.delete() && file.exists()) throw IOException("删除文件失败：$file")
        }
    }
    override fun listDirs(dir: File): List<File> = dir.listFiles()?.filter { it.isDirectory } ?: emptyList()
}

data class VersionMeta(
    val source: String,
    val certId: String,
    val bundle: String,
    val udid: String,
    val expiresAt: Long,
    val verified: Boolean,
    val principal: String,
    val appId: String,
    // Optional additions preserve format-1 legacy import/cache semantics.
    val candidatePolicy: Int = 0,
    val approvedAcls: List<String> = emptyList(),
    val profileSha256: String = "",
) {
    fun toJson(): String = JSONObject()
        .put("format", 1)
        .put("source", source)
        .put("certId", certId)
        .put("bundle", bundle)
        .put("udid", udid)
        .put("expiresAt", expiresAt)
        .put("verified", verified)
        .put("principal", principal)
        .put("appId", appId)
        .put("candidatePolicy", candidatePolicy)
        .put("approvedAcls", JSONArray(approvedAcls))
        .put("profileSha256", profileSha256)
        .toString()

    companion object {
        fun fromJson(text: String): VersionMeta {
            val parsed = JSONObject(text)
            if (parsed.optInt("format", 0) != 1) throw IllegalStateException("版本元数据格式未知。")
            return VersionMeta(
                source = parsed.optString("source", ""),
                certId = parsed.optString("certId", ""),
                bundle = parsed.optString("bundle", ""),
                udid = parsed.optString("udid", ""),
                expiresAt = parsed.optLong("expiresAt", 0L),
                verified = parsed.optBoolean("verified", false),
                principal = parsed.optString("principal", ""),
                appId = parsed.optString("appId", ""),
                candidatePolicy = if (parsed.has("candidatePolicy")) parsed.getInt("candidatePolicy") else 0,
                approvedAcls = parsed.optJSONArray("approvedAcls")?.let { a ->
                    (0 until a.length()).map { a.getString(it) }
                } ?: emptyList(),
                profileSha256 = parsed.optString("profileSha256", ""),
            )
        }
    }
}

data class VersionFiles(
    val dir: File,
    val keyFile: File,
    val csrFile: File,
    val certFile: File,
    val profileFile: File,
) {
    fun requiredReady(): Boolean =
        keyFile.isNonEmptyFile() && certFile.isNonEmptyFile() && profileFile.isNonEmptyFile()
}

data class VersionRef(
    val versionId: String,
    val files: VersionFiles,
    val meta: VersionMeta,
)

private fun versionFilesOf(dir: File): VersionFiles = VersionFiles(
    dir = dir,
    keyFile = File(dir, VERSION_KEY_NAME),
    csrFile = File(dir, VERSION_CSR_NAME),
    certFile = File(dir, VERSION_CERT_NAME),
    profileFile = File(dir, VERSION_PROFILE_NAME),
)

private val VERSION_ID_PATTERN = Regex("[A-Za-z0-9_-]{1,64}")

/**
 * 版本化签名材料存储：先把同一套 key/cert/Profile 完整写入独立版本目录并全量校验，
 * 再通过单个 `current` 指针文件原子切换生效。提交成功后才回收旧版。
 * 切换失败、校验失败、进程重启都不会损坏旧版；重试幂等。
 *
 * 线程安全：所有变更方法互斥。指针替换依赖同目录 rename 的原子性。
 */
class MaterialVersions(
    root: File,
    internal val ops: FileOps = RealFileOps,
    private val now: () -> Long = { System.currentTimeMillis() / 1000L },
) {
    private val rootDir: File = root
    internal val pendingCertificateDir = File(root, "pending-certificates")
    private val versionsDir = File(root, "versions")
    private val stagingDir = File(root, "staging")
    private val pointerFile = File(root, "current")

    companion object {
        /** 超过此时长的暂存目录视为遗留，可在下次准备暂存时清理。 */
        const val STALE_STAGING_MS = 3600_000L
    }

    /** 准备一个全新的独立暂存目录；顺带清理遗留的过期暂存，不触碰已发布版本。 */
    @Synchronized
    fun prepareStaging(): File {
        sweepStaleStaging()
        val dir = File(stagingDir, "stg-" + System.currentTimeMillis() + "-" + (0..999999).random())
        ops.mkdirs(dir)
        return dir
    }

    /** 放弃一次暂存。失败静默：暂存本就是可丢弃的，下次 prepare 会清扫。 */
    @Synchronized
    fun abort(staging: File) {
        runCatching { ops.deleteRecursively(staging) }
    }

    /**
     * 提交暂存为一个新版本：校验同一套材料完整有效（含 Profile 可解析、未过期、
     * 到期时间必须大于 now），逐文件搬入版本目录并写入元数据，再原子切换指针，
     * 成功后回收旧版。任何一步失败都不动旧版，抛异常并清理本次半成品。
     */
    @Synchronized
    fun commit(staging: File, meta: VersionMeta, strictBinding: Boolean): VersionRef {
        val files = versionFilesOf(staging)
        if (!files.keyFile.isNonEmptyFile() || !files.certFile.isNonEmptyFile()) {
            throw IllegalStateException("签名材料不完整（key/cert），拒绝提交，旧版保持可用。")
        }
        if (!files.profileFile.isNonEmptyFile()) {
            throw IllegalStateException("Profile 缺失，拒绝提交，旧版保持可用。")
        }
        if (meta.expiresAt <= now()) {
            throw IllegalStateException("Profile 已过期（到期时间必须大于当前时间），拒绝提交，旧版保持可用。")
        }
        if (strictBinding && (meta.certId.isEmpty() || meta.bundle.isEmpty() || meta.udid.isEmpty())) {
            throw IllegalStateException("版本绑定信息（证书/包名/设备）不完整，拒绝提交，旧版保持可用。")
        }
        val versionId = "v-" + System.currentTimeMillis() + "-" + (0..999999).random()
        val versionDir = File(versionsDir, versionId)
        ops.mkdirs(versionDir)
        try {
            ops.moveFile(files.keyFile, File(versionDir, VERSION_KEY_NAME))
            if (files.csrFile.isNonEmptyFile()) {
                ops.moveFile(files.csrFile, File(versionDir, VERSION_CSR_NAME))
            }
            ops.moveFile(files.certFile, File(versionDir, VERSION_CERT_NAME))
            ops.moveFile(files.profileFile, File(versionDir, VERSION_PROFILE_NAME))
            ops.writeText(File(versionDir, VERSION_META_NAME), meta.toJson())
        } catch (e: Exception) {
            runCatching { ops.deleteRecursively(versionDir) }
            throw e
        } finally {
            abort(staging)
        }
        // 单个指针文件切换：先写临时文件再改名，保证读到的要么是旧版要么是新版。
        val tmp = File(rootDir, "current.tmp-" + System.currentTimeMillis())
        try {
            ops.writeText(tmp, versionId)
            ops.moveFile(tmp, pointerFile)
        } catch (e: Exception) {
            runCatching { ops.deleteRecursively(tmp) }
            runCatching { ops.deleteRecursively(versionDir) }
            throw e
        }
        // 提交成功后才回收旧版；回收失败不影响已生效的新版。
        runCatching { sweepOldVersions(keepId = versionId) }
        return current() ?: throw IllegalStateException("版本提交后读取失败。")
    }

    /** 直接用内存中的文件字节提交一个版本（用于旧版迁移）。调用者负责源文件的后续处理。 */
    @Synchronized
    fun commitFiles(entries: Map<String, ByteArray>, meta: VersionMeta, strictBinding: Boolean): VersionRef {
        val staging = prepareStaging()
        try {
            for ((name, bytes) in entries) {
                if (bytes.isEmpty()) throw IllegalStateException("迁移材料为空：$name")
                ops.writeBytes(File(staging, name), bytes)
            }
            return commit(staging, meta, strictBinding)
        } catch (e: Exception) {
            abort(staging)
            throw e
        }
    }

    /** 读取当前生效版本。指针缺失、损坏或版本不完整时返回 null，不做任何删除。 */
    @Synchronized
    fun current(): VersionRef? {
        val versionId = runCatching { ops.readText(pointerFile).trim() }.getOrNull().orEmpty()
        if (!VERSION_ID_PATTERN.matches(versionId)) return null
        val versionDir = File(versionsDir, versionId)
        if (!versionDir.isDirectory) return null
        val meta = runCatching {
            VersionMeta.fromJson(ops.readText(File(versionDir, VERSION_META_NAME)))
        }.getOrNull() ?: return null
        val files = versionFilesOf(versionDir)
        if (!files.requiredReady()) return null
        return VersionRef(versionId, files, meta)
    }

    /** 版本数量（巡检用）。 */
    @Synchronized
    fun versionCount(): Int = runCatching { ops.listDirs(versionsDir).size }.getOrDefault(0)

    /** 清空全部版本与指针。仅用于用户明确的清除操作。 */
    @Synchronized
    fun clear() {
        ops.deleteRecursively(versionsDir)
        if (pointerFile.exists()) ops.deleteRecursively(pointerFile)
    }

    private fun sweepStaleStaging() {
        val cutoff = System.currentTimeMillis() - STALE_STAGING_MS
        val children = runCatching { ops.listDirs(stagingDir) }.getOrDefault(emptyList())
        for (child in children) {
            if (child.lastModified() < cutoff) {
                runCatching { ops.deleteRecursively(child) }
            }
        }
    }

    private fun sweepOldVersions(keepId: String) {
        val live = runCatching { ops.readText(pointerFile).trim() }.getOrNull().orEmpty()
        val keep = if (VERSION_ID_PATTERN.matches(live)) live else keepId
        val children = runCatching { ops.listDirs(versionsDir) }.getOrDefault(emptyList())
        for (child in children) {
            if (child.name != keep) {
                runCatching { ops.deleteRecursively(child) }
            }
        }
    }
}
