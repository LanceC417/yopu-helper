package com.yopu.helper.service

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.security.MessageDigest
import java.util.UUID

/** Immutable bounded copy used for native parsing/signing, never a caller-owned live path. */
internal class InstallInputSnapshot private constructor(val file: File, val sha256: String) : AutoCloseable {
    fun verify() { check(sha256(file) == sha256) { "安装包在处理过程中发生变化，已停止安装。" } }
    override fun close() { file.delete() }
    companion object {
        // Direct install is streamed. Full re-signing still needs a bounded working set.
        const val MAX_BYTES = 500 * 1024 * 1024L
        const val MAX_SIGNING_BYTES = 100 * 1024 * 1024L
        fun sha256(file: File, limit: Long = MAX_BYTES): String {
            check(file.isFile && !Files.isSymbolicLink(file.toPath()) && file.length() in 1..limit) {
                "安装包或材料缺失、过大或为链接，请重新选择。"
            }
            val digest = MessageDigest.getInstance("SHA-256")
            readBounded(file, limit) { buffer, count -> digest.update(buffer, 0, count) }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        private inline fun readBounded(file: File, limit: Long, consume: (ByteArray, Int) -> Unit) {
            file.inputStream().use { input ->
                val buffer = ByteArray(128 * 1024)
                var total = 0L
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    check(total <= limit) { "文件超过大小限制。" }
                    consume(buffer, count)
                }
            }
        }

        fun capture(source: File, base: File, expectedSha256: String? = null): InstallInputSnapshot {
            val before = sha256(source)
            check(expectedSha256 == null || expectedSha256 == before) {
                "原安装包已变化，请重新选择并安装，不能沿用旧续签记录。"
            }
            check(base.isDirectory || base.mkdirs()) { "无法准备安装包快照。" }
            val output = File(base, "input-${UUID.randomUUID()}.hap")
            check(output.createNewFile()) { "无法创建安装包快照。" }
            try {
                FileOutputStream(output).use { stream ->
                    readBounded(source, MAX_BYTES) { buffer, count -> stream.write(buffer, 0, count) }
                    stream.fd.sync()
                }
                check(sha256(output) == before && sha256(source) == before) {
                    "安装包在复制时发生变化，请重新选择。"
                }
                return InstallInputSnapshot(output, before)
            } catch (e: Exception) {
                output.delete()
                throw e
            }
        }
    }
}
