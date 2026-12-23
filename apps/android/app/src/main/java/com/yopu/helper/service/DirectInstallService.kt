package com.yopu.helper.service

import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** Already-signed packages stay on the OS-verification path, without cloud signing. */
internal class DirectInstallService(
    private val snapshotDir: File,
    private val personalSession: suspend () -> String,
    private val install: suspend (target: String, path: String) -> String,
) {
    suspend fun run(target: String, source: File, expectedSha256: String?): String = withContext(Dispatchers.IO) {
        val identity = personalSession()
        check(identity.isNotBlank()) { "请先登录华为账号。" }
        check(target.isNotBlank()) { "请先确认目标设备。" }
        InstallInputSnapshot.capture(source,snapshotDir,expectedSha256).use { input ->
            currentCoroutineContext().ensureActive()
            check(identity == personalSession()) { "登录账号已变化，请重新确认。" }
            input.verify()
            install(target,input.file.absolutePath)
        }
    }
}
