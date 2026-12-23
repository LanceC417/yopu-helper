package com.yopu.helper.service

import com.yopu.helper.hdc.DeviceInfo
import com.yopu.helper.hdc.HdcClient
import com.yopu.helper.hdc.HdcException
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

/**
 * 第三轮独立验收的 Android 签名行为回归：
 * 旧版冷启动迁移边界、使用时的 Profile/证书重验、非破坏来源切换与账号归属隔离。
 * 只依赖正式 SigningService/MaterialVersions 实现和 hdc 接口替身，可在本地 JVM 重复运行。
 */
class Round3RegressionTest {
    @get:Rule val temp = TemporaryFolder()
    private val now = 1_800_000_000L
    private val lifetime = 86_400L

    private class FakeAuth : SigningAuth {
        val m = linkedMapOf<String, String>()
        val batchWrites = mutableListOf<Map<String, String>>()
        val failReadKeys = mutableSetOf<String>()
        @JvmField var authMode = AUTH_MODE_SERVICE_ACCOUNT
        @JvmField var appId = "1001"
        @JvmField var clientId = "client"
        var saKeyId = "KEY-1"
        var tokenFingerprint = ""
        var loggedIn = true
        var saConfigured = true
        var failProvision = false
        var certRequests = 0
        var profileRequests = 0
        var deviceRegistrations = 0
        companion object { @Volatile var onlineProfileExpiry = 0L }
        private var certSerial = 0
        override fun getMeta(key: String, fallback: String): String {
            if (key in failReadKeys) throw IllegalStateException("injected metadata read failure: $key")
            return m[key] ?: fallback
        }
        override fun setMeta(key: String, value: String) { m[key] = value }
        override fun setMetaBatch(values: Map<String, String>) {
            batchWrites.add(values.toMap())
            m.putAll(values)
        }
        override fun getAuthMode(): String = authMode
        override fun getClientId(): String = clientId
        override fun getServiceAccountKeyId(): String = saKeyId
        override fun authTokenFingerprint(): String = tokenFingerprint
        override fun getAppId(): String = appId
        override suspend fun requireHuaweiSession(): String {
            check(loggedIn)
            return "test-personal-session"
        }
        override fun isLoggedIn(): Boolean = loggedIn
        override fun isServiceAccountConfigured(): Boolean = saConfigured
        override suspend fun ensureToken() {}
        override suspend fun agcSend(method: String, path: String, body: String?): String = when {
            path.startsWith("/publish/v2/device/list") -> {
                JSONObject().put("deviceList", org.json.JSONArray().put(JSONObject().put("id", "DEV-1").put("udid", "UDID-1234567890"))).toString()
            }
            path == "/publish/v2/device" -> { deviceRegistrations++; "{}" }
            path == "/publish/v3/cert/list" -> "{\"ret\":{\"code\":0},\"certList\":[]}"
            path == "/publish/v3/cert" -> {
                certRequests++
                certSerial++
                val id = "CERT-$certSerial"
                JSONObject().put("certInfo", JSONObject().put("id", id).put("certDownloadUrl", "https://fake/cert/$id")).toString()
            }
            path == "/publish/v3/provision" -> {
                if (failProvision) throw AgcException("204144765", "模拟在线申请失败")
                profileRequests++
                JSONObject().put("provisionInfo", JSONObject().put("provisionDownloadUrl", "https://fake/profile/$profileRequests")).toString()
            }
            else -> throw IllegalStateException("unexpected AGC call: $method $path")
        }
        override suspend fun agcDownload(url: String, label: String): ByteArray = when {
            url.contains("/cert/") -> "ONLINE-CERT".toByteArray()
            url.contains("/profile/") -> "EXPIRY:$onlineProfileExpiry".toByteArray()
            else -> throw IllegalStateException("unexpected download: $url")
        }
    }

    private class FakeTransport : HdcClient {
        override val available = true
        var signCalls = 0
        var installCalls = 0
        var keypairCalls = 0
        var verifyCalls = 0
        var expiryCalls = 0
        var rejectVerify = false
        var deviceUdid = "UDID-1234567890"
        var bundleName = "com.example.app"
        var candidateVerifyCalls = 0
        var failCandidateAtCall = 0
        var afterSign: (String, String) -> Unit = { _, _ -> }
        var lastSignedPath: String? = null

        var onlineProfileExpiry: Long
            get() = FakeAuth.onlineProfileExpiry
            set(value) { FakeAuth.onlineProfileExpiry = value }
        val signedKeys = mutableListOf<String>()
        val signedCerts = mutableListOf<String>()
        val signedProfiles = mutableListOf<String>()
        override suspend fun connect(address: String) = DeviceInfo(address, "Pixel")
        override suspend fun install(target: String, hapPath: String): String { installCalls++; return "INSTALLED" }
        override suspend fun disconnect() {}
        override suspend fun udid(target: String): String = deviceUdid
        override suspend fun generateKeypair(keyPath: String, csrPath: String): String {
            keypairCalls++
            val id = keypairCalls
            File(keyPath).parentFile?.mkdirs()
            File(keyPath).writeText("ONLINE-KEY-$id")
            File(csrPath).writeText("ONLINE-CSR-$id")
            return "ONLINE-CSR-$id"
        }
        override suspend fun signHap(inputHap: String, outputHap: String, keyPath: String, certPath: String, profilePath: String): String {
            signCalls++
            signedKeys += File(keyPath).readText()
            signedCerts += File(certPath).readText()
            signedProfiles += File(profilePath).readText()
            File(outputHap).parentFile?.mkdirs()
            File(outputHap).writeText("SIGNED")
            lastSignedPath = outputHap
            afterSign(certPath,profilePath)
            return "signed"
        }
        override suspend fun hapBundleName(hapPath: String): String = bundleName
        override suspend fun importP12(p12Path: String, password: String, keyOut: String, certOut: String) {
            File(keyOut).parentFile?.mkdirs()
            File(keyOut).writeText("IMPORTED-KEY")
            File(certOut).writeText("IMPORTED-CERT")
        }
        override suspend fun profileExpiry(profilePath: String): Long {
            expiryCalls++
            val text = File(profilePath).readText()
            if (text == "CORRUPT") throw HdcException("无法解析 Profile 有效期。")
            if (text == "ZERO") return 0L
            if (!text.startsWith("EXPIRY:")) throw HdcException("无效的 Profile")
            return text.removePrefix("EXPIRY:").toLong()
        }
        override suspend fun verifyProfile(keyPath: String, certPath: String, profilePath: String) {
        check(File(profilePath).isFile)
    }
    override suspend fun verifyMaterial(keyPath: String, certPath: String) {
            verifyCalls++
            if (rejectVerify || File(keyPath).readText() == "BAD-KEY" || File(certPath).readText() == "BAD-CERT") {
                throw HdcException("签名材料校验失败。")
            }
        }
        override suspend fun verifyCandidate(keyPath: String, certPath: String, profilePath: String,
            bundleName: String, udid: String, approvedAcls: List<String>): CandidateProfileProof {
            candidateVerifyCalls++
            if (candidateVerifyCalls == failCandidateAtCall) throw HdcException("mock native CMS verification failed")
            val text = File(profilePath).readText()
            val expiry = text.removePrefix("EXPIRY:").toLong()
            val hash = java.security.MessageDigest.getInstance("SHA-256").digest(File(profilePath).readBytes())
                .joinToString("") { "%02x".format(it) }
            return CandidateProfileProof(expiry, expiry + 1000, hash, "1".repeat(64))
        }
        override suspend fun serviceAccountJwt(credentialJson: String): String = "jwt"
        override fun oauthStart(port: Int, callbackPath: String, expectedState: String) {}
        override fun oauthPoll(): String = ""
        override fun oauthStop() {}
    }

    /** 第一次启动在最后的 current 指针替换处失败，模拟写入中断；其他文件操作仍走真实实现。 */
    private class FailPointerMoveOps : FileOps by RealFileOps {
        var failEnabled = true
        var attempts = 0
        override fun moveFile(src: File, dst: File) {
            if (failEnabled && dst.name == "current" && src.name.startsWith("current.tmp")) {
                attempts++
                throw IOException("injected pointer move failure")
            }
            RealFileOps.moveFile(src, dst)
        }
    }

    private fun root(name: String): File = File(temp.root, name).also { it.mkdirs() }
    private fun file(root: File, path: String): File = File(root, path)
    private fun onlineStore(root: File) = MaterialVersions(File(root, "signing/online"))
    private fun importedStore(root: File) = MaterialVersions(File(root, "signing/imported"))

    private fun writeLegacy(
        root: File,
        key: String? = "LEGACY-KEY",
        cert: String? = "LEGACY-CERT",
        profile: String? = "EXPIRY:${now + lifetime}",
        csr: String? = "LEGACY-CSR",
    ) {
        val dir = File(root, "signing").apply { mkdirs() }
        if (key != null) File(dir, "key.pem").writeText(key)
        if (cert != null) File(dir, "cert.cer").writeText(cert)
        if (profile != null) File(dir, "profile.p7b").writeText(profile)
        if (csr != null) File(dir, "csr.pem").writeText(csr)
    }

    private fun seedKnown(auth: FakeAuth, source: String?, expiry: Long = now + lifetime) {
        if (source != null) auth.m[META_SOURCE] = source
        auth.m[META_PROFILE_EXPIRES_AT] = expiry.toString()
        auth.m[META_CERT_ID] = "legacy-cert"
        auth.m[META_PROFILE_BUNDLE] = "com.example.legacy"
        auth.m[META_PROFILE_UDID] = "LEGACY-UDID-0001"
        auth.m[META_PROFILE_VERIFIED] = "0"
    }

    private fun legacyFilesPresent(root: File): Boolean = listOf("key.pem", "cert.cer", "profile.p7b", "csr.pem")
        .any { file(root, "signing/$it").exists() }

    private fun snapshot(ref: VersionRef): List<String> = listOf(
        ref.versionId,
        ref.files.keyFile.readText(),
        ref.files.certFile.readText(),
        ref.files.profileFile.readText(),
        File(ref.files.dir, VERSION_META_NAME).readText(),
    )

    private suspend fun importProfile(service: SigningService, root: File, profileText: String) {
        val p12 = File(root, "input.p12").apply { writeText("P12") }
        val p7b = File(root, "input.p7b").apply { writeText(profileText) }
        service.importMaterials(p12.absolutePath, "password", p7b.absolutePath)
    }

    private suspend fun sign(service: SigningService): SignResult {
        val hap = File(temp.root, "input.hap").apply { writeText("HAP") }
        return service.signAndInstall("D1", "Pixel", hap.absolutePath, "input.hap") { _, _ -> }
    }

    private fun errorOf(block: suspend () -> Any?): Throwable? = runBlocking { runCatching { block() }.exceptionOrNull() }

    @Test
    fun signOutBlocksBothOnlineAndImportedMaterialsBeforeAnySideEffect() = runBlocking {
        for (imported in listOf(false, true)) {
            val root = root("logged-out-$imported")
            val auth = FakeAuth()
            val transport = FakeTransport()
            val service = SigningService(root, transport, auth, { now })
            if (imported) importProfile(service, root, "EXPIRY:${now + lifetime}")
            val before = auth.m.toMap()
            auth.loggedIn = false
            assertTrue(runCatching { sign(service) }.isFailure)
            assertEquals(before, auth.m)
            assertEquals(0, auth.deviceRegistrations)
            assertEquals(0, auth.certRequests)
            assertEquals(0, auth.profileRequests)
            assertEquals(0, transport.signCalls)
            assertEquals(0, transport.installCalls)
            assertFalse(File(root, "install-inputs").exists())
        }
    }

    @Test
    fun publicRenewEntryRejectsChangedOriginalOrAuthorizationBeforeCloudOrInstall() = runBlocking {
        val root=root("renew-input-binding");val auth=FakeAuth();val ts=FakeTransport()
        FakeAuth.onlineProfileExpiry=now+lifetime
        val service=SigningService(root,ts,auth,{now})
        val hap=File(root,"original.hap").apply{writeText("ORIGINAL-HAP")}
        val first=service.signAndInstall("D1","Pixel",hap.absolutePath,hap.name){_,_->}
        assertTrue(first.inputSha256.matches(Regex("[a-f0-9]{64}")))
        assertTrue(first.principalSha256.matches(Regex("[a-f0-9]{64}")))
        val certPosts=auth.certRequests;val profilePosts=auth.profileRequests
        hap.writeText("DIFFERENT-HAP")
        assertNotNull(runCatching {
            service.signAndInstall("D1","Pixel",hap.absolutePath,hap.name,expectedInputSha256=first.inputSha256,expectedPrincipalSha256=first.principalSha256){_,_->}
        }.exceptionOrNull())
        hap.writeText("ORIGINAL-HAP");auth.saKeyId="OTHER-KEY"
        assertNotNull(runCatching {
            service.signAndInstall("D1","Pixel",hap.absolutePath,hap.name,expectedInputSha256=first.inputSha256,expectedPrincipalSha256=first.principalSha256){_,_->}
        }.exceptionOrNull())
        assertEquals(certPosts,auth.certRequests);assertEquals(profilePosts,auth.profileRequests)
        assertEquals(1,ts.signCalls);assertEquals(1,ts.installCalls)
        assertTrue(File(root,"install-inputs").listFiles().orEmpty().isEmpty())
    }

    @Test
    fun publicInstallEntryReportsSafeOrderedStagesAndNeverFinishesOnNativeRejection() = runBlocking {
        for (reject in listOf(false, true)) {
            val root = root("stage-" + reject)
            val auth = FakeAuth()
            val ts = FakeTransport()
            val service = SigningService(root, ts, auth, { now })
            importProfile(service, root, "EXPIRY:${now + lifetime}")
            val hap = File(root, "public-input.hap").apply { writeText("HAP") }
            val events = mutableListOf<String>()
            ts.rejectVerify = reject
            val failure = runCatching {
                service.signAndInstall("D1", "Pixel", hap.absolutePath, hap.name) { event, detail ->
                    if (event in setOf("verifying_materials", "installing", "installed")) assertEquals("", detail)
                    events.add(event)
                }
            }.exceptionOrNull()
            if (reject) {
                assertNotNull(failure)
                assertFalse(events.contains("installing"));assertFalse(events.contains("installed"))
                assertEquals(0,ts.installCalls)
            } else {
                assertNull(failure)
                assertTrue(events.indexOf("parsing_bundle") < events.indexOf("verifying_materials"))
                assertTrue(events.indexOf("verifying_materials") < events.indexOf("signing"))
                assertTrue(events.indexOf("signed") < events.indexOf("installing"))
                assertTrue(events.indexOf("installing") < events.indexOf("installed"))
                assertEquals(1,ts.installCalls)
            }
        }
    }

    @Test
    fun legacyImportedIsMigratedBeforeFirstReadAndPreservesSourceAndExpiry() = runBlocking {
        val root = root("legacy-imported")
        val auth = FakeAuth()
        seedKnown(auth, SOURCE_IMPORTED)
        writeLegacy(root)
        val beforeMeta = auth.m.toMap()
        val ts = FakeTransport()
        val service = SigningService(root, ts, auth, { now })
        assertEquals(beforeMeta, auth.m)
        assertEquals(SOURCE_IMPORTED, auth.m[META_SOURCE])
        assertEquals((now + lifetime).toString(), auth.m[META_PROFILE_EXPIRES_AT])
        assertTrue(service.isImportedReady())
        assertFalse(service.isOnlineReady())
        assertEquals(SOURCE_IMPORTED, service.activeSigningSource())
        assertEquals(now + lifetime, service.profileExpiresAt())
        assertEquals(now + lifetime, service.importedProfileExpiresAt())
        assertEquals(SOURCE_IMPORTED, service.currentSource())
        assertFalse(legacyFilesPresent(root))
        assertNull(onlineStore(root).current())
        val migrated = requireNotNull(importedStore(root).current())
        assertEquals(1, importedStore(root).versionCount())
        assertEquals("LEGACY-KEY", migrated.files.keyFile.readText())
        assertEquals("LEGACY-CERT", migrated.files.certFile.readText())
        assertEquals("LEGACY-CSR", migrated.files.csrFile.readText())
        assertEquals(now + lifetime, migrated.meta.expiresAt)
        assertEquals("sa:KEY-1", migrated.meta.principal)
        assertEquals(beforeMeta, auth.m)
    }

    @Test
    fun legacyOnlineIsMigratedWithoutEndorsingCurrentPrincipalAndNeverUsedAsCache() = runBlocking {
        val root = root("legacy-online")
        val auth = FakeAuth()
        seedKnown(auth, SOURCE_ONLINE)
        writeLegacy(root)
        val beforeMeta = auth.m.toMap()
        val ts = FakeTransport()
        val service = SigningService(root, ts, auth, { now })
        assertEquals(beforeMeta, auth.m)
        assertFalse(service.isOnlineReady())
        assertFalse(service.isImportedReady())
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertEquals(now + lifetime, service.profileExpiresAt())
        assertFalse(legacyFilesPresent(root))
        val migrated = requireNotNull(onlineStore(root).current())
        assertEquals("", migrated.meta.principal)
        assertEquals("", migrated.meta.appId)
        assertEquals("LEGACY-KEY", migrated.files.keyFile.readText())
        // 连续重启仍不把无归属旧件算作当前账号缓存，也不改旧展示元数据。
        val restarted = SigningService(root, ts, auth, { now })
        assertFalse(restarted.isOnlineReady())
        assertEquals(1, onlineStore(root).versionCount())
        assertEquals(beforeMeta, auth.m)
        // 即使仍是原 KEY-1，实际签名也必须重新申请，不能使用旧无归属私钥。
        ts.onlineProfileExpiry = now + 2 * lifetime
        val result = sign(restarted)
        assertEquals(1, ts.keypairCalls)
        assertEquals(1, ts.signCalls)
        assertEquals(listOf("ONLINE-KEY-1"), ts.signedKeys)
        assertEquals(1, auth.certRequests)
        assertEquals(now + 2 * lifetime, result.expiresAt)
        val fresh = requireNotNull(onlineStore(root).current())
        assertEquals("sa:KEY-1", fresh.meta.principal)
        assertEquals("1001", fresh.meta.appId)
        assertEquals("ONLINE-CERT", fresh.files.certFile.readText())
    }

    @Test
    fun unknownSourceLegacyControlKeepsMetadataAndFilesAcrossReadsAndRestarts() {
        val root = root("legacy-unknown")
        val auth = FakeAuth()
        seedKnown(auth, null)
        writeLegacy(root)
        val beforeMeta = auth.m.toMap()
        val ts = FakeTransport()
        val first = SigningService(root, ts, auth, { now })
        assertFalse(first.isImportedReady())
        assertFalse(first.isOnlineReady())
        assertNull(first.activeSigningSource())
        assertEquals(now + lifetime, first.profileExpiresAt())
        val second = SigningService(root, ts, auth, { now })
        assertFalse(second.isImportedReady())
        assertFalse(second.isOnlineReady())
        assertTrue(legacyFilesPresent(root))
        assertEquals("LEGACY-KEY", file(root, "signing/key.pem").readText())
        assertEquals("LEGACY-CERT", file(root, "signing/cert.cer").readText())
        assertEquals("EXPIRY:${now + lifetime}", file(root, "signing/profile.p7b").readText())
        assertEquals("LEGACY-CSR", file(root, "signing/csr.pem").readText())
        assertEquals(beforeMeta, auth.m)
        assertTrue(auth.batchWrites.isEmpty())
        assertNull(onlineStore(root).current())
        assertNull(importedStore(root).current())
    }

    @Test
    fun incompleteLegacyRetainsMetadataAndMigratesAfterRestartWithRestoredProfile() {
        val root = root("legacy-incomplete")
        val auth = FakeAuth()
        seedKnown(auth, SOURCE_IMPORTED)
        writeLegacy(root, profile = null)
        val beforeMeta = auth.m.toMap()
        val ts = FakeTransport()
        val first = SigningService(root, ts, auth, { now })
        assertFalse(first.isImportedReady())
        assertFalse(first.isOnlineReady())
        assertNull(importedStore(root).current())
        assertTrue(file(root, "signing/key.pem").isFile)
        assertTrue(file(root, "signing/cert.cer").isFile)
        assertEquals(beforeMeta, auth.m)
        assertTrue(auth.batchWrites.isEmpty())
        file(root, "signing/profile.p7b").writeText("EXPIRY:${now + lifetime}")
        val retry = SigningService(root, ts, auth, { now })
        assertTrue(retry.isImportedReady())
        assertFalse(retry.isOnlineReady())
        assertFalse(legacyFilesPresent(root))
        assertEquals(beforeMeta, auth.m)
        assertEquals(1, importedStore(root).versionCount())
        assertEquals("LEGACY-KEY", requireNotNull(importedStore(root).current()).files.keyFile.readText())
    }

    @Test
    fun interruptedMigrationKeepsLegacyAndMetadataThenRetriesOnRestart() {
        val root = root("legacy-interrupted")
        val auth = FakeAuth()
        seedKnown(auth, SOURCE_IMPORTED)
        writeLegacy(root)
        val beforeMeta = auth.m.toMap()
        val ts = FakeTransport()
        val ops = FailPointerMoveOps()
        val interrupted = SigningService(root, ts, auth, { now }, ops)
        assertEquals(1, ops.attempts)
        assertFalse(interrupted.isImportedReady())
        assertEquals(2, ops.attempts)
        assertNull(importedStore(root).current())
        assertEquals(0, importedStore(root).versionCount())
        assertTrue(legacyFilesPresent(root))
        assertEquals("LEGACY-KEY", file(root, "signing/key.pem").readText())
        assertEquals("LEGACY-CERT", file(root, "signing/cert.cer").readText())
        assertEquals("EXPIRY:${now + lifetime}", file(root, "signing/profile.p7b").readText())
        assertEquals(beforeMeta, auth.m)
        assertTrue(auth.batchWrites.isEmpty())
        ops.failEnabled = false
        val retry = SigningService(root, ts, auth, { now })
        assertTrue(retry.isImportedReady())
        assertFalse(legacyFilesPresent(root))
        assertEquals(beforeMeta, auth.m)
        assertEquals(1, importedStore(root).versionCount())
        assertEquals("LEGACY-KEY", requireNotNull(importedStore(root).current()).files.keyFile.readText())
    }

    @Test
    fun metadataReadFailureKeepsLegacyThenRetriesOnRestart() {
        val root = root("legacy-read-failure")
        val auth = FakeAuth()
        seedKnown(auth, SOURCE_IMPORTED)
        writeLegacy(root)
        val beforeMeta = auth.m.toMap()
        auth.failReadKeys.add(META_PROFILE_EXPIRES_AT)
        val ts = FakeTransport()
        val first = SigningService(root, ts, auth, { now })
        assertFalse(first.isImportedReady())
        assertNull(importedStore(root).current())
        assertTrue(legacyFilesPresent(root))
        assertEquals(beforeMeta, auth.m)
        assertTrue(auth.batchWrites.isEmpty())
        auth.failReadKeys.clear()
        val retry = SigningService(root, ts, auth, { now })
        assertTrue(retry.isImportedReady())
        assertEquals(beforeMeta, auth.m)
        assertFalse(legacyFilesPresent(root))
        assertEquals(1, importedStore(root).versionCount())
    }

    @Test
    fun successfulImportedMigrationIsIdempotentAcrossConsecutiveStarts() {
        val root = root("legacy-twice")
        val auth = FakeAuth()
        seedKnown(auth, SOURCE_IMPORTED)
        writeLegacy(root)
        val beforeMeta = auth.m.toMap()
        val ts = FakeTransport()
        val first = SigningService(root, ts, auth, { now })
        val second = SigningService(root, ts, auth, { now })
        assertTrue(first.isImportedReady())
        assertTrue(second.isImportedReady())
        assertFalse(second.isOnlineReady())
        assertEquals(1, importedStore(root).versionCount())
        assertEquals(0, onlineStore(root).versionCount())
        assertEquals(beforeMeta, auth.m)
        assertFalse(legacyFilesPresent(root))
        assertTrue(auth.batchWrites.isEmpty())
    }

    @Test
    fun importedMaterialValidJustBeforeBoundarySignsOnceWithoutChangingMaterial() = runBlocking {
        val root = root("import-valid")
        var clock = now
        val auth = FakeAuth()
        val ts = FakeTransport()
        val service = SigningService(root, ts, auth, { clock })
        val expiry = now + lifetime
        importProfile(service, root, "EXPIRY:$expiry")
        val before = snapshot(requireNotNull(importedStore(root).current()))
        val beforeMeta = auth.m.toMap()
        clock = expiry - 1
        val result = sign(service)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals(expiry, result.expiresAt)
        assertEquals(listOf("IMPORTED-KEY"), ts.signedKeys)
        assertEquals(listOf("IMPORTED-CERT"), ts.signedCerts)
        assertEquals(listOf("EXPIRY:$expiry"), ts.signedProfiles)
        assertEquals(before, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(beforeMeta, auth.m)
        assertTrue(ts.verifyCalls >= 2)
        assertTrue(ts.expiryCalls >= 2)
    }

    @Test
    fun importedProfileAtExactBoundaryAndAfterExpiryFailsBeforeSigning() = runBlocking {
        for ((label, delta) in listOf("boundary" to lifetime, "past" to lifetime + 30)) {
            val root = root("import-expired-$label")
            var clock = now
            val auth = FakeAuth()
            val ts = FakeTransport()
            val service = SigningService(root, ts, auth, { clock })
            val expiry = now + lifetime
            importProfile(service, root, "EXPIRY:$expiry")
            val before = snapshot(requireNotNull(importedStore(root).current()))
            val beforeMeta = auth.m.toMap()
            ts.signCalls = 0; ts.installCalls = 0
            clock = now + delta
            val error = runCatching { sign(service) }.exceptionOrNull()
            assertTrue(label, error is IllegalStateException)
            assertEquals("导入的 Profile 已过期，请重新导入。", error?.message)
            assertEquals(label, 0, ts.signCalls)
            assertEquals(label, 0, ts.installCalls)
            assertEquals(label, before, snapshot(requireNotNull(importedStore(root).current())))
            assertEquals(label, beforeMeta, auth.m)
            assertEquals(label, 1, importedStore(root).versionCount())
        }
    }

    @Test
    fun importedDamagedProfileFailsBeforeSigningAndKeepsBytes() = runBlocking {
        for ((label, damage) in listOf("unparseable" to "CORRUPT", "zero" to "ZERO")) {
            val root = root("import-damaged-$label")
            val auth = FakeAuth()
            val ts = FakeTransport()
            val service = SigningService(root, ts, auth, { now })
            importProfile(service, root, "EXPIRY:${now + lifetime}")
            val ref = requireNotNull(importedStore(root).current())
            ref.files.profileFile.writeText(damage)
            val before = snapshot(ref)
            val beforeMeta = auth.m.toMap()
            ts.signCalls = 0; ts.installCalls = 0
            val error = runCatching { sign(service) }.exceptionOrNull()
            assertTrue(label, error is IllegalStateException)
            assertEquals("无法读取导入的 Profile，请重新导入。", error?.message)
            assertEquals(label, 0, ts.signCalls)
            assertEquals(label, 0, ts.installCalls)
            assertEquals(label, before, snapshot(requireNotNull(importedStore(root).current())))
            assertEquals(label, damage, ref.files.profileFile.readText())
            assertEquals(label, beforeMeta, auth.m)
        }
    }

    @Test
    fun importedProfileWhoseParsedExpiryIsEarlierThanMetadataIsRejected() = runBlocking {
        val root = root("import-stale-meta")
        var clock = now
        val auth = FakeAuth()
        val ts = FakeTransport()
        val service = SigningService(root, ts, auth, { clock })
        val future = now + lifetime
        importProfile(service, root, "EXPIRY:$future")
        val ref = requireNotNull(importedStore(root).current())
        ref.files.profileFile.writeText("EXPIRY:${now + 10}")
        val before = snapshot(ref)
        ts.signCalls = 0; ts.installCalls = 0
        clock = now + 10
        val error = runCatching { sign(service) }.exceptionOrNull()
        assertEquals("导入的 Profile 已过期，请重新导入。", error?.message)
        assertEquals(0, ts.signCalls)
        assertEquals(0, ts.installCalls)
        assertEquals(before, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(future.toString(), auth.m[META_PROFILE_EXPIRES_AT])
    }

    @Test
    fun importedMaterialBindingFailureIsReportedInChineseWithoutSigningOrInstall() = runBlocking {
        val root = root("import-bad-binding")
        val auth = FakeAuth()
        val ts = FakeTransport()
        val service = SigningService(root, ts, auth, { now })
        importProfile(service, root, "EXPIRY:${now + lifetime}")
        val before = snapshot(requireNotNull(importedStore(root).current()))
        ts.signCalls = 0; ts.installCalls = 0
        ts.rejectVerify = true
        val error = runCatching { sign(service) }.exceptionOrNull()
        assertTrue(error is IllegalStateException)
        assertEquals("导入的签名材料校验失败，请重新导入。", error?.message)
        assertEquals(0, ts.signCalls)
        assertEquals(0, ts.installCalls)
        assertEquals(before, snapshot(requireNotNull(importedStore(root).current())))
    }

    private suspend fun freshOnline(
        name: String,
        setClock: (Long) -> Unit,
    ): Triple<File, FakeTransport, SigningService> {
        val root = root(name)
        val auth = FakeAuth()
        authByRoot[root.absolutePath] = auth
        auth.m[META_SOURCE] = SOURCE_ONLINE
        val ts = FakeTransport()
        ts.onlineProfileExpiry = now + lifetime
        setClock(now)
        val service = SigningService(root, ts, auth, { onlineClock })
        val result = sign(service)
        assertEquals(now + lifetime, result.expiresAt)
        assertTrue(service.isOnlineReady())
        ts.signCalls = 0; ts.installCalls = 0
        ts.signedKeys.clear(); ts.signedCerts.clear(); ts.signedProfiles.clear()
        return Triple(root, ts, service)
    }

    private var onlineClock: Long = 0L

    @Test
    fun ownedOnlineCacheValidJustBeforeBoundaryIsReusedWithoutNetworkOrMaterialChange() = runBlocking {
        val (root, ts, service) = freshOnline("online-valid") { onlineClock = it }
        val auth = authByRoot.getValue(root.absolutePath)
        val before = snapshot(requireNotNull(onlineStore(root).current()))
        val beforeMeta = auth.m.toMap()
        val certs = auth.certRequests
        val profiles = auth.profileRequests
        val keypairs = ts.keypairCalls
        onlineClock = now + lifetime - 1
        val result = sign(service)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals(now + lifetime, result.expiresAt)
        assertEquals(listOf("ONLINE-KEY-1"), ts.signedKeys)
        assertEquals(listOf("ONLINE-CERT"), ts.signedCerts)
        assertEquals(certs, auth.certRequests)
        assertEquals(profiles, auth.profileRequests)
        assertEquals(keypairs, ts.keypairCalls)
        assertEquals(before, snapshot(requireNotNull(onlineStore(root).current())))
        assertEquals(beforeMeta, auth.m)
    }

    private val authByRoot = mutableMapOf<String, FakeAuth>()

    @Test
    fun ownedOnlineCacheAtBoundaryAndPastExpiryFailsBeforeSigningOrNetwork() = runBlocking {
        for ((label, delta) in listOf("boundary" to lifetime, "past" to lifetime + 60)) {
            val (root, ts, service) = freshOnline("online-$label") { onlineClock = it }
            val auth = authByRoot.getValue(root.absolutePath)
            val before = snapshot(requireNotNull(onlineStore(root).current()))
            val beforeMeta = auth.m.toMap()
            val certs = auth.certRequests
            val profiles = auth.profileRequests
            val keypairs = ts.keypairCalls
            onlineClock = now + delta
            val error = runCatching { sign(service) }.exceptionOrNull()
            assertTrue(label, error is IllegalStateException)
            assertEquals("在线缓存的 Profile 已过期，请重新申请。", error?.message)
            assertEquals(label, 0, ts.signCalls)
            assertEquals(label, 0, ts.installCalls)
            assertEquals(label, certs, auth.certRequests)
            assertEquals(label, profiles, auth.profileRequests)
            assertEquals(label, keypairs, ts.keypairCalls)
            assertEquals(label, before, snapshot(requireNotNull(onlineStore(root).current())))
            assertEquals(label, beforeMeta, auth.m)
        }
    }

    @Test
    fun damagedOnlineCacheProfileFailsBeforeSigningOrNetwork() = runBlocking {
        val (root, ts, service) = freshOnline("online-damaged") { onlineClock = it }
        val auth = authByRoot.getValue(root.absolutePath)
        val ref = requireNotNull(onlineStore(root).current())
        ref.files.profileFile.writeText("CORRUPT")
        val before = snapshot(ref)
        val certs = auth.certRequests
        val profiles = auth.profileRequests
        val error = runCatching { sign(service) }.exceptionOrNull()
        assertEquals("无法读取在线缓存的 Profile，请重新申请。", error?.message)
        assertEquals(0, ts.signCalls)
        assertEquals(0, ts.installCalls)
        assertEquals(certs, auth.certRequests)
        assertEquals(profiles, auth.profileRequests)
        assertEquals(before, snapshot(requireNotNull(onlineStore(root).current())))
        assertEquals("CORRUPT", ref.files.profileFile.readText())
    }

    @Test
    fun onlineCacheProfileWhoseParsedExpiryPassedFailsEvenIfMetadataIsFuture() = runBlocking {
        val (root, ts, service) = freshOnline("online-stale-meta") { onlineClock = it }
        val auth = authByRoot.getValue(root.absolutePath)
        val ref = requireNotNull(onlineStore(root).current())
        ref.files.profileFile.writeText("EXPIRY:${now + 10}")
        val before = snapshot(ref)
        val certs = auth.certRequests
        val profiles = auth.profileRequests
        onlineClock = now + 10
        val error = runCatching { sign(service) }.exceptionOrNull()
        assertEquals("在线缓存的 Profile 已过期，请重新申请。", error?.message)
        assertEquals(0, ts.signCalls)
        assertEquals(0, ts.installCalls)
        assertEquals(certs, auth.certRequests)
        assertEquals(profiles, auth.profileRequests)
        assertEquals(before, snapshot(requireNotNull(onlineStore(root).current())))
        assertEquals((now + lifetime).toString(), auth.m[META_PROFILE_EXPIRES_AT])
    }

    @Test
    fun onlineCacheBindingFailureIsReportedInChineseWithoutSigningOrNetwork() = runBlocking {
        val (root, ts, service) = freshOnline("online-bad-binding") { onlineClock = it }
        val auth = authByRoot.getValue(root.absolutePath)
        val before = snapshot(requireNotNull(onlineStore(root).current()))
        val certs = auth.certRequests
        val profiles = auth.profileRequests
        ts.rejectVerify = true
        val error = runCatching { sign(service) }.exceptionOrNull()
        assertTrue(error is IllegalStateException)
        assertEquals("在线缓存的签名材料校验失败，请重新申请。", error?.message)
        assertEquals(0, ts.signCalls)
        assertEquals(0, ts.installCalls)
        assertEquals(certs, auth.certRequests)
        assertEquals(profiles, auth.profileRequests)
        assertEquals(before, snapshot(requireNotNull(onlineStore(root).current())))
    }

    @Test
    fun accountSwitchAfterUpgradeDoesNotReuseOnlineMaterialOwnedByPreviousPrincipal() = runBlocking {
        val root = root("account-switch")
        val auth = FakeAuth()
        auth.m[META_SOURCE] = SOURCE_ONLINE
        val ts = FakeTransport()
        ts.onlineProfileExpiry = now + lifetime
        val serviceA = SigningService(root, ts, auth, { now })
        sign(serviceA)
        val refA = requireNotNull(onlineStore(root).current())
        assertEquals("sa:KEY-1", refA.meta.principal)
        assertEquals("1001", refA.meta.appId)
        assertEquals(1, ts.keypairCalls)
        assertTrue(serviceA.isOnlineReady())
        auth.saKeyId = "KEY-2"
        val serviceB = SigningService(root, ts, auth, { now })
        assertFalse(serviceB.isOnlineReady())
        assertFalse(serviceB.isImportedReady())
        assertEquals(SOURCE_ONLINE, serviceB.activeSigningSource())
        ts.signCalls = 0; ts.installCalls = 0
        ts.signedKeys.clear(); ts.signedCerts.clear(); ts.signedProfiles.clear()
        val result = sign(serviceB)
        assertEquals(2, ts.keypairCalls)
        assertEquals(2, auth.certRequests)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals("ONLINE-KEY-2", ts.signedKeys.single())
        assertEquals("ONLINE-CERT", ts.signedCerts.single())
        assertEquals(now + lifetime, result.expiresAt)
        val refB = requireNotNull(onlineStore(root).current())
        assertNotEquals(refA.versionId, refB.versionId)
        assertEquals("sa:KEY-2", refB.meta.principal)
        assertEquals("1001", refB.meta.appId)
        assertEquals("CERT-2", refB.meta.certId)
        assertTrue(serviceB.isOnlineReady())
        auth.saKeyId = "KEY-1"
        assertFalse(serviceB.isOnlineReady())
    }

    @Test
    fun importedOnlyUserCanSelectOnlineApplyAndRetainImportedMaterial() = runBlocking {
        val root = root("switch-first-online")
        val auth = FakeAuth()
        val ts = FakeTransport()
        val importedExpiry = now + lifetime
        val onlineExpiry = now + 2 * lifetime
        ts.onlineProfileExpiry = onlineExpiry
        val service = SigningService(root, ts, auth, { now })
        importProfile(service, root, "EXPIRY:$importedExpiry")
        val importedBefore = snapshot(requireNotNull(importedStore(root).current()))
        assertTrue(service.isImportedReady())
        assertFalse(service.isOnlineReady())
        assertEquals(SOURCE_IMPORTED, service.activeSigningSource())
        service.switchToOnline()
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertEquals(SOURCE_ONLINE, service.currentSource())
        assertTrue(service.isImportedReady())
        assertFalse(service.isOnlineReady())
        assertEquals(0L, service.profileExpiresAt())
        assertEquals(importedExpiry, service.importedProfileExpiresAt())
        assertEquals(SOURCE_ONLINE, auth.m[META_SOURCE])
        assertEquals("0", auth.m[META_PROFILE_EXPIRES_AT])
        // 与 SettingsScreen 的显式来源按钮条件一致：在线待申请时仍提供切回导入。
        val importedReady = service.isImportedReady()
        val activeSource = service.activeSigningSource() ?: ""
        assertTrue(importedReady && activeSource != SOURCE_IMPORTED)
        assertFalse(activeSource == SOURCE_IMPORTED)
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(0, onlineStore(root).versionCount())
        val result = sign(service)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals(1, ts.keypairCalls)
        assertEquals(1, auth.certRequests)
        assertEquals(1, auth.profileRequests)
        assertEquals(onlineExpiry, result.expiresAt)
        assertEquals(listOf("ONLINE-KEY-1"), ts.signedKeys)
        assertEquals(listOf("ONLINE-CERT"), ts.signedCerts)
        assertEquals(listOf("EXPIRY:$onlineExpiry"), ts.signedProfiles)
        assertTrue(service.isOnlineReady())
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertEquals(onlineExpiry, service.profileExpiresAt())
        assertEquals(importedExpiry, service.importedProfileExpiresAt())
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(1, importedStore(root).versionCount())
        assertEquals(1, onlineStore(root).versionCount())
    }

    @Test
    fun onlineApplicationFailureKeepsImportedThenExplicitFallbackSignsOffline() = runBlocking {
        val root = root("switch-failure-fallback")
        val auth = FakeAuth()
        val ts = FakeTransport()
        val importedExpiry = now + lifetime
        ts.onlineProfileExpiry = now + 2 * lifetime
        val service = SigningService(root, ts, auth, { now })
        importProfile(service, root, "EXPIRY:$importedExpiry")
        val importedBefore = snapshot(requireNotNull(importedStore(root).current()))
        service.switchToOnline()
        auth.failProvision = true
        val error = runCatching { sign(service) }.exceptionOrNull()
        assertTrue(error is AgcException)
        assertEquals("模拟在线申请失败", error?.message)
        assertEquals(0, ts.signCalls)
        assertEquals(0, ts.installCalls)
        assertNull(onlineStore(root).current())
        assertEquals(0, onlineStore(root).versionCount())
        assertTrue(service.isImportedReady())
        assertFalse(service.isOnlineReady())
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(importedExpiry, service.importedProfileExpiresAt())
        service.switchToImported()
        assertEquals(SOURCE_IMPORTED, service.activeSigningSource())
        assertEquals(SOURCE_IMPORTED, service.currentSource())
        assertEquals(importedExpiry, service.profileExpiresAt())
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        val certs = auth.certRequests
        val profiles = auth.profileRequests
        val keypairs = ts.keypairCalls
        val result = sign(service)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals(certs, auth.certRequests)
        assertEquals(profiles, auth.profileRequests)
        assertEquals(keypairs, ts.keypairCalls)
        assertEquals(importedExpiry, result.expiresAt)
        assertEquals(listOf("IMPORTED-KEY"), ts.signedKeys)
        assertEquals(listOf("IMPORTED-CERT"), ts.signedCerts)
        assertEquals(listOf("EXPIRY:$importedExpiry"), ts.signedProfiles)
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(SOURCE_IMPORTED, auth.m[META_SOURCE])
        assertEquals(importedExpiry.toString(), auth.m[META_PROFILE_EXPIRES_AT])
    }

    @Test
    fun switchingBackToOnlineNeedsNoOldOnlineCacheAndNeverDeletesEitherKind() = runBlocking {
        val root = root("switch-roundtrip")
        val auth = FakeAuth()
        val ts = FakeTransport()
        val importedExpiry = now + lifetime
        val onlineExpiry = now + 2 * lifetime
        ts.onlineProfileExpiry = onlineExpiry
        val service = SigningService(root, ts, auth, { now })
        importProfile(service, root, "EXPIRY:$importedExpiry")
        val importedBefore = snapshot(requireNotNull(importedStore(root).current()))
        service.switchToOnline()
        sign(service)
        val onlineBefore = snapshot(requireNotNull(onlineStore(root).current()))
        assertEquals(1, ts.signCalls)
        assertEquals(1, importedStore(root).versionCount())
        assertEquals(1, onlineStore(root).versionCount())
        service.switchToImported()
        assertEquals(SOURCE_IMPORTED, service.activeSigningSource())
        assertTrue(service.isOnlineReady())
        assertTrue(service.isImportedReady())
        assertEquals(importedExpiry, service.profileExpiresAt())
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(onlineBefore, snapshot(requireNotNull(onlineStore(root).current())))
        service.clearOnlineCache()
        assertNull(onlineStore(root).current())
        assertEquals(0, onlineStore(root).versionCount())
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(SOURCE_IMPORTED, service.activeSigningSource())
        service.switchToOnline()
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertEquals(0L, service.profileExpiresAt())
        assertEquals(importedExpiry, service.importedProfileExpiresAt())
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        ts.signCalls = 0; ts.installCalls = 0
        ts.signedKeys.clear(); ts.signedCerts.clear(); ts.signedProfiles.clear()
        val result = sign(service)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals(2, ts.keypairCalls)
        assertEquals(2, auth.certRequests)
        assertEquals(2, auth.profileRequests)
        assertEquals(onlineExpiry, result.expiresAt)
        assertEquals(listOf("ONLINE-KEY-2"), ts.signedKeys)
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(1, importedStore(root).versionCount())
        assertEquals(1, onlineStore(root).versionCount())
        assertTrue(service.isOnlineReady())
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertEquals(onlineExpiry, service.profileExpiresAt())
        assertEquals(importedExpiry, service.importedProfileExpiresAt())
    }

    @Test
    fun clearingImportedKeepsOwnedOnlineAndAllowsFallbackSigningFromCache() = runBlocking {
        val root = root("clear-imported-fallback")
        val auth = FakeAuth()
        val ts = FakeTransport()
        val importedExpiry = now + lifetime
        val onlineExpiry = now + 2 * lifetime
        ts.onlineProfileExpiry = onlineExpiry
        val service = SigningService(root, ts, auth, { now })
        importProfile(service, root, "EXPIRY:$importedExpiry")
        service.switchToOnline()
        sign(service)
        val onlineBefore = snapshot(requireNotNull(onlineStore(root).current()))
        service.switchToImported()
        assertEquals(SOURCE_IMPORTED, service.activeSigningSource())
        service.clearImported()
        assertNull(importedStore(root).current())
        assertEquals(0, importedStore(root).versionCount())
        assertTrue(service.isImportedReady() == false)
        assertTrue(service.isOnlineReady())
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertEquals(SOURCE_ONLINE, service.currentSource())
        assertEquals(onlineExpiry, service.profileExpiresAt())
        assertEquals(0L, service.importedProfileExpiresAt())
        assertEquals(onlineBefore, snapshot(requireNotNull(onlineStore(root).current())))
        assertEquals(SOURCE_ONLINE, auth.m[META_SOURCE])
        assertEquals(onlineExpiry.toString(), auth.m[META_PROFILE_EXPIRES_AT])
        ts.signCalls = 0; ts.installCalls = 0
        ts.signedKeys.clear(); ts.signedCerts.clear(); ts.signedProfiles.clear()
        val keypairs = ts.keypairCalls
        val certs = auth.certRequests
        val profiles = auth.profileRequests
        val result = sign(service)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals(keypairs, ts.keypairCalls)
        assertEquals(certs, auth.certRequests)
        assertEquals(profiles, auth.profileRequests)
        assertEquals(onlineExpiry, result.expiresAt)
        assertEquals(listOf("ONLINE-KEY-1"), ts.signedKeys)
        assertEquals(onlineBefore, snapshot(requireNotNull(onlineStore(root).current())))
        assertEquals(1, onlineStore(root).versionCount())
    }

    @Test
    fun clearingOnlineKeepsImportedAndFallsBackToOfflineMaterial() = runBlocking {
        val root = root("clear-online-fallback")
        val auth = FakeAuth()
        val ts = FakeTransport()
        val importedExpiry = now + lifetime
        ts.onlineProfileExpiry = now + 2 * lifetime
        val service = SigningService(root, ts, auth, { now })
        importProfile(service, root, "EXPIRY:$importedExpiry")
        val importedBefore = snapshot(requireNotNull(importedStore(root).current()))
        service.switchToOnline()
        sign(service)
        assertTrue(service.isOnlineReady())
        service.clearOnlineCache()
        assertNull(onlineStore(root).current())
        // 当前明确选择 online，旧在线缓存被清除后保持待申请，不擅自从 imported 签名。
        assertEquals(SOURCE_ONLINE, service.activeSigningSource())
        assertTrue(service.isImportedReady())
        assertFalse(service.isOnlineReady())
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        service.switchToImported()
        assertEquals(SOURCE_IMPORTED, service.activeSigningSource())
        assertEquals(importedExpiry, service.profileExpiresAt())
        ts.signCalls = 0; ts.installCalls = 0
        ts.signedKeys.clear(); ts.signedCerts.clear(); ts.signedProfiles.clear()
        val keypairs = ts.keypairCalls
        val certs = auth.certRequests
        val profiles = auth.profileRequests
        val result = sign(service)
        assertEquals(1, ts.signCalls)
        assertEquals(1, ts.installCalls)
        assertEquals(keypairs, ts.keypairCalls)
        assertEquals(certs, auth.certRequests)
        assertEquals(profiles, auth.profileRequests)
        assertEquals(importedExpiry, result.expiresAt)
        assertEquals(listOf("IMPORTED-KEY"), ts.signedKeys)
        assertEquals(importedBefore, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(1, importedStore(root).versionCount())
    }

    @Test
    fun restartAfterPublishedMigrationCleansOnlyVerifiedDuplicateLegacyAndReconcilesDisplay() {
        val root = root("legacy-published-before-cleanup")
        val auth = FakeAuth()
        val expiry = now + lifetime
        seedKnown(auth, SOURCE_IMPORTED, expiry)
        writeLegacy(root)
        val entries = mapOf(
            VERSION_KEY_NAME to "LEGACY-KEY".toByteArray(),
            VERSION_CSR_NAME to "LEGACY-CSR".toByteArray(),
            VERSION_CERT_NAME to "LEGACY-CERT".toByteArray(),
            VERSION_PROFILE_NAME to "EXPIRY:$expiry".toByteArray(),
        )
        val committed = importedStore(root).commitFiles(
            entries,
            VersionMeta(SOURCE_IMPORTED, "", "", "", expiry, verified = false, principal = "sa:KEY-1", appId = "1001"),
            strictBinding = false,
        )
        val before = snapshot(committed)
        // 模拟指针已生效，但旧根副本尚未清理，展示有效期还是过期值。
        auth.m[META_PROFILE_EXPIRES_AT] = (now + 100).toString()
        val restarted = SigningService(root, FakeTransport(), auth, { now })
        assertFalse(legacyFilesPresent(root))
        assertTrue(restarted.isImportedReady())
        assertEquals(expiry, restarted.profileExpiresAt())
        assertEquals(expiry.toString(), auth.m[META_PROFILE_EXPIRES_AT])
        assertEquals(before, snapshot(requireNotNull(importedStore(root).current())))
        val again = SigningService(root, FakeTransport(), auth, { now })
        assertTrue(again.isImportedReady())
        assertEquals(1, importedStore(root).versionCount())
        assertEquals(before, snapshot(requireNotNull(importedStore(root).current())))
    }

    @Test
    fun restartKeepsDifferentLegacyBytesEvenWhenVersionAlreadyExists() {
        val root = root("legacy-distinct-from-current")
        val auth = FakeAuth()
        val expiry = now + 2 * lifetime
        seedKnown(auth, SOURCE_IMPORTED, now + lifetime)
        writeLegacy(root)
        val committed = importedStore(root).commitFiles(
            mapOf(
                VERSION_KEY_NAME to "NEW-KEY".toByteArray(),
                VERSION_CERT_NAME to "NEW-CERT".toByteArray(),
                VERSION_PROFILE_NAME to "EXPIRY:$expiry".toByteArray(),
            ),
            VersionMeta(SOURCE_IMPORTED, "", "", "", expiry, verified = false, principal = "sa:KEY-1", appId = "1001"),
            strictBinding = false,
        )
        val beforeMeta = auth.m.toMap()
        val beforeVersion = snapshot(committed)
        val restarted = SigningService(root, FakeTransport(), auth, { now })
        assertTrue(legacyFilesPresent(root))
        assertEquals("LEGACY-KEY", file(root, "signing/key.pem").readText())
        assertEquals("LEGACY-CERT", file(root, "signing/cert.cer").readText())
        assertEquals("EXPIRY:${now + lifetime}", file(root, "signing/profile.p7b").readText())
        assertEquals(beforeMeta, auth.m)
        assertTrue(auth.batchWrites.isEmpty())
        assertEquals(expiry, restarted.profileExpiresAt())
        assertTrue(restarted.isImportedReady())
        assertEquals(beforeVersion, snapshot(requireNotNull(importedStore(root).current())))
        assertEquals(1, importedStore(root).versionCount())
    }
    @Test
    fun candidateNativeProofIsRevalidatedAfterSignBeforeInstall() = runBlocking {
        val root = root("candidate-post-sign-success")
        val auth=FakeAuth();val ts=FakeTransport();ts.onlineProfileExpiry=now+lifetime
        val service=SigningService(root,ts,auth,{now})
        sign(service)
        assertEquals(1,ts.signCalls);assertEquals(1,ts.installCalls)
        assertEquals(3,ts.candidateVerifyCalls) // commit, pre-sign, post-sign
    }

    @Test
    fun changedAccountAppDeviceOrOutputBundleAfterSignNeverInstalls() = runBlocking {
        for (changed in listOf("account","app","device","bundle")) {
            val root=root("candidate-post-sign-$changed")
            val auth=FakeAuth();val ts=FakeTransport();ts.onlineProfileExpiry=now+lifetime
            ts.afterSign={_,_-> when(changed) {
                "account" -> auth.saKeyId="CHANGED-KEY"
                "app" -> auth.appId="2002"
                "device" -> ts.deviceUdid="CHANGED-DEVICE"
                "bundle" -> ts.bundleName="com.example.other"
            } }
            val service=SigningService(root,ts,auth,{now})
            assertNotNull(errorOf {sign(service)})
            assertEquals(1,ts.signCalls);assertEquals(0,ts.installCalls)
            assertFalse(File(requireNotNull(ts.lastSignedPath)).exists())
            assertNotNull(onlineStore(root).current())
        }
    }

    @Test
    fun changedCandidateCertificateOrProfileAfterSignNeverInstalls() = runBlocking {
        for(changed in listOf("cert","profile")) {
            val root=root("candidate-post-sign-$changed")
            val auth=FakeAuth();val ts=FakeTransport();ts.onlineProfileExpiry=now+lifetime
            ts.afterSign={cert,profile->File(if(changed=="cert") cert else profile).appendText("changed")}
            val service=SigningService(root,ts,auth,{now})
            assertNotNull(errorOf {sign(service)})
            assertEquals(1,ts.signCalls);assertEquals(0,ts.installCalls)
            assertFalse(File(requireNotNull(ts.lastSignedPath)).exists())
        }
    }

    @Test
    fun nativePostSignRejectionNeverInstallsAndDoesNotDeleteCandidateMaterials() = runBlocking {
        val root=root("candidate-post-sign-native-reject")
        val auth=FakeAuth();val ts=FakeTransport();ts.onlineProfileExpiry=now+lifetime;ts.failCandidateAtCall=3
        val service=SigningService(root,ts,auth,{now})
        assertNotNull(errorOf {sign(service)})
        assertEquals(1,ts.signCalls);assertEquals(0,ts.installCalls)
        assertNotNull(onlineStore(root).current())
        assertFalse(File(requireNotNull(ts.lastSignedPath)).exists())
    }

    @Test
    fun legacyImportedMultiDeviceContractDoesNotInvokeNewCandidatePostSignGate() = runBlocking {
        val root=root("candidate-legacy-no-new-gate")
        val auth=FakeAuth();val ts=FakeTransport()
        val service=SigningService(root,ts,auth,{now})
        importProfile(service,root,"EXPIRY:${now+lifetime}")
        sign(service)
        assertEquals(0,ts.candidateVerifyCalls);assertEquals(1,ts.installCalls)
    }

}
