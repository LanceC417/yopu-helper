package com.youpu.helper.service

import android.content.Context
import android.util.Base64
import com.youpu.helper.hdc.HdcClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant

private const val META_CERT_ID = "signing_cert_id"
private const val META_PROFILE_BUNDLE = "signing_profile_bundle"
private const val META_PROFILE_UDID = "signing_profile_udid"
private const val META_PROFILE_EXPIRES_AT = "signing_profile_expires_at"
private const val META_PROFILE_VERIFIED = "signing_profile_verified"
private const val META_SOURCE = "signing_source"
private const val SOURCE_ONLINE = "online"
private const val SOURCE_IMPORTED = "imported"
private const val FALLBACK_PROFILE_SECONDS = 14L * 86400L

typealias EventLog = (event: String, detail: String) -> Unit

data class SignResult(
    val signedPath: String,
    val bundleName: String,
    val expiresAt: Long,
)

data class RenewalStatus(
    val status: String,
    val daysLeft: Long,
    val expiresAt: Long,
    val verified: Boolean,
    val source: String,
)

private data class SigningPaths(
    val dir: File,
    val keyFile: File,
    val csrFile: File,
    val certFile: File,
    val profileFile: File,
    val signedDir: File,
)

private fun nowUnix(): Long = System.currentTimeMillis() / 1000L

private fun truncate(text: String, max: Int): String =
    if (text.length <= max) text else text.substring(0, max)

private fun decodeBase64(text: String, label: String): ByteArray {
    val clean = text.trim()
    if (clean.isEmpty()) throw IllegalStateException("${label}内容为空。")
    return try {
        Base64.decode(clean, Base64.DEFAULT)
    } catch (e: Exception) {
        throw IllegalStateException("${label}解码失败：${e.message ?: "未知错误"}")
    }
}

private fun sanitizeFileName(name: String): String = name.replace(Regex("[\\\\/]"), "_")

private fun maybeNumber(input: String): Any {
    val trimmed = input.trim()
    if (trimmed.isNotEmpty() && trimmed.all { it.isDigit() }) {
        trimmed.toLongOrNull()?.let { return it }
    }
    return trimmed
}

private fun normalizeCsrPem(csr: String): String = csr.trim()
    .replace("BEGIN CERTIFICATE REQUEST", "BEGIN NEW CERTIFICATE REQUEST")
    .replace("END CERTIFICATE REQUEST", "END NEW CERTIFICATE REQUEST")

private fun normalizeUnix(raw: Long): Long = if (raw > 10_000_000_000L) raw / 1000L else raw

class SigningService(
    context: Context,
    private val transport: HdcClient,
    private val auth: AuthService,
) {
    private val filesDir = context.applicationContext.filesDir

    private fun paths(): SigningPaths {
        val base = File(filesDir, "signing")
        return SigningPaths(
            dir = base,
            keyFile = File(base, "key.pem"),
            csrFile = File(base, "csr.pem"),
            certFile = File(base, "cert.cer"),
            profileFile = File(base, "profile.p7b"),
            signedDir = File(filesDir, "signed"),
        )
    }

    fun profileExpiresAt(): Long =
        auth.getMeta(META_PROFILE_EXPIRES_AT, "0").toLongOrNull() ?: 0L

    fun isImportedReady(): Boolean {
        if (auth.getMeta(META_SOURCE, "") != SOURCE_IMPORTED) return false
        val paths = paths()
        return paths.keyFile.isFile && paths.certFile.isFile && paths.profileFile.isFile
    }

    fun hasCredentials(): Boolean = isImportedReady() || auth.isLoggedIn()

    fun currentSource(): String = if (isImportedReady()) SOURCE_IMPORTED else auth.getAuthMode()

    fun renewalStatus(): RenewalStatus {
        val expiresAt = profileExpiresAt()
        val source = currentSource()
        val verified = auth.getMeta(META_PROFILE_VERIFIED, "0") == "1"
        if (expiresAt <= 0L) {
            return RenewalStatus("none", 0L, 0L, verified, source)
        }
        val now = nowUnix()
        val diff = expiresAt - now
        val daysLeft = Math.floorDiv(diff, 86400L)
        val threshold = if (verified) 7L else 3L
        val status = when {
            diff <= 0L -> "expired"
            daysLeft <= threshold -> "due"
            else -> "ok"
        }
        return RenewalStatus(status, daysLeft, expiresAt, verified, source)
    }

    /** 导入 DevEco 生成的 p12（私钥+证书）与 p7b Profile，作为离线降级签名路径。 */
    suspend fun importMaterials(p12Path: String, password: String, profilePath: String) =
        withContext(Dispatchers.IO) {
            val paths = paths()
            paths.dir.mkdirs()
            paths.signedDir.mkdirs()
            val p12 = File(p12Path)
            val profile = File(profilePath)
            if (!p12.isFile) throw IllegalStateException("请先选择 .p12 文件。")
            if (!profile.isFile) throw IllegalStateException("请先选择 .p7b Profile 文件。")
            if (password.isEmpty()) throw IllegalStateException("请输入 p12 密码。")
            try {
                transport.importP12(p12.absolutePath, password, paths.keyFile.absolutePath, paths.certFile.absolutePath)
                profile.copyTo(paths.profileFile, overwrite = true)
                val expiry = transport.profileExpiry(paths.profileFile.absolutePath)
                if (expiry <= 0L) throw IllegalStateException("未能解析 Profile 有效期。")
                paths.csrFile.delete()
                auth.setMeta(META_SOURCE, SOURCE_IMPORTED)
                auth.setMeta(META_CERT_ID, "")
                auth.setMeta(META_PROFILE_BUNDLE, "")
                auth.setMeta(META_PROFILE_UDID, "")
                auth.setMeta(META_PROFILE_EXPIRES_AT, expiry.toString())
                auth.setMeta(META_PROFILE_VERIFIED, "0")
            } catch (e: Exception) {
                paths.keyFile.delete()
                paths.certFile.delete()
                paths.profileFile.delete()
                throw e
            }
        }

    fun clearImported() {
        val paths = paths()
        paths.keyFile.delete()
        paths.csrFile.delete()
        paths.certFile.delete()
        paths.profileFile.delete()
        auth.setMeta(META_SOURCE, "")
        auth.setMeta(META_CERT_ID, "")
        auth.setMeta(META_PROFILE_BUNDLE, "")
        auth.setMeta(META_PROFILE_UDID, "")
        auth.setMeta(META_PROFILE_EXPIRES_AT, "0")
        auth.setMeta(META_PROFILE_VERIFIED, "0")
    }

    /** 让本地缓存的在线 Profile 失效，下次签名时重新申请（用于续签）。 */
    fun invalidateProfile() {
        if (isImportedReady()) {
            throw IllegalStateException("已导入的 Profile 需要重新导入新的 p7b 才能续签，请前往设置更新签名材料。")
        }
        paths().profileFile.delete()
        auth.setMeta(META_PROFILE_EXPIRES_AT, "0")
        auth.setMeta(META_PROFILE_VERIFIED, "0")
    }

    private fun ensureOnlineReady() {
        if (auth.getAuthMode() == AUTH_MODE_SERVICE_ACCOUNT) {
            if (!auth.isServiceAccountConfigured()) {
                throw IllegalStateException("尚未导入 Service Account 凭据，请在设置中导入。")
            }
            if (auth.getAppId().isEmpty()) {
                throw IllegalStateException("缺少 AGC 应用 ID（appId），请在设置中填写后再申请 Profile。")
            }
        } else {
            auth.requireToken()
        }
    }

    private suspend fun requestCert(paths: SigningPaths, refreshKey: Boolean, log: EventLog): String {
        log("request_cert", "")
        if (refreshKey) {
            paths.keyFile.delete()
            paths.csrFile.delete()
            paths.certFile.delete()
        }
        var csr = ""
        if (!paths.keyFile.exists() || !paths.csrFile.exists()) {
            csr = transport.generateKeypair(paths.keyFile.absolutePath, paths.csrFile.absolutePath)
        } else {
            csr = runCatching { paths.csrFile.readText().trim() }.getOrDefault("")
            if (csr.isEmpty()) {
                paths.csrFile.delete()
                csr = transport.generateKeypair(paths.keyFile.absolutePath, paths.csrFile.absolutePath)
            }
        }
        if (csr.isEmpty()) throw IllegalStateException("本地 CSR 为空，无法申请调试证书。")
        val request = JSONObject()
            .put("csr", normalizeCsrPem(csr))
            .put("certName", "youpu-helper-debug-${nowUnix()}")
            .put("certType", 1)
        val text = auth.agcSend("POST", "/publish/v3/cert", request.toString())
        val parsed = JSONObject(text)
        val info = parsed.optJSONObject("certInfo")
            ?: throw IllegalStateException("证书接口响应缺少 certInfo。")
        val certId = info.opt("id")?.toString()?.trim().orEmpty()
        if (certId.isEmpty()) throw IllegalStateException("证书接口响应缺少证书 ID。")
        val downloadUrl = info.optString("certDownloadUrl", "")
        val bytes = auth.agcDownload(downloadUrl, "调试证书")
        paths.certFile.writeBytes(bytes)
        auth.setMeta(META_CERT_ID, certId)
        return certId
    }

    private suspend fun findDeviceId(udid: String): String {
        val target = udid.trim()
        var from = 0
        for (round in 0 until 20) {
            val text = auth.agcSend(
                "GET",
                "/publish/v2/device/list?fromRecCount=$from&maxReqCount=100",
            )
            val parsed = JSONObject(text)
            val list = parsed.optJSONArray("deviceList") ?: JSONArray()
            val count = list.length()
            for (i in 0 until count) {
                val item = list.optJSONObject(i) ?: continue
                if (item.optString("udid", "").trim() == target) {
                    val id = item.opt("id")?.toString()?.trim().orEmpty()
                    if (id.isNotEmpty()) return id
                }
            }
            if (count < 100) break
            from += count
        }
        throw IllegalStateException("设备已注册但未在 AGC 设备列表中找到，请稍后重试。")
    }

    private suspend fun requestProfile(
        paths: SigningPaths,
        certId: String,
        deviceId: String,
        bundleName: String,
        udid: String,
        log: EventLog,
    ): Long {
        log("request_profile", "")
        val appId = auth.getAppId().trim()
        if (appId.isEmpty()) {
            throw IllegalStateException("缺少 AGC 应用 ID（appId），请先在设置中填写后再申请 Profile。")
        }
        val request = JSONObject()
            .put("provisionName", "youpu-helper-debug-${nowUnix()}")
            .put("provisionType", 1)
            .put("certId", maybeNumber(certId))
            .put("appId", appId)
            .put("deviceIdList", JSONArray().put(maybeNumber(deviceId)))
        val text = auth.agcSend("POST", "/publish/v3/provision", request.toString())
        val parsed = JSONObject(text)
        val info = parsed.optJSONObject("provisionInfo")
            ?: throw IllegalStateException("Profile 接口响应缺少 provisionInfo。")
        val downloadUrl = info.optString("provisionDownloadUrl", "")
        val bytes = auth.agcDownload(downloadUrl, "调试 Profile")
        paths.profileFile.writeBytes(bytes)

        val rawExpire = info.opt("expireTime")
        var expiresAt = when (rawExpire) {
            is Number -> normalizeUnix(rawExpire.toLong())
            is String -> rawExpire.trim().toLongOrNull()?.let { normalizeUnix(it) } ?: 0L
            else -> 0L
        }
        if (expiresAt <= 0L) {
            expiresAt = runCatching { transport.profileExpiry(paths.profileFile.absolutePath) }.getOrDefault(0L)
        }
        if (expiresAt <= 0L) expiresAt = nowUnix() + FALLBACK_PROFILE_SECONDS

        auth.setMeta(META_PROFILE_BUNDLE, bundleName)
        auth.setMeta(META_PROFILE_UDID, udid)
        auth.setMeta(META_PROFILE_EXPIRES_AT, expiresAt.toString())
        auth.setMeta(META_PROFILE_VERIFIED, "0")
        auth.setMeta(META_SOURCE, SOURCE_ONLINE)
        return expiresAt
    }

    private suspend fun ensureMaterials(
        bundleName: String,
        udid: String,
        deviceModel: String,
        log: EventLog,
    ): SigningPaths {
        ensureOnlineReady()
        val paths = paths()
        paths.dir.mkdirs()
        paths.signedDir.mkdirs()

        val cachedUdid = auth.getMeta(META_PROFILE_UDID, "")
        val cachedBundle = auth.getMeta(META_PROFILE_BUNDLE, "")
        val cachedCertId = auth.getMeta(META_CERT_ID, "")
        val expiresAt = profileExpiresAt()
        val keyReady = paths.keyFile.exists() && paths.csrFile.exists() && paths.certFile.exists()

        if (auth.getMeta(META_SOURCE, "") == SOURCE_ONLINE && keyReady && paths.profileFile.exists() &&
            cachedCertId.isNotEmpty() && cachedBundle == bundleName && cachedUdid == udid &&
            expiresAt > nowUnix()
        ) {
            log("profile_cached", "")
            return paths
        }

        log("request_device", "")
        val device = JSONObject()
            .put("deviceName", truncate(deviceModel.trim(), 100))
            .put("udid", udid.trim())
            .put("deviceType", 4)
        val deviceBody = JSONObject().put("deviceList", JSONArray().put(device)).toString()
        try {
            auth.agcSend("POST", "/publish/v2/device", deviceBody)
        } catch (e: AgcException) {
            if (e.code != "204144772") throw e
        }

        val deviceId = findDeviceId(udid)

        val certId = if (keyReady && cachedCertId.isNotEmpty() && paths.certFile.exists()) {
            cachedCertId
        } else {
            requestCert(paths, false, log)
        }

        val expires = try {
            requestProfile(paths, certId, deviceId, bundleName, udid, log)
        } catch (e: Exception) {
            if (certId == cachedCertId && cachedCertId.isNotEmpty()) {
                // 已有证书可能已过期或失效，重新生成密钥并申请证书后再试一次
                val freshCertId = requestCert(paths, true, log)
                requestProfile(paths, freshCertId, deviceId, bundleName, udid, log)
            } else {
                throw e
            }
        }
        log("profile_ready", Instant.ofEpochSecond(expires).toString().take(10))
        return paths
    }

    suspend fun signAndInstall(
        target: String,
        deviceModel: String,
        hapPath: String,
        hapName: String,
        log: EventLog,
    ): SignResult = withContext(Dispatchers.IO) {
        val imported = isImportedReady()
        if (!imported) {
            ensureOnlineReady()
        }
        val paths = paths()
        paths.dir.mkdirs()
        paths.signedDir.mkdirs()

        var udid = ""
        if (!imported) {
            log("reading_udid", "")
            udid = transport.udid(target)
            val masked = if (udid.length > 8) "${udid.take(4)}…${udid.takeLast(4)}" else udid
            log("udid", masked)
        }

        log("parsing_bundle", hapName)
        val bundleName = transport.hapBundleName(hapPath)
        if (bundleName.isEmpty()) {
            throw IllegalStateException("未能解析 HAP 的 bundleName。")
        }
        log("bundle", bundleName)

        val materialPaths = if (imported) paths else ensureMaterials(bundleName, udid, deviceModel, log)
        val baseName = sanitizeFileName(if (hapName.endsWith(".hap")) hapName else "$hapName.hap")
        val signedName = if (baseName.endsWith(".hap")) {
            "${baseName.dropLast(4)}-signed.hap"
        } else {
            "$baseName-signed.hap"
        }
        val signedPath = File(paths.signedDir, signedName).absolutePath

        log("signing", hapName)
        transport.signHap(
            inputHap = hapPath,
            outputHap = signedPath,
            keyPath = materialPaths.keyFile.absolutePath,
            certPath = materialPaths.certFile.absolutePath,
            profilePath = materialPaths.profileFile.absolutePath,
        )
        log("signed", "")

        val output = transport.install(target, signedPath)
        if (output.isNotEmpty()) log("output", output)
        SignResult(signedPath = signedPath, bundleName = bundleName, expiresAt = profileExpiresAt())
    }
}
