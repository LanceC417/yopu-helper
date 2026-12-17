package com.yopu.helper.service

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant

internal const val META_CERT_ID = "signing_cert_id"
internal const val META_PROFILE_BUNDLE = "signing_profile_bundle"
internal const val META_PROFILE_UDID = "signing_profile_udid"
internal const val META_PROFILE_EXPIRES_AT = "signing_profile_expires_at"
internal const val META_PROFILE_VERIFIED = "signing_profile_verified"
internal const val META_SOURCE = "signing_source"
internal const val SOURCE_ONLINE = "online"
internal const val SOURCE_IMPORTED = "imported"

private fun truncateForLog(text: String, max: Int): String =
    if (text.length <= max) text else text.substring(0, max)

private fun normalizeCsrPem(csr: String): String = csr.trim()
    .replace("BEGIN CERTIFICATE REQUEST", "BEGIN NEW CERTIFICATE REQUEST")
    .replace("END CERTIFICATE REQUEST", "END NEW CERTIFICATE REQUEST")

private fun maybeNumber(input: String): Any {
    val trimmed = input.trim()
    if (trimmed.isNotEmpty() && trimmed.all { it.isDigit() }) {
        trimmed.toLongOrNull()?.let { return it }
    }
    return trimmed
}

private fun normalizeUnix(raw: Long): Long = if (raw > 10_000_000_000L) raw / 1000L else raw

/** AGC 网络网关（生产环境由 AuthService 实现，测试用本地 mock）。 */
interface AgcGateway {
    suspend fun send(method: String, path: String, body: String?): String
    suspend fun download(url: String, label: String): ByteArray
}

/** 本地密码学操作（生产环境由 HdcClient 实现，测试用本地 mock）。 */
interface MaterialCrypto {
    suspend fun generateKeypair(keyPath: String, csrPath: String): String
    suspend fun importP12(p12Path: String, password: String, keyOut: String, certOut: String)
    suspend fun profileExpiry(profilePath: String): Long
    suspend fun verifyMaterial(keyPath: String, certPath: String)
}

/** 持久化元数据（生产环境由 AuthService 的 prefs 实现，测试用内存 mock）。 */
interface MetaStore {
    fun get(key: String, fallback: String): String
    fun set(key: String, value: String)
}

data class ProvisionInputs(
    val principal: String,
    val appId: String,
    val udid: String,
    val bundleName: String,
    val deviceModel: String,
    val forceRefresh: Boolean,
)

/**
 * 在线申请 / 离线导入的编排器：请求全程固定账号、appId、设备、包名快照，
 * 先把同一套材料完整写入独立版本、校验通过后再通过单个指针提交生效。
 * 失败保留旧版；强制刷新只跳过本次读缓存，不清除有效材料；并发互斥。
 */
class MaterialProvisioner(
    private val versions: MaterialVersions,
    private val source: String,
    private val gateway: AgcGateway,
    private val crypto: MaterialCrypto,
    private val meta: MetaStore,
    private val now: () -> Long = { System.currentTimeMillis() / 1000L },
    private val observeAuth: () -> Pair<String, String>,
    private val onEvent: (event: String, detail: String) -> Unit = { _, _ -> },
    private val mutex: Mutex = Mutex(),
) {

    private fun cachedStateOf(ref: VersionRef): CachedState = CachedState(
        source = source,
        principal = ref.meta.principal,
        appId = ref.meta.appId,
        certId = ref.meta.certId,
        bundle = ref.meta.bundle,
        udid = ref.meta.udid,
        expiresAt = ref.meta.expiresAt,
        keyReady = ref.files.keyFile.isNonEmptyFile() && ref.files.certFile.isNonEmptyFile(),
        profileReady = ref.files.profileFile.isNonEmptyFile(),
    )

    /** 在线申请：统一先校验 appId，非空才允许任何联网或生成密钥操作。 */
    suspend fun provisionOnline(inputs: ProvisionInputs): VersionRef = mutex.withLock {
        val appId = inputs.appId.trim()
        if (appId.isEmpty()) {
            throw IllegalStateException("缺少 AGC 应用 ID（appId），请先在设置中填写后再申请 Profile。")
        }
        val principal = inputs.principal.trim()
        if (principal.isEmpty()) {
            throw IllegalStateException("无法确定认证主体，拒绝复用或申请签名材料。请重新登录或导入凭据。")
        }
        val udid = inputs.udid.trim()
        val bundle = inputs.bundleName.trim()
        if (udid.isEmpty()) throw IllegalStateException("未能读取设备 UDID。")
        if (bundle.isEmpty()) throw IllegalStateException("未能解析 HAP 的 bundleName。")
        val snap = RequestSnapshot(principal, appId, udid, bundle)

        val cached = versions.current()
        if (!inputs.forceRefresh && cached != null &&
            ProvisionPolicy.canReuseCache(cachedStateOf(cached), snap, now())
        ) {
            onEvent("profile_cached", "")
            return cached
        }

        onEvent("request_device", "")
        val device = JSONObject()
            .put("deviceName", truncateForLog(inputs.deviceModel.trim(), 100))
            .put("udid", udid)
            .put("deviceType", 4)
        val deviceBody = JSONObject().put("deviceList", JSONArray().put(device)).toString()
        try {
            gateway.send("POST", "/publish/v2/device", deviceBody)
        } catch (e: AgcException) {
            if (e.code != "204144772") throw e
        }
        val deviceId = findDeviceId(udid)

        val staging = versions.prepareStaging()
        try {
            val cachedCertId = cached?.meta?.certId.orEmpty()
            // 账号变更时不得复用旧账号的 key/cert：强制生成新密钥对，避免跨账号材料混用。
            val samePrincipal = cached != null && cached.meta.principal == snap.principal
            val reusable = samePrincipal && cachedCertId.isNotEmpty() &&
                cached.files.keyFile.isNonEmptyFile() &&
                cached.files.csrFile.isNonEmptyFile() &&
                cached.files.certFile.isNonEmptyFile()
            if (reusable) {
                cached.files.keyFile.copyTo(File(staging, VERSION_KEY_NAME), overwrite = true)
                cached.files.csrFile.copyTo(File(staging, VERSION_CSR_NAME), overwrite = true)
                cached.files.certFile.copyTo(File(staging, VERSION_CERT_NAME), overwrite = true)
            }
            var certId = if (reusable) cachedCertId else requestCert(staging, refreshKey = false)
            // 即使复用旧证书也重新核对暂存私钥与叶证书公钥；错配不得申请 Profile 或提交。
            verifyStagedBinding(staging)
            val expires = try {
                requestProfile(staging, certId, deviceId, snap)
            } catch (e: Exception) {
                // 仅明确证书失效才换证重试一次；其余错误直接抛出，旧版不动。
                if (ProvisionPolicy.shouldRetryWithFreshCert(cachedCertId, certId, e)) {
                    certId = requestCert(staging, refreshKey = true)
                    verifyStagedBinding(staging)
                    requestProfile(staging, certId, deviceId, snap)
                } else {
                    throw e
                }
            }
            if (expires <= now()) throw IllegalStateException("调试 Profile 已过期，请重新申请。")
            // 提交时复核：账号或 appId 发生变化则作废本次结果，旧版不动。
            val (currentPrincipal, currentAppId) = observeAuth()
            if (currentPrincipal.trim() != snap.principal || currentAppId.trim() != snap.appId) {
                throw IllegalStateException("账号或应用已变更，本次申请结果已作废，请重试。")
            }
            val ref = versions.commit(
                staging,
                VersionMeta(source, certId, bundle, udid, expires, verified = false, principal, appId),
                strictBinding = true,
            )
            meta.set(META_CERT_ID, certId)
            meta.set(META_PROFILE_BUNDLE, bundle)
            meta.set(META_PROFILE_UDID, udid)
            meta.set(META_PROFILE_EXPIRES_AT, expires.toString())
            meta.set(META_PROFILE_VERIFIED, "0")
            meta.set(META_SOURCE, source)
            onEvent("profile_ready", Instant.ofEpochSecond(expires).toString().take(10))
            return ref
        } catch (e: Exception) {
            versions.abort(staging)
            throw e
        }
    }

    /**
     * 离线导入：p12 解包与 Profile 复制同样先写入独立版本、校验通过后再切换。
     * 口令只做本次解密使用，不持久化。
     */
    suspend fun importOffline(p12Path: String, password: String, profilePath: String, principal: String): VersionRef =
        mutex.withLock {
            val p12 = File(p12Path)
            val profile = File(profilePath)
            if (!p12.isFile) throw IllegalStateException("请先选择 .p12 文件。")
            if (!profile.isFile) throw IllegalStateException("请先选择 .p7b Profile 文件。")
            if (password.isEmpty()) throw IllegalStateException("请输入 p12 密码。")
            val staging = versions.prepareStaging()
            try {
                crypto.importP12(p12.absolutePath, password, File(staging, VERSION_KEY_NAME).absolutePath, File(staging, VERSION_CERT_NAME).absolutePath)
                if (!File(staging, VERSION_KEY_NAME).isNonEmptyFile()) throw IllegalStateException("p12 解析失败：私钥为空。")
                if (!File(staging, VERSION_CERT_NAME).isNonEmptyFile()) throw IllegalStateException("p12 解析失败：证书为空。")
                verifyStagedBinding(staging)
                profile.copyTo(File(staging, VERSION_PROFILE_NAME), overwrite = true)
                if (!File(staging, VERSION_PROFILE_NAME).isNonEmptyFile()) throw IllegalStateException("Profile 复制失败。")
                val expiry = crypto.profileExpiry(File(staging, VERSION_PROFILE_NAME).absolutePath)
                if (expiry <= 0L) throw IllegalStateException("未能解析 Profile 有效期。")
                if (expiry <= now()) throw IllegalStateException("导入的 Profile 已过期，请重新生成。")
                val ref = versions.commit(
                    staging,
                    VersionMeta(source, "", "", "", expiry, verified = false, principal.trim(), ""),
                    strictBinding = false,
                )
                meta.set(META_SOURCE, source)
                meta.set(META_CERT_ID, "")
                meta.set(META_PROFILE_BUNDLE, "")
                meta.set(META_PROFILE_UDID, "")
                meta.set(META_PROFILE_EXPIRES_AT, expiry.toString())
                meta.set(META_PROFILE_VERIFIED, "0")
                return ref
            } catch (e: Exception) {
                versions.abort(staging)
                throw e
            }
        }

    /** 候选文件校验失败只中止本次 staging；不生成 Profile、不申请新证书、不替换旧版本。 */
    private suspend fun verifyStagedBinding(staging: File) {
        val key = File(staging, VERSION_KEY_NAME)
        val cert = File(staging, VERSION_CERT_NAME)
        if (!key.isNonEmptyFile() || !cert.isNonEmptyFile()) {
            throw IllegalStateException("签名材料不完整：缺少私钥或证书。")
        }
        crypto.verifyMaterial(key.absolutePath, cert.absolutePath)
    }

    private suspend fun requestCert(staging: File, refreshKey: Boolean): String {
        onEvent("request_cert", "")
        val keyFile = File(staging, VERSION_KEY_NAME)
        val csrFile = File(staging, VERSION_CSR_NAME)
        val certFile = File(staging, VERSION_CERT_NAME)
        if (refreshKey) {
            keyFile.delete()
            csrFile.delete()
            certFile.delete()
        }
        var csr: String
        if (!keyFile.exists() || !csrFile.exists()) {
            csr = crypto.generateKeypair(keyFile.absolutePath, csrFile.absolutePath)
        } else {
            csr = runCatching { csrFile.readText().trim() }.getOrDefault("")
            if (csr.isEmpty()) {
                csrFile.delete()
                csr = crypto.generateKeypair(keyFile.absolutePath, csrFile.absolutePath)
            }
        }
        if (csr.isEmpty()) throw IllegalStateException("本地 CSR 为空，无法申请调试证书。")
        val request = JSONObject()
            .put("csr", normalizeCsrPem(csr))
            .put("certName", "yopu-helper-debug-" + now())
            .put("certType", 1)
        val text = gateway.send("POST", "/publish/v3/cert", request.toString())
        val parsed = JSONObject(text)
        val info = parsed.optJSONObject("certInfo")
            ?: throw IllegalStateException("证书接口响应缺少 certInfo。")
        val certId = info.opt("id")?.toString()?.trim().orEmpty()
        if (certId.isEmpty()) throw IllegalStateException("证书接口响应缺少证书 ID。")
        val downloadUrl = info.optString("certDownloadUrl", "")
        val bytes = gateway.download(downloadUrl, "调试证书")
        if (bytes.isEmpty()) throw IllegalStateException("下载调试证书内容为空。")
        certFile.writeBytes(bytes)
        if (!certFile.isNonEmptyFile()) throw IllegalStateException("调试证书保存失败。")
        return certId
    }

    private suspend fun findDeviceId(udid: String): String {
        var from = 0
        for (round in 0 until 20) {
            val text = gateway.send("GET", "/publish/v2/device/list?fromRecCount=$from&maxReqCount=100", null)
            val parsed = JSONObject(text)
            val list = parsed.optJSONArray("deviceList") ?: JSONArray()
            val count = list.length()
            for (i in 0 until count) {
                val item = list.optJSONObject(i) ?: continue
                if (item.optString("udid", "").trim() == udid) {
                    val id = item.opt("id")?.toString()?.trim().orEmpty()
                    if (id.isNotEmpty()) return id
                }
            }
            if (count < 100) break
            from += count
        }
        throw IllegalStateException("设备已注册但未在 AGC 设备列表中找到，请稍后重试。")
    }

    private suspend fun requestProfile(staging: File, certId: String, deviceId: String, snap: RequestSnapshot): Long {
        onEvent("request_profile", "")
        val request = JSONObject()
            .put("provisionName", "yopu-helper-debug-" + now())
            .put("provisionType", 1)
            .put("certId", maybeNumber(certId))
            .put("appId", snap.appId)
            .put("deviceIdList", JSONArray().put(maybeNumber(deviceId)))
        val text = gateway.send("POST", "/publish/v3/provision", request.toString())
        val parsed = JSONObject(text)
        val info = parsed.optJSONObject("provisionInfo")
            ?: throw IllegalStateException("Profile 接口响应缺少 provisionInfo。")
        val downloadUrl = info.optString("provisionDownloadUrl", "")
        val bytes = gateway.download(downloadUrl, "调试 Profile")
        if (bytes.isEmpty()) throw IllegalStateException("下载调试 Profile 内容为空。")
        val profileFile = File(staging, VERSION_PROFILE_NAME)
        profileFile.writeBytes(bytes)
        if (!profileFile.isNonEmptyFile()) throw IllegalStateException("调试 Profile 保存失败。")

        // 不把下载到非空字节当作有效 Profile：始终在本次 staging 上实际解析可验证的到期时间。
        val parsedExpiry = try {
            crypto.profileExpiry(profileFile.absolutePath)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IllegalStateException("无法解析下载的调试 Profile，已保留原有签名材料。", e)
        }
        if (parsedExpiry <= 0L) throw IllegalStateException("调试 Profile 无效或缺少有效期，已保留原有签名材料。")
        if (parsedExpiry <= now()) throw IllegalStateException("下载的调试 Profile 已过期，已保留原有签名材料。")
        val rawExpire = info.opt("expireTime")
        val apiExpiry = when (rawExpire) {
            is Number -> normalizeUnix(rawExpire.toLong())
            is String -> rawExpire.trim().toLongOrNull()?.let { normalizeUnix(it) } ?: 0L
            else -> 0L
        }
        // 两个来源都有值时取更早者；接口值不能覆盖实际 Profile 中更早的到期时间。
        return if (apiExpiry > 0L) minOf(apiExpiry, parsedExpiry) else parsedExpiry
    }
}
