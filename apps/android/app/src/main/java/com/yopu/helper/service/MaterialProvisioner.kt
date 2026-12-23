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
    suspend fun verifyProfile(keyPath: String, certPath: String, profilePath: String)
    suspend fun verifyMaterial(keyPath: String, certPath: String)
    suspend fun verifyCandidate(keyPath: String, certPath: String, profilePath: String,
        bundleName: String, udid: String, approvedAcls: List<String>): CandidateProfileProof {
        throw IllegalStateException("原生候选验证不可用，拒绝提交新材料。")
    }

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
    val approvedAcls: List<String> = emptyList(),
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

    private val pendingCertificate = PendingCertificate(versions.pendingCertificateDir)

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
        val approvedAcls = CandidateProfilePolicy.approvedAclSnapshot(inputs.approvedAcls)

        val cached = versions.current()
        val aclCacheMatches = cached?.let {
            if (it.meta.candidatePolicy == CandidateProfilePolicy.VERSION)
                it.meta.approvedAcls.toSet() == approvedAcls.toSet()
            else it.meta.candidatePolicy == 0 && approvedAcls.isEmpty()
        } ?: false
        if (!inputs.forceRefresh && cached != null && aclCacheMatches &&
            ProvisionPolicy.canReuseCache(cachedStateOf(cached), snap, now())
        ) {
            onEvent("profile_cached", "")
            return cached
        }

        pendingCertificate.checkScope(snap)
        onEvent("request_device", "")
        var deviceId=findDeviceIdOrNull(udid)
        if(deviceId==null) {
            check(observeAuth() == (snap.principal to snap.appId)) { "注册设备前授权已变化，已停止。" }
            val device = JSONObject().put("deviceName",truncateForLog(inputs.deviceModel.trim(),100)).put("udid",udid).put("deviceType",4)
            try { gateway.send("POST", "/publish/v2/device",JSONObject().put("deviceList",JSONArray().put(device)).toString()) }
            catch(e:AgcException) { if(e.code!="204144772") throw e }
            deviceId=findDeviceIdOrNull(udid) ?: error("设备已注册但尚未在官方列表中出现，请稍后重试；不会重复发证。")
        }

        val staging = versions.prepareStaging()
        try {
            val cachedCertId = cached?.meta?.certId.orEmpty()
            // 账号变更时不得复用旧账号的 key/cert：强制生成新密钥对，避免跨账号材料混用。
            val samePrincipal = cached != null && cached.meta.principal == snap.principal &&
                ProvisionPolicy.sameCertificateTeam(cached.meta.appId, snap.appId)
            val reusable = !pendingCertificate.isPending() && samePrincipal && cachedCertId.isNotEmpty() &&
                cached.files.keyFile.isNonEmptyFile() &&
                cached.files.csrFile.isNonEmptyFile() &&
                cached.files.certFile.isNonEmptyFile()
            if (reusable) {
                cached.files.keyFile.copyTo(File(staging, VERSION_KEY_NAME), overwrite = true)
                cached.files.csrFile.copyTo(File(staging, VERSION_CSR_NAME), overwrite = true)
                cached.files.certFile.copyTo(File(staging, VERSION_CERT_NAME), overwrite = true)
            }
            var certId = if (reusable) cachedCertId else requestCert(staging, refreshKey = false, snap = snap)
            // 即使复用旧证书也重新核对暂存私钥与叶证书公钥；错配不得申请 Profile 或提交。
            verifyStagedBinding(staging)
            pendingCertificate.rememberVerified(staging, certId, snap)
            val issued = try {
                requestProfile(staging, certId, deviceId, snap, approvedAcls)
            } catch (e: Exception) {
                // 仅明确证书失效才换证重试一次；其余错误直接抛出，旧版不动。
                if (ProvisionPolicy.shouldRetryWithFreshCert(cachedCertId, certId, e)) {
                    certId = requestCert(staging, refreshKey = true, snap = snap)
                    verifyStagedBinding(staging)
                    pendingCertificate.rememberVerified(staging, certId, snap)
                    requestProfile(staging, certId, deviceId, snap, approvedAcls)
                } else {
                    throw e
                }
            }
            val expires = issued.first
            val candidateProof = issued.second
            if (expires <= now()) throw IllegalStateException("调试 Profile 已过期，请重新申请。")
            // 提交时复核：账号或 appId 发生变化则作废本次结果，旧版不动。
            val (currentPrincipal, currentAppId) = observeAuth()
            if (currentPrincipal.trim() != snap.principal || currentAppId.trim() != snap.appId) {
                throw IllegalStateException("账号或应用已变更，本次申请结果已作废，请重试。")
            }
            val ref = versions.commit(
                staging,
                VersionMeta(source, certId, bundle, udid, expires, verified = false, principal, appId,
                    candidatePolicy = CandidateProfilePolicy.VERSION, approvedAcls = approvedAcls,
                    profileSha256 = candidateProof.profileSha256),
                strictBinding = true,
            )
            pendingCertificate.complete(snap, ref)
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
                crypto.verifyProfile(File(staging, VERSION_KEY_NAME).absolutePath,
                    File(staging, VERSION_CERT_NAME).absolutePath, File(staging, VERSION_PROFILE_NAME).absolutePath)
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

    private suspend fun requestCert(staging: File, refreshKey: Boolean, snap: RequestSnapshot): String {
        onEvent("request_cert", "")
        val keyFile = File(staging, VERSION_KEY_NAME)
        val csrFile = File(staging, VERSION_CSR_NAME)
        val certFile = File(staging, VERSION_CERT_NAME)
        val info: JSONObject
        if (pendingCertificate.isPending()) {
            val restored = pendingCertificate.restore(staging, snap)
            if (restored.certId != null) {
                verifyStagedBinding(staging)
                return restored.certId
            }
            // Official read-only certificate-list API, never another issuance POST.
            val list=queryDebugCertificates()
            val matches=list.filter { it.getString("certName")==restored.certName }
            check(matches.size==1) { "上次证书申请结果待核对，官方列表未返回唯一同名调试证书；不会重复发证。请在华为控制台核对后处理。" }
            info=matches.single()
        } else {
            check(observeAuth() == (snap.principal to snap.appId)) { "申请证书前授权已变化，已停止。" }
            val existing=queryDebugCertificates()
            check(existing.size<3) { "华为调试证书已达 3 张上限。未生成新密钥、未申请新证书；请先在华为控制台确认不再使用的证书，再自行处理。不会自动撤销任何证书。" }
            if (refreshKey) { keyFile.delete();csrFile.delete();certFile.delete() }
            val csr = if (!keyFile.exists() || !csrFile.exists()) {
                crypto.generateKeypair(keyFile.absolutePath, csrFile.absolutePath)
            } else csrFile.readText().trim()
            check(csr.isNotBlank() && normalizeCsrPem(csr)==normalizeCsrPem(csrFile.readText())) { "本地 CSR 为空或与文件不匹配，无法申请调试证书。" }
            val certName = pendingCertificate.claim(staging, snap)
            val request = JSONObject().put("csr",normalizeCsrPem(csr)).put("certName",certName).put("certType",1)
            val parsed=JSONObject(gateway.send("POST", "/publish/v3/cert",request.toString()))
            info=parsed.optJSONObject("certInfo") ?: error("证书接口响应缺少 certInfo；申请结果待核对，不会自动重复发证。")
        }
        // Do not let an account/App ID change relabel a retained pending key.
        check(observeAuth() == (snap.principal to snap.appId)) { "证书查询期间授权已变化，已停止。" }
        val certId=info.opt("id")?.toString()?.trim().orEmpty()
        check(certId.isNotEmpty() && certId.length<=256) { "证书接口响应缺少有效证书 ID。" }
        val bytes=gateway.download(info.optString("certDownloadUrl", ""),"调试证书")
        check(bytes.isNotEmpty() && bytes.size<=256*1024) { "下载调试证书为空或过大。" }
        certFile.writeBytes(bytes)
        verifyStagedBinding(staging) // Same name alone is not a key match.
        pendingCertificate.rememberVerified(staging,certId,snap)
        return certId
    }

    private suspend fun queryDebugCertificates(): List<JSONObject> {
        val parsed=JSONObject(gateway.send("POST","/publish/v3/cert/list","{\"certType\":1}"))
        val status=agcStatus(parsed)
        check(status?.opt("code")?.toString()=="0") { "官方证书列表未确认成功，未发起新的证书申请。" }
        val list=parsed.optJSONArray("certList")
        check(list!=null && list.length()<=1000) { "官方证书列表格式无效，未发起新的证书申请。" }
        val rows=(0 until list.length()).map { list.getJSONObject(it) }
        check(rows.all { row ->
            row.opt("id") is String && row.getString("id").isNotBlank() && row.getString("id").length<=256 &&
            row.opt("certName") is String && row.getString("certName").isNotBlank() && row.getString("certName").length<=256 &&
            (row.opt("certType")==1 || row.opt("certType")=="1")
        } && rows.map{it.getString("id")}.distinct().size==rows.size) { "官方调试证书记录不明确，已停止申请。" }
        return rows
    }

    private suspend fun findDeviceIdOrNull(udid: String): String? {
        var from = 0
        for (round in 0 until 20) {
            val text = gateway.send("GET", "/publish/v2/device/list?fromRecCount=$from&maxReqCount=100", null)
            val parsed = JSONObject(text)
            val status=agcStatus(parsed)
            check(status==null || status.opt("code")?.toString()=="0") { "官方设备查询未成功，未尝试注册。" }
            val list = parsed.optJSONArray("deviceList") ?: error("官方设备列表无效，未尝试注册。")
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
        return null
    }

    private suspend fun requestProfile(staging: File, certId: String, deviceId: String,
        snap: RequestSnapshot, approvedAcls: List<String>): Pair<Long, CandidateProfileProof> {
        onEvent("request_profile", "")
        val request = JSONObject()
            .put("provisionName", "yopu-helper-debug-" + now())
            .put("provisionType", 1)
            .put("certId", certId.trim())
            .put("appId", snap.appId)
            .put("deviceIdList", JSONArray().put(deviceId.trim()))
            .put("aclPermissionList", JSONArray(approvedAcls))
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
        // New downloads cannot commit on format/expiry parsing alone: the native
        // verifier binds the exact selected device, bundle, local key/cert and ACLs.
        val proof = crypto.verifyCandidate(File(staging, VERSION_KEY_NAME).absolutePath,
            File(staging, VERSION_CERT_NAME).absolutePath, profileFile.absolutePath,
            snap.bundle, snap.udid, approvedAcls)
        CandidateProfilePolicy.validateProof(proof, profileFile, now())
        check(proof.expiresAt == parsedExpiry) { "候选 Profile 到期信息不一致。" }
        val expiry = if (apiExpiry > 0L) minOf(apiExpiry, proof.expiresAt) else proof.expiresAt
        return expiry to proof
    }
}
