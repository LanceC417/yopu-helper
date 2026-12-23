package com.yopu.helper.service

import android.content.Context
import com.yopu.helper.hdc.HdcClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

typealias EventLog = (event: String, detail: String) -> Unit

data class SignResult(
    val signedPath: String,
    val deviceId: String,
    val bundleName: String,
    val expiresAt: Long,
    val inputSha256: String = "",
    val principalSha256: String = "",
)

data class RenewalStatus(
    val status: String,
    val daysLeft: Long,
    val expiresAt: Long,
    val verified: Boolean,
    val source: String,
)

/** 登录身份/元数据访问边界：仅列出即用服务需要的操作，生产实现委托 AuthService。 */
internal interface SigningAuth {
    fun getMeta(key: String, fallback: String): String
    fun setMeta(key: String, value: String)
    fun setMetaBatch(values: Map<String, String>)
    fun getAuthMode(): String
    fun getClientId(): String
    fun getServiceAccountKeyId(): String
    fun authTokenFingerprint(): String
    fun getAppId(): String
    suspend fun resolveSigningApp(bundle: String) {}
    suspend fun requireHuaweiSession(): String
    fun isLoggedIn(): Boolean
    fun isServiceAccountConfigured(): Boolean
    suspend fun ensureToken()
    suspend fun agcSend(method: String, path: String, body: String?): String
    suspend fun agcDownload(url: String, label: String): ByteArray
}

private class AuthServiceSigningAdapter(private val auth: AuthService) : SigningAuth {
    override fun getMeta(key: String, fallback: String): String = auth.getMeta(key, fallback)
    override fun setMeta(key: String, value: String) = auth.setMeta(key, value)
    override fun setMetaBatch(values: Map<String, String>) = auth.setMetaBatch(values)
    override fun getAuthMode(): String = auth.getAuthMode()
    override fun getClientId(): String = auth.getClientId()
    override fun getServiceAccountKeyId(): String = auth.getServiceAccountKeyId()
    override fun authTokenFingerprint(): String = auth.signingFingerprint()
    override fun getAppId(): String = auth.signingAppId()
    override suspend fun resolveSigningApp(bundle: String) = auth.resolveSigningApp(bundle)
    override suspend fun requireHuaweiSession(): String = auth.requireHuaweiSession()
    override fun isLoggedIn(): Boolean = auth.isLoggedIn()
    override fun isServiceAccountConfigured(): Boolean = auth.isServiceAccountConfigured()
    override suspend fun ensureToken() {
        auth.ensureToken()
    }
    override suspend fun agcSend(method: String, path: String, body: String?): String = auth.agcSend(method, path, body)
    override suspend fun agcDownload(url: String, label: String): ByteArray = auth.agcDownload(url, label)
}

private fun sanitizeFileName(name: String): String {
    val cleaned = name.replace(Regex("[^A-Za-z0-9._-]+"), "_").trim('_', '.', '-')
    return cleaned.ifEmpty { "app.hap" }
}

/**
 * 签名服务外观：在线申请 / 离线导入统一走版本化存储。
 * 在线与导入各用独立版本根目录；每次发布先把同一套 key/cert/Profile 完整写入
 * 独立版本目录并全量校验，再通过单个 current 指针原子切换生效。
 * 校验失败、写入失败、进程崩溃都不会损坏旧版；重试幂等；并发互斥。
 */
class SigningService internal constructor(
    private val rootDir: File,
    private val transport: HdcClient,
    private val auth: SigningAuth,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    ops: FileOps = RealFileOps,
) {
    /** 供 Android 运行时与外部二进制兼容探针使用；初始化不调用可选账号/网络方法。 */
    constructor(context: Context, transport: HdcClient, auth: AuthService) : this(
        context.applicationContext.filesDir,
        transport,
        AuthServiceSigningAdapter(auth),
    )

    private fun legacyBase(): File = File(rootDir, "signing")
    private fun signedBase(): File = File(rootDir, "signed")

    private val onlineVersions = MaterialVersions(File(rootDir, "signing/online"), ops, clock)
    private val importedVersions = MaterialVersions(File(rootDir, "signing/imported"), ops, clock)
    private val provisionMutex = Mutex()
    @Volatile private var logSink: EventLog = { _, _ -> }
    private val signingActive = AtomicBoolean(false)

    private fun ensureNotSigning() {
        if (signingActive.get()) {
            throw IllegalStateException("正在签名或安装，请等待任务完成后再更改签名材料。")
        }
    }

    private val gateway = object : AgcGateway {
        override suspend fun send(method: String, path: String, body: String?): String =
            auth.agcSend(method, path, body)
        override suspend fun download(url: String, label: String): ByteArray =
            auth.agcDownload(url, label)
    }
    private val crypto = object : MaterialCrypto {
        override suspend fun generateKeypair(keyPath: String, csrPath: String): String =
            transport.generateKeypair(keyPath, csrPath)
        override suspend fun importP12(p12Path: String, password: String, keyOut: String, certOut: String) =
            transport.importP12(p12Path, password, keyOut, certOut)
        override suspend fun profileExpiry(profilePath: String): Long =
            transport.profileExpiry(profilePath)
        override suspend fun verifyProfile(keyPath: String, certPath: String, profilePath: String) =
            transport.verifyProfile(keyPath, certPath, profilePath)
        override suspend fun verifyMaterial(keyPath: String, certPath: String) =
            transport.verifyMaterial(keyPath, certPath)
        override suspend fun verifyCandidate(keyPath: String, certPath: String, profilePath: String,
            bundleName: String, udid: String, approvedAcls: List<String>): CandidateProfileProof =
            transport.verifyCandidate(keyPath, certPath, profilePath, bundleName, udid, approvedAcls)

    }
    private val metaStore = object : MetaStore {
        override fun get(key: String, fallback: String): String = auth.getMeta(key, fallback)
        override fun set(key: String, value: String) = auth.setMeta(key, value)
    }
    private val onlineEngine = MaterialProvisioner(
        onlineVersions, SOURCE_ONLINE, gateway, crypto, metaStore,
        now = clock,
        observeAuth = { authSnapshot() },
        onEvent = { event, detail -> logSink(event, detail) },
        mutex = provisionMutex,
    )
    private val importedEngine = MaterialProvisioner(
        importedVersions, SOURCE_IMPORTED, gateway, crypto, metaStore,
        now = clock,
        observeAuth = { authSnapshot() },
        onEvent = { event, detail -> logSink(event, detail) },
        mutex = provisionMutex,
    )

    /** 上一次设置的强制刷新标记：只跳过下一次的缓存读取，不删除材料、不清有效期。 */
    @Volatile private var forceRefreshOnce = false

    init {
        // 先按内存中尚未改写的旧元数据迁移，再按可读版本校准；任何失败/不完整状态都不覆盖旧展示键。
        try {
            migrateLegacyIfNeeded()
            reconcileBeforeRead()
        } catch (_: RuntimeException) {
            // 启动校验失败不阻塞构造；后续读取会再次尝试，旧文件与旧元数据均保留。
        }
    }

    private fun summaryOf(ref: VersionRef?): MaterialSummary? = ref?.let {
        MaterialSummary(
            source = it.meta.source,
            certId = it.meta.certId,
            bundle = it.meta.bundle,
            udid = it.meta.udid,
            expiresAt = it.meta.expiresAt,
            verified = it.meta.verified,
        )
    }

    private fun hasLegacyArtifacts(): Boolean = listOf(
        VERSION_KEY_NAME, VERSION_CERT_NAME, VERSION_PROFILE_NAME, VERSION_CSR_NAME,
    ).any { File(legacyBase(), it).exists() }

    private fun activeMaterial(): ActiveMaterial = SigningSourcePolicy.resolve(
        preferred = auth.getMeta(META_SOURCE, ""),
        authMode = auth.getAuthMode(),
        online = summaryOf(onlineVersions.current()),
        imported = summaryOf(importedVersions.current()),
    )

    private fun expectedActiveSource(active: ActiveMaterial): String = active.signingSource ?: ""

    private fun expectedActiveExpiry(active: ActiveMaterial): String = (active.material?.expiresAt ?: 0L).toString()

    /**
     * 从实际生效版本重新校准共享展示键。清除或切换后也调用它，
     * 因此另一类材料仍然有效时不需要也不允许删除它。
     * 在线可能尚无缓存（等待首次申请），此时保留 online 偏好展示而不伪造材料或有效期。
     */
    private fun syncSharedMetadata() {
        val active = activeMaterial()
        val selected = active.material
        val sourceValue = expectedActiveSource(active)
        val values = mutableMapOf(
            META_SOURCE to sourceValue,
            META_CERT_ID to (selected?.certId ?: ""),
            META_PROFILE_BUNDLE to (selected?.bundle ?: ""),
            META_PROFILE_UDID to (selected?.udid ?: ""),
            META_PROFILE_EXPIRES_AT to expectedActiveExpiry(active),
            META_PROFILE_VERIFIED to if (selected?.verified == true) "1" else "0",
        )
        auth.setMetaBatch(values)
    }

    private fun historyBinding(): String =
        ProvisionPolicy.sha256Hex("history-v2|"+principalNow()+"|"+auth.getAppId().trim())

    private fun authSnapshot(): Pair<String, String> = Pair(principalNow(), auth.getAppId().trim())

    private fun principalNow(): String = ProvisionPolicy.principalKeyOf(
        auth.getAuthMode(),
        auth.getClientId(),
        auth.getServiceAccountKeyId(),
        auth.authTokenFingerprint(),
    )

    private fun isOnlineCacheOwnedByCurrent(ref: VersionRef): Boolean {
        val meta = ref.meta
        if (meta.source != SOURCE_ONLINE) return false
        val principal = principalNow()
        val appId = auth.getAppId().trim()
        return principal.isNotBlank() && appId.isNotBlank() &&
            meta.principal == principal && meta.appId == appId
    }

    /**
     * 旧版迁移：只读内存中的旧来源/有效期等展示元数据，待目标版本完整提交并可读后才回收旧件。
     * 来源不明、文件不全、读写异常、提交/回读失败均保留旧文件与旧展示键，下次启动可重试。
     * 旧在线材料没有可信 owner 证据，迁移时保留文件和展示但将归属留空，绝不写成当前登录主体。
     */
    private fun migrateLegacyIfNeeded() {
        try {
            val legacyDir = legacyBase()
            val key = File(legacyDir, VERSION_KEY_NAME)
            val cert = File(legacyDir, VERSION_CERT_NAME)
            val profile = File(legacyDir, VERSION_PROFILE_NAME)
            if (!key.isFile && !cert.isFile && !profile.isFile) return
            val source = auth.getMeta(META_SOURCE, "")
            if (source != SOURCE_ONLINE && source != SOURCE_IMPORTED) return
            val versions = if (source == SOURCE_IMPORTED) importedVersions else onlineVersions
            val alreadyCommitted = versions.current()
            if (alreadyCommitted != null) {
                // 上次迁移可能已切换版本指针，但在清理旧根文件前退出。只有三件内容与已提交版本
                // 完全一致时，旧根才只是重复副本；不一致的旧根绝不删除，避免把另一份有效材料当残留。
                val sameCommittedCopy = key.readBytes().contentEquals(alreadyCommitted.files.keyFile.readBytes()) &&
                    cert.readBytes().contentEquals(alreadyCommitted.files.certFile.readBytes()) &&
                    profile.readBytes().contentEquals(alreadyCommitted.files.profileFile.readBytes())
                if (sameCommittedCopy) {
                    key.delete()
                    File(legacyDir, VERSION_CSR_NAME).delete()
                    cert.delete()
                    profile.delete()
                }
                return
            }
            if (!key.isFile || !cert.isFile || !profile.isFile) return
            val entries = mutableMapOf(
                VERSION_KEY_NAME to key.readBytes(),
                VERSION_CERT_NAME to cert.readBytes(),
                VERSION_PROFILE_NAME to profile.readBytes(),
            )
            val csr = File(legacyDir, VERSION_CSR_NAME)
            if (csr.isFile) entries[VERSION_CSR_NAME] = csr.readBytes()
            val expires = auth.getMeta(META_PROFILE_EXPIRES_AT, "0").toLongOrNull() ?: 0L
            val isOnline = source == SOURCE_ONLINE
            val committed = versions.commitFiles(
                entries,
                VersionMeta(
                    source = source,
                    certId = auth.getMeta(META_CERT_ID, ""),
                    bundle = auth.getMeta(META_PROFILE_BUNDLE, ""),
                    udid = auth.getMeta(META_PROFILE_UDID, ""),
                    expiresAt = expires,
                    verified = auth.getMeta(META_PROFILE_VERIFIED, "0") == "1",
                    // 旧在线文件没有归属凭据：不得由当前登录身份补写 principal/appId。
                    principal = if (isOnline) "" else principalNow(),
                    appId = if (isOnline) "" else auth.getAppId().trim(),
                ),
                strictBinding = isOnline,
            )
            // 再读一次已提交版本，确认指针与完整文件可读后才回收旧件。
            val verified = versions.current()
            if (verified == null || verified.versionId != committed.versionId || verified.meta.source != source) return
            key.delete()
            csr.delete()
            cert.delete()
            profile.delete()
        } catch (_: Exception) {
            // 保留旧文件与旧展示元数据，允许下次启动重试。
            return
        }
    }

    /** 在线申请的前置统一校验：联网或生成密钥前检查 appId（两种认证模式都要求）。 */
    private suspend fun ensureOnlineReady() {
        if (auth.getAuthMode() == AUTH_MODE_SERVICE_ACCOUNT) {
            if (!auth.isServiceAccountConfigured()) {
                throw IllegalStateException("未配置 ServiceAccount 凭据，请先在设置中导入。")
            }
        } else {
            // 在计算账号快照和发起任何 AGC 请求前先完成续期；同一登录会话标识在续期后不变。
            auth.ensureToken()
        }
        if (auth.getAppId().trim().isEmpty()) {
            throw IllegalStateException("缺少 AGC 应用 ID（appId），请先在设置中填写后再申请 Profile。")
        }
    }

    fun isImportedReady(): Boolean {
        migrateLegacyIfNeeded()
        return importedVersions.current() != null
    }

    /** 在线缓存仅对当前认证主体与 appId 可信；旧版无归属迁移件仍可展示，但不能作为当前账号可复用材料。 */
    fun isOnlineReady(): Boolean {
        migrateLegacyIfNeeded()
        val ref = onlineVersions.current() ?: return false
        return isOnlineCacheOwnedByCurrent(ref)
    }

    fun hasCredentials(): Boolean {
        // 与 signAndInstall 使用同一生效来源，避免已切到在线但退出登录后仍显示可安装。
        return when (activeSigningSource()) {
            SOURCE_IMPORTED -> importedVersions.current() != null
            SOURCE_ONLINE -> auth.isLoggedIn()
            else -> auth.isLoggedIn()
        }
    }

    fun currentSource(): String {
        migrateLegacyIfNeeded()
        reconcileBeforeRead()
        return activeMaterial().displaySource
    }

    private fun reconcileBeforeRead() {
        // 历史文件尚未安全迁移/仍不完整时，任何读取都不得用空版本覆盖其原有展示键。
        if (hasLegacyArtifacts()) return
        val active = activeMaterial()
        val consistent = auth.getMeta(META_SOURCE, "") == expectedActiveSource(active) &&
            auth.getMeta(META_PROFILE_EXPIRES_AT, "0") == expectedActiveExpiry(active)
        if (!consistent) {
            try {
                syncSharedMetadata()
            } catch (_: RuntimeException) {
                // 存储暂不可写时仍返回版本中的真实状态。
            }
        }
    }

    /** 实际会被 signAndInstall 使用的来源（online/imported）；没有任何完整版本时为 null。 */
    fun activeSigningSource(): String? {
        migrateLegacyIfNeeded()
        reconcileBeforeRead()
        return activeMaterial().signingSource
    }

    fun profileExpiresAt(): Long {
        migrateLegacyIfNeeded()
        reconcileBeforeRead()
        val active = activeMaterial()
        return active.material?.expiresAt
            ?: if (active.signingSource == null) {
                auth.getMeta(META_PROFILE_EXPIRES_AT, "0").toLongOrNull() ?: 0L
            } else 0L
    }

    /** 已导入材料的独立有效期，用于设置页展示；不受当前在线来源或其缓存影响。 */
    fun importedProfileExpiresAt(): Long {
        migrateLegacyIfNeeded()
        return importedVersions.current()?.meta?.expiresAt ?: 0L
    }

    fun renewalStatus(): RenewalStatus {
        val expiresAt = profileExpiresAt()
        val source = currentSource()
        val verified = activeMaterial().material?.verified
            ?: (auth.getMeta(META_PROFILE_VERIFIED, "0") == "1")
        if (expiresAt <= 0L) {
            return RenewalStatus("none", 0L, 0L, verified, source)
        }
        val now = clock()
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

    /** 错误分类：仅明确证书失效才需要换证一次（委托 [ProvisionPolicy]）。 */
    internal fun isCertInvalidError(e: Throwable): Boolean =
        ProvisionPolicy.isCertInvalidError(e)

    /**
     * 强制续签：只设置一次性标记、跳过下一次的缓存读取。
     * 不删除 Profile 文件、不清除有效期；刷新失败时旧版保持可用。
     */
    fun invalidateProfile() {
        if (activeSigningSource() == SOURCE_IMPORTED) {
            throw IllegalStateException("当前使用导入证书签名，无需在线续签。")
        }
        forceRefreshOnce = true
    }

    suspend fun importMaterials(p12Path: String, password: String, profilePath: String) {
        ensureNotSigning()
        withContext(Dispatchers.IO) {
            migrateLegacyIfNeeded()
            importedEngine.importOffline(p12Path, password, profilePath, principalNow())
        }
    }

    fun clearImported() {
        ensureNotSigning()
        migrateLegacyIfNeeded()
        importedVersions.clear()
        // 只清除 imported 版本；若在线版本仍完整存在则回退为在线并恢复其元数据。
        syncSharedMetadata()
    }

    fun clearOnlineCache() {
        ensureNotSigning()
        onlineVersions.clear()
        forceRefreshOnce = false
        // 在线与导入互不覆盖：清除 online 后，仍有效的导入材料自动成为生效来源。
        syncSharedMetadata()
    }

    /**
     * 显式选择在线来源：不要求旧在线缓存存在，申请会在下次签名时按当前账号/设备/包名发起。
     * 已导入材料原样保留；在线申请失败时可通过 switchToImported 直接回退离线。
     */
    fun switchToOnline() {
        ensureNotSigning()
        migrateLegacyIfNeeded()
        auth.setMeta(META_SOURCE, SOURCE_ONLINE)
        syncSharedMetadata()
    }

    /** 非破坏性切换：保留在线材料，按用户明确选择使用导入材料。 */
    fun switchToImported() {
        ensureNotSigning()
        migrateLegacyIfNeeded()
        if (importedVersions.current() == null) {
            throw IllegalStateException("当前没有可用的导入签名材料，请先导入。")
        }
        auth.setMeta(META_SOURCE, SOURCE_IMPORTED)
        syncSharedMetadata()
    }

    /** 签名前重验选中材料 Profile：密钥/证书存在且 Profile 可解析，并且未到达到期边界。 */
    private suspend fun verifyMaterialAtUse(ref: VersionRef, source: String) {
        val files = ref.files
        if (!files.keyFile.isNonEmptyFile() || !files.certFile.isNonEmptyFile() || !files.profileFile.isNonEmptyFile()) {
            throw IllegalStateException(
                if (source == SOURCE_IMPORTED) "导入的签名材料不完整，请重新导入。"
                else "在线缓存的签名材料不完整，请重新申请。",
            )
        }
        val expiredMessage = if (source == SOURCE_IMPORTED) {
            "导入的 Profile 已过期，请重新导入。"
        } else {
            "在线缓存的 Profile 已过期，请重新申请。"
        }
        val damagedMessage = if (source == SOURCE_IMPORTED) {
            "无法读取导入的 Profile，请重新导入。"
        } else {
            "无法读取在线缓存的 Profile，请重新申请。"
        }
        val parsedExpiry = try {
            transport.profileExpiry(files.profileFile.absolutePath)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IllegalStateException(damagedMessage, e)
        }
        if (parsedExpiry <= 0L) throw IllegalStateException(damagedMessage)
        val now = clock()
        if (ref.meta.expiresAt <= now || parsedExpiry <= now) throw IllegalStateException(expiredMessage)
        // 证书/私钥也必须在真正签名前重新验证；导入件与在线缓存同样不能永久信任。
        // 本地校验先于网络申请、signHap 与 install；失败保留原材料，不清除有效版本。
        val materialDamagedMessage = if (source == SOURCE_IMPORTED) {
            "导入的签名材料校验失败，请重新导入。"
        } else {
            "在线缓存的签名材料校验失败，请重新申请。"
        }
        try {
            transport.verifyMaterial(files.keyFile.absolutePath, files.certFile.absolutePath)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IllegalStateException(materialDamagedMessage, e)
        }
    }

    suspend fun signAndInstall(
        target: String,
        deviceModel: String,
        hapPath: String,
        hapName: String,
        expectedDevice: String? = null,
        expectedBundle: String? = null,
        expectedInputSha256: String? = null,
        expectedPrincipalSha256: String? = null,
        log: EventLog,
    ): SignResult {
        if (!signingActive.compareAndSet(false, true)) {
            throw IllegalStateException("已有签名或安装任务正在进行，请等待完成。")
        }
        try {
            return withContext(Dispatchers.IO) {
                val session = auth.requireHuaweiSession()
                check(session.isNotBlank()) { "请先登录华为账号。" }
                check(File(hapPath).length() <= InstallInputSnapshot.MAX_SIGNING_BYTES) {
                    "此安装包需要重新签名，Android 端目前只能为 100 MiB 以内的文件签名。"
                }
                InstallInputSnapshot.capture(File(hapPath), File(rootDir, "install-inputs"), expectedInputSha256).use { input ->
                migrateLegacyIfNeeded()
                logSink = log
                try {
                    val active = activeMaterial()
                    val signingSource = active.signingSource
                    val imported = signingSource == SOURCE_IMPORTED
                    val force = if (!imported) synchronized(this@SigningService) {
                        forceRefreshOnce.also { forceRefreshOnce = false }
                    } else false

                    // 先重验当前选中的本地/在线缓存，再开始网络或任何签名/安装副作用。
                    val importedSelected: VersionRef? = if (imported) {
                        val selected = importedVersions.current()
                            ?: throw IllegalStateException("导入的签名材料不可用，请重新导入。")
                        verifyMaterialAtUse(selected, SOURCE_IMPORTED)
                        selected
                    } else {
                        val cachedOnline = onlineVersions.current()
                        if (cachedOnline != null && isOnlineCacheOwnedByCurrent(cachedOnline) && !force) {
                            verifyMaterialAtUse(cachedOnline, SOURCE_ONLINE)
                        }
                        null
                    }

                    log("parsing_bundle", hapName)
                    val bundleName = transport.hapBundleName(input.file.absolutePath)
                    if (bundleName.isEmpty()) throw IllegalStateException("未能解析 HAP 的 bundleName。")
                    log("bundle", bundleName)
                    signedBase().mkdirs()
                    val udid = transport.udid(target)
                    check(udid.isNotBlank()) { "请重新连接设备。" }
                    var deviceId = ""
                    check(expectedBundle == null || (!imported && expectedBundle == bundleName)) { "应用或签名方式已变化，请重新选择安装包。" }
                    if (!imported) {
                        log("reading_udid", "")
                        require(udid.isNotBlank()) { "无法读取设备信息，请重新连接。" }
                        deviceId = java.security.MessageDigest.getInstance("SHA-256").digest(udid.toByteArray())
                            .joinToString("") { "%02x".format(it) }
                        check(expectedDevice == null || expectedDevice == deviceId) { "请连接上次安装这个应用的设备。" }
                        log("resolving_app", "")
                        auth.resolveSigningApp(bundleName)
                        ensureOnlineReady()
                    }

                    val principalHash = if (imported) "" else historyBinding()
                    check(expectedPrincipalSha256 == null || (!imported && principalHash == expectedPrincipalSha256)) {
                        "账号或应用授权已变化，请重新选择安装包。"
                    }
                    check(session == auth.requireHuaweiSession() && transport.udid(target) == udid) {
                        "账号或设备已变化，请重新确认。"
                    }
                    val materials: VersionRef = if (imported) {
                        importedSelected
                            ?: throw IllegalStateException("导入的签名材料不可用，请重新导入。")
                    } else {
                        val issued = onlineEngine.provisionOnline(
                            ProvisionInputs(principalNow(), auth.getAppId(), udid, bundleName, deviceModel, force),
                        )
                        // 新写入的在线版本在进入签名/安装前同样重验，避免期间时钟到达边界或文件异常。
                        verifyMaterialAtUse(issued, SOURCE_ONLINE)
                        syncSharedMetadata()
                        issued
                    }
                    // 原始文件名只用于展示和日志；签名输出由内部无空格 ID 派生，每次唯一，避免旧产物误判。
                    val internalStem = sanitizeFileName(File(hapPath).nameWithoutExtension)
                        .removeSuffix(".hap").ifEmpty { "hap" }
                    val signedName = "${internalStem.take(48)}-signed-${System.currentTimeMillis()}-${UUID.randomUUID().toString().take(8)}.hap"
                    val signedPath = File(signedBase(), signedName).absolutePath

                    log("verifying_materials", "")
                    val candidateSnapshot = if (materials.meta.candidatePolicy != 0) {
                        val selectedUdid = transport.udid(target)
                        check(selectedUdid == udid) { "选中的设备已变化，请重新连接。" }
                        val scope = authSnapshot()
                        CandidateProfilePolicy.requireScope(materials, scope.first, scope.second, bundleName, selectedUdid)
                        CandidateProfilePolicy.verifyBeforeUse(materials, bundleName, selectedUdid, clock()) {
                            key, cert, profile, bundle, selected, acls ->
                            transport.verifyCandidate(key, cert, profile, bundle, selected, acls)
                        }
                        CandidateProfilePolicy.captureMaterials(materials)
                    } else null
                    input.verify()
                    log("signing", hapName)
                    try {
                        transport.signHap(
                            inputHap = input.file.absolutePath,
                            outputHap = signedPath,
                            keyPath = materials.files.keyFile.absolutePath,
                            certPath = materials.files.certFile.absolutePath,
                            profilePath = materials.files.profileFile.absolutePath,
                        )
                        input.verify()
                        log("signed", "")

                        // Signing may await native work: rebind the live selected
                        // target/account/app and cryptographic proof afterwards.
                        // This new strict gate must never reinterpret old imports.
                        if (candidateSnapshot != null) {
                            val selectedUdid = transport.udid(target)
                            val outputBundle = transport.hapBundleName(signedPath)
                            check(outputBundle == bundleName) { "签名产物的应用包名已变化，拒绝安装。" }
                            var scope = authSnapshot()
                            CandidateProfilePolicy.requireScope(materials, scope.first, scope.second, outputBundle, selectedUdid)
                            CandidateProfilePolicy.requireUnchangedMaterials(materials, candidateSnapshot)
                            CandidateProfilePolicy.verifyBeforeUse(materials, outputBundle, selectedUdid, clock()) {
                                key, cert, profile, bundle, selected, acls ->
                                transport.verifyCandidate(key, cert, profile, bundle, selected, acls)
                            }
                            CandidateProfilePolicy.requireUnchangedMaterials(materials, candidateSnapshot)
                            scope = authSnapshot()
                            CandidateProfilePolicy.requireScope(materials, scope.first, scope.second, outputBundle, selectedUdid)
                        }
                        if (!imported) check(principalHash == historyBinding()) { "安装前授权会话已变化，已停止安装。" }
                        check(session == auth.requireHuaweiSession()) { "华为登录已变化，请重新确认。" }
                        check(transport.udid(target) == udid) { "目标设备已变化，请重新连接。" }
                        log("installing", "")
                        val output = transport.install(target, signedPath)
                        log("installed", "")
                        if (output.isNotEmpty()) log("output", output)
                        SignResult(
                            signedPath = signedPath,
                            deviceId = deviceId,
                            bundleName = bundleName,
                            expiresAt = materials.meta.expiresAt,
                            inputSha256 = input.sha256,
                            principalSha256 = principalHash,
                        )
                    } catch (e: Exception) {
                        // 只回收本次新建的失败输出，不删除其他签名或任何有效材料。
                        try {
                            File(signedPath).delete()
                        } catch (_: SecurityException) {
                            // 清理失败不遮蔽原始签名/安装错误。
                        }
                        throw e
                    }
                } finally {
                    logSink = { _, _ -> }
                }
                }
            }
        } finally {
            signingActive.set(false)
        }
    }
}
