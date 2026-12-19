package com.yopu.helper.service

import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/** Receipt from the local trusted-CMS verifier, never a cloud/server success flag. */
data class CandidateProfileProof(
    val expiresAt: Long,
    val certificateNotAfter: Long,
    val profileSha256: String,
    val certificateSha256: String,
) {
    companion object {
        fun fromNativeJson(text: String): CandidateProfileProof {
            val j = JSONObject(text)
            return CandidateProfileProof(j.getLong("expiresAt"), j.getLong("certificateNotAfter"),
                j.getString("profileSha256"), j.getString("certificateSha256"))
        }
    }
}

/** New candidate contract only. Do not reinterpret legacy imported/multi-device Profiles. */
object CandidateProfilePolicy {
    const val VERSION = 1
    private val hashPattern = Regex("[0-9a-f]{64}")

    fun approvedAclSnapshot(acls: List<String>): List<String> {
        require(acls.size <= 128 && acls.toSet().size == acls.size &&
            acls.all { it.isNotBlank() && it.length <= 256 }) { "批准的 ACL 集合无效。" }
        return acls.toList()
    }

    fun validateProof(proof: CandidateProfileProof, profile: File, now: Long) {
        check(proof.expiresAt > now && proof.certificateNotAfter >= proof.expiresAt &&
            hashPattern.matches(proof.profileSha256) && hashPattern.matches(proof.certificateSha256)) {
            "原生候选验证回执无效，原有签名材料未改动。"
        }
        check(profile.isFile && profile.length() in 1..1024L * 1024L) { "候选 Profile 文件无效。" }
        val hash = fileHash(profile,1024L*1024L)
        check(hash == proof.profileSha256) { "候选 Profile 在验证后发生变化。" }
    }

    /** Ephemeral transaction snapshot, not an externally supplied attestation. */
    data class MaterialSnapshot(val profileHash: String, val certificateFileHash: String)

    private fun fileHash(file: File, maximum: Long): String {
        check(file.isFile && file.length() in 1..maximum) { "候选签名材料无效。" }
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            var total = 0L
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                check(total <= maximum) { "候选签名材料超过大小限制。" }
                digest.update(buffer,0,count)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun captureMaterials(ref: VersionRef): MaterialSnapshot = MaterialSnapshot(
        fileHash(ref.files.profileFile,1024L*1024L),fileHash(ref.files.certFile,256L*1024L))

    fun requireUnchangedMaterials(ref: VersionRef, snapshot: MaterialSnapshot) {
        check(captureMaterials(ref) == snapshot) { "签名期间候选证书或 Profile 发生变化，拒绝安装。" }
    }

    fun requireScope(ref: VersionRef, principal: String, appId: String, bundle: String, selectedUdid: String) {
        if (ref.meta.candidatePolicy == 0) return
        check(ref.meta.candidatePolicy == VERSION && principal.isNotBlank() && appId.isNotBlank() &&
            ref.meta.principal == principal && ref.meta.appId == appId &&
            ref.meta.bundle == bundle && ref.meta.udid == selectedUdid) {
            "账号、应用或设备已变化，拒绝签名或安装。"
        }
    }

    /** Returns without changing the legacy path; policy 1 must always reverify natively. */
    suspend fun verifyBeforeUse(
        ref: VersionRef, bundle: String, selectedUdid: String, now: Long,
        verify: suspend (key: String, cert: String, profile: String, bundle: String, udid: String, acls: List<String>) -> CandidateProfileProof,
    ) {
        if (ref.meta.candidatePolicy == 0) return
        check(ref.meta.candidatePolicy == VERSION) { "候选签名策略版本不受支持。" }
        check(bundle.isNotBlank() && selectedUdid.isNotBlank() &&
            ref.meta.bundle == bundle && ref.meta.udid == selectedUdid) { "当前应用或设备与候选签名材料不匹配。" }
        val acls = approvedAclSnapshot(ref.meta.approvedAcls)
        val proof = verify(ref.files.keyFile.absolutePath, ref.files.certFile.absolutePath,
            ref.files.profileFile.absolutePath, bundle, selectedUdid, acls)
        validateProof(proof, ref.files.profileFile, now)
        check(proof.profileSha256 == ref.meta.profileSha256 && ref.meta.expiresAt <= proof.expiresAt) {
            "候选材料已变化，拒绝签名或安装。"
        }
    }
}
