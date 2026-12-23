package com.yopu.helper.service

import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.util.UUID

/**
 * Safety ledger, not a cloud recovery implementation. An ambiguous/failed
 * issuance must never discard its key or trigger another certificate POST.
 * Pending evidence is deliberately outside disposable staging/version cleanup.
 */
internal class PendingCertificate(private val base: File) {
    private val marker = File(base, "active.json")
    fun isPending() = marker.exists()
    fun requireResolved() {
        check(!isPending()) {
            "上次调试证书申请结果待核对；本地密钥与 CSR 已保留，已阻止重复发证。请先在华为控制台核对证书，勿删除本应用数据。可切换已有签名材料；无法唯一核对前不会自动重试。"
        }
    }

    class Restored(val certName: String, val certId: String?)
    private fun claimData(snap: RequestSnapshot): JSONObject {
        check(marker.isFile && marker.length() in 1..16_384) { "证书申请结果待核对，已停止重复申请。" }
        val data = JSONObject(marker.readText())
        check(data.optInt("schema") == 1 && data.optString("scopeHash") == scopeHash(snap) &&
            data.optString("material").matches(Regex("[a-f0-9]{32}")) &&
            data.optString("certName") == "yhelper_" + data.optString("material")) {
            "保留的证书申请与当前账号、应用或设备不匹配，已停止申请。请使用原授权配置核对。"
        }
        return data
    }
    fun checkScope(snap: RequestSnapshot) { if(isPending()) claimData(snap) }
    fun restore(staging: File, snap: RequestSnapshot): Restored {
        val data = claimData(snap)
        val evidence = File(base,data.getString("material"))
        for ((name,hashKey) in listOf(VERSION_KEY_NAME to "keySha256",VERSION_CSR_NAME to "csrSha256")) {
            val file=File(evidence,name)
            check(InstallInputSnapshot.sha256(file,256*1024L)==data.getString(hashKey)) { "保留的证书密钥或 CSR 已变化，已停止申请。" }
            file.copyTo(File(staging,name),overwrite=true)
        }
        val receipt=File(evidence,"certificate.json")
        if (!receipt.exists()) return Restored(data.getString("certName"),null)
        check(receipt.length() in 1..16_384) { "保留的证书记录无效。" }
        val certificate=JSONObject(receipt.readText())
        val cert=File(evidence,VERSION_CERT_NAME)
        val id=certificate.getString("id")
        check(id.isNotBlank() && id.length<=256 && InstallInputSnapshot.sha256(cert,256*1024L)==certificate.getString("sha256")) { "保留的证书已变化，已停止申请。" }
        cert.copyTo(File(staging,VERSION_CERT_NAME),overwrite=true)
        return Restored(data.getString("certName"),id)
    }
    fun rememberVerified(staging: File, certId: String, snap: RequestSnapshot) {
        if (!isPending()) return
        val data=claimData(snap)
        check(data.getString("keySha256")==InstallInputSnapshot.sha256(File(staging,VERSION_KEY_NAME),256*1024L)) { "待恢复证书与当前私钥不匹配。" }
        val evidence=File(base,data.getString("material"))
        val cert=File(staging,VERSION_CERT_NAME)
        val bytes=cert.readBytes()
        check(bytes.size in 1..256*1024 && certId.isNotBlank() && certId.length<=256) { "待恢复证书记录无效。" }
        FileOutputStream(File(evidence,VERSION_CERT_NAME)).use {it.write(bytes);it.fd.sync()}
        val receipt=JSONObject().put("id",certId).put("sha256",InstallInputSnapshot.sha256(cert,256*1024L)).toString()
        FileOutputStream(File(evidence,"certificate.json")).use {it.write(receipt.toByteArray());it.fd.sync()}
        syncDirectory(evidence)
    }

    /** Must complete durably BEFORE the certificate POST. */
    fun claim(staging: File, snap: RequestSnapshot): String {
        requireResolved()
        base.mkdirs()
        syncDirectory(base.parentFile)
        syncDirectory(base.parentFile?.parentFile)
        syncDirectory(base.parentFile?.parentFile?.parentFile)
        val id = UUID.randomUUID().toString().replace("-", "")
        val evidence = File(base, id).apply { check(mkdir()) { "无法保留证书申请材料，未发起申请。" } }
        val key = File(staging, VERSION_KEY_NAME)
        val csr = File(staging, VERSION_CSR_NAME)
        check(key.isNonEmptyFile() && csr.isNonEmptyFile()) { "无法保留完整私钥与 CSR，未发起申请。" }
        for (name in listOf(VERSION_KEY_NAME, VERSION_CSR_NAME)) {
            val input = File(staging,name)
            check(input.length() <= 256 * 1024) { "证书申请材料过大。" }
            val output = File(evidence,name)
            FileOutputStream(output).use { stream -> input.inputStream().use { it.copyTo(stream) };stream.fd.sync() }
        }
        syncDirectory(evidence)
        val data = JSONObject().put("schema",1).put("material",id)
            .put("scopeHash",scopeHash(snap)).put("certName","yhelper_$id")
            .put("keySha256",InstallInputSnapshot.sha256(key,256*1024L))
            .put("csrSha256",InstallInputSnapshot.sha256(csr,256*1024L)).toString()
        // CREATE_NEW makes simultaneous processes fail closed. Empty/partial marker
        // after power loss still blocks: never treat malformed evidence as absence.
        check(marker.createNewFile()) { "证书申请结果待核对，已阻止重复发证。" }
        try {
            FileOutputStream(marker).use { it.write(data.toByteArray()); it.fd.sync() }
            syncDirectory(base)
        } catch (failure: Exception) {
            // This invocation created the marker and has not returned to the POST caller.
            // Never remove an existing or ambiguous claim from a previous invocation.
            if (marker.delete()) evidence.deleteRecursively()
            throw failure
        }
        return "yhelper_$id"
    }

    /** Only native-verified Profile + successfully published matching key can resolve it. */
    fun complete(snap: RequestSnapshot, published: VersionRef) {
        if (!isPending()) return
        val json = JSONObject(marker.readText())
        check(json.optInt("schema") == 1 && json.getString("scopeHash") == scopeHash(snap) &&
            json.getString("keySha256") == InstallInputSnapshot.sha256(published.files.keyFile,256*1024L) &&
            json.getString("csrSha256") == InstallInputSnapshot.sha256(published.files.csrFile,256*1024L)) {
            "证书申请保留记录与已发布材料不一致，请核对后处理。"
        }
        val id=json.getString("material")
        check(id.matches(Regex("[a-f0-9]{32}"))) { "证书申请保留记录无效。" }
        check(marker.delete()) { "证书申请已完成，但保留记录未能清除，请核对后处理。" }
        syncDirectory(base)
        // Removing this local duplicate cannot revoke any cloud certificate.
        File(base,id).deleteRecursively()
    }

    companion object {
        private fun scopeHash(snap: RequestSnapshot) = ProvisionPolicy.sha256Hex(
            org.json.JSONArray(listOf(snap.principal,snap.appId,snap.bundle,snap.udid)).toString())
        private fun syncDirectory(dir: File?) {
            check(dir != null && dir.isDirectory) { "证书申请目录不可用。" }
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        }
    }
}
