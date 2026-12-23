package com.yopu.helper.hdc

import android.content.Context
import com.yopu.helper.service.CandidateProfileProof
import org.json.JSONArray
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

data class DeviceInfo(
    val target: String,
    val model: String,
)

class HdcException(message: String) : Exception(message)

interface HdcClient {
    /** 内置 hdc 是否可用。不可用时 UI 必须明确提示，不能假装已连接。 */
    val available: Boolean

    suspend fun connect(address: String): DeviceInfo

    suspend fun install(target: String, hapPath: String): String

    suspend fun disconnect()

    suspend fun udid(target: String): String

    suspend fun generateKeypair(keyPath: String, csrPath: String): String

    suspend fun signHap(
        inputHap: String,
        outputHap: String,
        keyPath: String,
        certPath: String,
        profilePath: String,
    ): String

    suspend fun installRoute(hapPath: String, udid: String): String = error("缺少安装包检查组件")
    suspend fun verifyProfile(keyPath: String, certPath: String, profilePath: String): Unit = error("缺少授权检查组件")
    suspend fun hapBundleName(hapPath: String): String

    suspend fun importP12(p12Path: String, password: String, keyOut: String, certOut: String)

    suspend fun profileExpiry(profilePath: String): Long

    /** 仅比较公钥，不输出私钥内容；失败抛出 HdcException。 */
    suspend fun verifyMaterial(keyPath: String, certPath: String)

    /** New online candidates only; unavailable backends fail closed. */
    suspend fun verifyCandidate(keyPath: String, certPath: String, profilePath: String,
        bundleName: String, udid: String, approvedAcls: List<String>): CandidateProfileProof {
        throw HdcException("原生候选验证不可用。")
    }

    suspend fun ideStep(payload: String): String = error("开发工具接口不可用。")
    suspend fun serviceAccountJwt(credentialJson: String): String

    fun oauthStart(port: Int, callbackPath: String, expectedState: String)

    fun oauthPoll(): String

    fun oauthStop()
}

/** 随 APK 打包在 lib/arm64-v8a/libyopu_hdc.so 的进程内 hdc 主机，由 Rust 静态库与 JNI 桥接组成。 */
object NativeHdc {
    init {
        System.loadLibrary("yopu_hdc")
    }

    external fun connect(keyRoot: String, endpoint: String): String

    external fun install(keyRoot: String, target: String, hapPath: String): String

    external fun disconnect(): Int

    external fun udid(keyRoot: String, target: String): String

    external fun generateKeypair(keyPath: String, csrPath: String): String

    external fun signHap(
        inputHap: String,
        outputHap: String,
        keyPath: String,
        certPath: String,
        profilePath: String,
    ): String

    external fun installRoute(hapPath: String, udid: String): String
    external fun verifyProfile(keyPath: String, certPath: String, profilePath: String): String
    external fun hapBundleName(hapPath: String): String

    external fun importP12(p12Path: String, password: String, keyOut: String, certOut: String): String

    external fun profileExpiry(profilePath: String): String

    external fun verifyMaterial(keyPath: String, certPath: String): String

    external fun verifyCandidate(keyPath: String, certPath: String, profilePath: String,
        bundleName: String, udid: String, approvedAclsJson: String): String


    external fun ideStep(payload: String): String
    external fun serviceAccountJwt(credentialJson: String): String

    external fun oauthStart(port: Int, callbackPath: String, expectedState: String)

    external fun oauthPoll(): String

    external fun oauthStop(): Int


}

class NativeHdcClient(context: Context) : HdcClient {
    private val keyRoot = context.applicationContext.filesDir.absolutePath
    private val mutex = Mutex()


    override val available: Boolean = runCatching { NativeHdc }.isSuccess

    override suspend fun connect(address: String): DeviceInfo = withContext(Dispatchers.IO) {
        mutex.withLock {
            val target = address.trim()
            val model = NativeHdc.connect(keyRoot, target).trim()
            DeviceInfo(target = target, model = model.ifBlank { target })
        }
    }

    override suspend fun install(target: String, hapPath: String): String =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                NativeHdc.install(keyRoot, target.trim(), hapPath).trim()
            }
        }

    override suspend fun disconnect() {
        withContext(Dispatchers.IO) {
            runCatching {
                mutex.withLock {
                    NativeHdc.disconnect()
                }
            }
        }
    }

    override suspend fun udid(target: String): String = withContext(Dispatchers.IO) {
        mutex.withLock {
            NativeHdc.udid(keyRoot, target.trim()).trim()
        }
    }

    override suspend fun generateKeypair(keyPath: String, csrPath: String): String =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                NativeHdc.generateKeypair(keyPath, csrPath).trim()
            }
        }

    override suspend fun signHap(
        inputHap: String,
        outputHap: String,
        keyPath: String,
        certPath: String,
        profilePath: String,
    ): String = withContext(Dispatchers.IO) {
        mutex.withLock {
            NativeHdc.signHap(inputHap, outputHap, keyPath, certPath, profilePath).trim()
        }
    }

    override suspend fun installRoute(hapPath: String, udid: String): String = withContext(Dispatchers.IO) {
        mutex.withLock { NativeHdc.installRoute(hapPath, udid) }
    }

    override suspend fun verifyProfile(keyPath: String, certPath: String, profilePath: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock { NativeHdc.verifyProfile(keyPath, certPath, profilePath) }
        }
    }

    override suspend fun hapBundleName(hapPath: String): String = withContext(Dispatchers.IO) {
        mutex.withLock {
            NativeHdc.hapBundleName(hapPath).trim()
        }
    }

    override suspend fun importP12(p12Path: String, password: String, keyOut: String, certOut: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                NativeHdc.importP12(p12Path, password, keyOut, certOut)
            }
        }
    }

    override suspend fun profileExpiry(profilePath: String): Long = withContext(Dispatchers.IO) {
        mutex.withLock {
            val raw = NativeHdc.profileExpiry(profilePath).trim()
            raw.toLongOrNull() ?: throw HdcException("无法解析 Profile 有效期。")
        }
    }

    override suspend fun verifyMaterial(keyPath: String, certPath: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                NativeHdc.verifyMaterial(keyPath, certPath)
            }
        }
    }

    override suspend fun verifyCandidate(keyPath: String, certPath: String, profilePath: String,
        bundleName: String, udid: String, approvedAcls: List<String>): CandidateProfileProof =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                CandidateProfileProof.fromNativeJson(NativeHdc.verifyCandidate(keyPath, certPath,
                    profilePath, bundleName, udid, JSONArray(approvedAcls).toString()))
            }
        }

    override suspend fun ideStep(payload: String): String = NativeHdc.ideStep(payload)
    override suspend fun serviceAccountJwt(credentialJson: String): String =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                NativeHdc.serviceAccountJwt(credentialJson).trim()
            }
        }

    override fun oauthStart(port: Int, callbackPath: String, expectedState: String) {
        NativeHdc.oauthStart(port, callbackPath, expectedState)
    }

    override fun oauthPoll(): String = NativeHdc.oauthPoll()

    override fun oauthStop() {
        runCatching { NativeHdc.oauthStop() }
    }

}
