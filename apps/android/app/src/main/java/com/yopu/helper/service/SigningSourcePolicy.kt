package com.yopu.helper.service

/**
 * 当前实际生效的签名材料摘要。仅用于选择与展示，不包含任何私钥或口令。
 */
data class MaterialSummary(
    val source: String,
    val certId: String,
    val bundle: String,
    val udid: String,
    val expiresAt: Long,
    val verified: Boolean,
)

data class ActiveMaterial(
    val signingSource: String?,
    val displaySource: String,
    val material: MaterialSummary?,
)

/**
 * P1-06：认证方式与签名来源相互独立。
 * 显式 preferred=online 表示下一次签名要在线申请：即使尚无在线缓存也保持 online，
 * 绝不自动落回导入件；保留导入版本供用户显式切回。preferred=imported 仍优先导入并允许
 * 在线缓存作为回退；无明确偏好时维持历史 imported?:online 选择。
 * 不删除任何一类材料；空白偏好且无版本时 signingSource=null，绝不把历史共享元数据当作有效材料。
 */
object SigningSourcePolicy {
    fun resolve(
        preferred: String,
        authMode: String,
        online: MaterialSummary?,
        imported: MaterialSummary?,
    ): ActiveMaterial {
        return when (preferred) {
            // 在线来源是显式选择：首次申请前没有缓存也要走在线流程，失败时由用户显式回退导入。
            SOURCE_ONLINE -> ActiveMaterial(SOURCE_ONLINE, SOURCE_ONLINE, online)
            SOURCE_IMPORTED -> {
                val selected = imported ?: online
                ActiveMaterial(selected?.source, selected?.source ?: authMode, selected)
            }
            else -> {
                val selected = imported ?: online
                ActiveMaterial(selected?.source, selected?.source ?: authMode, selected)
            }
        }
    }
}
