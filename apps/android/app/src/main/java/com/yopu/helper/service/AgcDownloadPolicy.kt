package com.yopu.helper.service

import java.net.URI

/** Public certificate/Profile URLs must not turn into arbitrary credentialless fetches. */
internal object AgcDownloadPolicy {
    fun checkedUrl(raw: String): String {
        val uri=runCatching { URI(raw.trim()) }.getOrNull()
        val host=uri?.host?.lowercase().orEmpty()
        val allowed=host=="nsp-appgallery-agcfs-drcn.obs.cn-north-2.myhuaweicloud.cn" ||
            listOf("huawei.com","hicloud.com","myhuaweicloud.com","dbankcdn.com","dbankcloud.cn").any { host==it || host.endsWith(".$it") }
        check(raw.length<=8192 && uri!=null && uri.scheme=="https" && uri.userInfo==null && uri.fragment==null && uri.port in listOf(-1,443) && allowed) {
            "华为签名材料下载地址不在受信任的 HTTPS 范围，已停止下载。"
        }
        return uri.toASCIIString()
    }
}
