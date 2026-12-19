package com.yopu.helper.ui

/** Public phase labels contain no account, UDID, token or provider response. */
enum class InstallationStage {
    IDLE, CHECKING, RESOLVING_APP, PREPARING, VERIFYING, SIGNING, INSTALLING, SUCCEEDED, FAILED;

    fun label(zh: Boolean): String = when (this) {
        IDLE -> ""
        CHECKING -> if (zh) "正在核验安装包与所选设备…" else "Checking package and selected device…"
        RESOLVING_APP -> if (zh) "正在核对账号权限与已登记的目标应用…" else "Checking account access and registered app…"
        PREPARING -> if (zh) "正在准备此设备的签名材料…" else "Preparing signing materials for this device…"
        VERIFYING -> if (zh) "正在验证签名材料与安装范围…" else "Verifying signing materials and installation scope…"
        SIGNING -> if (zh) "正在本地签名…" else "Signing locally…"
        INSTALLING -> if (zh) "正在安装到所选设备，请勿断开连接…" else "Installing to the selected device. Keep connected…"
        SUCCEEDED -> if (zh) "安装已完成" else "Installation completed"
        FAILED -> if (zh) "本次操作未完成，请查看下方错误并确认材料状态后重试。" else "Operation not completed. Check the error and signing material status before retrying."
    }

    companion object {
        fun fromEvent(event: String): InstallationStage? = when (event) {
            "parsing_bundle", "reading_udid" -> CHECKING
            "resolving_app" -> RESOLVING_APP
            "request_device", "request_cert", "request_profile", "profile_cached", "profile_ready" -> PREPARING
            "verifying_materials" -> VERIFYING
            "signing" -> SIGNING
            "installing" -> INSTALLING
            "installed" -> SUCCEEDED
            else -> null
        }
    }
}
