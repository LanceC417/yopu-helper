package com.yopu.helper.ui

import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.ViewModel
import com.yopu.helper.hap.HapInfo
import com.yopu.helper.hdc.DeviceInfo
import java.io.File

/**
 * 主流程状态容器：挂在 Activity 级 ViewModelStore 下。
 * - 从设置页返回、屏幕旋转等重建时保留 device/hap/logs；
 * - P1-03：confirmedAddress 记录连接成功时的输入，输入偏离即视为未确认。
 */
class HelperViewModel : ViewModel() {
    val addressState = mutableStateOf("")
    val confirmedAddressState = mutableStateOf("")
    val deviceState = mutableStateOf<DeviceInfo?>(null)
    val hapFileState = mutableStateOf<File?>(null)
    val hapInfoState = mutableStateOf<HapInfo?>(null)
    val busyState = mutableStateOf(false)
    val installationStageState = mutableStateOf(InstallationStage.IDLE)
    val errorState = mutableStateOf<String?>(null)
    val messageState = mutableStateOf<String?>(null)
    val installedState = mutableStateOf(false)
    val logs = mutableStateListOf<String>()

    /** 连接请求序号：只采纳最新一次的结果，防乱序。 */
    var connectSeq = 0

    /** 输入与已确认地址一致且已连接成功，才允许安装。 */
    fun isAddressConfirmed(): Boolean {
        val target = deviceState.value ?: return false
        val confirmed = confirmedAddressState.value
        return confirmed.isNotEmpty() &&
            addressState.value.trim() == confirmed &&
            target.target == confirmed
    }

    private var confirmedDeviceDigest = ""

    fun canPickPackage(signedIn: Boolean): Boolean =
        signedIn && isAddressConfirmed() && confirmedDeviceDigest.isNotEmpty()

    fun matchesDevice(digest: String): Boolean =
        canPickPackage(true) && digest == confirmedDeviceDigest

    fun confirmDevice(input: String, found: DeviceInfo, digest: String = "") {
        if (digest.isEmpty() || digest != confirmedDeviceDigest) {
            hapFileState.value = null
            hapInfoState.value = null
        }
        confirmedDeviceDigest = digest
        deviceState.value = found
        confirmedAddressState.value = input.trim()
        installedState.value = false
        installationStageState.value = InstallationStage.IDLE
    }

    /** 输入偏离已确认地址时立即撤销安装资格并清除旧成功状态；已选 HAP 保留。 */
    fun editAddress(value: String) {
        addressState.value = value
        if (value.trim() != confirmedAddressState.value) {
            installedState.value = false
            messageState.value = null
        }
    }

    /** 重连失败清目标：旧 device/confirmed 一并清空，避免脏目标可安装。 */
    fun clearTarget() {
        confirmedDeviceDigest = ""
        hapFileState.value = null
        hapInfoState.value = null
        deviceState.value = null
        confirmedAddressState.value = ""
        installedState.value = false
        installationStageState.value = InstallationStage.IDLE
    }

    fun appendLog(line: String) {
        logs.add(line)
        while (logs.size > 200) logs.removeAt(0)
    }
}
