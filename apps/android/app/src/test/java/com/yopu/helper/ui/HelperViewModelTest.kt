package com.yopu.helper.ui

import com.yopu.helper.hdc.DeviceInfo
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HelperViewModelTest {
    @Test
    fun packageRequiresLoginAndCurrentDevice() {
        val vm = HelperViewModel()
        assertFalse(vm.canPickPackage(true))
        vm.editAddress("A")
        vm.confirmDevice("A", DeviceInfo("A", "phone"), "one")
        assertFalse(vm.canPickPackage(false))
        assertTrue(vm.canPickPackage(true))
        assertTrue(vm.matchesDevice("one"))
        assertFalse(vm.matchesDevice("two"))
        vm.hapFileState.value = java.io.File("pending.hap")
        vm.editAddress("B")
        assertFalse(vm.canPickPackage(true))
        vm.confirmDevice("B", DeviceInfo("B", "phone"), "two")
        assertTrue(vm.hapFileState.value == null)
        vm.clearTarget()
        assertFalse(vm.canPickPackage(true))
    }

    @Test
    fun connectionChangeClearsStaleInstallPhaseAndLabelsNeverContainDetails() {
        val vm = HelperViewModel()
        vm.installationStageState.value = InstallationStage.FAILED
        vm.confirmDevice("A", DeviceInfo("A", "A"))
        assertTrue(vm.installationStageState.value == InstallationStage.IDLE)
        vm.installationStageState.value = InstallationStage.SUCCEEDED
        vm.clearTarget()
        assertTrue(vm.installationStageState.value == InstallationStage.IDLE)
        assertTrue(InstallationStage.fromEvent("installing") == InstallationStage.INSTALLING)
        assertTrue(InstallationStage.fromEvent("installed") == InstallationStage.SUCCEEDED)
        assertTrue(InstallationStage.fromEvent("unknown-private-payload") == null)
    }

    @Test
    fun addressEditRevokesPreviouslyConfirmedTarget() {
        val vm = HelperViewModel()
        vm.addressState.value = "192.168.1.10:5555"
        vm.confirmDevice("192.168.1.10:5555", DeviceInfo("192.168.1.10:5555", "A"))
        vm.installedState.value = true
        assertTrue(vm.isAddressConfirmed())

        vm.editAddress("192.168.1.20:5555")
        assertFalse(vm.isAddressConfirmed())
        assertFalse(vm.installedState.value)

        // Text returned to the still-confirmed endpoint, but the old success flag is not restored.
        vm.editAddress("192.168.1.10:5555")
        assertTrue(vm.isAddressConfirmed())
        assertFalse(vm.installedState.value)
        vm.clearTarget()
        assertFalse(vm.isAddressConfirmed())
    }

    @Test
    fun reconnectFailureClearsOldDeviceAndSuccessFlag() {
        val vm = HelperViewModel()
        vm.addressState.value = " A "
        vm.confirmDevice(" A ", DeviceInfo("A", "A"))
        vm.installedState.value = true
        vm.addressState.value = "B"
        vm.clearTarget()
        assertFalse(vm.isAddressConfirmed())
        assertFalse(vm.installedState.value)
        assertTrue(vm.deviceState.value == null)
    }

    @Test
    fun confirmedTargetDoesNotMatchAnotherOutput() {
        val vm = HelperViewModel()
        vm.addressState.value = "A"
        vm.confirmDevice("A", DeviceInfo("OTHER", "OTHER"))
        assertFalse(vm.isAddressConfirmed())
    }
}
