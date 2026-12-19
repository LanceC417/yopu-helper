package com.yopu.helper.service

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class InstallInputSnapshotTest {
    @get:Rule val temp=TemporaryFolder()
    @Test fun copyUsesStableBytesAndCleansOnlyOwnSnapshot() {
        val source=temp.newFile("original.hap").apply{writeText("HAP-ORIGINAL")}
        val base=temp.newFolder("input");val other=File(base,"other.hap").apply{writeText("other")}
        val snapshot=InstallInputSnapshot.capture(source,base)
        source.writeText("HAP-CHANGED")
        assertEquals("HAP-ORIGINAL",snapshot.file.readText());snapshot.verify();snapshot.close()
        assertFalse(snapshot.file.exists());assertTrue(other.exists());assertEquals("HAP-CHANGED",source.readText())
    }
    @Test fun expectedDigestMismatchCannotCreateSnapshot() {
        val source=temp.newFile("input.hap").apply{writeText("HAP")};val base=File(temp.root,"snapshots")
        assertThrows(IllegalStateException::class.java){InstallInputSnapshot.capture(source,base,"0".repeat(64))};assertFalse(base.exists())
    }
    @Test fun alteredSnapshotIsRejected() {
        val source=temp.newFile("input.hap").apply{writeText("HAP")};val snap=InstallInputSnapshot.capture(source,temp.newFolder("snapshot"))
        snap.file.writeText("OTHER");assertThrows(IllegalStateException::class.java){snap.verify()};snap.close()
    }
    @Test fun downloadOriginPolicyRejectsRedirectTargetsAndAcceptsOfficialHttps() {
        assertEquals("https://huawei.com/cert?opaque=synthetic",AgcDownloadPolicy.checkedUrl("https://huawei.com/cert?opaque=synthetic"))
        assertTrue(AgcDownloadPolicy.checkedUrl("https://nsp-appgallery-agcfs-drcn.obs.cn-north-2.myhuaweicloud.cn/file").startsWith("https://"))
        for(url in listOf("http://huawei.com/x","https://huawei.com.evil.invalid/x","https://u:p@huawei.com/x","https://127.0.0.1/x","https://huawei.com:8443/x","https://huawei.com/x#fragment"))
            assertThrows(IllegalStateException::class.java){AgcDownloadPolicy.checkedUrl(url)}
    }
}
