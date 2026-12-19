package com.yopu.helper.service

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class DirectInstallServiceTest {
    @get:Rule val temp=TemporaryFolder()
    @Test fun publicDirectEntryUsesImmutableSnapshotAndRequiresNoAccountOrSigningMaterials() = runBlocking<Unit> {
        val source=temp.newFile("signed.hap").apply{writeText("SIGNED-SYNTHETIC")};val base=File(temp.root,"input")
        val expected=InstallInputSnapshot.sha256(source);var observed:File?=null;var calls=0
        val service=DirectInstallService(base) { target,path ->
            calls++;assertEquals("selected-target",target);observed=File(path);assertNotEquals(source.absolutePath,path)
            source.writeText("ALTERED-SOURCE");assertEquals("SIGNED-SYNTHETIC",File(path).readText());"INSTALLED"
        }
        assertEquals("INSTALLED",service.run("selected-target",source,expected));assertEquals(1,calls);assertFalse(observed!!.exists())
    }
    @Test fun changedSelectionAndNativeFailureDoNotDeleteOriginalPackage() = runBlocking<Unit> {
        val source=temp.newFile("signed.hap").apply{writeText("SIGNED")};val base=File(temp.root,"input");var calls=0
        val service=DirectInstallService(base){_,_->calls++;error("synthetic OS rejected signature")}
        assertTrue(runCatching{service.run("target",source,"0".repeat(64))}.isFailure);assertEquals(0,calls)
        assertTrue(runCatching{service.run("target",source,InstallInputSnapshot.sha256(source))}.isFailure);assertEquals(1,calls)
        assertTrue(source.isFile);assertTrue(base.listFiles().orEmpty().isEmpty())
    }
}
