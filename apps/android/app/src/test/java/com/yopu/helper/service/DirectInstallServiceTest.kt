package com.yopu.helper.service

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class DirectInstallServiceTest {
    @get:Rule val temp=TemporaryFolder()
    @Test fun publicDirectEntryUsesImmutableSnapshotWithPersonalLogin() = runBlocking<Unit> {
        val source=temp.newFile("signed.hap").apply{writeText("SIGNED-SYNTHETIC")};val base=File(temp.root,"input")
        val expected=InstallInputSnapshot.sha256(source);var observed:File?=null;var calls=0
        val service=DirectInstallService(base, { "session" }) { target,path ->
            calls++;assertEquals("selected-target",target);observed=File(path);assertNotEquals(source.absolutePath,path)
            source.writeText("ALTERED-SOURCE");assertEquals("SIGNED-SYNTHETIC",File(path).readText());"INSTALLED"
        }
        assertEquals("INSTALLED",service.run("selected-target",source,expected));assertEquals(1,calls);assertFalse(observed!!.exists())
    }
    @Test fun missingOrChangedSessionNeverSendsThePackage() = runBlocking<Unit> {
        val file = temp.newFile("login.hap").apply { writeText("HAP") }
        for (sessions in listOf(listOf(""), listOf("A","B"))) {
            val queue = sessions.iterator()
            var calls = 0
            val service = DirectInstallService(File(temp.root, "inputs"), { queue.next() }) { _, _ -> calls++; "OK" }
            assertTrue(runCatching { service.run("target", file, InstallInputSnapshot.sha256(file)) }.isFailure)
            assertEquals(0, calls)
        }
    }

    @Test fun changedSelectionAndNativeFailureDoNotDeleteOriginalPackage() = runBlocking<Unit> {
        val source=temp.newFile("signed.hap").apply{writeText("SIGNED")};val base=File(temp.root,"input");var calls=0
        val service=DirectInstallService(base, { "session" }){_,_->calls++;error("synthetic OS rejected signature")}
        assertTrue(runCatching{service.run("target",source,"0".repeat(64))}.isFailure);assertEquals(0,calls)
        assertTrue(runCatching{service.run("target",source,InstallInputSnapshot.sha256(source))}.isFailure);assertEquals(1,calls)
        assertTrue(source.isFile);assertTrue(base.listFiles().orEmpty().isEmpty())
    }
}
