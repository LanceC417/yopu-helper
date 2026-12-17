package com.yopu.helper.hap

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class HapStoreTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `parses bundle metadata`() {
        val hap = writeHap(
            "demo.hap",
            """{"app":{"bundleName":"com.example.demo","versionName":"1.2.3","versionCode":42},"module":{"name":"entry","deviceTypes":["phone","tablet"]}}""",
        )

        val info = HapStore.parse(hap)

        assertEquals("demo.hap", info.fileName)
        assertEquals("com.example.demo", info.bundleName)
        assertEquals("1.2.3", info.versionName)
        assertEquals(42L, info.versionCode)
        assertEquals("entry", info.moduleName)
        assertEquals(listOf("phone", "tablet"), info.deviceTypes)
    }

    @Test
    fun `rejects zip without module manifest`() {
        val hap = writeHap("broken.hap", null)

        assertThrows(HapException::class.java) { HapStore.parse(hap) }
    }

    @Test
    fun `rejects non hap extension`() {
        val file = temp.newFile("app.zip").apply { writeText("not a hap") }

        assertThrows(HapException::class.java) { HapStore.parse(file) }
    }

    @Test
    fun `internal id is spaceless unique and keeps display name`() {
        val manifest = "{\"app\":{\"bundleName\":\"com.example.demo\"},\"module\":{}}"
        val names = listOf("my app (1).hap", "中文应用 .hap", " spaced  name.hap", "plain.hap")
        val hapDir = temp.newFolder("hap")
        val stagingDir = temp.newFolder("staging")
        val targets = names.map { shown ->
            val (target, info) = HapStore.importCore(
                hapDir = hapDir,
                stagingDir = stagingDir,
                displayName = shown,
            ) { staging -> writeBytes(staging, manifest) }
            assertEquals(shown, info.fileName)
            assertEquals("com.example.demo", info.bundleName)
            assertEquals(target.length(), info.fileSize)
            target
        }
        // 内部文件名互不相同、无空格、纯 ASCII、保留 .hap。
        val internalNames = targets.map { it.name }
        assertEquals(internalNames.size, internalNames.toSet().size)
        for (name in internalNames) {
            assertEquals(name, name.trim())
            assertTrue("internal name must be spaceless: $name", !name.contains(" "))
            assertTrue("internal name must be ascii: $name", name.all { it.code < 128 })
            assertTrue("internal name must keep .hap: $name", name.lowercase().endsWith(".hap"))
        }
    }

    @Test
    fun `duplicate display names get distinct internal ids`() {
        val manifest = "{\"app\":{\"bundleName\":\"com.example.dupe\"},\"module\":{}}"
        val hapDir = temp.newFolder("hap")
        val stagingDir = temp.newFolder("staging")
        val (first, firstInfo) = HapStore.importCore(hapDir, stagingDir, "same.hap") { staging ->
            writeBytes(staging, manifest)
        }
        val (second, secondInfo) = HapStore.importCore(hapDir, stagingDir, "same.hap") { staging ->
            writeBytes(staging, manifest)
        }
        assertEquals("same.hap", firstInfo.fileName)
        assertEquals("same.hap", secondInfo.fileName)
        assertTrue(first.exists() && second.exists())
        assertTrue(first.name != second.name)
    }

    @Test
    fun `null display name falls back to app hap`() {
        val manifest = "{\"app\":{\"bundleName\":\"com.example.demo\"},\"module\":{}}"
        val (target, info) = HapStore.importCore(
            hapDir = temp.newFolder("hap"),
            stagingDir = temp.newFolder("staging"),
            displayName = null,
        ) { staging -> writeBytes(staging, manifest) }
        assertEquals("app.hap", info.fileName)
        assertTrue(target.isFile)
    }

    @Test
    fun `invalid content leaves no residue`() {
        val hapDir = temp.newFolder("hap")
        val stagingDir = temp.newFolder("staging")
        assertThrows(HapException::class.java) {
            HapStore.importCore(hapDir, stagingDir, "broken.hap") { staging ->
                staging.writeText("not a zip")
            }
        }
        assertThrows(HapException::class.java) {
            HapStore.importCore(hapDir, stagingDir, "empty.hap") { }
        }
        assertTrue((hapDir.listFiles() ?: emptyArray()).isEmpty())
        assertTrue((stagingDir.listFiles() ?: emptyArray()).isEmpty())
    }

    private fun writeBytes(staging: File, manifest: String) {
        ZipOutputStream(staging.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("module.json"))
            zip.write(manifest.toByteArray())
            zip.closeEntry()
        }
    }

    private fun writeHap(name: String, manifest: String?): File {
        val hap = temp.newFile(name)
        ZipOutputStream(hap.outputStream()).use { zip ->
            if (manifest != null) {
                zip.putNextEntry(ZipEntry("module.json"))
                zip.write(manifest.toByteArray())
                zip.closeEntry()
            }
            zip.putNextEntry(ZipEntry("ets/modules.abc"))
            zip.write(byteArrayOf(0x01, 0x02, 0x03))
            zip.closeEntry()
        }
        return hap
    }
}
