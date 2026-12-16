package com.youpu.helper.hap

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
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
