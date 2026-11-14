package com.plyg.airchatplus.account

import android.content.Context
import android.util.AtomicFile
import com.plyg.airchatplus.security.KeyLostException
import com.plyg.airchatplus.security.KeystoreKey
import java.io.File

/**
 * The core's PIN record, sealed once more with a Keystore key, so unlocking needs both the PIN
 * and this device's secure hardware.
 */
class PinStore(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "pin.record"))
    private val key = KeystoreKey("airchatplus.device")

    /** The record, or null if there is none or its Keystore key is gone. */
    fun load(): ByteArray? {
        if (!file.baseFile.exists()) return null
        return try {
            key.open(file.readFully())
        } catch (_: KeyLostException) {
            null
        }
    }

    fun save(record: ByteArray) {
        val sealed = key.seal(record)
        val out = file.startWrite()
        try {
            out.write(sealed)
            file.finishWrite(out)
        } catch (e: Exception) {
            file.failWrite(out)
            throw e
        }
    }
}
