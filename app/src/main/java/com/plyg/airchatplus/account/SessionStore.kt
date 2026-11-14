package com.plyg.airchatplus.account

import android.content.Context
import android.util.AtomicFile
import com.plyg.airchatplus.core.StoredSession
import com.plyg.airchatplus.security.KeyLostException
import com.plyg.airchatplus.security.KeystoreKey
import java.io.File
import java.nio.ByteBuffer

/**
 * The signed-in session (identity seed, token, name and server), sealed with a Keystore key in one
 * file. Nothing of it is ever stored in clear.
 */
class SessionStore(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "session"))
    private val key = KeystoreKey("airchatplus.session")

    /** The stored session, or null. The caller wipes it ([wipe]) when done. */
    fun load(): StoredSession? {
        if (!file.baseFile.exists()) return null
        val plain = try {
            key.open(file.readFully())
        } catch (_: KeyLostException) {
            clear()
            return null
        }
        try {
            return decode(plain)
        } finally {
            plain.fill(0)
        }
    }

    fun save(session: StoredSession) {
        val plain = encode(session)
        try {
            val sealed = key.seal(plain)
            val out = file.startWrite()
            try {
                out.write(sealed)
                file.finishWrite(out)
            } catch (e: Exception) {
                file.failWrite(out)
                throw e
            }
        } finally {
            plain.fill(0)
        }
    }

    /** Forgets the session: the file, and the key that sealed it. */
    fun clear() {
        file.delete()
        key.delete()
    }

    private fun encode(session: StoredSession): ByteArray {
        val server = session.server.toByteArray()
        val name = session.name.toByteArray()
        val fields = listOf(server, name, session.seed, session.token)
        val buffer = ByteBuffer.allocate(1 + fields.sumOf { 2 + it.size })
        buffer.put(VERSION)
        for (field in fields) {
            buffer.putShort(field.size.toShort())
            buffer.put(field)
        }
        return buffer.array()
    }

    private fun decode(plain: ByteArray): StoredSession {
        val buffer = ByteBuffer.wrap(plain)
        check(buffer.get() == VERSION) { "unknown session record" }
        fun field() = ByteArray(buffer.getShort().toInt()).also { buffer.get(it) }
        return StoredSession(
            server = String(field()),
            name = String(field()),
            seed = field(),
            token = field(),
        )
    }

    private companion object {
        const val VERSION: Byte = 1
    }
}

/** Overwrites the secrets of a session held in memory. */
fun StoredSession.wipe() {
    seed.fill(0)
    token.fill(0)
}
