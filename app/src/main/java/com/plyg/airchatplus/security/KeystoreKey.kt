package com.plyg.airchatplus.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * An AES-256-GCM key that lives in the Android Keystore and never leaves the device's secure hardware
 * (StrongBox when available, otherwise the TEE). Sealed blobs are `IV || ciphertext || tag`.
 *
 * Deliberately not `setUnlockedDeviceRequired`: Android deletes such keys when the user removes the
 * phone's screen lock. The app's own lock comes with stage 2.
 */
class KeystoreKey(private val alias: String) {
    fun seal(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key()) }
        return cipher.iv + cipher.doFinal(plaintext)
    }

    /** @throws KeyLostException if the key no longer exists, so [sealed] can never be opened. */
    fun open(sealed: ByteArray): ByteArray {
        require(sealed.size > IV_LENGTH) { "sealed blob too short" }
        val key = keyStore().getKey(alias, null) as SecretKey? ?: throw KeyLostException(alias)
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed, 0, IV_LENGTH))
        }
        return cipher.doFinal(sealed, IV_LENGTH, sealed.size - IV_LENGTH)
    }

    fun delete() {
        keyStore().deleteEntry(alias)
    }

    private fun key(): SecretKey = keyStore().getKey(alias, null) as SecretKey? ?: generate()

    private fun generate(): SecretKey {
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setIsStrongBoxBacked(strongBox)
            .build()

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        return try {
            generator.init(spec(strongBox = true))
            generator.generateKey()
        } catch (_: StrongBoxUnavailableException) {
            generator.init(spec(strongBox = false))
            generator.generateKey()
        }
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LENGTH = 12
        const val TAG_BITS = 128

        fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }
}

/** The Keystore key is gone (e.g. app data restored to another device); what it sealed is unrecoverable. */
class KeyLostException(alias: String) : Exception("Keystore key $alias no longer exists")
