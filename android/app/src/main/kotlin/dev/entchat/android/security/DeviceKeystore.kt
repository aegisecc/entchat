package dev.entchat.android.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.AtomicFile
import dev.entchat.core.store.KeyProvider
import dev.entchat.core.store.StorageBackend
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Device-bound key protection (threat model T3).
 *
 * The keystore blob is encrypted with a random 256-bit data key (XChaCha20-Poly1305, in
 * core). That data key is itself wrapped with an AES-256-GCM key that lives in the
 * **Android Keystore** - generated inside the TEE (or StrongBox secure element when the
 * device has one) and marked non-exportable. Consequences:
 *  - Copying the app's data directory (root, forensic image, backup) yields only ciphertext:
 *    the unwrap key never leaves secure hardware.
 *  - No password-derived key exists to brute-force offline.
 * Files live in noBackupFilesDir and backups are disabled in the manifest.
 */
class KeystoreKeyProvider(private val context: Context, private val account: String) : KeyProvider {

    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        fun generate(strongBox: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .apply { if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
                .build()
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).apply { init(spec) }.generateKey()
        }
        return if (Build.VERSION.SDK_INT >= 28) {
            try { generate(strongBox = true) } catch (_: StrongBoxUnavailableException) { generate(strongBox = false) }
        } else generate(strongBox = false)
    }

    override fun dataKey(): ByteArray {
        val file = AtomicFile(File(context.noBackupFilesDir, "${fileStem(account)}.dek"))
        val key = wrapKey()
        if (file.baseFile.exists()) {
            val blob = file.readFully()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12))
            return cipher.doFinal(blob, 12, blob.size - 12)
        }
        val dek = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) } // Keystore picks the IV
        val ct = cipher.doFinal(dek)
        val out = file.startWrite()
        try { out.write(cipher.iv); out.write(ct); file.finishWrite(out) } catch (e: Exception) { file.failWrite(out); throw e }
        return dek
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "entchat.keystore.wrap.v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"

        /** One keystore per (server, username); the name is a hash so it leaks nothing in the filesystem. */
        fun fileStem(account: String): String =
            MessageDigest.getInstance("SHA-256").digest(account.toByteArray()).joinToString("") { "%02x".format(it) }.take(32)
    }
}

/** Atomic file storage for the encrypted keystore blob (crash-safe: never a torn ratchet state). */
class FileBackend(context: Context, account: String) : StorageBackend {
    private val file = AtomicFile(File(context.noBackupFilesDir, "${KeystoreKeyProvider.fileStem(account)}.keystore"))
    override fun read(): ByteArray? = if (file.baseFile.exists()) file.readFully() else null
    override fun write(bytes: ByteArray) {
        val out = file.startWrite()
        try { out.write(bytes); file.finishWrite(out) } catch (e: Exception) { file.failWrite(out); throw e }
    }
    override fun delete() = file.delete()
}
