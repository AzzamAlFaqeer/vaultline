package dev.azzam.vaultline

import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.view.WindowManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps/unwraps the vault data key with a non-exportable Android Keystore AES key.
 * The key requires user authentication for EVERY use (timeout 0), and the cipher
 * is handed to BiometricPrompt as a CryptoObject, so the key operation cannot run
 * unless the prompt succeeds. Not exercised on a physical device in v1.
 */
class MainActivity : FlutterFragmentActivity() {
    private val alias = "vaultline_wrap_key_v1"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Blocks screenshots and the recents thumbnail.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "vaultline/keystore")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "wrap" -> {
                        val data = call.argument<ByteArray>("data")!!
                        withAuth(true, null, result) { c -> val iv = c.iv; iv + c.doFinal(data) }
                    }
                    "unwrap" -> {
                        val blob = call.argument<ByteArray>("data")!!
                        val iv = blob.copyOfRange(0, 12)
                        val ct = blob.copyOfRange(12, blob.size)
                        withAuth(false, iv, result) { c -> c.doFinal(ct) }
                    }
                    "hasKey" -> result.success(keyStore().containsAlias(alias))
                    "deleteKey" -> { keyStore().deleteEntry(alias); result.success(true) }
                    else -> result.notImplemented()
                }
            }
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun getOrCreateKey(): SecretKey {
        val ks = keyStore()
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .setInvalidatedByBiometricEnrollment(false)
            .build()
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(spec)
        return kg.generateKey()
    }

    private fun withAuth(
        encrypt: Boolean, iv: ByteArray?, result: MethodChannel.Result,
        op: (Cipher) -> ByteArray
    ) {
        val cipher: Cipher
        try {
            cipher = Cipher.getInstance("AES/GCM/NoPadding")
            if (encrypt) cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            else cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        } catch (e: KeyPermanentlyInvalidatedException) {
            result.error("key_invalidated", "Key no longer valid", null); return
        } catch (e: Exception) {
            result.error("key_error", e.javaClass.simpleName, null); return
        }
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                    try { result.success(op(r.cryptoObject!!.cipher!!)) }
                    catch (e: Exception) { result.error("crypto_failed", e.javaClass.simpleName, null) }
                }
                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    result.error("auth_error", "Authentication cancelled or failed", null)
                }
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Vaultline")
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
