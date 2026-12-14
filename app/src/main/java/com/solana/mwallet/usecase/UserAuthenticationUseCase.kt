package com.solana.mwallet.usecase

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.util.Log
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentActivity
import com.solana.mwallet.BuildConfig

object UserAuthenticationUseCase {
    private const val TAG = "UserAuthentication"
    private const val AUTHENTICATORS = Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL

    /**
     * Fork change: whether signing keys are guarded by biometrics / device credential. Only on API 30+
     * with a secure lock screen: androidx.biometric rejects BIOMETRIC_STRONG | DEVICE_CREDENTIAL on API
     * 28-29 (PromptInfo.build() throws, crashing the wallet), and a keystore key that requires user
     * authentication can't be created without a secure lock. Elsewhere the key is not auth-bound and the
     * approval sheet for each request is the confirmation. Set once by [init] at app start.
     */
    @Volatile
    var available: Boolean = false
        private set

    fun init(context: Context) {
        available = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && runCatching {
            val secure = context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true
            secure && BiometricManager.from(context).canAuthenticate(AUTHENTICATORS) == BiometricManager.BIOMETRIC_SUCCESS
        }.getOrDefault(false)
        Log.i(TAG, "user authentication for signing keys: ${if (available) "on" else "off (confirm button only)"}, API ${Build.VERSION.SDK_INT}")
    }

    /** Built only when [available] (building it on API 28-29 throws). */
    private val promptInfo: BiometricPrompt.PromptInfo by lazy {
        BiometricPrompt.PromptInfo.Builder()
            .setTitle("Log in to ${BuildConfig.WALLET_NAME}")
            .setSubtitle("Log in securely access your accounts")
            .setAllowedAuthenticators(AUTHENTICATORS)
            .build()
    }

    private val notNeeded = Error("not needed on this device: approve each request in the wallet")

    fun authenticate(fragment: Fragment, callback: (BiometricPrompt.AuthenticationResult?, Error?) -> Unit) {
        if (!available) {
            callback.invoke(null, notNeeded)
            return
        }
        val executor = ContextCompat.getMainExecutor(fragment.requireContext())
        val biometricPrompt = BiometricPrompt(fragment, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationError(errorCode: Int,
                                               errString: CharSequence) {
                super.onAuthenticationError(errorCode, errString)
                callback.invoke(null, Error(errString.toString()))
            }

            override fun onAuthenticationSucceeded(
                result: BiometricPrompt.AuthenticationResult) {
                super.onAuthenticationSucceeded(result)
                callback.invoke(result, null)
            }

            override fun onAuthenticationFailed() {
                super.onAuthenticationFailed()
                callback.invoke(null, null)
            }
        })
        biometricPrompt.authenticate(promptInfo)
    }

    fun authenticate(activity: FragmentActivity, callback: (BiometricPrompt.AuthenticationResult?, Error?) -> Unit) {
        if (!available) {
            callback.invoke(null, notNeeded)
            return
        }
        val executor = ContextCompat.getMainExecutor(activity.applicationContext)
        val biometricPrompt = BiometricPrompt(activity, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationError(errorCode: Int,
                                               errString: CharSequence) {
                super.onAuthenticationError(errorCode, errString)
                callback.invoke(null, Error(errString.toString()))
            }

            override fun onAuthenticationSucceeded(
                result: BiometricPrompt.AuthenticationResult) {
                super.onAuthenticationSucceeded(result)
                callback.invoke(result, null)
            }

            override fun onAuthenticationFailed() {
                super.onAuthenticationFailed()
                callback.invoke(null, null)
            }
        })
        biometricPrompt.authenticate(promptInfo)
    }
}