package dev.microsandbox.android

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import dev.microsandbox.Microsandbox

/**
 * Zero-boilerplate Android auto-initializer registered in `AndroidManifest.xml`.
 *
 * Captures the application [android.content.Context] at app startup and registers
 * a lazy default [AndroidWebViewEngine] factory so callers can immediately call
 * `Sandbox.builder("hello").image("alpine").create()` without manual engine wiring.
 *
 * Callers that want custom paths or asset prefixes can still call
 * `Microsandbox.setDefaultEngine(AndroidWebViewEngine(...))` at any time before
 * creating a sandbox.
 */
class MicrosandboxInitProvider : ContentProvider() {
    override fun onCreate(): Boolean {
        val appContext = context?.applicationContext ?: return false
        Microsandbox.registerDefaultEngineFactory { AndroidWebViewEngine(appContext) }
        return true
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0
}
