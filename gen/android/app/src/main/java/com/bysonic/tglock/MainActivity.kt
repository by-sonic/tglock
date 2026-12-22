package com.bysonic.tglock

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

class MainActivity : TauriActivity() {
  private val requestNotifications =
      registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        // The tunnel works either way: without the permission the system simply
        // hides the notification, while the foreground service still keeps the
        // process alive.
      }

  override fun onCreate(savedInstanceState: Bundle?) {
    // wry restores the WebView of the Activity that had the same id. By default
    // every new Activity gets its own, and would stay blank.
    intent.putExtra(ACTIVITY_ID_KEY, ACTIVITY_ID)
    // The page is dark under any system theme, so the bar icons are always light.
    val bars = SystemBarStyle.dark(Color.TRANSPARENT)
    enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
    super.onCreate(savedInstanceState)
    keepPageClearOfSystemUi()
    askForNotificationPermission()
  }

  /**
   * Ends the page at the system bars, the display cutout and the keyboard.
   *
   * CSS alone cannot do it: WebView reports the bars in `env(safe-area-inset-*)` only since version
   * 136, and the keyboard since 139. On an older one the navigation buttons covered the page's own
   * menu. The WebView is told that nothing covers it, so a newer one does not add the same space
   * again.
   */
  private fun keepPageClearOfSystemUi() {
    val covering =
        WindowInsetsCompat.Type.systemBars() or
            WindowInsetsCompat.Type.displayCutout() or
            WindowInsetsCompat.Type.ime()
    ViewCompat.setOnApplyWindowInsetsListener(findViewById(android.R.id.content)) { content, insets ->
      val space = insets.getInsets(covering)
      content.setPadding(space.left, space.top, space.right, space.bottom)
      WindowInsetsCompat.Builder(insets)
          .setInsets(covering, Insets.NONE)
          .setDisplayCutout(null)
          .build()
    }
  }

  /**
   * Swiping TGLock out of Recents, or Android reclaiming memory, destroys the Activity while
   * [TunnelService] keeps the process. Tauri takes that for the last window closing and exits, and
   * the proxy dies with it (by-sonic/tglock#80). For a configuration change it keeps the window and
   * attaches it to the next Activity, which is exactly what a running tunnel needs.
   */
  override fun isChangingConfigurations(): Boolean =
      super.isChangingConfigurations() || TunnelService.isRunning

  private fun askForNotificationPermission() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
    val granted =
        ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
    if (!granted) {
      requestNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
  }

  private companion object {
    /** The key WryActivity reads the id from; it is private there. */
    const val ACTIVITY_ID_KEY = "__wryActivityId"
    const val ACTIVITY_ID = 1
  }
}
