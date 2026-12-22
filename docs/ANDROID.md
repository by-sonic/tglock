# Android (experimental)

Issue #9 is implemented as a Tauri Android application sharing the current Rust
proxy engine and UI with the desktop application. The old Android PR scaffold is
retained, but its stale engine and desktop code are not imported.

## Install and update

Download `TGLock_<version>_android-arm64.apk` from
[Releases](https://github.com/by-sonic/tglock/releases) and open it on an ARM64
Android 7.0+ device. The app does not update itself: install a newer APK over the
old one. Settings and the proxy secret stay, so Telegram keeps working with the
link it already has.

**Coming from 2.0.0-beta.24 or older, uninstall the old version one last time.**
Each of those APKs was signed with its own throwaway key, and Android refuses to
install a differently signed app over them. Uninstalling deletes settings and the
proxy secret, so connect Telegram again with the new link. Every later version is
signed with one permanent key.

To check that an APK is genuine, compare the certificate printed by
`apksigner verify --print-certs` with
[`gen/android/signing-cert.sha256`](../gen/android/signing-cert.sha256).

Unreleased builds are in the **Artifacts** section of each **Android APK** workflow
run (`tglock-android-arm64`, kept for 14 days, GitHub sign-in required). A build of
a pull request from a fork has a throwaway key and cannot update a released APK.

First start:

1. Open TGLock and press **Включить защиту**.
2. Accept the proxy in Telegram when prompted. If opening Telegram fails, return
   to TGLock and use **Открыть Telegram** or **Скопировать ссылку**.
3. Keep LAN access off when Telegram runs on this same phone (`127.0.0.1`).
4. To stop, return through the ongoing notification and press **Выключить**.

## Lifecycle and limitations

The native foreground service starts only for an explicitly started proxy and
stops when its Rust accept loop finishes, including a normal Stop action. It is
not stopped by rotation or by Activity destruction, such as swiping TGLock out of
Recents: Tauri would end the process with its last window, so while the service
runs `MainActivity` reports a configuration change. Tauri then keeps the window and
attaches it to the next Activity (#80).
Android 14+ declares the `specialUse` service type, its dedicated permission, and a subtype describing the
user-controlled local proxy. Notification permission denial does not prevent the
foreground service from running; Android still exposes it in its task manager.

The service uses `START_NOT_STICKY`: after Android kills the process or the user
force-stops it, it does not restart a notification without a Rust engine. Open
TGLock and enable protection again. No boot receiver or automatic background
restart is installed. Vendor battery management and network changes may still
interrupt connections. The app does not claim to be a device-wide VPN.

The proxy secret lives in the app's private configuration directory. Desktop
installs migrate an existing valid legacy secret, preserving saved Telegram
links. The link-copy control intentionally contains this secret; the public
report-copy control includes only counters, port, route and mode.

## Build and verification

CI uses Java 17, Android SDK 36, NDK 28, Rust 1.88, and the locked npm/Rust
manifests. `npm run tauri -- android build --apk --target aarch64 --ci`
bundles the frontend inside a signed release APK; no development web server is
required. CI verifies the signing certificate, that the APK is not debuggable, and
the presence of each architecture's Rust library.
The x86_64 build is installed on two emulators: Android 15 with WebView 124 and
Android 17 with a recent one. The bounded smoke checks
Activity launch, process survival, and crash/ANR logs. When UIAutomator exposes
the WebView buttons, it also checks Start, five seconds in the background, removal
from Recents, Stop, restart, and explicit force-stop/relaunch. It verifies the
foreground service and
performs a real SOCKS5 greeting through ADB port forwarding to the Rust listener.
With three-button navigation it requires the home, diagnostics and settings screens to
fit between the system bars, and the port field to stay above the open keyboard.
It then saves a non-default port in the settings form, installs a second APK one
version later over the running app, and requires the same proxy secret, the same
settings and a listener on the saved port. Both APKs come from the same sources;
only their versions differ.
If buttons are inaccessible after a bounded wait, CI explicitly reports the
lifecycle, layout and update checks as skipped; a launch-only pass is not evidence
of any of them.
`android-15-emulator-smoke-evidence-attempt-N` and its `android-17` counterpart (one
per run attempt) retain the exact result, timed steps, UI dumps, screenshots, service
state and logcat. The emulators are AOSP images without Play services; foreign
system ANR dialogs are answered with Wait and recorded, while a crash, ANR or
error dialog of TGLock itself fails the job. A tap the WebView dropped (the
button is unchanged ten seconds later) is repeated at most twice; the service
and listener effects are then asserted with the same strictness. This does not test automatic low-memory eviction, battery
behavior, Telegram connectivity, or a physical phone.

Checked-in `gen/android` contains the native source and Gradle wrapper. Tauri's
machine-specific generated glue, SDK paths and native build output remain ignored.
Run the same build command locally after installing Tauri's
[Android prerequisites](https://v2.tauri.app/start/prerequisites/#android).

### System bars and keyboard

`MainActivity` pads the page's container by the system bars, the display cutout and the
keyboard, and reports them to the WebView as zero. The page must not add
`env(safe-area-inset-*)` on its own: WebView fills it with the bars only since version
136, so the result would depend on the phone.

### Signing key and versionCode

`gen/android/app/build.gradle.kts` signs release builds with the key described in
`~/.tglock/signing.properties` (`storeFile`, `storePassword`, `keyAlias`,
`keyPassword`). Without that file it uses the local debug key: the APK works but
cannot update a released one. CI writes the same file from the repository secrets
`ANDROID_KEYSTORE_BASE64` and `ANDROID_KEYSTORE_PASSWORD`; only pull requests may
build without them. The key and its password are never committed. Losing them means
that every user has to uninstall the app once more, so keep an offline copy.

`versionCode` is derived from the app version: `2.0.0-beta.24` is 20000024,
`2.0.0-rc.1` is 20000501, `2.0.0` is 20000999. The build fails for a version outside
the `X.Y.Z`, `X.Y.Z-beta.N` and `X.Y.Z-rc.N` forms.

No physical-phone or Telegram end-to-end test has been performed by this change.
Before promoting it beyond an experimental APK, test Android 13 notification
permission grant/denial, Android 14+ service startup, Start/Stop/restart, switching
to Telegram for at least 10 minutes, rotation, Activity recreation, process death,
Wi-Fi/mobile-data handover, and restoration with the same persisted secret.

Native bridging follows [Tauri mobile plugins](https://v2.tauri.app/develop/plugins/develop-mobile/)
and uses [Tauri opener](https://v2.tauri.app/plugin/opener/) for `tg://` links.
