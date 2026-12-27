# ShortSign

Sign Apple Shortcuts on a stock iPhone. No Mac, server, or Apple ID.

[Download the latest unsigned IPA](https://github.com/dan1165/shortsign/releases/latest)

[![ShortSign demo](assets/ShortSign.gif)](assets/ShortSign.mp4)

*Install certificate → pick a shortcut → sign → share.*

## Use

1. Install the IPA with your sideloader.
2. If the **Certificate** section appears, tap **Install Certificate**, install
   the profile, then enable full trust in Settings › General › About ›
   Certificate Trust Settings. The section hides automatically once installed.
   If it stays or imports fail, turn off **Show setup on main screen** in
   Settings.
3. Pick one or more unsigned or signed shortcuts, paste an https URL, or open a
   file from Files. Signed shortcuts are extracted and re-signed.
4. Tap **Sign Shortcut** (or **Sign N Shortcuts**). The share sheet opens; choose
   Shortcuts. If you cancel, tap **Share Again**.

The gear shows certificate status, validity and fingerprint, lets you reinstall
the certificate or hide the setup section, and shows the app version.

## Public links

After importing, open the shortcut in Shortcuts and use **Share → Copy iCloud
Link**. Recipients do not need the ShortSign certificate — Shortcuts uploads its
own Apple-signed copy.

## Upgrading from older releases

Releases up to 1.0.8 shipped a single shared signing certificate named
`ShortSign Self-Signed Root`, and 1.0.9 generated a per-install certificate with
that same name. Newer releases create a per-install `ShortSign Device Root`
instead.

If you trusted an older ShortSign certificate, remove it from
Settings › General › About › Certificate Trust Settings, delete the old
profile, then install and trust the new certificate shown in ShortSign.

## Limits

- Direct file sharing is self-signed and per-device.
- The signing key and certificate are generated on this device and excluded
  from backups. Reinstalling the app or moving to a new device creates a new
  identity, so install and trust the new certificate.
- Shortcuts up to 256 MB are supported.
- iOS 17+.

## Build

GitHub Actions (`macos-26-intel`, xtool, Xcode 26) builds an unsigned IPA on
every push to `main` and publishes a release. Local Linux builds need an Xcode
SDK; use `./tools/local-build.sh` to build with the latest release version.

The C signing/extraction core builds on Linux too. Run `./tests/run.sh` to
execute the sign/extract round-trip and malformed-input tests under
AddressSanitizer and UndefinedBehaviorSanitizer.

## Credits

libshortcutsign and libNeoAppleArchive by 0xilis (MIT), lzfse (BSD-3, Apple),
libzbitmap (MIT, Corellium), OpenSSL 3.4.1 (Apache-2.0; prebuilt iOS
`libcrypto.a` from 0xilis/shortcut-sign's `ios-support`). Licenses are in
`Licenses/`.
