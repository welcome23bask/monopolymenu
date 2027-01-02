# Standalone iOS Build Lab

An original UIKit sample app with its own linked Objective-C dynamic framework. Tap **Test library** in the installed app to call its own framework and increment a counter.

This branch contains only the standalone sample. The default branch and the existing game workflow remain untouched.

## Build
GitHub Actions automatically builds this branch on push using the iPhoneOS SDK on macOS. The workflow verifies the arm64 binaries, dynamic linkage and ZIP structure, then publishes an isolated prerelease without changing the repository's latest-release marker.

Locally on a Mac with Xcode installed:

```bash
bash standalone/build.sh
```

Output under `standalone/dist/`:

- `BuildLab-unsigned.ipa` — standalone app bundle, unsigned.
- `BuildProbe.framework.zip` — the app's own dynamic framework.
- `linked-libraries.txt` — link verification.
- `SHA256SUMS.txt` — checksums.

This is a compilation and packaging test, not a signed installation build. Device installation requires a valid signing identity and provisioning profile authorized for this app and device. No credentials, third-party binaries or integrity bypasses are part of this sample.
