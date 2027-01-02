# Verification

1. Confirm the standalone workflow reports a successful compile, link and archive check.
2. Download only the standalone prerelease assets. The IPA is an unsigned build of the original Build Lab app.
3. For an authorized device test, configure the app and framework to use your own Apple development team and valid provisioning through Xcode, then sign and install the application.
4. Once the app launches, confirm it displays "BuildProbe v1 loaded." Tap **Test library** three times and verify that the counter changes from 0 to 3.
5. Compare the downloaded archive hashes to SHA256SUMS.txt.

The build checks do not establish device installation or runtime success. The app is independent of other software and does not require access to any other process.
