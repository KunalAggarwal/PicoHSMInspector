# Pico HSM Inspector

A native macOS app for inspecting Pico HSMs, managing keys and certificates, signing and verifying data, and installing UF2 firmware. The app includes OpenSC, its key-management profiles, and picotool.

![Pico HSM Inspector on macOS 27 with a sample Pico HSM and sample keys, certificate, and data object](docs/screenshot.png)

## Download

Get the ZIP for your Mac’s architecture from [GitHub Releases](https://github.com/KunalAggarwal/PicoHSMInspector/releases). Unzip it and open **Pico HSM Inspector.app**. It runs on macOS 14 or newer, with the files needed for key management included.

## Use

1. Unzip **Pico HSM Inspector.zip**, open **Pico HSM Inspector.app**, and connect your Pico Key.
2. Select the device if more than one is listed. The app shows its USB identity and reads the HSM objects OpenSC exposes before sign-in.
3. Select **Show protected entries** to enter the device's user PIN for a single inventory read. **Hide protected entries** returns to the signed-out view.
4. Select **View** on a public or private key row. Public key details show the parameters the token provides and a copyable PEM when available. A private key row shows its metadata and the public key with the same object ID and algorithm when there is a unique match.
5. Choose **Rename** next to a key in the inventory and enter your User PIN to save the new label to the token. A Pico HSM key pair shares one label across its public and private entries.
6. Select **View** on a data object to read its text or binary contents. Protected data requires the User PIN. Choose **Delete Data Object** and review the final confirmation to remove an object.

Use **Rename** beside the device heading to save a display name for that USB serial on this Mac.

The app reads inventory metadata and public key contents. Private key material stays on the device. The connected device controls which entries are available before and after PIN verification. An empty signed-out inventory can still contain protected entries. Pico FIDO and Pico OpenPGP show USB identity.

### Flash firmware

1. Download a Pico HSM `.uf2` for your exact board, such as an image from the [upstream firmware releases](https://github.com/polhenarejos/pico-hsm/releases). **Pico**, **Pico W**, **Pico 2**, and **Pico 2 W** UF2 build targets are supported. The RP2350 image must use ARM Secure and include the PicoKeys partition table.
2. Open **Flash Firmware**. If a running Pico HSM supports it, use **Restart in BOOTSEL**. You can also unplug the board, hold **BOOTSEL** while connecting it, and release the button when it appears.
3. Select the BOOTSEL device by USB serial, choose the UF2, and review the build target and SHA-256. On a new board, check the board model printed on the hardware.
4. Confirm **Flash Firmware**. Keep the board connected until the app verifies the flash and restarts it.

The writer checks the target again at confirmation and uses the exact bytes shown in the review. On initialized Pico 2 boards it writes only the verified PicoKeys firmware partition. On RP2040 it limits writes to the first MiB on boards with at least 2 MiB of flash. For a first installation on a Pico 2, the app requires an unpartitioned board with no detectable program metadata. The firmware is responsible for its own behavior and compatibility after reboot.

### Initialize a Pico HSM

- Connect the new Pico HSM and select **Initialize New Token** when the app confirms that both PINs are unset and the card lists only device objects. Set and confirm a new Security Officer PIN and user PIN. The Security Officer PIN uses 16 hexadecimal characters. The app accepts 6–15 printable ASCII characters for the user PIN for compatibility with OpenSC.
- If the Pico already has a Security Officer PIN but its user PIN is unset, select **Set User PIN** and enter the existing Security Officer PIN. This path sets the user PIN without formatting the token. It uses the card’s own PIN policy and retry counter.
- A blank token may need to be the only Pico Key connected so the app can identify its smart-card reader. The app verifies the state again on the selected reader before making a change. After successful setup, it refreshes the HSM inventory.

### Delete a key or reinitialize a token

- To delete one key, open the private or secret key’s **View** details and select **Delete Key…**. Enter the user PIN, review the exact object ID, and confirm **Delete Key**. A matching public key or linked certificate may disappear from the SmartCard-HSM inventory when its private key is erased.
- To erase the token, select **Reinitialize Token…** in the upper-right of the device header. Authenticate with the current user PIN or Security Officer PIN, set the two replacement PINs, and confirm **Erase and Reinitialize**. This erases every key, certificate, and data object on the selected Pico HSM.

### Create and sign

- **Create → Generate Key** lists key types based on the mechanisms and key-size ranges reported by the current PKCS#11 module. Provide a label and PIN. Leave the ID blank for an unused random ID. The HSM stores the generated private or secret key as sensitive and non-extractable.
- **Create → Import Certificate** stores a single X.509 PEM or DER certificate. A matching public key supplies the ID automatically when the match is unique. **Add Data Object** stores up to 4 KB of UTF-8 text or file data with optional PIN protection.
- **Sign** accepts a file, exact UTF-8 text, or a PKCS #10 certificate request with a common name. Use **Show protected entries** first if the signing key is PIN-protected, then select the key and algorithm in **Sign**. Save a detached binary `.sig` or a PEM `.csr`, or copy the Base64 signature or PEM request.
- **Verify** checks a detached signature against the original input and a public key. Use the original algorithm and supply the `.sig` file or Base64 signature. Verification uses a PIN only when the selected public key is protected.

For RSA PKCS #1 v1.5 and ECDSA, detached signatures can be verified externally with OpenSSL `dgst` and the corresponding hash. ECDSA signatures use ASN.1 DER. RSA-PSS uses MGF1 with the same hash and a salt the length of that hash. RSA and ECDSA hash files incrementally on the Mac and sign on the token. EdDSA, HMAC, and CMAC support up to 16 MB per operation. Detachable file signatures leave the original file untouched.

With firmware that reports live BOOTSEL status, signing and key generation show **Press BOOTSEL** and the remaining time when the device starts waiting. For older firmware, follow the LED. The LED stays mostly on with brief blinks while the device waits.

Pico HSM over OpenSC may expose fewer mechanisms than the firmware supports. The standard OpenSC SmartCard-HSM driver commonly exposes RSA and classic EC key generation. AES, HMAC, and Edwards or Montgomery key generation appear when the module reports them. The token validates the selected curve when generating a key. Embedded document signatures and platform-specific code signing use separate workflows.

Inventory uses the bundled OpenSC module and the macOS smart-card service. If only USB identity appears, reconnect the device and use **Refresh**.

## Build and test

Install Xcode and its command line tools, CMake, and pkg-config. Homebrew can install the two build tools with `brew install cmake pkgconf`. End users do not need either tool.

```sh
swift test
./build-app.sh ./dist
```

The build compiles for the current Mac architecture and fetches checksum-pinned dependency archives on the first run. The app ZIP and matching third-party source archive are written to `dist`. Release artifacts are built locally and uploaded to GitHub Releases.

- `PICO_LIVE_CHECK=1 swift test` reads an attached Pico HSM through OpenSC without sending a PIN.
- `PICO_TEST_BUNDLED_OPENSC=/absolute/path/to/opensc-pkcs11.so swift test --filter testLiveBundledOpenSCModule` tests the packaged module directly on an attached token.
- The firmware tests simulate the picotool command and cover the write boundaries, layout checks, unplugged-device checks, and verified restart path.
- Set `PICO_TEST_PKCS11_MODULE` and `SOFTHSM2_CONF` to a dedicated SoftHSM setup with a disposable token named `Inspector disposable test` and test PIN `123456` to run the management integration test.

### Sign for distribution

Open **Pico HSM Inspector.xcodeproj** and choose the **Pico HSM Inspector** app
target. Select your team under **Signing & Capabilities**, then choose
**Product → Archive**. In Organizer, choose **Distribute App → Developer ID**
for a notarized build to publish outside the Mac App Store. The Xcode archive
targets the build Mac’s architecture. Its matching dependency sources are in
`dist/xcode/Pico HSM Inspector Third-Party Sources.tar`.

For a terminal build, set `PICO_CODESIGN_IDENTITY` to your Developer ID Application identity and `PICO_NOTARY_PROFILE` to a local `notarytool` keychain profile, then run the build script. It signs the helpers and libraries, signs the app with hardened runtime, submits the ZIP for notarization, and staples the returned ticket before rebuilding the ZIP. Publish the app ZIP and corresponding third-party source archive for the release.

## Support

<a href="https://www.buymeacoffee.com/kunalaggarwal" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" height="60" width="217" style="height: 60px !important; width: 217px !important;"></a>

## License

Pico HSM Inspector is available under the [MIT License](LICENSE). See [Third-party software](THIRD_PARTY.md) for dependency licenses and source archives.
