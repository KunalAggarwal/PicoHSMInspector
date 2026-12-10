# Third-party software

Pico HSM Inspector’s MIT license covers its own source. The bundled libraries
and executable are distributed under their respective licenses. License texts
are included inside the app under `Contents/Resources/Licenses`. Build releases
include the exact upstream archives as **Pico HSM Inspector Third-Party Sources.tar**.
`Packaging/bundle-dependencies.sh` pins the source checksums and contains the
build and library relocation commands. The source archive includes
`opensc-bundle-profiles.patch`, which tells the bundled OpenSC build to load
its PKCS#15 profiles from the app’s resources.

| Component | License | Source |
| --- | --- | --- |
| OpenSC 0.27.1 | LGPL 2.1 or later | [OpenSC release and source](https://github.com/OpenSC/OpenSC/releases/tag/0.27.1) |
| OpenSSL 3.5.10 | Apache License 2.0 | [OpenSSL release and source](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10) |
| picotool 2.3.1 | BSD 3-Clause | [picotool source](https://github.com/raspberrypi/picotool/tree/2.3.1) |
| libusb 1.0.30 | LGPL 2.1 or later | [libusb release and source](https://github.com/libusb/libusb/releases/tag/v1.0.30) |
| Raspberry Pi Pico SDK 2.3.0 headers | BSD 3-Clause | [Pico SDK source](https://github.com/raspberrypi/pico-sdk/tree/2.3.0) |
| Cryptoki declarations | Public domain | [Latchset PKCS#11 headers](https://github.com/latchset/pkcs11-headers/tree/main/public-domain/3.2) |

picotool’s source archive also provides the versions of clipp, FatFs, littlefs,
nlohmann/json, and whereami it builds. Their notices are in the source archive.
OpenSSL is linked into the bundled OpenSC build. The app loads OpenSC dynamically,
and picotool loads libusb dynamically. A modified compatible library can be
substituted by rebuilding or re-signing the local app bundle.
