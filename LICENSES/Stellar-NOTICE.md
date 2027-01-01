# Stellar-derived ADB transport

The following files were adapted from Stellar (https://github.com/roro2239/Stellar),
licensed under the Mozilla Public License 2.0 (see `Stellar-MPL-2.0.txt`):

- `manager/app/src/main/java/com/sukisu/nova/adb/Adb*.kt` (ADB protocol, client, key, pairing, mDNS)
- `manager/app/src/main/java/com/sukisu/nova/adb/BuildUtils.kt`, `LocalNetwork.kt`
- `manager/app/src/main/java/com/sukisu/nova/adb/AdbConnectionManager.kt`
- `manager/app/src/main/cpp/adb_pairing/adb_pairing.cpp`, `adb_pairing.h`, `logging.h`

Modifications: package renamed to `com.sukisu.nova.adb`, JNI class name updated,
Conscrypt keying-material access moved to reflection with a narrow hidden-API
exemption, debug private-key logging removed, and connection management added
for temporary-root file staging and log streaming.
