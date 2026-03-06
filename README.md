# react-native-miband

React Native library for communicating with **Mi Smart Band 7** (and potentially other Huami/Zepp OS devices) over Bluetooth Low Energy.

Implements the **Huami 2021 protocol** — ECDH-based authentication, encrypted chunked commands, real-time heart rate streaming, and vibration pattern control — all in pure TypeScript with minimal native dependencies.

## Features

- **ECDH Authentication** — Full Huami 2021 auth handshake (B-163 elliptic curve, AES-128-ECB)
- **Heart Rate Streaming** — Real-time HR via Zepp OS endpoint activation + standard BLE 0x2A37
- **Vibration Patterns** — Custom on/off vibration sequences via encrypted endpoint 0x0018
- **Battery Level** — Standard BLE battery service read
- **Auto-reconnect** — Configurable reconnection with bond management
- **Pure TypeScript** — ECDH B-163 curve and AES-128 implemented in TS (no OpenSSL dependency)

## Prerequisites

This library requires the following peer dependencies in your React Native project:

```bash
npm install react-native-ble-plx react-native-aes-crypto @react-native-async-storage/async-storage eventemitter3
```

The `modules/bond-module/` directory contains an Expo native module for Android bond management. Copy it into your project's `modules/` directory.

## Quick Start

```typescript
import { MiBandBleClient } from 'react-native-miband';

const client = new MiBandBleClient({
  // Optional: provide a known auth key (32 hex chars)
  // If omitted, a random key is generated on first pairing
  authKey: '0123456789abcdef0123456789abcdef',
});

// Listen for heart rate data
client.on('heartRate', (bpm) => {
  console.log('Heart rate:', bpm);
});

// Listen for connection state changes
client.on('connectionStateChanged', (state) => {
  console.log('State:', state); // 'scanning' | 'connecting' | 'authenticating' | 'connected' | 'disconnected'
});

// Scan for Mi Band devices
client.on('deviceDiscovered', (device) => {
  console.log('Found:', device.name, device.id);
  client.stopScan();
  // Connect by MAC address
  client.connect(device.id);
});
await client.startScan();

// Once connected, start heart rate monitoring
await client.startHeartRateMonitoring();

// Send a vibration pattern
await client.vibrate([
  { onMs: 200, offMs: 100 },  // 200ms buzz, 100ms pause
  { onMs: 400, offMs: 0 },    // 400ms buzz
]);

// Read battery level
const battery = await client.readBatteryLevel(); // 0-100

// Cleanup
await client.stopHeartRateMonitoring();
await client.disconnect();
client.destroy();
```

## Sharing a BleManager

Android only supports one active BLE scan at a time. If your app uses `react-native-ble-plx` elsewhere, pass your existing `BleManager` instance:

```typescript
import { BleManager } from 'react-native-ble-plx';

const sharedManager = new BleManager();
const client = new MiBandBleClient({ bleManager: sharedManager });
```

## Auth Key

The Mi Band 7 requires a 16-byte (128-bit) authentication key for the ECDH handshake.

- **First pairing**: If no `authKey` is provided, a random key is generated and stored in AsyncStorage.
- **Re-pairing**: The stored key is reused automatically. If the band is factory-reset, you must clear the stored key or provide a new one.
- **Known key**: If you've extracted the auth key from Zepp Life / Mi Fitness (e.g., via [Freemyband](https://codeberg.org/Freeyourgadget/Gadgetbridge/wiki/Huami-Server-Pairing)), pass it as a 32-character hex string.

## Protocol Documentation

### Huami 2021 Chunked Protocol

Communication uses two custom BLE characteristics under the Huami service (`0xFEE0`):

| Characteristic | UUID | Direction | Purpose |
|---|---|---|---|
| Chunked Write | `0x0016` | Phone → Band | Send commands |
| Chunked Read  | `0x0017` | Band → Phone | Receive responses |

Messages are chunked into MTU-sized frames:

```
First chunk:  [0x00][handle][flags][length LE16][endpoint LE16][data...]
Continue:     [0x01/0x03][handle][data...]
ACK:          [0x04][0x00][handle][0x01][0x00]  (written to 0x0017)
```

### Authentication Flow

1. Generate random 24-byte ECDH private key (NIST B-163 curve)
2. Derive 48-byte public key and send to endpoint `0x0082`
3. Band responds with 16-byte random challenge + 48-byte remote public key
4. Compute ECDH shared secret
5. Derive AES session key: `sharedSecret[8..23] XOR authKey[0..15]`
6. Encrypt challenge with authKey (AES-128-ECB) → block A
7. Encrypt challenge with sessionKey (AES-128-ECB) → block B
8. Send `[0x05, blockA(16), blockB(16)]` to endpoint `0x0082`
9. Band confirms success (`status 0x01`) or failure (`status 0x25`)

### Encrypted Commands

Post-auth commands (e.g., vibration on endpoint `0x0018`) are encrypted:

1. `messageKey = sessionKey XOR handle` (per-message key)
2. `payload = [data][seqNr 4B LE][CRC32 4B]` zero-padded to 16-byte boundary
3. AES-128-ECB encrypt each 16-byte block with `messageKey`
4. Encryption counter initialized from first 4 bytes of ECDH shared secret (LE uint32)

### Heart Rate Monitoring

HR uses **unencrypted** commands on endpoint `0x001D` (encrypted ones are silently ignored):

1. Send `[0x01]` — capabilities request (activates the HR endpoint)
2. Send `[0x04, 0x01]` — START realtime measurement
3. HR data arrives on standard BLE characteristic `0x2A37` (Heart Rate Measurement)
4. Send `[0x04, 0x02]` every 12 seconds — CONTINUE keepalive
5. Send `[0x04, 0x00]` — STOP

> **Note**: The CCCD descriptor write on `0x2A37` may return ATT status 255 (application error), but notifications work anyway after the Zepp OS HR service is activated via endpoint `0x001D`.

### Vibration Patterns

Vibration uses **encrypted** commands on endpoint `0x0018`:

```
[0x03][0x09][0x01][0x01][pairCount][onMs LE16][offMs LE16]...
```

- `0x03` = VIBRATION_PATTERN_SET
- `0x09` = FIND_BAND notification type
- `isCustom=1, isTest=1` — plays immediately
- Max ~10,000ms total pattern duration
- Band has only 2 vibration intensities — timing is the primary differentiation

### Post-Auth Init

After successful auth, these unencrypted commands are sent (matching Gadgetbridge):

| Endpoint | Data | Purpose |
|---|---|---|
| `0x0000` | `[0x03]` | Connection ready |
| `0x0016` | `[0x05, 0x00]` | Notification config |
| `0x0029` | `[0x03]` | Battery request |
| `0x000d` | `[0x01]` | Display items |

### Bond Management

The library includes an Expo native module (`bond-module`) for Android Bluetooth bonding:

- `createBond(mac)` — Initiates BLE bonding (required for link-layer encryption)
- `removeBond(mac)` — Removes stale bond (uses reflection on `BluetoothDevice.removeBond()`)
- `getBondState(mac)` — Returns `'bonded' | 'bonding' | 'none'`

Stale bonds are automatically removed before connecting to ensure fresh encryption keys.

## Architecture

```
┌──────────────────────────────────────────────────┐
│                  MiBandBleClient                  │
│  scan / connect / HR / vibrate / battery / events │
├──────────────────────┬───────────────────────────┤
│   MiBandAuth2021     │  Huami2021ChunkedEncoder  │
│   ECDH handshake     │  Huami2021ChunkedDecoder  │
│   AES session key    │  encrypt / decrypt / chunk │
├──────────────────────┼───────────────────────────┤
│      ecdhB163        │     aes128 (pure TS)      │
│   B-163 curve math   │   Rijndael encrypt/decrypt │
├──────────────────────┴───────────────────────────┤
│            react-native-ble-plx                   │
│         bond-module (Expo native)                 │
└──────────────────────────────────────────────────┘
```

## Compatibility

- **Tested**: Mi Smart Band 7 (firmware V1.27+)
- **May work**: Other Zepp OS devices using the Huami 2021 protocol (Mi Band 8, Amazfit Band 7, etc.)
- **Platform**: Android only (iOS does not support BLE bonding management)

## Acknowledgments

- [Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) — Invaluable reference for the Huami 2021 protocol, chunked encoding, and ECDH implementation
- [miband-7-monitor](https://github.com/patyork/miband-7-monitor) — WebBluetooth reference for Mi Band 7

## License

MIT
