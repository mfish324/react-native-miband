import { BleManager, Device, Subscription } from 'react-native-ble-plx';
import { Platform, PermissionsAndroid } from 'react-native';
import EventEmitter from 'eventemitter3';
import { MiBandAuth2021, Auth2021Options } from './miBandAuth2021';
import { Huami2021ChunkedEncoder, aes128EncryptBlock, aes128DecryptBlock } from './huami2021Chunked';
import { createBond, removeBond, getBondState } from './bondModule';
import {
  HEART_RATE_SERVICE,
  HR_MEASUREMENT_CHAR,
  BATTERY_SERVICE,
  BATTERY_LEVEL_CHAR,
  HUAMI_SERVICE,
  CHUNKED_WRITE_CHAR,
  CHUNKED_READ_CHAR,
  VIBRATION_PATTERNS_ENDPOINT,
  HR_ENDPOINT,
  HR_CMD_REALTIME_SET,
  HR_REALTIME_START,
  HR_REALTIME_CONTINUE,
  HR_REALTIME_STOP,
  SCAN_TIMEOUT_MS,
  RECONNECT_DELAY_MS,
  MAX_RECONNECT_ATTEMPTS,
  MI_BAND_DEVICE_NAMES,
} from './miBandConstants';

// Minimum chunk size (continuation header = 5 bytes in 2021 extended mode)
const CONT_CHUNK_MIN = 5;

/**
 * On/off pair for vibration patterns on endpoint 0x0018.
 * Each pair represents one vibration cycle: motor on for `onMs`, then off for `offMs`.
 */
export interface MiBandVibrationPair {
  onMs: number;
  offMs: number;
}

export interface MiBandDiscoveredDevice {
  id: string;
  name: string;
  rssi: number | null;
}

type ConnectionState = 'disconnected' | 'scanning' | 'connecting' | 'authenticating' | 'connected';

interface MiBandBleClientEvents {
  heartRate: (bpm: number) => void;
  connectionStateChanged: (state: ConnectionState) => void;
  deviceDiscovered: (device: MiBandDiscoveredDevice) => void;
  batteryLevel: (level: number) => void;
  authFailed: () => void;
}

export interface MiBandBleClientOptions extends Auth2021Options {
  /**
   * Optional BleManager instance. If not provided, a new one will be created.
   * Share a single BleManager across your app to avoid scan conflicts on Android.
   */
  bleManager?: BleManager;
}

/**
 * Low-level BLE communication with Mi Smart Band 7.
 *
 * Handles scanning, connection, authentication, heart rate streaming,
 * vibration, and battery reading via react-native-ble-plx.
 */
export class MiBandBleClient extends EventEmitter<MiBandBleClientEvents> {
  private bleManager: BleManager;
  private ownsBleManager: boolean;
  private device: Device | null = null;
  private auth: MiBandAuth2021;
  private encoder: Huami2021ChunkedEncoder;
  private connectionState: ConnectionState = 'disconnected';

  // Subscriptions
  private hrSubscription: Subscription | null = null;
  private disconnectSubscription: Subscription | null = null;
  private authSubscription: Subscription | null = null;

  // Heart rate keep-alive
  private hrPingInterval: ReturnType<typeof setInterval> | null = null;

  // Reconnection
  private reconnectAttempts = 0;
  private reconnecting = false;
  private shouldReconnect = false;
  private lastDeviceId: string | null = null;

  // Bonding — suppress disconnect handler during bond process
  private bondingInProgress = false;

  // Scanning
  private scanTimeout: ReturnType<typeof setTimeout> | null = null;
  private discoveredDevices: Map<string, MiBandDiscoveredDevice> = new Map();

  constructor(options: MiBandBleClientOptions = {}) {
    super();
    if (options.bleManager) {
      this.bleManager = options.bleManager;
      this.ownsBleManager = false;
    } else {
      this.bleManager = new BleManager();
      this.ownsBleManager = true;
    }
    this.encoder = new Huami2021ChunkedEncoder();
    this.auth = new MiBandAuth2021({
      onStateChange: (state) => {
        if (state === 'authenticated') {
          // Init encryption counter from first 4 bytes of ECDH shared secret (LE uint32)
          // This matches Gadgetbridge: encryptedSequenceNumber = toUint32(sharedEC, 0)
          const ss = this.auth.getSharedSecret();
          if (ss && ss.length >= 4) {
            this.encryptionCounter = (ss[0] | (ss[1] << 8) | (ss[2] << 16) | ((ss[3] << 24) >>> 0)) >>> 0;
          } else {
            this.encryptionCounter = 0;
          }
          // Small delay then send post-auth init commands (matching Gadgetbridge)
          this.delay(200).then(() =>
            this.sendPostAuthInit().catch(e =>
              console.warn('MiBandBleClient: Post-auth init failed:', e?.message)
            )
          );
          this.setConnectionState('connected');
        } else if (state === 'failed') {
          this.emit('authFailed');
        }
      },
      writeChunked: (chunks) => this.writeChunkedData(chunks),
      sendAck: (handle) => this.sendAck(handle),
      onNonAuthPayload: (endpoint, data, encrypted, handle, originalLength) => this.handleEndpointData(endpoint, data, encrypted, handle, originalLength),
    }, { authKey: options.authKey });
  }

  // ── Scanning ──────────────────────────────────────────────────────

  async startScan(): Promise<void> {
    this.discoveredDevices.clear();
    this.setConnectionState('scanning');

    // Stop any active scan safely — Android only allows one active scan.
    try { this.bleManager.stopDeviceScan(); } catch (_) { /* no active scan */ }

    // Scan with NO UUID filter — Mi Band 7 often does NOT advertise 0xFEE0
    // in its advertisement packet, so a UUID filter silently drops it.
    this.bleManager.startDeviceScan(
      null,
      { allowDuplicates: false, scanMode: 2 },  // scanMode 2 = LOW_LATENCY
      (error, device) => {
        if (error) {
          console.warn('MiBandBleClient: Scan error:', error.message);
          return;
        }
        if (!device) return;

        const deviceName = device.name || device.localName || '';
        const serviceUUIDs = device.serviceUUIDs || [];

        // Match by name or by Huami service UUID (if advertised)
        const hasHuamiService = serviceUUIDs.some(
          (uuid) => uuid.toLowerCase().includes('fee0')
        );
        const isMiBandByName = deviceName && MI_BAND_DEVICE_NAMES.some(
          (name) => deviceName.includes(name)
        );
        if (!isMiBandByName && !hasHuamiService) return;

        console.log('MiBandBleClient: Mi Band found:', deviceName, device.id, 'rssi:', device.rssi);

        const discovered: MiBandDiscoveredDevice = {
          id: device.id,
          name: deviceName || 'Mi Band',
          rssi: device.rssi,
        };
        this.discoveredDevices.set(device.id, discovered);
        this.emit('deviceDiscovered', discovered);
      }
    );

    // Auto-stop scan after timeout
    this.scanTimeout = setTimeout(() => {
      this.stopScan();
    }, SCAN_TIMEOUT_MS);
  }

  stopScan(): void {
    if (this.scanTimeout) {
      clearTimeout(this.scanTimeout);
      this.scanTimeout = null;
    }
    try { this.bleManager.stopDeviceScan(); } catch (_) { /* ignore NPE */ }
    if (this.connectionState === 'scanning') {
      this.setConnectionState('disconnected');
    }
  }

  getDiscoveredDevices(): MiBandDiscoveredDevice[] {
    return Array.from(this.discoveredDevices.values());
  }

  // ── Connection ────────────────────────────────────────────────────

  /**
   * Connect directly by MAC address, bypassing BLE scan entirely.
   * Use when the MAC is known (e.g., from previous pairing or nRF Connect).
   */
  async connectDirect(macAddress: string): Promise<boolean> {
    console.log('MiBandBleClient: Direct connect to', macAddress);
    this.stopScan();
    return this.connect(macAddress);
  }

  async connect(deviceId: string): Promise<boolean> {
    this.stopScan();
    this.shouldReconnect = true;
    this.lastDeviceId = deviceId;
    this.reconnectAttempts = 0;

    try {
      this.setConnectionState('connecting');

      // Ensure BLUETOOTH_CONNECT permission is granted (Android 12+)
      if (Platform.OS === 'android' && Platform.Version >= 31) {
        const results = await PermissionsAndroid.requestMultiple([
          PermissionsAndroid.PERMISSIONS.BLUETOOTH_SCAN,
          PermissionsAndroid.PERMISSIONS.BLUETOOTH_CONNECT,
        ]);
        if (results[PermissionsAndroid.PERMISSIONS.BLUETOOTH_CONNECT] !== 'granted') {
          throw new Error('Bluetooth Connect permission is required. Please grant it in Settings.');
        }
      }

      // Step 1: Always remove stale bond and re-bond for fresh encryption keys.
      // BLE link-layer encryption is required for the band to process commands.
      let bondState = await getBondState(deviceId);
      if (bondState === 'bonded') {
        try {
          await removeBond(deviceId);
          await this.delay(1000);
        } catch (e: any) {
          console.warn('MiBandBleClient: removeBond error:', e?.message);
        }
      }

      // Step 2: Connect to the device
      let device = await this.bleManager.connectToDevice(deviceId, {
        requestMTU: 185,
      });
      await device.discoverAllServicesAndCharacteristics();
      this.device = device;

      // Step 3: Bond on the active GATT connection so Android encrypts the link.
      this.bondingInProgress = true;
      try {
        await createBond(deviceId);
      } catch (e: any) {
        console.warn('MiBandBleClient: Bond error (may be OK):', e?.message);
      }
      this.bondingInProgress = false;

      // Give Android time to finalize encryption
      await this.delay(2000);

      // Check if connection survived bonding; reconnect if it dropped
      let isStillConnected = false;
      try { isStillConnected = await device.isConnected(); } catch (_) {}
      if (!isStillConnected) {
        device = await this.bleManager.connectToDevice(deviceId, {
          requestMTU: 185,
        });
        await device.discoverAllServicesAndCharacteristics();
        this.device = device;
      }

      // Listen for disconnection (after bonding is done)
      this.disconnectSubscription = device.onDisconnected((error, dev) => {
        console.log('MiBandBleClient: Disconnected', error?.message);
        if (!this.bondingInProgress) {
          this.handleDisconnect();
        }
      });

      // Authenticate
      this.setConnectionState('authenticating');
      await this.subscribeToAuth();
      await this.delay(1000);
      const authSuccess = await this.auth.authenticate(deviceId);

      if (!authSuccess) {
        const reason = this.auth.getFailReason();
        await this.disconnectClean();
        throw new Error(reason);
      }

      this.setConnectionState('connected');
      return true;
    } catch (error: any) {
      console.error('MiBandBleClient: Connection failed:', error?.message || error);
      this.setConnectionState('disconnected');
      throw error;
    }
  }

  async disconnect(): Promise<void> {
    this.shouldReconnect = false;
    await this.disconnectClean();
  }

  isConnected(): boolean {
    return this.connectionState === 'connected';
  }

  getConnectionState(): ConnectionState {
    return this.connectionState;
  }

  getDeviceId(): string | null {
    return this.device?.id ?? null;
  }

  getDeviceName(): string | null {
    return this.device?.name ?? null;
  }

  // ── Heart Rate ────────────────────────────────────────────────────

  /**
   * Handle data arriving from non-auth endpoints via the chunked protocol.
   * HR data arrives on standard BLE 0x2A37 after activating the Zepp OS
   * HR service on endpoint 0x001D. This handler processes fallback data
   * from the chunked protocol.
   */
  private handleEndpointData(endpoint: number, data: Uint8Array, encrypted: boolean, handle: number, originalLength: number): void {
    let payload = data;

    // Decrypt incoming data if the encrypted flag is set
    if (encrypted) {
      const sessionKey = this.auth.getSessionKey();
      if (sessionKey) {
        payload = this.decryptFromChunked(data, sessionKey, handle, originalLength);
      } else {
        console.warn('MiBandBleClient: Encrypted payload but no session key');
        return;
      }
    }

    if (endpoint === HR_ENDPOINT) {
      // HR data arrives on 0x2A37 (standard BLE HR characteristic), not here.
      // This endpoint only receives state acknowledgments from the band.
      // Parse HR from chunked protocol as fallback in case 0x2A37 stops working.
      if (payload[0] === HR_CMD_REALTIME_SET && payload.length >= 2) {
        for (let i = 1; i < payload.length; i++) {
          if (payload[i] > 30 && payload[i] < 220) {
            this.emit('heartRate', payload[i]);
            break;
          }
        }
      }
    } else {
      console.log(`MiBandBleClient: Endpoint 0x${endpoint.toString(16)} data (${payload.length}B, encrypted=${encrypted})`);
    }
  }

  /**
   * Decrypt data received from the band via the Huami 2021 chunked protocol.
   * Reverse of encryptForChunked: AES-128-ECB decrypt, then extract original data.
   */
  private decryptFromChunked(data: Uint8Array, key: Uint8Array, handle: number, originalLength: number): Uint8Array {
    // Derive per-message key = sessionKey XOR handle (same as encryption)
    const messageKey = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      messageKey[i] = key[i] ^ (handle & 0xff);
    }

    // AES-128-ECB decrypt block by block
    const decrypted = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i += 16) {
      const block = data.subarray(i, Math.min(i + 16, data.length));
      if (block.length < 16) {
        decrypted.set(block, i);
      } else {
        const dec = aes128DecryptBlock(block, messageKey);
        decrypted.set(dec, i);
      }
    }

    // The decrypted payload is: [data][seqNr 4B LE][CRC32 4B][zero-padding]
    // Return only the original data portion (strip seqNr + CRC32 + padding)
    return decrypted.subarray(0, originalLength);
  }

  async startHeartRateMonitoring(): Promise<void> {
    if (!this.device || this.connectionState !== 'connected') {
      console.warn('MiBandBleClient: Cannot start HR - not connected');
      return;
    }

    // Subscribe to HR notifications on 0x2A37
    // Note: CCCD write may fail (status 255) but notifications work anyway
    // after activating the Zepp OS HR service on endpoint 0x001D.
    this.hrSubscription = this.device.monitorCharacteristicForService(
      HEART_RATE_SERVICE,
      HR_MEASUREMENT_CHAR,
      (error, characteristic) => {
        if (error) {
          console.warn('MiBandBleClient: HR 0x2A37 error:', error.message);
          return;
        }
        if (!characteristic?.value) return;
        const data = base64ToByteArray(characteristic.value);
        const bpm = this.parseHeartRate(data);
        if (bpm > 0) {
          this.emit('heartRate', bpm);
        }
      }
    );

    // Send capabilities request, then START realtime, then CONTINUE keepalive.
    // HR commands MUST be unencrypted — encrypted commands are silently ignored.
    console.log('MiBandBleClient: Starting HR monitoring via 0x001D');
    const hrCmds: Uint8Array[] = [
      new Uint8Array([0x01]),                                      // capabilities (activates endpoint)
      new Uint8Array([HR_CMD_REALTIME_SET, HR_REALTIME_START]),    // START realtime measurement
    ];
    for (const cmd of hrCmds) {
      const chunks = this.encoder.encode(HR_ENDPOINT, cmd);
      await this.writeChunkedData(chunks);
      await this.delay(500);
    }
    console.log('MiBandBleClient: HR monitoring started');

    // Send CONTINUE every 12s to keep the HR stream alive (unencrypted)
    this.hrPingInterval = setInterval(async () => {
      try {
        const chunks = this.encoder.encode(HR_ENDPOINT, new Uint8Array([HR_CMD_REALTIME_SET, HR_REALTIME_CONTINUE]));
        await this.writeChunkedData(chunks);
      } catch (error) {
        console.warn('MiBandBleClient: HR keep-alive failed:', error);
      }
    }, 12000);
  }

  async stopHeartRateMonitoring(): Promise<void> {
    if (this.hrPingInterval) {
      clearInterval(this.hrPingInterval);
      this.hrPingInterval = null;
    }
    try { this.hrSubscription?.remove(); } catch (_) { /* NPE workaround */ }
    this.hrSubscription = null;

    if (this.device && this.connectionState === 'connected') {
      try {
        const chunks = this.encoder.encode(HR_ENDPOINT, new Uint8Array([HR_CMD_REALTIME_SET, HR_REALTIME_STOP]));
        await this.writeChunkedData(chunks);
      } catch (_) {}
    }
  }

  // ── Vibration ─────────────────────────────────────────────────────

  /**
   * Send a vibration pattern to the band.
   *
   * Each pair specifies motor-on duration (onMs) and pause (offMs).
   * Maximum total pattern length: ~10,000ms (firmware limit).
   * The band has only two vibration intensities — pattern timing is
   * the primary way to vary feel.
   *
   * Uses encrypted commands on endpoint 0x0018.
   */
  async vibrate(pairs: MiBandVibrationPair[]): Promise<void> {
    if (!this.device || this.connectionState !== 'connected') {
      console.warn('MiBandBleClient: Cannot vibrate - not connected');
      return;
    }

    if (pairs.length === 0) return;

    // Send vibration pattern via endpoint 0x0018 (ZeppOsVibrationPatternsService).
    // Format: [0x03][type][isCustom][isTest][pairCount][onMs LE16][offMs LE16]...
    // isTest=1 makes the band play the pattern immediately.
    const pairCount = Math.min(pairs.length, 127); // uint8 limit
    const data = new Uint8Array(5 + pairCount * 4);
    data[0] = 0x03; // VIBRATION_PATTERN_SET
    data[1] = 0x09; // FIND_BAND notification type
    data[2] = 0x01; // isCustom = true
    data[3] = 0x01; // isTest = true (play immediately)
    data[4] = pairCount;

    for (let i = 0; i < pairCount; i++) {
      const on = Math.min(pairs[i].onMs, 0xffff);
      const off = Math.min(pairs[i].offMs, 0xffff);
      const offset = 5 + i * 4;
      data[offset]     = on & 0xff;
      data[offset + 1] = (on >>> 8) & 0xff;
      data[offset + 2] = off & 0xff;
      data[offset + 3] = (off >>> 8) & 0xff;
    }

    await this.sendEncryptedCommand(VIBRATION_PATTERNS_ENDPOINT, data);
  }

  /**
   * Send post-auth initialization commands matching Gadgetbridge.
   * The band requires these before it will process encrypted commands.
   */
  private async sendPostAuthInit(): Promise<void> {
    const initCommands: Array<[number, Uint8Array]> = [
      [0x0000, new Uint8Array([0x03])],       // Connection ready
      [0x0016, new Uint8Array([0x05, 0x00])],  // Notification config
      [0x0029, new Uint8Array([0x03])],        // Battery request
      [0x000d, new Uint8Array([0x01])],        // Display items
    ];

    for (const [endpoint, data] of initCommands) {
      try {
        const chunks = this.encoder.encode(endpoint, data);
        await this.writeChunkedData(chunks);
      } catch (e: any) {
        console.warn(`MiBandBleClient: Init 0x${endpoint.toString(16)} failed:`, e?.message);
      }
      await this.delay(200);
    }
  }

  // Counter for encrypted commands (initialized from ECDH shared secret after auth).
  private encryptionCounter = 0;

  /**
   * Encrypt data for Huami 2021 chunked protocol.
   * Based on Gadgetbridge's Huami2021ChunkedEncoder:
   *
   * 1. messageKey = sessionKey XOR writeHandle (per-message key)
   * 2. payload = [data][seqNr 4B LE][CRC32 4B] padded to 16-byte boundary
   * 3. AES-128-ECB encrypt payload with messageKey
   *
   * Returns { encrypted, originalLength } where originalLength = data.length
   */
  private encryptForChunked(data: Uint8Array, key: Uint8Array, handle: number): Uint8Array {
    // Step 1: Derive per-message key = sessionKey XOR handle
    const messageKey = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      messageKey[i] = key[i] ^ (handle & 0xff);
    }

    // Step 2: Build payload = [data][seqNr LE 4B][CRC32 LE 4B]
    const seqNr = this.encryptionCounter;
    this.encryptionCounter++;

    const payloadLen = data.length + 8; // data + 4 seqNr + 4 CRC32
    const paddedLen = payloadLen % 16 === 0 ? payloadLen : payloadLen + (16 - (payloadLen % 16));
    const payload = new Uint8Array(paddedLen); // zero-padded
    payload.set(data, 0);
    // Append sequence number (LE 4 bytes)
    payload[data.length]     = seqNr & 0xff;
    payload[data.length + 1] = (seqNr >>> 8) & 0xff;
    payload[data.length + 2] = (seqNr >>> 16) & 0xff;
    payload[data.length + 3] = (seqNr >>> 24) & 0xff;
    // Compute CRC32 over [data + seqNr] (first data.length + 4 bytes)
    const crc = crc32(payload, data.length + 4);
    payload[data.length + 4] = crc & 0xff;
    payload[data.length + 5] = (crc >>> 8) & 0xff;
    payload[data.length + 6] = (crc >>> 16) & 0xff;
    payload[data.length + 7] = (crc >>> 24) & 0xff;

    // Step 3: AES-128-ECB encrypt (no IV, block by block)
    const result = new Uint8Array(paddedLen);
    for (let i = 0; i < paddedLen; i += 16) {
      const block = payload.subarray(i, i + 16);
      const encrypted = aes128EncryptBlock(block, messageKey);
      result.set(encrypted, i);
    }

    return result;
  }

  /**
   * Send an encrypted command to the given endpoint via the Huami 2021 chunked protocol.
   */
  private async sendEncryptedCommand(endpoint: number, data: Uint8Array): Promise<void> {
    if (!this.device) {
      console.warn('MiBandBleClient: sendEncryptedCommand - no device');
      return;
    }
    const sessionKey = this.auth.getSessionKey();
    if (!sessionKey) {
      console.warn('MiBandBleClient: sendEncryptedCommand - no session key');
      return;
    }

    const handle = this.encoder.peekNextHandle();
    const encrypted = this.encryptForChunked(data, sessionKey, handle);
    const chunks = this.encoder.encodeRawWithLength(endpoint, encrypted, true, data.length);
    await this.writeChunkedData(chunks);
  }

  // ── Battery ───────────────────────────────────────────────────────

  async readBatteryLevel(): Promise<number | null> {
    if (!this.device || this.connectionState !== 'connected') return null;

    try {
      const characteristic = await this.device.readCharacteristicForService(
        BATTERY_SERVICE,
        BATTERY_LEVEL_CHAR
      );
      if (!characteristic?.value) return null;
      const data = base64ToByteArray(characteristic.value);
      return data.length > 0 ? data[0] : null;
    } catch (error) {
      console.warn('MiBandBleClient: Battery read failed:', error);
      return null;
    }
  }

  // ── Cleanup ───────────────────────────────────────────────────────

  destroy(): void {
    this.shouldReconnect = false;
    this.disconnectClean();
    if (this.ownsBleManager) {
      this.bleManager.destroy();
    }
  }

  // ── Private ───────────────────────────────────────────────────────

  private async subscribeToAuth(): Promise<void> {
    if (!this.device) return;

    // Subscribe to 0x0017 (chunked read) — auth responses and band data
    this.device.monitorCharacteristicForService(
      HUAMI_SERVICE, CHUNKED_READ_CHAR,
      (error, c) => {
        if (error) {
          console.warn('MiBandBleClient: Notify error on 0x0017:', error.message);
          return;
        }
        if (!c?.value) return;
        const data = base64ToByteArray(c.value);
        if (data.length >= CONT_CHUNK_MIN) {
          this.auth.handleChunkedNotification(data);
        }
      }
    );
    await this.delay(500);

    // Subscribe to 0x0016 (chunked write) — band ACKs (first byte 0x04)
    this.device.monitorCharacteristicForService(
      HUAMI_SERVICE, CHUNKED_WRITE_CHAR,
      (error, _c) => {
        if (error) {
          console.warn('MiBandBleClient: Notify error on 0x0016:', error.message);
        }
      }
    );
    await this.delay(500);
  }

  /**
   * Send ACK response on the chunked READ characteristic (0x0017).
   * Gadgetbridge writes ACKs to 0x0017, NOT 0x0016.
   * Format: [0x04][0x00][handle][status][0x00]
   */
  private async sendAck(handle: number): Promise<void> {
    if (!this.device) return;
    // ACK format matches Gadgetbridge: [0x04][0x00][handle][0x01][0x00]
    const ack = new Uint8Array([0x04, 0x00, handle, 0x01, 0x00]);
    const base64Data = byteArrayToBase64(Array.from(ack));
    await this.device.writeCharacteristicWithoutResponseForService(
      HUAMI_SERVICE,
      CHUNKED_READ_CHAR,
      base64Data
    );
  }

  /**
   * Write an array of chunked frames to the chunked write characteristic (0x0016).
   */
  private async writeChunkedData(chunks: Uint8Array[]): Promise<void> {
    if (!this.device) throw new Error('No device connected');

    for (const chunk of chunks) {
      const base64Data = byteArrayToBase64(Array.from(chunk));
      await this.device.writeCharacteristicWithoutResponseForService(
        HUAMI_SERVICE,
        CHUNKED_WRITE_CHAR,
        base64Data
      );
    }
  }

  private parseHeartRate(data: Uint8Array): number {
    if (data.length < 2) return 0;
    // BLE HR Measurement format:
    // Bit 0 of first byte: 0 = UINT8 HR, 1 = UINT16 HR
    const is16Bit = (data[0] & 0x01) !== 0;
    if (is16Bit && data.length >= 3) {
      return data[1] | (data[2] << 8);
    }
    return data[1];
  }

  private async disconnectClean(): Promise<void> {
    await this.stopHeartRateMonitoring();
    try { this.authSubscription?.remove(); } catch (_) { /* NPE workaround */ }
    this.authSubscription = null;
    try { this.disconnectSubscription?.remove(); } catch (_) { /* NPE workaround */ }
    this.disconnectSubscription = null;
    this.auth.reset();

    if (this.device) {
      try {
        await this.bleManager.cancelDeviceConnection(this.device.id);
      } catch {
        // Already disconnected
      }
      this.device = null;
    }
    this.setConnectionState('disconnected');
  }

  private handleDisconnect(): void {
    this.device = null;
    try { this.hrSubscription?.remove(); } catch (_) { /* NPE workaround */ }
    this.hrSubscription = null;
    try { this.authSubscription?.remove(); } catch (_) { /* NPE workaround */ }
    this.authSubscription = null;
    if (this.hrPingInterval) {
      clearInterval(this.hrPingInterval);
      this.hrPingInterval = null;
    }
    this.auth.reset();
    this.setConnectionState('disconnected');

    // Auto-reconnect if desired
    if (this.shouldReconnect && this.lastDeviceId && !this.reconnecting) {
      this.attemptReconnect();
    }
  }

  private async attemptReconnect(): Promise<void> {
    if (this.reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
      console.log('MiBandBleClient: Max reconnect attempts reached');
      this.reconnecting = false;
      return;
    }

    this.reconnecting = true;
    this.reconnectAttempts++;
    console.log(`MiBandBleClient: Reconnect attempt ${this.reconnectAttempts}/${MAX_RECONNECT_ATTEMPTS}`);

    await this.delay(RECONNECT_DELAY_MS);

    if (!this.shouldReconnect || !this.lastDeviceId) {
      this.reconnecting = false;
      return;
    }

    const success = await this.connect(this.lastDeviceId);
    if (!success && this.shouldReconnect) {
      this.reconnectAttempts = this.reconnectAttempts;
      await this.attemptReconnect();
    }
    this.reconnecting = false;
  }

  private setConnectionState(state: ConnectionState): void {
    if (this.connectionState === state) return;
    this.connectionState = state;
    this.emit('connectionStateChanged', state);
  }

  private delay(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}

// ── Base64 helpers ────────────────────────────────────────────────────

function base64ToByteArray(base64: string): Uint8Array {
  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

function byteArrayToBase64(bytes: number[]): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

// ── CRC32 (matches java.util.zip.CRC32) ──────────────────────────────

const CRC32_TABLE = new Uint32Array(256);
(() => {
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    CRC32_TABLE[i] = c >>> 0;
  }
})();

function crc32(data: Uint8Array, length: number): number {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < length; i++) {
    crc = CRC32_TABLE[(crc ^ data[i]) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}
