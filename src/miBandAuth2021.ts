/**
 * Huami 2021 authentication for Mi Band 7.
 *
 * Replaces the old 3-step auth on characteristic 0x0009 with an ECDH-based
 * handshake over the chunked protocol (0x0016 / 0x0017, endpoint 0x0082).
 *
 * Flow:
 *   1. Generate random ECDH private key (24 bytes)
 *   2. Derive ECDH public key (48 bytes) and send to endpoint 0x0082
 *   3. Band responds with 16-byte random + 48-byte remote public key
 *   4. Compute shared secret via ECDH
 *   5. Derive AES session key:  sharedSecret[8..23] XOR authKey[0..15]
 *   6. Encrypt remote random with authKey (AES-128-ECB) → block A
 *   7. Encrypt remote random with sessionKey (AES-128-ECB) → block B
 *   8. Send [0x05, blockA(16), blockB(16)] to endpoint 0x0082
 *   9. Band confirms success or failure
 */

import Aes from 'react-native-aes-crypto';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { ecdhGeneratePublic, ecdhGenerateShared, ECC_PRV_KEY_SIZE } from './ecdhB163';
import { Huami2021ChunkedEncoder, Huami2021ChunkedDecoder, DecodedPayload } from './huami2021Chunked';
import {
  AUTH_ENDPOINT,
  AUTH2021_CMD_PUB_KEY,
  AUTH2021_CMD_SESSION_KEY,
  AUTH2021_CMD_STATUS_FAIL,
  AUTH_KEY_LENGTH,
  AUTH_KEY_STORAGE_PREFIX,
  AUTH_TIMEOUT_MS,
} from './miBandConstants';

type Auth2021State = 'idle' | 'pubkey_sent' | 'session_sent' | 'authenticated' | 'failed';

interface Auth2021Callbacks {
  onStateChange: (state: Auth2021State) => void;
  writeChunked: (chunks: Uint8Array[]) => Promise<void>;
  sendAck: (handle: number) => Promise<void>;
  onNonAuthPayload?: (endpoint: number, data: Uint8Array, encrypted: boolean, handle: number, originalLength: number) => void;
}

export interface Auth2021Options {
  /**
   * Optional hex-encoded 16-byte auth key. If provided, it will be used
   * instead of generating or loading one from AsyncStorage.
   * Format: 32 hex characters, e.g. "0123456789abcdef0123456789abcdef"
   */
  authKey?: string;
}

export class MiBandAuth2021 {
  private state: Auth2021State = 'idle';
  private authKey: string | null = null; // hex-encoded 16-byte key
  private privateEC: Uint8Array | null = null;
  private sessionKey: Uint8Array | null = null;
  private sharedSecret: Uint8Array | null = null; // Raw ECDH shared secret for debugging
  private failReason: string = '';

  private encoder: Huami2021ChunkedEncoder;
  private decoder: Huami2021ChunkedDecoder;

  private callbacks: Auth2021Callbacks;
  private options: Auth2021Options;
  private timeoutHandle: ReturnType<typeof setTimeout> | null = null;
  private resolveAuth: ((success: boolean) => void) | null = null;

  constructor(callbacks: Auth2021Callbacks, options: Auth2021Options = {}) {
    this.callbacks = callbacks;
    this.options = options;
    this.encoder = new Huami2021ChunkedEncoder();
    this.decoder = new Huami2021ChunkedDecoder((payload) => this.handlePayload(payload));
  }

  getState(): Auth2021State {
    return this.state;
  }

  getFailReason(): string {
    return this.failReason;
  }

  /**
   * Returns the session key established during auth, or null if not authenticated.
   * Used to encrypt subsequent commands to the band.
   */
  getSessionKey(): Uint8Array | null {
    return this.sessionKey;
  }

  /**
   * Returns the raw ECDH shared secret for debugging alternative key derivations.
   */
  getSharedSecret(): Uint8Array | null {
    return this.sharedSecret;
  }

  /**
   * Start the ECDH-based authentication flow.
   */
  async authenticate(deviceId: string): Promise<boolean> {
    this.setState('idle');
    this.authKey = await this.getOrCreateAuthKey(deviceId);

    return new Promise<boolean>((resolve) => {
      this.resolveAuth = resolve;

      this.failReason = '';
      this.timeoutHandle = setTimeout(() => {
        console.warn('MiBandAuth2021: Authentication timed out');
        this.failReason = `Timeout after ${AUTH_TIMEOUT_MS / 1000}s (state: ${this.state}). Band did not respond.`;
        this.finish(false);
      }, AUTH_TIMEOUT_MS);

      this.sendPublicKey().catch((err) => {
        this.failReason = `Write failed: ${err?.message || err}`;
        console.error('MiBandAuth2021:', this.failReason);
        this.finish(false);
      });
    });
  }

  /**
   * Feed raw notification data from characteristic 0x0017.
   * The decoder will reassemble chunks and call handlePayload.
   */
  handleChunkedNotification(data: Uint8Array): void {
    this.decoder.decode(data);
  }

  reset(): void {
    this.clearTimeout();
    this.state = 'idle';
    this.resolveAuth = null;
    this.privateEC = null;
    this.sessionKey = null;
    this.decoder.reset();
  }

  // ── Private ───────────────────────────────────────────────────────────

  private async sendPublicKey(): Promise<void> {
    // Generate random 24-byte ECDH private key
    const privKeyHex = await Aes.randomKey(ECC_PRV_KEY_SIZE);
    this.privateEC = hexToUint8(privKeyHex.substring(0, ECC_PRV_KEY_SIZE * 2));

    const publicKey = ecdhGeneratePublic(this.privateEC);
    if (!publicKey) {
      this.failReason = 'ECDH public key generation failed';
      console.error('MiBandAuth2021:', this.failReason);
      this.finish(false);
      return;
    }

    // Build command: [0x04, 0x02, 0x00, 0x02, ...48 bytes public key]
    const cmd = new Uint8Array(4 + publicKey.length);
    cmd[0] = AUTH2021_CMD_PUB_KEY;
    cmd[1] = 0x02;
    cmd[2] = 0x00;
    cmd[3] = 0x02;
    cmd.set(publicKey, 4);

    this.setState('pubkey_sent');
    console.log('MiBandAuth2021: Sending ECDH public key to endpoint 0x0082');

    const chunks = this.encoder.encode(AUTH_ENDPOINT, cmd);
    await this.callbacks.writeChunked(chunks);
  }

  private async handlePayload(payload: DecodedPayload): Promise<void> {
    // Send ACK if the band requested one — must happen before processing
    if (payload.needsAck) {
      console.log(`MiBandAuth2021: Sending ACK for handle ${payload.handle}`);
      try {
        await this.callbacks.sendAck(payload.handle);
      } catch (e: any) {
        console.warn('MiBandAuth2021: ACK send failed:', e?.message);
      }
    }

    if (payload.type !== AUTH_ENDPOINT) {
      // Forward non-auth payloads (e.g. HR data on 0x001D) to the BLE client
      this.callbacks.onNonAuthPayload?.(payload.type, payload.data, payload.encrypted, payload.handle, payload.originalLength);
      return;
    }

    const data = payload.data;
    if (data.length < 3) {
      console.warn(`MiBandAuth2021: Payload too short: ${data.length}`);
      return;
    }

    // Band responses are prefixed with 0x10 (RESPONSE marker):
    //   [0x10][cmd][status][data...]
    const marker = data[0];
    const cmd = data[1];
    const status = data[2];

    if (marker !== 0x10) {
      console.warn(`MiBandAuth2021: Expected response marker 0x10, got 0x${marker.toString(16)}`);
      return;
    }

    console.log(`MiBandAuth2021: Response cmd=0x${cmd.toString(16)} status=0x${status.toString(16)} len=${data.length}`);

    if (cmd === AUTH2021_CMD_PUB_KEY) {
      // Response: [0x10, 0x04, status, remoteRandom(16), remotePublicKey(48)]
      await this.handleRemoteKey(data, status);
    } else if (cmd === AUTH2021_CMD_SESSION_KEY) {
      // Response: [0x10, 0x05, status]
      this.handleSessionKeyResponse(status);
    } else {
      console.warn(`MiBandAuth2021: Unknown command 0x${cmd.toString(16)}`);
    }
  }

  private async handleRemoteKey(data: Uint8Array, status: number): Promise<void> {
    if (this.state !== 'pubkey_sent') {
      console.warn('MiBandAuth2021: Unexpected remote key in state', this.state);
      return;
    }

    // data: [0x10, 0x04, status, remoteRandom(16), remotePublicKey(48)]
    // Total: 3 + 16 + 48 = 67 bytes
    if (data.length < 3 + 16 + 48) {
      this.failReason = `Remote key response too short: ${data.length} bytes (need ${3 + 16 + 48})`;
      console.error('MiBandAuth2021:', this.failReason);
      this.finish(false);
      return;
    }

    if (status === AUTH2021_CMD_STATUS_FAIL) {
      this.failReason = 'Band rejected our ECDH public key';
      console.error('MiBandAuth2021:', this.failReason);
      this.finish(false);
      return;
    }

    const remoteRandom = data.slice(3, 19); // 16 bytes starting at offset 3
    const remotePublicKey = data.slice(19, 67); // 48 bytes starting at offset 19

    console.log('MiBandAuth2021: Received remote random + public key');

    if (!this.privateEC) {
      console.error('MiBandAuth2021: No private key available');
      this.finish(false);
      return;
    }

    // Compute ECDH shared secret
    const sharedEC = ecdhGenerateShared(this.privateEC, remotePublicKey);
    if (!sharedEC) {
      this.failReason = 'ECDH shared secret computation failed';
      console.error('MiBandAuth2021:', this.failReason);
      this.finish(false);
      return;
    }

    console.log('MiBandAuth2021: ECDH shared secret computed');
    this.sharedSecret = new Uint8Array(sharedEC);

    // Derive AES session key: sharedEC[8..23] XOR authKey[0..15]
    if (!this.authKey) {
      this.finish(false);
      return;
    }
    const authKeyBytes = hexToUint8(this.authKey);
    this.sessionKey = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      this.sessionKey[i] = sharedEC[i + 8] ^ authKeyBytes[i];
    }

    console.log('MiBandAuth2021: Session key derived');

    // Encrypt remote random with auth key (AES-128-ECB).
    //
    // react-native-aes-crypto treats plaintext as UTF-8 (not hex), and
    // null bytes get lost through the RN bridge.  Workaround: use a
    // known plaintext P and XOR-compensate in the IV so CBC produces ECB:
    //   C = E(P XOR IV).  Set IV = data XOR P  →  C = E(P XOR data XOR P) = E(data)
    const PAD_BYTE = 0x20; // space character — safe ASCII
    const padPlaintext = '                '; // 16 spaces
    const xorIV = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      xorIV[i] = remoteRandom[i] ^ PAD_BYTE;
    }
    const ivHex = uint8ToHex(xorIV);

    try {
      const encryptedA = await Aes.encrypt(padPlaintext, this.authKey, ivHex, 'aes-128-cbc');
      const blockA = base64ToUint8(encryptedA).slice(0, 16);

      // Encrypt remote random with session key
      const sessionKeyHex = uint8ToHex(this.sessionKey);
      const encryptedB = await Aes.encrypt(padPlaintext, sessionKeyHex, ivHex, 'aes-128-cbc');
      const blockB = base64ToUint8(encryptedB).slice(0, 16);

      // Send: [0x05, blockA(16), blockB(16)]
      const cmd = new Uint8Array(1 + 16 + 16);
      cmd[0] = AUTH2021_CMD_SESSION_KEY;
      cmd.set(blockA, 1);
      cmd.set(blockB, 17);

      this.setState('session_sent');
      console.log('MiBandAuth2021: Sending encrypted challenge response');

      const chunks = this.encoder.encode(AUTH_ENDPOINT, cmd);
      await this.callbacks.writeChunked(chunks);
    } catch (error: any) {
      this.failReason = `AES encryption failed: ${error?.message || error}`;
      console.error('MiBandAuth2021:', this.failReason);
      this.finish(false);
    }
  }

  private handleSessionKeyResponse(status: number): void {
    if (this.state !== 'session_sent') {
      console.warn('MiBandAuth2021: Unexpected session response in state', this.state);
      return;
    }

    if (status === AUTH2021_CMD_STATUS_FAIL) {
      this.failReason = 'Band rejected encrypted challenge — wrong auth key?';
      console.error('MiBandAuth2021:', this.failReason);
      this.finish(false);
      return;
    }

    console.log('MiBandAuth2021: Authentication successful!');
    this.setState('authenticated');
    this.finish(true);
  }

  private async getOrCreateAuthKey(deviceId: string): Promise<string> {
    // Check for user-provided auth key
    const providedKey = this.options.authKey;
    if (providedKey) {
      const cleaned = providedKey.replace(/^0x/i, '').toLowerCase();
      if (cleaned.length === AUTH_KEY_LENGTH * 2 && /^[0-9a-f]+$/.test(cleaned)) {
        console.log('MiBandAuth2021: Using provided auth key');
        const storageKey = AUTH_KEY_STORAGE_PREFIX + deviceId;
        await AsyncStorage.setItem(storageKey, cleaned);
        return cleaned;
      }
      console.warn('MiBandAuth2021: Invalid auth key provided, ignoring');
    }

    const storageKey = AUTH_KEY_STORAGE_PREFIX + deviceId;
    const stored = await AsyncStorage.getItem(storageKey);
    if (stored) {
      return stored;
    }

    // Generate random 16-byte key
    const key = await Aes.randomKey(AUTH_KEY_LENGTH);
    const hexKey = key.substring(0, AUTH_KEY_LENGTH * 2);
    await AsyncStorage.setItem(storageKey, hexKey);
    return hexKey;
  }

  private setState(state: Auth2021State): void {
    this.state = state;
    this.callbacks.onStateChange(state);
  }

  private finish(success: boolean): void {
    this.clearTimeout();
    if (!success) {
      this.setState('failed');
    }
    this.resolveAuth?.(success);
    this.resolveAuth = null;
  }

  private clearTimeout(): void {
    if (this.timeoutHandle) {
      clearTimeout(this.timeoutHandle);
      this.timeoutHandle = null;
    }
  }
}

// ── Utility Functions ─────────────────────────────────────────────────

function hexToUint8(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function uint8ToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function base64ToUint8(base64: string): Uint8Array {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of base64) {
    if (char === '=') break;
    const val = chars.indexOf(char);
    if (val === -1) continue;
    buffer = (buffer << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}
