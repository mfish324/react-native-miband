// Mi Smart Band 7 BLE UUIDs and protocol constants

// ── Standard BLE Services ───────────────────────────────────────────
export const HEART_RATE_SERVICE = '0000180d-0000-1000-8000-00805f9b34fb';
export const HR_MEASUREMENT_CHAR = '00002a37-0000-1000-8000-00805f9b34fb';


export const BATTERY_SERVICE = '0000180f-0000-1000-8000-00805f9b34fb';
export const BATTERY_LEVEL_CHAR = '00002a19-0000-1000-8000-00805f9b34fb';

// ── Huami Custom Service (Authentication) ───────────────────────────
export const HUAMI_SERVICE = '0000fee0-0000-1000-8000-00805f9b34fb';

// ── Huami 2021 Chunked Protocol (Mi Band 7+) ────────────────────────
export const CHUNKED_WRITE_CHAR = '00000016-0000-3512-2118-0009af100700';
export const CHUNKED_READ_CHAR  = '00000017-0000-3512-2118-0009af100700';

// Endpoint for 2021 auth service
export const AUTH_ENDPOINT = 0x0082;

// Endpoint for 2021 find device / vibration trigger
export const FIND_DEVICE_ENDPOINT = 0x001A;

// Endpoint for custom vibration patterns (ZeppOsVibrationPatternsService)
export const VIBRATION_PATTERNS_ENDPOINT = 0x0018;

// Auth 2021 command bytes
export const AUTH2021_CMD_PUB_KEY     = 0x04;  // Send/receive ECDH public key
export const AUTH2021_CMD_SESSION_KEY = 0x05;  // Send encrypted challenge response
export const AUTH2021_CMD_STATUS_OK   = 0x01;  // Auth success status
export const AUTH2021_CMD_STATUS_FAIL = 0x25;  // Auth failure status

// ── Heart Rate (Zepp OS endpoint 0x001D) ──────────────────────────
export const HR_ENDPOINT = 0x001D;
export const HR_CMD_REALTIME_SET = 0x04;
export const HR_REALTIME_START = 0x01;
export const HR_REALTIME_CONTINUE = 0x02;
export const HR_REALTIME_STOP = 0x00;

// ── Timing Constants ────────────────────────────────────────────────
export const AUTH_TIMEOUT_MS = 15000;       // Auth handshake timeout
export const SCAN_TIMEOUT_MS = 8000;        // BLE scan timeout
export const RECONNECT_DELAY_MS = 3000;     // Delay between reconnect attempts
export const MAX_RECONNECT_ATTEMPTS = 3;

// ── Device Name Filters ─────────────────────────────────────────────
export const MI_BAND_DEVICE_NAMES = [
  'Mi Smart Band 7',
  'Xiaomi Smart Band 7',
  '小米手环7',
  'Mi Band 7',
  'Xiaomi Band 7',
];

// Auth key length (16 bytes for AES-128)
export const AUTH_KEY_LENGTH = 16;

// AsyncStorage key prefix for auth keys
export const AUTH_KEY_STORAGE_PREFIX = 'miband_auth_key_';
