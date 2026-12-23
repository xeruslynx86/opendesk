import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {
  AclRule,
  AddressBookEntry,
  AppSettings,
  AuditLogEntry,
  IdentityData,
  PermissionProfile,
  TrustedPeer,
} from '../domain/types';
import { generateIdentity, generateTotpSecret } from '../domain/crypto';
import { createBuiltInProfiles } from '../domain/security';
import { DEFAULT_OPENDESK_PORT } from '../domain/uri';

const SECRET_PREFIX = 'safeStorage:v1:';

export interface SecretCipher {
  isAvailable(): boolean;
  encrypt(plainText: string): string;
  decrypt(cipherText: string): string;
}

export interface PersistedDatabase {
  schemaVersion: 1;
  workspaceId: string;
  identity: IdentityData;
  settings: AppSettings;
  profiles: PermissionProfile[];
  aclRules: AclRule[];
  trustedPeers: TrustedPeer[];
  addressBook: AddressBookEntry[];
  auditLogs: AuditLogEntry[];
}

export function resolveDefaultDataDir(portableMode: boolean, customDir?: string): string {
  if (customDir) return path.resolve(customDir);
  if (portableMode) {
    return path.join(process.cwd(), 'opendesk-data');
  }
  if (process.platform === 'win32') {
    const appData = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
    return path.join(appData, 'OpenDesk');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'OpenDesk');
  }
  return path.join(os.homedir(), '.config', 'opendesk');
}

export class OpenDeskStore {
  private readonly dataDir: string;
  private readonly dbPath: string;
  private secretCipher: SecretCipher | null;
  private db: PersistedDatabase;

  constructor(dataDir: string, workspaceId = 'default', portableMode = false, secretCipher?: SecretCipher) {
    this.dataDir = dataDir;
    this.secretCipher = secretCipher ?? null;
    fs.mkdirSync(this.dataDir, { recursive: true });
    this.dbPath = path.join(this.dataDir, 'opendesk-store.json');
    this.db = this.loadOrInitialize(workspaceId, portableMode);
  }

  /**
   * Attaches (or activates after Electron `app.whenReady()`) an OS keychain cipher (e.g. Electron safeStorage).
   * Decrypts any previously sealed fields in memory and migrates any plaintext secrets on disk to encrypted form.
   */
  attachSecretCipher(cipher: SecretCipher): boolean {
    this.secretCipher = cipher;
    if (!cipher.isAvailable()) return false;
    this.decryptDatabaseSecretsInPlace(this.db, cipher);
    this.save();
    return true;
  }

  isSecretStorageEncrypted(): boolean {
    return Boolean(this.secretCipher?.isAvailable());
  }

  private encryptSecretValue(value: string | undefined, cipher: SecretCipher): string | undefined {
    if (!value) return value;
    if (value.startsWith(SECRET_PREFIX)) return value;
    return `${SECRET_PREFIX}${cipher.encrypt(value)}`;
  }

  private decryptSecretValue(value: string | undefined, cipher: SecretCipher): string | undefined {
    if (!value || !value.startsWith(SECRET_PREFIX)) return value;
    return cipher.decrypt(value.slice(SECRET_PREFIX.length));
  }

  private decryptDatabaseSecretsInPlace(db: PersistedDatabase, cipher: SecretCipher): boolean {
    let hadPlaintext = false;
    const unwrap = (val: string | undefined): string | undefined => {
      if (!val) return val;
      if (val.startsWith(SECRET_PREFIX)) {
        return this.decryptSecretValue(val, cipher);
      }
      hadPlaintext = true;
      return val;
    };

    db.identity.ed25519PrivateKeyPem = unwrap(db.identity.ed25519PrivateKeyPem) ?? '';
    db.identity.tlsKeyPem = unwrap(db.identity.tlsKeyPem) ?? '';
    if (db.settings.totp) {
      db.settings.totp.secretBase32 = unwrap(db.settings.totp.secretBase32) ?? '';
    }
    if (db.settings.relay) {
      db.settings.relay.sharedSecret = unwrap(db.settings.relay.sharedSecret);
    }
    if (db.settings.proxy) {
      db.settings.proxy.password = unwrap(db.settings.proxy.password);
    }
    return hadPlaintext;
  }

  private buildDiskPayload(): PersistedDatabase {
    const cipher = this.secretCipher;
    if (!cipher || !cipher.isAvailable()) {
      return this.db;
    }
    return {
      ...this.db,
      identity: {
        ...this.db.identity,
        ed25519PrivateKeyPem: this.encryptSecretValue(this.db.identity.ed25519PrivateKeyPem, cipher) ?? '',
        tlsKeyPem: this.encryptSecretValue(this.db.identity.tlsKeyPem, cipher) ?? '',
      },
      settings: {
        ...this.db.settings,
        totp: {
          ...this.db.settings.totp,
          secretBase32: this.encryptSecretValue(this.db.settings.totp.secretBase32, cipher) ?? '',
        },
        relay: {
          ...this.db.settings.relay,
          sharedSecret: this.encryptSecretValue(this.db.settings.relay.sharedSecret, cipher),
        },
        proxy: {
          ...this.db.settings.proxy,
          password: this.encryptSecretValue(this.db.settings.proxy.password, cipher),
        },
      },
    };
  }

  getDataDir(): string {
    return this.dataDir;
  }

  getRecordingsDir(): string {
    const dir = this.db.settings.recordingDir || path.join(this.dataDir, 'recordings');
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  }

  private createDefaultSettings(workspaceId: string, alias: string, portableMode: boolean): AppSettings {
    return {
      workspaceId,
      listenPort: DEFAULT_OPENDESK_PORT,
      bindAddress: '0.0.0.0',
      lanDiscoveryEnabled: true,
      theme: 'system',
      qualityPreset: 'balanced',
      codecMode: 'auto',
      scalingMode: 'shrink',
      keyboardMode: 'translate',
      swapCmdCtrl: false,
      autoAdaptResolution: false,
      colorDepth: 32,
      grayscale: false,
      showRemoteCursor: true,
      showSessionBorder: true,
      lockOnDisconnect: false,
      autoRecordIncoming: false,
      autoRecordOutgoing: false,
      recordingDir: path.join(this.dataDir, 'recordings'),
      remotePrintPolicy: 'prompt',
      aclEnabled: false,
      requireTrustedKey: false,
      fileManagerAllowedDirs: [],
      proxy: {
        mode: 'none',
        host: '',
        port: 1080,
      },
      relay: {
        enabled: false,
        host: '',
        port: 47691,
        useTls: false,
        rejectUnauthorized: true,
        pinnedCertSha256: '',
        udpHolePunch: true,
      },
      totp: {
        enabled: false,
        secretBase32: generateTotpSecret(),
        issuer: 'OpenDesk',
        accountName: alias,
      },
      defaultProfileId: 'default',
      audioCaptureEnabled: true,
      portableMode,
    };
  }

  private loadOrInitialize(workspaceId: string, portableMode: boolean): PersistedDatabase {
    if (fs.existsSync(this.dbPath)) {
      try {
        const raw = fs.readFileSync(this.dbPath, 'utf8');
        const parsed = JSON.parse(raw) as PersistedDatabase;
        if (parsed && parsed.identity && parsed.settings) {
          parsed.settings.portableMode = portableMode;
          if (!parsed.settings.codecMode) {
            parsed.settings.codecMode = 'auto';
          }
          parsed.settings.swapCmdCtrl = parsed.settings.swapCmdCtrl ?? false;
          parsed.settings.autoAdaptResolution = parsed.settings.autoAdaptResolution ?? false;
          parsed.settings.fileManagerAllowedDirs = parsed.settings.fileManagerAllowedDirs ?? [];
          if (parsed.settings.relay) {
            if (parsed.settings.relay.udpHolePunch === undefined) {
              parsed.settings.relay.udpHolePunch = true;
            }
          }
          if (!parsed.profiles || parsed.profiles.length === 0) {
            parsed.profiles = createBuiltInProfiles();
          }
          parsed.aclRules = parsed.aclRules ?? [];
          parsed.trustedPeers = parsed.trustedPeers ?? [];
          parsed.addressBook = parsed.addressBook ?? [];
          parsed.auditLogs = parsed.auditLogs ?? [];

          let shouldMigrateEncryption = false;
          if (this.secretCipher?.isAvailable()) {
            shouldMigrateEncryption = this.decryptDatabaseSecretsInPlace(parsed, this.secretCipher);
          }
          this.db = parsed;
          if (shouldMigrateEncryption) {
            this.save();
          }
          return parsed;
        }
      } catch {
        // Fall through and recreate if corrupted, preserving backup
        const backupPath = `${this.dbPath}.corrupt.${Date.now()}`;
        try {
          fs.copyFileSync(this.dbPath, backupPath);
        } catch {
          // ignore backup failure
        }
      }
    }

    const identity = generateIdentity(workspaceId);
    const initial: PersistedDatabase = {
      schemaVersion: 1,
      workspaceId,
      identity,
      settings: this.createDefaultSettings(workspaceId, identity.alias, portableMode),
      profiles: createBuiltInProfiles(),
      aclRules: [],
      trustedPeers: [],
      addressBook: [],
      auditLogs: [],
    };
    this.db = initial;
    this.save();
    return initial;
  }

  private save(): void {
    const tmpPath = `${this.dbPath}.tmp`;
    const payload = this.buildDiskPayload();
    fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, this.dbPath);
  }

  // --- Identity ---
  getIdentity(): IdentityData {
    return this.db.identity;
  }

  updateAlias(alias: string): IdentityData {
    this.db.identity.alias = alias.trim();
    this.db.settings.totp.accountName = this.db.identity.alias || this.db.identity.numericId;
    this.save();
    return this.db.identity;
  }

  // --- Settings ---
  getSettings(): AppSettings {
    return this.db.settings;
  }

  updateSettings(patch: Partial<AppSettings>): AppSettings {
    this.db.settings = {
      ...this.db.settings,
      ...patch,
      proxy: patch.proxy ? { ...this.db.settings.proxy, ...patch.proxy } : this.db.settings.proxy,
      relay: patch.relay ? { ...this.db.settings.relay, ...patch.relay } : this.db.settings.relay,
      totp: patch.totp ? { ...this.db.settings.totp, ...patch.totp } : this.db.settings.totp,
    };
    this.save();
    return this.db.settings;
  }

  // --- Permission Profiles ---
  getProfiles(): PermissionProfile[] {
    return this.db.profiles;
  }

  getProfile(id: string): PermissionProfile | undefined {
    return this.db.profiles.find((p) => p.id === id);
  }

  upsertProfile(profile: PermissionProfile): PermissionProfile[] {
    const idx = this.db.profiles.findIndex((p) => p.id === profile.id);
    if (idx >= 0) {
      this.db.profiles[idx] = profile;
    } else {
      this.db.profiles.push(profile);
    }
    this.save();
    return this.db.profiles;
  }

  deleteProfile(id: string): PermissionProfile[] {
    const target = this.db.profiles.find((p) => p.id === id);
    if (target && !target.builtIn) {
      this.db.profiles = this.db.profiles.filter((p) => p.id !== id);
      this.save();
    }
    return this.db.profiles;
  }

  // --- ACL Rules ---
  getAclRules(): AclRule[] {
    return this.db.aclRules;
  }

  upsertAclRule(rule: Omit<AclRule, 'id'> & { id?: string }): AclRule[] {
    const id = rule.id || crypto.randomUUID();
    const full: AclRule = { ...rule, id };
    const idx = this.db.aclRules.findIndex((r) => r.id === id);
    if (idx >= 0) this.db.aclRules[idx] = full;
    else this.db.aclRules.push(full);
    this.save();
    return this.db.aclRules;
  }

  deleteAclRule(id: string): AclRule[] {
    this.db.aclRules = this.db.aclRules.filter((r) => r.id !== id);
    this.save();
    return this.db.aclRules;
  }

  // --- Trusted Peers (TOFU / authorized_keys) ---
  getTrustedPeers(): TrustedPeer[] {
    return this.db.trustedPeers;
  }

  isPeerTrusted(fingerprint: string): boolean {
    return this.db.trustedPeers.some((p) => p.fingerprint === fingerprint);
  }

  trustPeer(peer: Omit<TrustedPeer, 'firstSeen' | 'lastSeen'>): TrustedPeer[] {
    const now = new Date().toISOString();
    const existing = this.db.trustedPeers.find((p) => p.fingerprint === peer.fingerprint);
    if (existing) {
      existing.numericId = peer.numericId;
      existing.alias = peer.alias;
      existing.lastSeen = now;
      if (peer.notes !== undefined) existing.notes = peer.notes;
    } else {
      this.db.trustedPeers.push({
        ...peer,
        firstSeen: now,
        lastSeen: now,
      });
    }
    this.save();
    return this.db.trustedPeers;
  }

  revokeTrustedPeer(fingerprint: string): TrustedPeer[] {
    this.db.trustedPeers = this.db.trustedPeers.filter((p) => p.fingerprint !== fingerprint);
    this.save();
    return this.db.trustedPeers;
  }

  // --- Address Book ---
  getAddressBook(): AddressBookEntry[] {
    return this.db.addressBook.filter((e) => e.workspaceId === this.db.workspaceId);
  }

  upsertAddressBookEntry(entry: Omit<AddressBookEntry, 'id' | 'workspaceId'> & { id?: string }): AddressBookEntry {
    const id = entry.id || crypto.randomUUID();
    const full: AddressBookEntry = {
      ...entry,
      id,
      workspaceId: this.db.workspaceId,
    };
    const idx = this.db.addressBook.findIndex((e) => e.id === id);
    if (idx >= 0) this.db.addressBook[idx] = full;
    else this.db.addressBook.push(full);
    this.save();
    return full;
  }

  deleteAddressBookEntry(id: string): AddressBookEntry[] {
    this.db.addressBook = this.db.addressBook.filter((e) => e.id !== id);
    this.save();
    return this.getAddressBook();
  }

  touchAddressBookConnection(host: string, port: number, thumbnailDataUrl?: string): void {
    const entry = this.db.addressBook.find((e) => e.host === host && e.port === port);
    if (entry) {
      entry.lastConnectedAt = new Date().toISOString();
      if (thumbnailDataUrl) entry.thumbnailDataUrl = thumbnailDataUrl;
      this.save();
    }
  }

  // --- Audit Logs ---
  getAuditLogs(limit = 500): AuditLogEntry[] {
    return this.db.auditLogs
      .filter((a) => a.workspaceId === this.db.workspaceId)
      .slice(-limit)
      .reverse();
  }

  addAuditLog(entry: Omit<AuditLogEntry, 'id' | 'workspaceId'>): AuditLogEntry {
    const full: AuditLogEntry = {
      ...entry,
      id: crypto.randomUUID(),
      workspaceId: this.db.workspaceId,
    };
    this.db.auditLogs.push(full);
    if (this.db.auditLogs.length > 5000) {
      this.db.auditLogs = this.db.auditLogs.slice(-5000);
    }
    this.save();
    return full;
  }

  updateAuditLog(id: string, patch: Partial<AuditLogEntry>): AuditLogEntry | undefined {
    const item = this.db.auditLogs.find((a) => a.id === id);
    if (!item) return undefined;
    Object.assign(item, patch);
    this.save();
    return item;
  }

  exportAuditLogsCsv(): string {
    const headers = [
      'id',
      'direction',
      'peerId',
      'peerAlias',
      'peerAddress',
      'peerFingerprint',
      'mode',
      'startedAt',
      'endedAt',
      'durationSec',
      'status',
      'comment',
      'tags',
    ];
    const escape = (v: unknown) => {
      const s = v == null ? '' : String(v);
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const rows = this.getAuditLogs(5000).map((r) =>
      [
        r.id,
        r.direction,
        r.peerId,
        r.peerAlias,
        r.peerAddress,
        r.peerFingerprint,
        r.mode,
        r.startedAt,
        r.endedAt ?? '',
        r.durationSec ?? '',
        r.status,
        r.comment ?? '',
        (r.tags ?? []).join(';'),
      ]
        .map(escape)
        .join(',')
    );
    return [headers.join(','), ...rows].join('\n');
  }
}
