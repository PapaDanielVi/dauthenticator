import { DEFAULT_SETTINGS, type PreferredUnlockMethod, type Settings } from './types';

export const SETTINGS_STORAGE_KEY = 'dauth.settings';

const VALID_UNLOCK_METHODS: ReadonlySet<PreferredUnlockMethod> = new Set([
  'password',
  'biometrics',
  'pin',
]);

function normalizeSettings(raw: Partial<Settings> | undefined): Settings {
  const merged = { ...DEFAULT_SETTINGS, ...(raw ?? {}) };
  const parsedMinutes = Number(merged.autoLockMinutes);
  const autoLockMinutes =
    Number.isFinite(parsedMinutes) && parsedMinutes >= 0
      ? parsedMinutes
      : DEFAULT_SETTINGS.autoLockMinutes;
  const preferredUnlockMethod = VALID_UNLOCK_METHODS.has(merged.preferredUnlockMethod)
    ? merged.preferredUnlockMethod
    : DEFAULT_SETTINGS.preferredUnlockMethod;

  return {
    autoLockMinutes,
    lockOnSystemLock: Boolean(merged.lockOnSystemLock),
    lockOnWindowBlur: Boolean(merged.lockOnWindowBlur),
    lockOnPopupClose: Boolean(merged.lockOnPopupClose),
    preferredUnlockMethod,
    autoSync: Boolean(merged.autoSync),
    learnDomains: Boolean(merged.learnDomains),
    lastSyncAt: typeof merged.lastSyncAt === 'number' ? merged.lastSyncAt : null,
    lastSyncError: typeof merged.lastSyncError === 'string' ? merged.lastSyncError : null,
  };
}

export async function getSettings(): Promise<Settings> {
  const stored = await chrome.storage.local.get(SETTINGS_STORAGE_KEY);
  const value = stored[SETTINGS_STORAGE_KEY] as Partial<Settings> | undefined;
  return normalizeSettings(value);
}

let settingsWriteQueue: Promise<unknown> = Promise.resolve();

export function updateSettings(patch: Partial<Settings>): Promise<Settings> {
  const run = async (): Promise<Settings> => {
    const next = normalizeSettings({ ...(await getSettings()), ...patch });
    await chrome.storage.local.set({ [SETTINGS_STORAGE_KEY]: next });
    return next;
  };
  const result = settingsWriteQueue.then(run, run);
  settingsWriteQueue = result.catch(() => undefined);
  return result;
}
