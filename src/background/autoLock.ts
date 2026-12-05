/**
 * Auto-lock and locking rule handlers for the background service worker.
 *
 * Kept separate from serviceWorker.ts listener registration so every locking
 * rule can be unit tested deterministically without side effects.
 */
import { getLastActivityAt, isUnlocked, lockVault } from '../crypto/vault';
import { getSettings } from '../shared/settings';

export const AUTO_LOCK_ALARM = 'dauth.autoLockCheck';

/**
 * Ensures the periodic auto-lock alarm matches current settings and lock state.
 * Clears the alarm when auto-lock is set to Never (0) or when the vault is locked.
 */
export async function syncAutoLockAlarm(): Promise<boolean> {
  const [unlocked, settings] = await Promise.all([isUnlocked(), getSettings()]);
  if (!unlocked || settings.autoLockMinutes <= 0) {
    if (typeof chrome.alarms?.clear === 'function') {
      await chrome.alarms.clear(AUTO_LOCK_ALARM);
    }
    return false;
  }

  const existing =
    typeof chrome.alarms?.get === 'function' ? await chrome.alarms.get(AUTO_LOCK_ALARM) : undefined;
  if (!existing) {
    await chrome.alarms.create(AUTO_LOCK_ALARM, { periodInMinutes: 1 });
  }
  return true;
}

/**
 * Checks whether the vault has been inactive longer than autoLockMinutes.
 * Returns true if the vault was locked. Never locks when autoLockMinutes <= 0.
 */
export async function checkAutoLock(now: number = Date.now()): Promise<boolean> {
  const unlocked = await isUnlocked();
  if (!unlocked) {
    return false;
  }

  const settings = await getSettings();
  if (settings.autoLockMinutes <= 0) {
    if (typeof chrome.alarms?.clear === 'function') {
      await chrome.alarms.clear(AUTO_LOCK_ALARM);
    }
    return false;
  }

  const lastActivityAt = await getLastActivityAt();
  if (lastActivityAt === null) {
    return false;
  }

  const elapsedMs = now - lastActivityAt;
  const timeoutMs = settings.autoLockMinutes * 60 * 1000;
  if (elapsedMs >= timeoutMs) {
    await lockVault();
    if (typeof chrome.alarms?.clear === 'function') {
      await chrome.alarms.clear(AUTO_LOCK_ALARM);
    }
    return true;
  }

  return false;
}

/**
 * Handles chrome.idle.onStateChanged events.
 * Locks only when OS reports 'locked' and lockOnSystemLock is enabled.
 */
export async function handleIdleStateChange(state: string): Promise<boolean> {
  if (state !== 'locked') {
    return false;
  }
  const [unlocked, settings] = await Promise.all([isUnlocked(), getSettings()]);
  if (!unlocked || !settings.lockOnSystemLock) {
    return false;
  }
  await lockVault();
  if (typeof chrome.alarms?.clear === 'function') {
    await chrome.alarms.clear(AUTO_LOCK_ALARM);
  }
  return true;
}

/**
 * Handles chrome.windows.onFocusChanged events.
 * Uses a brief verification check so switching between Chrome windows or opening
 * the extension's own unlock window does not trigger a false blur lock.
 */
export async function handleWindowFocusChange(
  windowId: number,
  verifyDelayMs = 150,
): Promise<boolean> {
  if (windowId !== chrome.windows.WINDOW_ID_NONE) {
    return false;
  }
  const [unlocked, settings] = await Promise.all([isUnlocked(), getSettings()]);
  if (!unlocked || !settings.lockOnWindowBlur) {
    return false;
  }

  if (verifyDelayMs > 0) {
    await new Promise((resolve) => setTimeout(resolve, verifyDelayMs));
  }

  // Re-check settings and whether any Chrome window regained focus during the brief transition.
  const latestSettings = await getSettings();
  if (!latestSettings.lockOnWindowBlur) {
    return false;
  }
  if (typeof chrome.windows?.getAll === 'function') {
    try {
      const windows = await chrome.windows.getAll({});
      if (windows.some((win) => win.focused)) {
        return false;
      }
    } catch {
      // Proceed if window enumeration fails
    }
  }

  if (!(await isUnlocked())) {
    return false;
  }

  await lockVault();
  if (typeof chrome.alarms?.clear === 'function') {
    await chrome.alarms.clear(AUTO_LOCK_ALARM);
  }
  return true;
}

/**
 * Handles popup closure notification.
 * Locks only when lockOnPopupClose is enabled.
 */
export async function handlePopupClosed(): Promise<boolean> {
  const [unlocked, settings] = await Promise.all([isUnlocked(), getSettings()]);
  if (!unlocked || !settings.lockOnPopupClose) {
    return false;
  }
  await lockVault();
  if (typeof chrome.alarms?.clear === 'function') {
    await chrome.alarms.clear(AUTO_LOCK_ALARM);
  }
  return true;
}
