import { beforeEach, describe, expect, it } from 'vitest';
import {
  AUTO_LOCK_ALARM,
  checkAutoLock,
  handleIdleStateChange,
  handlePopupClosed,
  handleWindowFocusChange,
  syncAutoLockAlarm,
} from '../../src/background/autoLock';
import {
  createVault,
  getLastActivityAt,
  isUnlocked,
  loadVault,
  SESSION_ACTIVITY_KEY,
  touchSessionActivity,
} from '../../src/crypto/vault';
import { getSettings, SETTINGS_STORAGE_KEY, updateSettings } from '../../src/shared/settings';
import {
  mockAlarmsMap,
  mockLocal,
  mockSession,
  resetMockAlarms,
  setMockWindows,
} from '../setup/chromeMock';

describe('Auto-Lock & Locking Rules', () => {
  beforeEach(async () => {
    await mockLocal.clear();
    await mockSession.clear();
    resetMockAlarms();
    setMockWindows([]);
  });

  it('never locks and clears the alarm when autoLockMinutes is 0 (Never)', async () => {
    await createVault('master-password-123');
    await updateSettings({ autoLockMinutes: 5 });
    expect(await syncAutoLockAlarm()).toBe(true);
    expect(mockAlarmsMap.has(AUTO_LOCK_ALARM)).toBe(true);

    await updateSettings({ autoLockMinutes: 0 });
    expect(await syncAutoLockAlarm()).toBe(false);
    expect(mockAlarmsMap.has(AUTO_LOCK_ALARM)).toBe(false);

    // Simulate 24 hours elapsed
    const future = Date.now() + 24 * 60 * 60 * 1000;
    expect(await checkAutoLock(future)).toBe(false);
    expect(await isUnlocked()).toBe(true);
  });

  it('measures inactivity from lastActivityAt and locks after timeout', async () => {
    await createVault('master-password-123');
    await updateSettings({ autoLockMinutes: 5 });
    expect(await syncAutoLockAlarm()).toBe(true);

    const start = (await getLastActivityAt()) ?? Date.now();

    // 4 minutes later: still unlocked
    expect(await checkAutoLock(start + 4 * 60 * 1000)).toBe(false);
    expect(await isUnlocked()).toBe(true);

    // User interacts after 4 minutes -> activity timestamp moves forward
    const activityTime = start + 4 * 60 * 1000;
    await mockSession.set({ [SESSION_ACTIVITY_KEY]: activityTime });

    // 7 minutes after initial unlock (only 3 minutes since last activity): still unlocked
    expect(await checkAutoLock(start + 7 * 60 * 1000)).toBe(false);
    expect(await isUnlocked()).toBe(true);

    // 5 minutes after last activity: locks vault and clears alarm
    expect(await checkAutoLock(activityTime + 5 * 60 * 1000)).toBe(true);
    expect(await isUnlocked()).toBe(false);
    expect(mockAlarmsMap.has(AUTO_LOCK_ALARM)).toBe(false);
  });

  it('refreshes lastActivityAt on loadVault and forced touchSessionActivity', async () => {
    await createVault('master-password-123');
    const oldTimestamp = Date.now() - 60_000;
    await mockSession.set({ [SESSION_ACTIVITY_KEY]: oldTimestamp });

    await loadVault();
    const refreshed = await getLastActivityAt();
    expect(refreshed).not.toBeNull();
    expect(refreshed!).toBeGreaterThan(oldTimestamp);

    await mockSession.set({ [SESSION_ACTIVITY_KEY]: oldTimestamp });
    await touchSessionActivity(true);
    const forced = await getLastActivityAt();
    expect(forced!).toBeGreaterThan(oldTimestamp);
  });

  it('respects lockOnSystemLock setting on OS idle/lock events', async () => {
    await createVault('master-password-123');
    await updateSettings({ autoLockMinutes: 0, lockOnSystemLock: false });

    expect(await handleIdleStateChange('locked')).toBe(false);
    expect(await isUnlocked()).toBe(true);

    await updateSettings({ lockOnSystemLock: true });
    expect(await handleIdleStateChange('idle')).toBe(false);
    expect(await isUnlocked()).toBe(true);

    expect(await handleIdleStateChange('locked')).toBe(true);
    expect(await isUnlocked()).toBe(false);
  });

  it('respects lockOnWindowBlur and ignores brief transitions when another Chrome window has focus', async () => {
    await createVault('master-password-123');
    await updateSettings({ autoLockMinutes: 0, lockOnWindowBlur: false });

    expect(await handleWindowFocusChange(chrome.windows.WINDOW_ID_NONE, 0)).toBe(false);
    expect(await isUnlocked()).toBe(true);

    await updateSettings({ lockOnWindowBlur: true });

    // Another Chrome window is focused -> do not lock
    setMockWindows([{ id: 1, focused: true }]);
    expect(await handleWindowFocusChange(chrome.windows.WINDOW_ID_NONE, 0)).toBe(false);
    expect(await isUnlocked()).toBe(true);

    // No Chrome window is focused -> lock
    setMockWindows([{ id: 1, focused: false }]);
    expect(await handleWindowFocusChange(chrome.windows.WINDOW_ID_NONE, 0)).toBe(true);
    expect(await isUnlocked()).toBe(false);
  });

  it('respects lockOnPopupClose setting', async () => {
    await createVault('master-password-123');
    await updateSettings({ autoLockMinutes: 0, lockOnPopupClose: false });

    expect(await handlePopupClosed()).toBe(false);
    expect(await isUnlocked()).toBe(true);

    await updateSettings({ lockOnPopupClose: true });
    expect(await handlePopupClosed()).toBe(true);
    expect(await isUnlocked()).toBe(false);
  });

  it('normalizes stored settings and serializes concurrent updateSettings calls', async () => {
    // Simulate stringified value in storage
    await mockLocal.set({
      [SETTINGS_STORAGE_KEY]: { autoLockMinutes: '0', lockOnSystemLock: false },
    });
    const normalized = await getSettings();
    expect(normalized.autoLockMinutes).toBe(0);
    expect(normalized.lockOnSystemLock).toBe(false);

    // Concurrent updates must not clobber each other
    await Promise.all([
      updateSettings({ autoLockMinutes: 0 }),
      updateSettings({ lockOnSystemLock: false }),
      updateSettings({ lockOnWindowBlur: true }),
      updateSettings({ lockOnPopupClose: true }),
    ]);

    const merged = await getSettings();
    expect(merged.autoLockMinutes).toBe(0);
    expect(merged.lockOnSystemLock).toBe(false);
    expect(merged.lockOnWindowBlur).toBe(true);
    expect(merged.lockOnPopupClose).toBe(true);
  });
});
