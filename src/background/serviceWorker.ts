/**
 * Background Service Worker for DAuthenticator.
 *
 * Responsibilities:
 * - Hardens chrome.storage.local and chrome.storage.session access levels on startup.
 * - Manages auto-lock timer and OS lock listeners.
 * - Handles the keyboard shortcut (Command/Ctrl+Shift+L) to find matching OTP and autofill.
 * - Executes autofill script injection on demand.
 */
import {
  hardenStorageAccess,
  isUnlocked,
  loadVault,
  lockVault,
  hasVault,
  SESSION_STORAGE_KEY,
  VAULT_STORAGE_KEY,
} from '../crypto/vault';
import { addAccounts } from '../shared/vaultOps';
import { generateCode } from '../crypto/totp';
import { hostnameFromUrl, matchAccounts, pickAutofillAccount } from '../shared/match';
import { SETTINGS_STORAGE_KEY } from '../shared/settings';
import { importFromImage } from '../importers';
import type { FillCodeMessage } from '../shared/messages';
import {
  AUTO_LOCK_ALARM,
  checkAutoLock,
  handleIdleStateChange,
  handlePopupClosed,
  handleWindowFocusChange,
  syncAutoLockAlarm,
} from './autoLock';

async function setupStorageSecurity(): Promise<void> {
  try {
    await hardenStorageAccess();
  } catch (err) {
    console.error('Failed to set storage access level:', err);
  }
}

async function updateBadge(): Promise<void> {
  try {
    const vaultExists = await hasVault();
    if (!vaultExists) {
      await chrome.action.setBadgeText({ text: '' });
      return;
    }
    const unlocked = await isUnlocked();
    if (unlocked) {
      await chrome.action.setBadgeText({ text: '' });
    } else {
      await chrome.action.setBadgeText({ text: 'LOCK' });
      await chrome.action.setBadgeBackgroundColor({ color: '#64748b' });
    }
  } catch {
    // Service worker may be terminating or chrome API not ready
  }
}

async function autofillActiveTab(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) {
    return;
  }

  const hostname = hostnameFromUrl(tab.url);
  if (!hostname) {
    return;
  }

  const unlocked = await isUnlocked();
  if (!unlocked) {
    // Open the popup if supported so the user can unlock
    try {
      if (chrome.action.openPopup) {
        await chrome.action.openPopup();
      }
    } catch {
      // Ignored if popup cannot be opened programmatically
    }
    return;
  }

  const vault = await loadVault();
  const matches = matchAccounts(vault.accounts, hostname);
  const target = pickAutofillAccount(matches);
  if (!target) {
    // Multiple matches or no match: open popup so user can choose
    try {
      if (chrome.action.openPopup) {
        await chrome.action.openPopup();
      }
    } catch {
      // Ignored
    }
    return;
  }

  const code = await generateCode(target);

  // Send message to tab; if tab has not injected script yet, inject it first
  try {
    const msg: FillCodeMessage = { type: 'FILL_CODE', code };
    await chrome.tabs.sendMessage(tab.id, msg);
  } catch {
    // Inject script and retry
    try {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ['content/autofill.js'],
      });
      const msg: FillCodeMessage = { type: 'FILL_CODE', code };
      await chrome.tabs.sendMessage(tab.id, msg);
    } catch (err) {
      console.error('Failed to inject or message autofill script:', err);
    }
  }
}

// Hardening and alarm sync on service worker initialization
setupStorageSecurity()
  .then(() => syncAutoLockAlarm())
  .catch((err) => {
    console.error('Failed to initialize storage security or auto-lock alarm:', err);
  });

function setupContextMenu(): void {
  try {
    chrome.contextMenus.create({
      id: 'lock-vault-action',
      title: 'Lock DAuthenticator Vault',
      contexts: ['action'],
    });
    chrome.contextMenus.create({
      id: 'import-qr-from-image',
      title: 'Import 2FA from QR code',
      contexts: ['image'],
    });
  } catch {
    // Menu items may already exist
  }
}

// Lifecycle events
chrome.runtime.onInstalled.addListener(async () => {
  await setupStorageSecurity();
  await syncAutoLockAlarm();
  await updateBadge();
  setupContextMenu();
});

chrome.runtime.onStartup.addListener(async () => {
  await setupStorageSecurity();
  await syncAutoLockAlarm();
  await updateBadge();
  setupContextMenu();
});

// Context menu listener
chrome.contextMenus.onClicked.addListener(async (info: any) => {
  if (info.menuItemId === 'lock-vault-action') {
    await lockVault();
    await syncAutoLockAlarm();
    await updateBadge();
  }
  if (info.menuItemId === 'import-qr-from-image') {
    await importQrFromImage(info);
  }
});

// Periodic alarm check for inactivity timeout
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === AUTO_LOCK_ALARM) {
    const locked = await checkAutoLock();
    if (locked) {
      await updateBadge();
    }
  }
});

// System idle / lock detection
chrome.idle.onStateChanged.addListener(async (state) => {
  const locked = await handleIdleStateChange(state);
  if (locked) {
    await updateBadge();
  }
});

// Lock when browser window loses focus (if enabled)
chrome.windows.onFocusChanged.addListener(async (windowId) => {
  const locked = await handleWindowFocusChange(windowId);
  if (locked) {
    await updateBadge();
  }
});

// Keyboard command shortcut listener
chrome.commands.onCommand.addListener(async (command) => {
  if (command === 'fill-otp') {
    await autofillActiveTab();
  } else if (command === 'lock-vault') {
    await lockVault();
    await syncAutoLockAlarm();
    await updateBadge();
  }
});

// Keep badge and auto-lock alarm synchronized with storage changes across contexts
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'session' && SESSION_STORAGE_KEY in changes) {
    void Promise.all([updateBadge(), syncAutoLockAlarm()]);
  } else if (area === 'local') {
    if (SETTINGS_STORAGE_KEY in changes) {
      void syncAutoLockAlarm();
    }
    if (VAULT_STORAGE_KEY in changes) {
      void updateBadge();
    }
  }
});

// Message listener for explicit lock actions or popup events
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === 'LOCK_VAULT') {
    void lockVault()
      .then(() => Promise.all([syncAutoLockAlarm(), updateBadge()]))
      .then(() => sendResponse({ success: true }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }
  if (message?.type === 'POPUP_CLOSED') {
    void handlePopupClosed()
      .then((locked) => (locked ? updateBadge() : undefined))
      .then(() => sendResponse({ success: true }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }
  if (message?.type === 'UNLOCK_VAULT') {
    void Promise.all([syncAutoLockAlarm(), updateBadge()])
      .then(() => sendResponse({ success: true }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }
  if (message?.type === 'SYNC_AUTO_LOCK') {
    void syncAutoLockAlarm()
      .then(() => sendResponse({ success: true }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }
  return false;
});

// Import QR code from image context menu
async function importQrFromImage(info: any): Promise<void> {
  try {
    const imageUrl = info.srcUrl || info.linkUrl;
    if (!imageUrl) {
      console.log('Could not get image URL.');
      return;
    }

    // Fetch the image
    const response = await fetch(imageUrl);
    if (!response.ok) {
      console.log('Failed to fetch image.');
      return;
    }
    const blob = await response.blob();

    // Decode QR code from image using existing importer
    const qrResult: any = await importFromImage(blob);
    if (!qrResult || qrResult.accounts.length === 0) {
      console.log('No valid 2FA credentials found in that QR code.');
      return;
    }

    // Add accounts to vault
    await addAccounts(qrResult.accounts);

    // Generate and copy the current 2FA code
    const vault = await loadVault();
    const account = vault.accounts[vault.accounts.length - 1];
    if (account) {
      const now = Date.now();
      const code = await generateCode(account, now);
      await navigator.clipboard.writeText(code);
      console.log(`Copied 2FA code: ${code}`);
    } else {
      console.log('Accounts imported but could not generate code.');
    }
  } catch (err) {
    const errorMsg = (err as Error).message;
    if (errorMsg.includes('Could not be read as an image')) {
      console.log('That file could not be read as an image.');
    } else {
      console.log(`Import error: ${errorMsg}`);
    }
  }
}

export {};
