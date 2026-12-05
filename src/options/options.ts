/**
 * Options & Settings Controller for DAuthenticator.
 */
import {
  changePassword,
  destroyVault,
  isUnlocked,
} from '../crypto/vault';
import {
  hasBiometrics,
  getBiometricConfig,
  registerBiometrics,
  unlockWithBiometrics,
  removeBiometrics,
  isPlatformAuthenticatorAvailable,
} from '../crypto/biometrics';
import {
  hasPin,
  setupPin,
  removePin,
} from '../crypto/pin';
import { getSettings, SETTINGS_STORAGE_KEY, updateSettings } from '../shared/settings';
import { addAccounts } from '../shared/vaultOps';
import { clearSync, getSyncStatus, mergeFromSync, pushVaultToSync } from '../shared/sync';
import { exportEncryptedBackup, exportPlainJsonBackup, exportPlainUriList } from '../shared/export';
import { importFromFile, importFromText, SOURCE_LABELS, type ImportResult } from '../importers';
import { scanVisibleTabForQr } from '../importers/qr';
import { WebcamScanner } from '../importers/qrScanner';
import { PasswordRequiredError } from '../shared/errors';
import type { ImportedAccount } from '../shared/types';

// DOM Elements
const navItems = document.querySelectorAll<HTMLButtonElement>('.nav-item');
const tabPanes = document.querySelectorAll<HTMLElement>('.tab-pane');

// Import elements
const importDropzone = document.getElementById('import-dropzone') as HTMLElement;
const importFileInput = document.getElementById('import-file-input') as HTMLInputElement;
const btnOptionsUploadQr = document.getElementById('btn-options-upload-qr') as HTMLButtonElement;
const optionsQrFileInput = document.getElementById('options-qr-file-input') as HTMLInputElement;
const btnOptionsScanScreen = document.getElementById('btn-options-scan-screen') as HTMLButtonElement;
const btnOptionsScanCamera = document.getElementById('btn-options-scan-camera') as HTMLButtonElement;
const importPasteArea = document.getElementById('import-paste-area') as HTMLTextAreaElement;
const btnImportPaste = document.getElementById('btn-import-paste') as HTMLButtonElement;
const importPreviewCard = document.getElementById('import-preview-card') as HTMLElement;
const previewSourceTitle = document.getElementById('preview-source-title') as HTMLElement;
const previewCount = document.getElementById('preview-count') as HTMLElement;
const btnConfirmImport = document.getElementById('btn-confirm-import') as HTMLButtonElement;
const previewWarnings = document.getElementById('preview-warnings') as HTMLElement;
const previewTableBody = document.getElementById('preview-table-body') as HTMLElement;

// Camera modal elements
const modalCamera = document.getElementById('modal-camera') as HTMLElement;
const modalCameraClose = document.getElementById('modal-camera-close') as HTMLButtonElement;
const cameraVideo = document.getElementById('camera-video') as HTMLVideoElement;
const cameraStatus = document.getElementById('camera-status') as HTMLElement;
const cameraBatchBanner = document.getElementById('camera-batch-banner') as HTMLElement;
const btnCameraCancel = document.getElementById('btn-camera-cancel') as HTMLButtonElement;
const btnCameraFinish = document.getElementById('btn-camera-finish') as HTMLButtonElement;
const cameraBatchCount = document.getElementById('camera-batch-count') as HTMLElement;

// Backup elements
const btnExportEnc = document.getElementById('btn-export-enc') as HTMLButtonElement;
const btnExportEncJson = document.getElementById('btn-export-enc-json') as HTMLButtonElement;
const exportPasswordConfirm = document.getElementById('export-password-confirm') as HTMLInputElement;
const exportError = document.getElementById('export-error') as HTMLElement;
const btnExportJson = document.getElementById('btn-export-json') as HTMLButtonElement;
const btnExportUris = document.getElementById('btn-export-uris') as HTMLButtonElement;

// Sync elements
const syncStatusText = document.getElementById('sync-status-text') as HTMLElement;
const syncLastTime = document.getElementById('sync-last-time') as HTMLElement;
const syncQuotaUsage = document.getElementById('sync-quota-usage') as HTMLElement;
const settingAutoSync = document.getElementById('setting-auto-sync') as HTMLInputElement;
const btnSyncPush = document.getElementById('btn-sync-push') as HTMLButtonElement;
const btnSyncMerge = document.getElementById('btn-sync-merge') as HTMLButtonElement;
const syncAlert = document.getElementById('sync-alert') as HTMLElement;

// Security elements
const formChangePassword = document.getElementById('form-change-password') as HTMLFormElement;
const pwdCurrent = document.getElementById('pwd-current') as HTMLInputElement;
const pwdNew = document.getElementById('pwd-new') as HTMLInputElement;
const pwdConfirm = document.getElementById('pwd-confirm') as HTMLInputElement;
const pwdError = document.getElementById('pwd-error') as HTMLElement;
const pwdSuccess = document.getElementById('pwd-success') as HTMLElement;

const settingAutolock = document.getElementById('setting-autolock') as HTMLSelectElement;
const settingLockSystem = document.getElementById('setting-lock-system') as HTMLInputElement;
const settingLockBlur = document.getElementById('setting-lock-blur') as HTMLInputElement;
const settingLockPopupClose = document.getElementById('setting-lock-popup-close') as HTMLInputElement;
const settingLearnDomains = document.getElementById('setting-learn-domains') as HTMLInputElement;
const autolockSummary = document.getElementById('autolock-summary') as HTMLElement;
const btnSavePrefs = document.getElementById('btn-save-prefs') as HTMLButtonElement;
const btnDestroyVault = document.getElementById('btn-destroy-vault') as HTMLButtonElement;

// Unlock Methods elements
const settingPreferredUnlock = document.getElementById('setting-preferred-unlock') as HTMLSelectElement;
const optUnlockBio = document.getElementById('opt-unlock-bio') as HTMLOptionElement;
const optUnlockPin = document.getElementById('opt-unlock-pin') as HTMLOptionElement;

const bioMethodStatus = document.getElementById('bio-method-status') as HTMLElement;
const btnSetupBio = document.getElementById('btn-setup-bio') as HTMLButtonElement;
const btnTestBio = document.getElementById('btn-test-bio') as HTMLButtonElement;
const btnRemoveBio = document.getElementById('btn-remove-bio') as HTMLButtonElement;
const bioAlert = document.getElementById('bio-alert') as HTMLElement;
const bioError = document.getElementById('bio-error') as HTMLElement;

const pinMethodStatus = document.getElementById('pin-method-status') as HTMLElement;
const btnSetupPinModal = document.getElementById('btn-setup-pin-modal') as HTMLButtonElement;
const btnRemovePin = document.getElementById('btn-remove-pin') as HTMLButtonElement;
const pinAlert = document.getElementById('pin-alert') as HTMLElement;
const pinError = document.getElementById('pin-error') as HTMLElement;

// PIN Setup Modal
const modalPinSetup = document.getElementById('modal-pin-setup') as HTMLElement;
const modalPinClose = document.getElementById('modal-pin-close') as HTMLButtonElement;
const formSetupPin = document.getElementById('form-setup-pin') as HTMLFormElement;
const inputPinNew = document.getElementById('input-pin-new') as HTMLInputElement;
const inputPinConfirm = document.getElementById('input-pin-confirm') as HTMLInputElement;
const pinSetupError = document.getElementById('pin-setup-error') as HTMLElement;
const btnCancelPinSetup = document.getElementById('btn-cancel-pin-setup') as HTMLButtonElement;

// Password modal
const modalPassword = document.getElementById('modal-password') as HTMLElement;
const modalPwdTitle = document.getElementById('modal-pwd-title') as HTMLElement;
const modalPwdDesc = document.getElementById('modal-pwd-desc') as HTMLElement;
const formDecryptBackup = document.getElementById('form-decrypt-backup') as HTMLFormElement;
const backupPwdInput = document.getElementById('backup-pwd-input') as HTMLInputElement;
const backupPwdError = document.getElementById('backup-pwd-error') as HTMLElement;
const btnCancelBackupPwd = document.getElementById('btn-cancel-backup-pwd') as HTMLButtonElement;
const modalPwdClose = document.getElementById('modal-pwd-close') as HTMLButtonElement;

const toastEl = document.getElementById('toast') as HTMLElement;

// State
let stagedAccounts: ImportedAccount[] = [];
let pendingFileToImport: File | null = null;
let pendingTextToImport: string | null = null;
let pendingSyncPasswordResolve: ((pwd: string) => void) | null = null;

function showToast(message: string): void {
  toastEl.textContent = message;
  toastEl.classList.remove('hidden');
  setTimeout(() => {
    toastEl.classList.add('hidden');
  }, 2500);
}

// Tab navigation
navItems.forEach((btn) => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.tab;
    navItems.forEach((b) => b.classList.remove('active'));
    tabPanes.forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    const target = document.getElementById(`tab-${tab}`);
    if (target) target.classList.add('active');
  });
});

// -------------------------------------------------------------
// Universal Importer
// -------------------------------------------------------------

importDropzone.addEventListener('click', () => {
  importFileInput.click();
});

importDropzone.addEventListener('dragover', (e) => {
  e.preventDefault();
  importDropzone.classList.add('dragover');
});

importDropzone.addEventListener('dragleave', () => {
  importDropzone.classList.remove('dragover');
});

importDropzone.addEventListener('drop', async (e) => {
  e.preventDefault();
  importDropzone.classList.remove('dragover');
  const file = e.dataTransfer?.files[0];
  if (file) {
    await handleImportFile(file);
  }
});

importFileInput.addEventListener('change', async () => {
  const file = importFileInput.files?.[0];
  if (file) {
    await handleImportFile(file);
  }
});

btnImportPaste.addEventListener('click', async () => {
  const text = importPasteArea.value.trim();
  if (!text) {
    showToast('Paste data into the text box first.');
    return;
  }
  await handleImportText(text);
});

btnOptionsUploadQr.addEventListener('click', () => {
  optionsQrFileInput.value = '';
  optionsQrFileInput.click();
});

optionsQrFileInput.addEventListener('change', async () => {
  const file = optionsQrFileInput.files?.[0];
  if (file) {
    await handleImportFile(file);
  }
});

btnOptionsScanScreen.addEventListener('click', async () => {
  try {
    showToast('Scanning screen for QR...');
    const text = await scanVisibleTabForQr();
    if (!text) {
      showToast('No QR code found on the visible screen.');
      return;
    }
    await handleImportText(text);
  } catch (err) {
    showToast(`Scan error: ${(err as Error).message}`);
  }
});

// Camera Scanner in Options Page
const optionsCameraScanner = new WebcamScanner();
let optionsScannedUris = new Set<string>();
let optionsBatchAccounts: ImportedAccount[] = [];

async function openOptionsCameraScanner(): Promise<void> {
  optionsScannedUris = new Set();
  optionsBatchAccounts = [];
  cameraBatchBanner.classList.add('hidden');
  btnCameraFinish.classList.add('hidden');
  cameraStatus.textContent = 'Point camera at QR code (Google Authenticator, Aegis, 2FAS, etc.)';
  modalCamera.classList.remove('hidden');

  try {
    await optionsCameraScanner.start(
      cameraVideo,
      async (text) => {
        if (optionsScannedUris.has(text)) return;
        optionsScannedUris.add(text);

        try {
          const result = await importFromText(text);
          if (result.accounts.length === 0) {
            cameraStatus.textContent = 'QR code detected, but contained no valid 2FA accounts.';
            return;
          }

          if (result.batch && result.batch.size > 1) {
            optionsBatchAccounts.push(...result.accounts);
            cameraBatchCount.textContent = String(optionsBatchAccounts.length);
            btnCameraFinish.classList.remove('hidden');
            cameraBatchBanner.textContent = `Scanned batch part ${result.batch.index + 1} of ${result.batch.size} (${optionsBatchAccounts.length} accounts found). Point at next QR code.`;
            cameraBatchBanner.classList.remove('hidden');

            if (optionsScannedUris.size >= result.batch.size) {
              finishOptionsCameraImport();
            }
          } else {
            closeOptionsCameraScanner();
            displayImportPreview(result);
          }
        } catch (err) {
          cameraStatus.textContent = `Error: ${(err as Error).message}`;
        }
      },
      (err) => {
        cameraStatus.textContent = `Camera error: ${err.message}`;
      },
    );
  } catch (err) {
    cameraStatus.textContent = `Could not access camera: ${(err as Error).message}`;
  }
}

function closeOptionsCameraScanner(): void {
  optionsCameraScanner.stop();
  modalCamera.classList.add('hidden');
}

function finishOptionsCameraImport(): void {
  const accounts = [...optionsBatchAccounts];
  closeOptionsCameraScanner();
  if (accounts.length > 0) {
    displayImportPreview({
      source: 'google-migration',
      accounts,
      warnings: [],
    });
  }
}

btnOptionsScanCamera.addEventListener('click', () => {
  openOptionsCameraScanner().catch(console.error);
});

modalCameraClose.addEventListener('click', () => {
  closeOptionsCameraScanner();
});

btnCameraCancel.addEventListener('click', () => {
  closeOptionsCameraScanner();
});

btnCameraFinish.addEventListener('click', () => {
  finishOptionsCameraImport();
});

async function handleImportFile(file: File, password?: string): Promise<void> {
  pendingFileToImport = file;
  pendingTextToImport = null;
  try {
    const result = await importFromFile(file, { password });
    displayImportPreview(result);
  } catch (err) {
    if (err instanceof PasswordRequiredError) {
      promptPassword(err.kind, err.wrongPassword);
      return;
    }
    showToast(`Import error: ${(err as Error).message}`);
  }
}

async function handleImportText(text: string, password?: string): Promise<void> {
  pendingTextToImport = text;
  pendingFileToImport = null;
  try {
    const result = await importFromText(text, { password });
    displayImportPreview(result);
  } catch (err) {
    if (err instanceof PasswordRequiredError) {
      promptPassword(err.kind, err.wrongPassword);
      return;
    }
    showToast(`Import error: ${(err as Error).message}`);
  }
}

function promptPassword(kind: string, isWrong: boolean): void {
  modalPwdTitle.textContent = `${kind.toUpperCase()} Password Required`;
  modalPwdDesc.textContent = isWrong
    ? 'Incorrect password. Please enter the correct password for this backup:'
    : `This ${kind} backup is encrypted. Enter its password to decrypt:`;
  backupPwdInput.value = '';
  backupPwdError.classList.add('hidden');
  modalPassword.classList.remove('hidden');
  backupPwdInput.focus();
}

formDecryptBackup.addEventListener('submit', async (e) => {
  e.preventDefault();
  const password = backupPwdInput.value;
  modalPassword.classList.add('hidden');

  if (pendingSyncPasswordResolve) {
    pendingSyncPasswordResolve(password);
    pendingSyncPasswordResolve = null;
    return;
  }

  if (pendingFileToImport) {
    await handleImportFile(pendingFileToImport, password);
  } else if (pendingTextToImport) {
    await handleImportText(pendingTextToImport, password);
  }
});

btnCancelBackupPwd.addEventListener('click', () => {
  modalPassword.classList.add('hidden');
  pendingFileToImport = null;
  pendingTextToImport = null;
  pendingSyncPasswordResolve = null;
});

modalPwdClose.addEventListener('click', () => {
  modalPassword.classList.add('hidden');
  pendingFileToImport = null;
  pendingTextToImport = null;
  pendingSyncPasswordResolve = null;
});

function displayImportPreview(result: ImportResult): void {
  stagedAccounts = result.accounts;
  const label = SOURCE_LABELS[result.source] ?? result.source;
  previewSourceTitle.textContent = `Found ${result.accounts.length} account(s) from ${label}`;
  previewCount.textContent = `Ready to merge into your vault. Duplicates will be safely ignored.`;

  if (result.warnings.length > 0) {
    previewWarnings.innerHTML = `<strong>Skipped items:</strong><br>${result.warnings.map(escapeHtml).join('<br>')}`;
    previewWarnings.classList.remove('hidden');
  } else {
    previewWarnings.classList.add('hidden');
  }

  previewTableBody.innerHTML = '';
  result.accounts.forEach((acc) => {
    const row = document.createElement('tr');
    row.innerHTML = `
      <td>${acc.type.toUpperCase()}</td>
      <td><strong>${escapeHtml(acc.issuer || '-')}</strong></td>
      <td>${escapeHtml(acc.label || '-')}</td>
      <td>${acc.algorithm}</td>
      <td>${acc.digits}</td>
    `;
    previewTableBody.appendChild(row);
  });

  importPreviewCard.classList.remove('hidden');
  importPreviewCard.scrollIntoView({ behavior: 'smooth' });
}

btnConfirmImport.addEventListener('click', async () => {
  if (stagedAccounts.length === 0) {
    showToast('No accounts to import.');
    return;
  }
  try {
    const merge = await addAccounts(stagedAccounts);
    showToast(`Successfully added ${merge.added.length} accounts (${merge.duplicates} duplicates ignored).`);
    importPreviewCard.classList.add('hidden');
    stagedAccounts = [];
    importPasteArea.value = '';
    importFileInput.value = '';
  } catch (err) {
    showToast(`Error adding accounts: ${(err as Error).message}`);
  }
});

function escapeHtml(text: string): string {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

// -------------------------------------------------------------
// Backup & Export
// -------------------------------------------------------------

btnExportEnc.addEventListener('click', async () => {
  try {
    await exportEncryptedBackup('enc');
    showToast('Encrypted .enc backup exported.');
  } catch (err) {
    showToast(`Export error: ${(err as Error).message}`);
  }
});

btnExportEncJson.addEventListener('click', async () => {
  try {
    await exportEncryptedBackup('json');
    showToast('Encrypted .json backup exported.');
  } catch (err) {
    showToast(`Export error: ${(err as Error).message}`);
  }
});

btnExportJson.addEventListener('click', async () => {
  exportError.classList.add('hidden');
  const pwd = exportPasswordConfirm.value;
  if (!pwd) {
    exportError.textContent = 'Enter your master password to authorize plaintext export.';
    exportError.classList.remove('hidden');
    return;
  }
  try {
    await exportPlainJsonBackup(pwd);
    exportPasswordConfirm.value = '';
    showToast('Plaintext JSON exported.');
  } catch (err) {
    exportError.textContent = (err as Error).message;
    exportError.classList.remove('hidden');
  }
});

btnExportUris.addEventListener('click', async () => {
  exportError.classList.add('hidden');
  const pwd = exportPasswordConfirm.value;
  if (!pwd) {
    exportError.textContent = 'Enter your master password to authorize plaintext export.';
    exportError.classList.remove('hidden');
    return;
  }
  try {
    await exportPlainUriList(pwd);
    exportPasswordConfirm.value = '';
    showToast('otpauth:// URI list exported.');
  } catch (err) {
    exportError.textContent = (err as Error).message;
    exportError.classList.remove('hidden');
  }
});

// -------------------------------------------------------------
// Chrome Storage Sync
// -------------------------------------------------------------

async function refreshSyncInfo(): Promise<void> {
  try {
    const status = await getSyncStatus();
    const settings = await getSettings();

    settingAutoSync.checked = settings.autoSync;

    if (status.meta) {
      syncStatusText.textContent = 'Active Backup Available';
      syncLastTime.textContent = new Date(status.meta.updatedAt).toLocaleString();
      syncQuotaUsage.textContent = `${Math.round(status.bytesInUse / 1024)} KB / ${Math.round(status.quotaBytes / 1024)} KB`;
    } else {
      syncStatusText.textContent = 'No Backup in Sync';
      syncLastTime.textContent = 'Never';
      syncQuotaUsage.textContent = `0 KB / ${Math.round(status.quotaBytes / 1024)} KB`;
    }
  } catch {
    syncStatusText.textContent = 'Sync unavailable';
  }
}

settingAutoSync.addEventListener('change', async () => {
  await updateSettings({ autoSync: settingAutoSync.checked });
  showToast(settingAutoSync.checked ? 'Auto-sync enabled.' : 'Auto-sync disabled.');
});

btnSyncPush.addEventListener('click', async () => {
  syncAlert.classList.add('hidden');
  try {
    const meta = await pushVaultToSync();
    await refreshSyncInfo();
    syncAlert.textContent = `Pushed ${meta.chunks} encrypted chunk(s) to Chrome Sync.`;
    syncAlert.classList.remove('hidden');
  } catch (err) {
    syncAlert.textContent = `Sync push error: ${(err as Error).message}`;
    syncAlert.classList.remove('hidden');
  }
});

btnSyncMerge.addEventListener('click', async () => {
  syncAlert.classList.add('hidden');
  try {
    const result = await mergeFromSync();
    syncAlert.textContent = `Restored! Added ${result.added.length} accounts (${result.duplicates} already present).`;
    syncAlert.classList.remove('hidden');
    await refreshSyncInfo();
  } catch (err) {
    if (err instanceof PasswordRequiredError) {
      promptPassword('sync', err.wrongPassword);
      pendingSyncPasswordResolve = async (pwd) => {
        try {
          const res = await mergeFromSync(pwd);
          syncAlert.textContent = `Restored! Added ${res.added.length} accounts.`;
          syncAlert.classList.remove('hidden');
        } catch (innerErr) {
          syncAlert.textContent = `Restore failed: ${(innerErr as Error).message}`;
          syncAlert.classList.remove('hidden');
        }
      };
      return;
    }
    syncAlert.textContent = `Sync merge error: ${(err as Error).message}`;
    syncAlert.classList.remove('hidden');
  }
});

// -------------------------------------------------------------
// Security & Preferences
// -------------------------------------------------------------

formChangePassword.addEventListener('submit', async (e) => {
  e.preventDefault();
  pwdError.classList.add('hidden');
  pwdSuccess.classList.add('hidden');

  const curr = pwdCurrent.value;
  const next = pwdNew.value;
  const conf = pwdConfirm.value;

  if (next !== conf) {
    pwdError.textContent = 'New passwords do not match.';
    pwdError.classList.remove('hidden');
    return;
  }

  try {
    await changePassword(curr, next);
    pwdCurrent.value = '';
    pwdNew.value = '';
    pwdConfirm.value = '';
    pwdSuccess.classList.remove('hidden');
    showToast('Master password successfully changed.');
  } catch (err) {
    pwdError.textContent = (err as Error).message;
    pwdError.classList.remove('hidden');
  }
});

async function refreshUnlockMethods(): Promise<void> {
  const bioConfigured = await hasBiometrics();
  const pinConfigured = await hasPin();
  const settings = await getSettings();

  if (bioConfigured) {
    const config = await getBiometricConfig();
    const dateStr = config?.createdAt ? new Date(config.createdAt).toLocaleDateString() : 'Active';
    bioMethodStatus.textContent = `Enrolled on ${dateStr}${config?.prfSupported ? ' (hardware PRF encryption)' : ''}`;
    btnSetupBio.textContent = 'Re-register Passkey';
    btnTestBio.classList.remove('hidden');
    btnRemoveBio.classList.remove('hidden');
    optUnlockBio.disabled = false;
    optUnlockBio.textContent = 'Fingerprint / Passkey (Ready)';
  } else {
    const platform = await isPlatformAuthenticatorAvailable();
    bioMethodStatus.textContent = platform
      ? 'Supported (Touch ID / Windows Hello detected)'
      : 'Not set up (Security Key / Passkey supported)';
    btnSetupBio.textContent = 'Set Up Passkey';
    btnTestBio.classList.add('hidden');
    btnRemoveBio.classList.add('hidden');
    optUnlockBio.disabled = true;
    optUnlockBio.textContent = 'Fingerprint / Passkey (Not configured)';
  }

  if (pinConfigured) {
    pinMethodStatus.textContent = 'Active (4 to 8 digit quick PIN)';
    btnSetupPinModal.textContent = 'Change PIN';
    btnRemovePin.classList.remove('hidden');
    optUnlockPin.disabled = false;
    optUnlockPin.textContent = 'Quick PIN (Ready)';
  } else {
    pinMethodStatus.textContent = 'Not configured';
    btnSetupPinModal.textContent = 'Set Up PIN';
    btnRemovePin.classList.add('hidden');
    optUnlockPin.disabled = true;
    optUnlockPin.textContent = 'Quick PIN (Not configured)';
  }

  settingPreferredUnlock.value = settings.preferredUnlockMethod;
}

settingPreferredUnlock.addEventListener('change', async () => {
  const method = settingPreferredUnlock.value as 'password' | 'biometrics' | 'pin';
  await updateSettings({ preferredUnlockMethod: method });
  const label =
    method === 'biometrics'
      ? 'Fingerprint / Passkey'
      : method === 'pin'
        ? 'Quick PIN'
        : 'Master Password';
  showToast(`Default unlock view set to ${label}.`);
});

btnSetupBio.addEventListener('click', async () => {
  bioError.classList.add('hidden');
  bioAlert.classList.add('hidden');

  if (!(await isUnlocked())) {
    bioError.textContent = 'Please unlock your vault before registering a passkey.';
    bioError.classList.remove('hidden');
    return;
  }

  try {
    await registerBiometrics();
    bioAlert.textContent = 'Fingerprint / Passkey enrolled successfully!';
    bioAlert.classList.remove('hidden');
    showToast('Passkey registered.');
    await refreshUnlockMethods();
  } catch (err) {
    bioError.textContent = (err as Error).message || 'Failed to register passkey.';
    bioError.classList.remove('hidden');
  }
});

btnTestBio.addEventListener('click', async () => {
  bioError.classList.add('hidden');
  bioAlert.classList.add('hidden');
  try {
    await unlockWithBiometrics();
    bioAlert.textContent = 'Verification successful! Passkey correctly unlocked vault.';
    bioAlert.classList.remove('hidden');
    showToast('Biometric verified.');
  } catch (err) {
    bioError.textContent = (err as Error).message || 'Verification failed.';
    bioError.classList.remove('hidden');
  }
});

btnRemoveBio.addEventListener('click', async () => {
  const confirmed = confirm('Remove biometric / passkey unlock? You will unlock with your master password.');
  if (!confirmed) return;
  await removeBiometrics();
  bioAlert.classList.add('hidden');
  bioError.classList.add('hidden');
  showToast('Passkey removed.');
  await refreshUnlockMethods();
});

btnSetupPinModal.addEventListener('click', async () => {
  pinError.classList.add('hidden');
  pinAlert.classList.add('hidden');
  pinSetupError.classList.add('hidden');

  if (!(await isUnlocked())) {
    pinError.textContent = 'Please unlock your vault before configuring a PIN.';
    pinError.classList.remove('hidden');
    return;
  }

  inputPinNew.value = '';
  inputPinConfirm.value = '';
  modalPinSetup.classList.remove('hidden');
  inputPinNew.focus();
});

modalPinClose.addEventListener('click', () => {
  modalPinSetup.classList.add('hidden');
});

btnCancelPinSetup.addEventListener('click', () => {
  modalPinSetup.classList.add('hidden');
});

formSetupPin.addEventListener('submit', async (e) => {
  e.preventDefault();
  pinSetupError.classList.add('hidden');

  const p1 = inputPinNew.value.trim();
  const p2 = inputPinConfirm.value.trim();

  if (p1 !== p2) {
    pinSetupError.textContent = 'PINs do not match.';
    pinSetupError.classList.remove('hidden');
    return;
  }

  if (!/^\d{4,8}$/.test(p1)) {
    pinSetupError.textContent = 'PIN must be between 4 and 8 numeric digits.';
    pinSetupError.classList.remove('hidden');
    return;
  }

  try {
    await setupPin(p1);
    modalPinSetup.classList.add('hidden');
    pinAlert.textContent = 'Quick PIN set up successfully!';
    pinAlert.classList.remove('hidden');
    showToast('PIN saved.');
    await refreshUnlockMethods();
  } catch (err) {
    pinSetupError.textContent = (err as Error).message || 'Failed to save PIN.';
    pinSetupError.classList.remove('hidden');
  }
});

btnRemovePin.addEventListener('click', async () => {
  const confirmed = confirm('Remove Quick PIN unlock?');
  if (!confirmed) return;
  await removePin();
  pinAlert.classList.add('hidden');
  pinError.classList.add('hidden');
  showToast('Quick PIN removed.');
  await refreshUnlockMethods();
});

function renderAutoLockSummary(): void {
  const minutes = Number(settingAutolock.value);
  const extraRules: string[] = [];
  if (settingLockSystem.checked) {
    extraRules.push('OS screen lock');
  }
  if (settingLockBlur.checked) {
    extraRules.push('Chrome losing focus');
  }
  if (settingLockPopupClose.checked) {
    extraRules.push('popup close');
  }

  if (minutes <= 0) {
    if (extraRules.length === 0) {
      autolockSummary.textContent =
        'All automatic lock rules are off. The vault stays unlocked until Chrome exits or you lock it manually.';
    } else {
      autolockSummary.textContent = `Inactivity timer is off, but the vault will still lock on: ${extraRules.join(', ')}. Uncheck those above to stay unlocked.`;
    }
  } else {
    const unit = minutes === 1 ? '1 minute' : `${minutes} minutes`;
    const suffix = extraRules.length > 0 ? `, plus ${extraRules.join(', ')}` : '';
    autolockSummary.textContent = `Vault locks after ${unit} of inactivity${suffix}.`;
  }
}

async function savePreferences(): Promise<void> {
  await updateSettings({
    autoLockMinutes: Number(settingAutolock.value),
    lockOnSystemLock: settingLockSystem.checked,
    lockOnWindowBlur: settingLockBlur.checked,
    lockOnPopupClose: settingLockPopupClose.checked,
    learnDomains: settingLearnDomains.checked,
  });
  renderAutoLockSummary();
  try {
    await chrome.runtime.sendMessage({ type: 'SYNC_AUTO_LOCK' });
  } catch {
    // Background worker syncs via chrome.storage.onChanged as well
  }
  showToast('Preferences saved.');
}

async function loadPreferences(): Promise<void> {
  const settings = await getSettings();
  settingAutolock.value = String(settings.autoLockMinutes);
  settingLockSystem.checked = settings.lockOnSystemLock;
  settingLockBlur.checked = settings.lockOnWindowBlur;
  settingLockPopupClose.checked = settings.lockOnPopupClose;
  settingLearnDomains.checked = settings.learnDomains;
  renderAutoLockSummary();
  await refreshUnlockMethods();
}

for (const control of [
  settingAutolock,
  settingLockSystem,
  settingLockBlur,
  settingLockPopupClose,
  settingLearnDomains,
]) {
  control.addEventListener('change', () => {
    void savePreferences();
  });
}

btnSavePrefs.addEventListener('click', () => {
  void savePreferences();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && SETTINGS_STORAGE_KEY in changes) {
    void loadPreferences();
  }
});

btnDestroyVault.addEventListener('click', async () => {
  const confirmed = confirm(
    'ARE YOU ABSOLUTELY SURE?\n\nThis will completely delete your encrypted vault and all 2FA accounts stored on this computer. If you do not have an external backup, you will lose access to your 2FA tokens.',
  );
  if (!confirmed) return;

  const doubleConfirm = prompt('Type "DELETE" to permanently erase this vault:');
  if (doubleConfirm !== 'DELETE') {
    showToast('Action cancelled.');
    return;
  }

  await destroyVault();
  await clearSync();
  showToast('Vault destroyed. Reloading...');
  setTimeout(() => {
    window.location.reload();
  }, 1000);
});

// -------------------------------------------------------------
// Initialization
// -------------------------------------------------------------

async function init(): Promise<void> {
  await refreshSyncInfo();
  await loadPreferences();
}

init().catch(console.error);
