import { useState, useRef, lazy, Suspense } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  X,
  Plus,
  Trash2,
  Copy,
  Check,
  Tag,
  FileText,
  User,
  Building,
  CheckCircle2,
  Upload,
  Link,
  ImageIcon,
  QrCode,
  Key,
  Shield,
  CreditCard,
  Terminal,
  Eye,
  EyeOff,
  Sparkles,
  History,
  Globe,
  Hash,
  Phone,
  Mail,
  MapPin,
  Server,
  Lock,
  Share2,
  Folder as FolderIcon,
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import { toast } from 'sonner';
import { BrandIcon } from './BrandIcon.tsx';
import { copyToClipboardSecurely } from '../lib/security/clipboardGuard.ts';
import { resizeImageFile } from '../lib/utils/image.ts';
import { recordPasswordHistory } from '../lib/crypto/vault.ts';
import { sanitizeBase32, isValidBase32 } from '../lib/crypto/base32.ts';
import { parseOtpAuthUri } from '../lib/crypto/totp.ts';
import { useTranslation } from '../i18n/index.ts';
import type {
  VaultItem,
  VaultItemType,
  LoginItemData,
  CustomField,
  RecoveryCode,
  TotpAlgorithm,
  CardBrand,
  PasswordHistoryEntry,
  Folder,
} from '../types/vault.ts';

const AccountQrModal = lazy(() =>
  import('./AccountQrModal.tsx').then((m) => ({ default: m.AccountQrModal }))
);

interface EditAccountModalProps {
  item: VaultItem | null;
  isOpen: boolean;
  onClose: () => void;
  onSave: (updatedItem: VaultItem) => Promise<void>;
  initialType?: VaultItemType;
  onOpenQrScanner?: () => void;
  onShare?: (item: VaultItem) => void;
  folders?: Folder[];
  onCreateFolder?: (name: string) => Promise<Folder | null>;
  clipboardClearMs?: number;
}

function generateQuickPassword(length = 20): string {
  const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()_+-=[]{}|;:,.<>?';
  const buf = new Uint32Array(length);
  crypto.getRandomValues(buf);
  return Array.from(buf).map((x) => chars[x % chars.length]).join('');
}

function detectCardBrand(num: string): CardBrand {
  const cleaned = num.replace(/\D/g, '');
  if (/^4/.test(cleaned)) return 'visa';
  if (/^(5[1-5]|2[2-7])/.test(cleaned)) return 'mastercard';
  if (/^3[47]/.test(cleaned)) return 'amex';
  if (/^6(011|5)/.test(cleaned)) return 'discover';
  return 'other';
}

export function EditAccountModal({
  item,
  isOpen,
  onClose,
  onSave,
  initialType = 'login',
  onOpenQrScanner,
  onShare,
  folders = [],
  onCreateFolder,
  clipboardClearMs = 45000,
}: EditAccountModalProps) {
  return (
    <Dialog.Root open={isOpen} onOpenChange={(open) => !open && onClose()}>
      <AnimatePresence>
        {isOpen && (
          <EditAccountModalInner
            key={`${item?.id ?? 'new'}_${initialType}`}
            item={item}
            onClose={onClose}
            onSave={onSave}
            initialType={initialType}
            onOpenQrScanner={onOpenQrScanner}
            onShare={onShare}
            folders={folders}
            onCreateFolder={onCreateFolder}
            clipboardClearMs={clipboardClearMs}
          />
        )}
      </AnimatePresence>
    </Dialog.Root>
  );
}

interface EditAccountModalInnerProps {
  item: VaultItem | null;
  onClose: () => void;
  onSave: (updatedItem: VaultItem) => Promise<void>;
  initialType: VaultItemType;
  onOpenQrScanner?: () => void;
  onShare?: (item: VaultItem) => void;
  folders: Folder[];
  onCreateFolder?: (name: string) => Promise<Folder | null>;
  clipboardClearMs: number;
}

function EditAccountModalInner({
  item,
  onClose,
  onSave,
  initialType,
  onOpenQrScanner,
  onShare,
  folders,
  onCreateFolder,
  clipboardClearMs,
}: EditAccountModalInnerProps) {
  const { t, lang } = useTranslation();
  const isEn = lang === 'en';
  const isEditing = Boolean(item);
  const isReceivedShared = Boolean(item?.shared_meta?.is_received);
  const isReadOnlyShared = isReceivedShared && item?.shared_meta?.permissions !== 'write';

  // Core Type & Common Fields
  const [itemType, setItemType] = useState<VaultItemType>(() => item?.type || initialType);
  const [issuer, setIssuer] = useState(() => item?.issuer || '');
  const [account, setAccount] = useState(() => item?.account || '');
  const [iconUrl, setIconUrl] = useState(() => item?.icon_url || '');
  const [showUrlInput, setShowUrlInput] = useState(false);
  const [notes, setNotes] = useState(() => item?.notes || '');
  const [tagsInput, setTagsInput] = useState(() => item?.tags?.join(', ') || '');
  const [folderId, setFolderId] = useState(() => item?.folder_id || '');
  const [isAddingFolder, setIsAddingFolder] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [isCreatingFolder, setIsCreatingFolder] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [isUploadingImage, setIsUploadingImage] = useState(false);
  const [showQrModal, setShowQrModal] = useState(false);

  // Login Secret State
  const [password, setPassword] = useState(() => item?.login_data?.password || '');
  const [showPassword, setShowPassword] = useState(false);
  const [websiteUrl, setWebsiteUrl] = useState(() => item?.login_data?.urls?.[0] || '');
  const [totpSeed, setTotpSeed] = useState(() => item?.login_data?.totp_seed || '');
  const [customFields, setCustomFields] = useState<CustomField[]>(() =>
    item?.login_data?.custom_fields ? [...item.login_data.custom_fields] : []
  );
  const [newCustomLabel, setNewCustomLabel] = useState('');
  const [newCustomValue, setNewCustomValue] = useState('');
  const [newCustomHidden, setNewCustomHidden] = useState(false);
  const [showPasswordHistory, setShowPasswordHistory] = useState(false);
  const [passwordHistory] = useState<PasswordHistoryEntry[]>(() =>
    item?.login_data?.password_history ? [...item.login_data.password_history] : []
  );

  // Card Secret State
  const [cardholderName, setCardholderName] = useState(() => item?.card_data?.cardholder_name || '');
  const [cardNumber, setCardNumber] = useState(() => item?.card_data?.card_number || '');
  const [cardBrand, setCardBrand] = useState<CardBrand>(() => item?.card_data?.brand || 'visa');
  const [expMonth, setExpMonth] = useState(() => item?.card_data?.exp_month || '');
  const [expYear, setExpYear] = useState(() => item?.card_data?.exp_year || '');
  const [cvv, setCvv] = useState(() => item?.card_data?.cvv || '');
  const [showCvv, setShowCvv] = useState(false);
  const [pin, setPin] = useState(() => item?.card_data?.pin || '');
  const [showPin, setShowPin] = useState(false);
  const [zipCode, setZipCode] = useState(() => item?.card_data?.zip_code || '');

  // Note Secret State
  const [contentMarkdown, setContentMarkdown] = useState(() => item?.note_data?.content_markdown || '');

  // Server Key State
  const [serverHost, setServerHost] = useState(() => item?.server_key_data?.host || '');
  const [serverPort, setServerPort] = useState(() => String(item?.server_key_data?.port ?? 22));
  const [serverUsername, setServerUsername] = useState(() => item?.server_key_data?.username || '');
  const [publicKey, setPublicKey] = useState(() => item?.server_key_data?.public_key || '');
  const [privateKey, setPrivateKey] = useState(() => item?.server_key_data?.private_key || '');
  const [showPrivateKey, setShowPrivateKey] = useState(false);
  const [passphrase, setPassphrase] = useState(() => item?.server_key_data?.passphrase || '');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [apiToken, setApiToken] = useState(() => item?.server_key_data?.api_token || '');
  const [showApiToken, setShowApiToken] = useState(false);

  // Identity State
  const [firstName, setFirstName] = useState(() => item?.identity_data?.first_name || '');
  const [lastName, setLastName] = useState(() => item?.identity_data?.last_name || '');
  const [email, setEmail] = useState(() => item?.identity_data?.email || '');
  const [phone, setPhone] = useState(() => item?.identity_data?.phone || '');
  const [idNumber, setIdNumber] = useState(() => item?.identity_data?.id_number || '');
  const [passportNumber, setPassportNumber] = useState(() => item?.identity_data?.passport_number || '');
  const [licenseNumber, setLicenseNumber] = useState(() => item?.identity_data?.license_number || '');
  const [birthdate, setBirthdate] = useState(() => item?.identity_data?.birthdate || '');
  const [address, setAddress] = useState(() => item?.identity_data?.address || '');

  // TOTP State
  const [secret, setSecret] = useState(() => item?.secret || '');
  const [digits, setDigits] = useState<6 | 8>(() => item?.digits || 6);
  const [period, setPeriod] = useState(() => item?.period || 30);
  const [algorithm, setAlgorithm] = useState<TotpAlgorithm>(() => item?.algorithm || 'SHA1');
  const [recoveryCodes, setRecoveryCodes] = useState<RecoveryCode[]>(() =>
    item?.recovery_codes ? [...item.recovery_codes] : []
  );
  const [codeInput, setCodeInput] = useState('');
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleQuickCreateFolder = async () => {
    const trimmed = newFolderName.trim();
    if (!trimmed || !onCreateFolder) return;
    setIsCreatingFolder(true);
    try {
      const created = await onCreateFolder(trimmed);
      if (created) {
        setFolderId(created.id);
        setNewFolderName('');
        setIsAddingFolder(false);
      }
    } finally {
      setIsCreatingFolder(false);
    }
  };

  const handleCardNumberChange = (val: string) => {
    setCardNumber(val);
    const detected = detectCardBrand(val);
    if (detected !== 'other') {
      setCardBrand(detected);
    }
  };

  const handleSecretInputChange = (val: string, target: 'totp' | 'login') => {
    const trimmed = val.trim();
    if (trimmed.toLowerCase().startsWith('otpauth://')) {
      try {
        const parsed = parseOtpAuthUri(trimmed);
        const clean = sanitizeBase32(parsed.secret || '');
        if (target === 'totp') setSecret(clean);
        else setTotpSeed(clean);
        if (parsed.digits) setDigits(parsed.digits);
        if (parsed.period) setPeriod(parsed.period);
        if (parsed.algorithm) setAlgorithm(parsed.algorithm);
        if (!issuer.trim() && parsed.issuer) setIssuer(parsed.issuer);
        if (!account.trim() && parsed.account) setAccount(parsed.account);
        toast.success(isEn ? 'otpauth:// URI parsed automatically' : 'Enlace otpauth:// parseado automáticamente');
        return;
      } catch {
        // Fall through and let user edit raw value
      }
    }
    if (target === 'totp') setSecret(val);
    else setTotpSeed(val);
  };

  const handleAddCustomField = () => {
    if (!newCustomLabel.trim() || !newCustomValue.trim()) return;
    setCustomFields((prev) => [
      ...prev,
      {
        id:
          typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `cf_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
        name: newCustomLabel.trim(),
        value: newCustomValue.trim(),
        is_secret: newCustomHidden,
      },
    ]);
    setNewCustomLabel('');
    setNewCustomValue('');
    setNewCustomHidden(false);
  };

  const handleRemoveCustomField = (idx: number) => {
    setCustomFields((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleGeneratePassword = () => {
    const newPass = generateQuickPassword(20);
    setPassword(newPass);
    setShowPassword(true);
    toast.success(
      isEn
        ? '20-character password generated (CSPRNG)'
        : 'Contraseña generada con 20 caracteres (CSPRNG)'
    );
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setIsUploadingImage(true);
    try {
      const dataUrl = await resizeImageFile(file, 96);
      setIconUrl(dataUrl);
      toast.success(
        isEn
          ? 'Logo / photo loaded and optimized for the vault'
          : 'Foto / Logo cargado y optimizado para la bóveda'
      );
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : isEn
            ? 'Error processing image'
            : 'Error al procesar la imagen';
      toast.error(msg);
    } finally {
      setIsUploadingImage(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const parseCodeEntries = (raw: string): RecoveryCode[] =>
    raw
      .split(/[\r\n,;]+/)
      .map((c) => c.trim())
      .filter((c) => c.length > 0)
      .map((code) => ({
        code,
        used: false,
        created_at: Date.now(),
      }));

  const handleAddCodes = () => {
    const newEntries = parseCodeEntries(codeInput);
    if (newEntries.length === 0) return;

    setRecoveryCodes((prev) => [...prev, ...newEntries]);
    setCodeInput('');
    toast.success(
      newEntries.length === 1
        ? isEn
          ? 'Recovery code added'
          : 'Código de respaldo agregado'
        : isEn
          ? `${newEntries.length} recovery codes added`
          : `${newEntries.length} códigos de respaldo agregados`
    );
  };

  const handleRemoveCode = (index: number) => {
    setRecoveryCodes((prev) => prev.filter((_, i) => i !== index));
  };

  const handleToggleCodeUsed = (index: number) => {
    setRecoveryCodes((prev) =>
      prev.map((rc, i) => (i === index ? { ...rc, used: !rc.used } : rc))
    );
  };

  const handleCopyCode = async (code: string, idx: number) => {
    await copyToClipboardSecurely(code, clipboardClearMs);
    setCopiedIndex(idx);
    toast.success(isEn ? 'Code copied to clipboard' : 'Código copiado al portapapeles');
    setTimeout(() => setCopiedIndex(null), 1500);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (isReadOnlyShared) {
      toast.error(isEn ? 'This shared item is read-only' : 'Este ítem compartido es de solo lectura');
      return;
    }

    if (!issuer.trim()) {
      toast.error(
        isEn
          ? 'Service name or title is required'
          : 'El nombre del servicio o título es obligatorio'
      );
      return;
    }

    let cleanTotpSecret = '';
    if (itemType === 'totp') {
      if (!secret.trim()) {
        toast.error(
          isEn
            ? 'Base32 secret is required for 2FA tokens'
            : 'El secreto Base32 es obligatorio para tokens 2FA'
        );
        return;
      }
      cleanTotpSecret = sanitizeBase32(secret);
      if (!isValidBase32(cleanTotpSecret)) {
        toast.error(
          isEn
            ? 'Secret contains invalid Base32 characters (A-Z, 2-7)'
            : 'El secreto contiene caracteres no válidos para Base32 (A-Z, 2-7)'
        );
        return;
      }
    } else if (itemType === 'login' && totpSeed.trim()) {
      cleanTotpSecret = sanitizeBase32(totpSeed);
      if (!isValidBase32(cleanTotpSecret)) {
        toast.error(
          isEn
            ? 'Integrated 2FA seed is not valid Base32 (A-Z, 2-7)'
            : 'La semilla 2FA integrada no es un secreto Base32 válido (A-Z, 2-7)'
        );
        return;
      }
    }

    const tags = tagsInput
      .split(',')
      .map((tag) => tag.trim().replace(/^#/, ''))
      .filter((tag) => tag.length > 0);

    const pendingCodes = parseCodeEntries(codeInput);
    const finalRecoveryCodes = [...recoveryCodes, ...pendingCodes];

    const finalCustomFields: CustomField[] =
      newCustomLabel.trim() && newCustomValue.trim()
        ? [
            ...customFields,
            {
              id:
                typeof crypto.randomUUID === 'function'
                  ? crypto.randomUUID()
                  : `cf_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
              name: newCustomLabel.trim(),
              value: newCustomValue.trim(),
              is_secret: newCustomHidden,
            },
          ]
        : customFields;

    const now = Date.now();
    const itemId = item
      ? item.id
      : typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `item_${now}_${Math.random().toString(36).slice(2, 9)}`;

    const finalItem: VaultItem = {
      id: itemId,
      type: itemType,
      name: item?.name,
      issuer: issuer.trim(),
      account: account.trim(),
      secret: cleanTotpSecret,
      digits: digits === 8 ? 8 : 6,
      period: period > 0 ? period : 30,
      algorithm: algorithm === 'SHA512' ? 'SHA512' : algorithm === 'SHA256' ? 'SHA256' : 'SHA1',
      icon_url: iconUrl.trim() || undefined,
      notes: notes.trim() || undefined,
      tags: tags.length > 0 ? tags : undefined,
      pinned: item?.pinned || false,
      folder_id: isReceivedShared ? undefined : folderId || undefined,
      deleted_at: item?.deleted_at ?? null,
      encrypted_key: item?.encrypted_key,
      recovery_codes: finalRecoveryCodes.length > 0 ? finalRecoveryCodes : undefined,
      created_at: item?.created_at || now,
      updated_at: now,
    };

    // Populate type-specific payloads
    if (itemType === 'login') {
      const extraUrls = (item?.login_data?.urls || []).slice(1).filter(Boolean);
      const mergedUrls = websiteUrl.trim()
        ? [websiteUrl.trim(), ...extraUrls]
        : extraUrls.length > 0
          ? extraUrls
          : undefined;
      let updatedLoginData: LoginItemData = {
        username: account.trim() || undefined,
        password: password || undefined,
        urls: mergedUrls,
        totp_seed: cleanTotpSecret || undefined,
        custom_fields: finalCustomFields.length > 0 ? finalCustomFields : undefined,
        password_history: passwordHistory,
      };

      // Auto-record previous password into password_history if changed
      if (item?.login_data?.password && item.login_data.password !== password) {
        updatedLoginData = recordPasswordHistory(updatedLoginData, item.login_data.password);
      }

      finalItem.login_data = updatedLoginData;
    } else if (itemType === 'card') {
      finalItem.card_data = {
        cardholder_name: cardholderName.trim() || undefined,
        card_number: cardNumber.trim() || undefined,
        brand: cardBrand,
        exp_month: expMonth.trim() || undefined,
        exp_year: expYear.trim() || undefined,
        cvv: cvv.trim() || undefined,
        pin: pin.trim() || undefined,
        zip_code: zipCode.trim() || undefined,
      };
      if (!finalItem.account) {
        const cleanDigits = cardNumber.replace(/\D/g, '');
        finalItem.account = cleanDigits.length >= 4 ? `•••• ${cleanDigits.slice(-4)}` : cardBrand.toUpperCase();
      }
    } else if (itemType === 'note') {
      finalItem.note_data = {
        title: issuer.trim(),
        content_markdown: contentMarkdown,
      };
      if (!finalItem.account) {
        finalItem.account = isEn ? 'Secure Note' : 'Nota Segura';
      }
    } else if (itemType === 'server_key') {
      finalItem.server_key_data = {
        host: serverHost.trim() || undefined,
        port: parseInt(serverPort, 10) || 22,
        username: serverUsername.trim() || undefined,
        public_key: publicKey.trim() || undefined,
        private_key: privateKey.trim() || undefined,
        passphrase: passphrase.trim() || undefined,
        api_token: apiToken.trim() || undefined,
      };
      if (!finalItem.account) {
        finalItem.account = serverHost ? `${serverUsername ? `${serverUsername}@` : ''}${serverHost}` : 'SSH / API';
      }
    } else if (itemType === 'identity') {
      finalItem.identity_data = {
        first_name: firstName.trim() || undefined,
        last_name: lastName.trim() || undefined,
        email: email.trim() || undefined,
        phone: phone.trim() || undefined,
        id_number: idNumber.trim() || undefined,
        passport_number: passportNumber.trim() || undefined,
        license_number: licenseNumber.trim() || undefined,
        birthdate: birthdate.trim() || undefined,
        address: address.trim() || undefined,
      };
      if (!finalItem.account) {
        finalItem.account =
          email.trim() || phone.trim() || `${firstName} ${lastName}`.trim() || (isEn ? 'Identity' : 'Identidad');
      }
    }

    setIsSaving(true);
    try {
      await onSave(finalItem);
      onClose();
    } catch {
      toast.error(isEn ? 'Failed to save to vault' : 'Error al guardar en la bóveda');
    } finally {
      setIsSaving(false);
    }
  };

  const usedCount = recoveryCodes.filter((c) => c.used).length;
  const availableCount = recoveryCodes.length - usedCount;

  return (
    <>
      <Dialog.Portal forceMount>
        <Dialog.Overlay asChild>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 bg-black/80 backdrop-blur-md z-50"
          />
        </Dialog.Overlay>

        <Dialog.Content asChild>
              <motion.div
                initial={{ opacity: 0, scale: 0.96, y: 12 }}
                animate={{ opacity: 1, scale: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.96, y: 12 }}
                transition={{ type: 'spring', stiffness: 450, damping: 32 }}
                className="fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[calc(100vw-1.5rem)] sm:w-full max-w-xl bg-[#0f1013] border border-white/[0.08] hairline-top shadow-[0_24px_68px_rgba(0,0,0,0.8)] rounded-xl z-50 text-zinc-100 max-h-[90dvh] flex flex-col overflow-hidden focus:outline-none"
              >
                {/* Sticky Modal Header */}
                <div className="flex items-center justify-between px-4 sm:px-6 pt-4 sm:pt-5 pb-3 border-b border-white/[0.08] shrink-0">
                  <div className="flex items-center gap-3 min-w-0">
                    <BrandIcon issuer={issuer || item?.issuer || 'Revolt'} iconUrl={iconUrl} size={36} className="shrink-0" />
                    <div className="min-w-0">
                      <Dialog.Title className="text-sm sm:text-base font-semibold tracking-tight text-white flex items-center gap-2 truncate">
                        <span>
                          {isReadOnlyShared
                            ? isEn
                              ? 'Shared Secret (Read Only)'
                              : 'Secreto Compartido (Solo lectura)'
                            : isEditing
                              ? t('itemModal.editTitle')
                              : isEn
                                ? 'New Secret'
                                : 'Nuevo Secreto'}
                        </span>
                      </Dialog.Title>
                      <Dialog.Description className="text-xs text-zinc-400 font-mono truncate">
                        {isEditing
                          ? t('itemModal.editSubtitle')
                          : isEn
                            ? 'Zero-Knowledge AES-GCM 256-bit Storage'
                            : 'Almacenamiento Zero-Knowledge AES-GCM 256-bit'}
                      </Dialog.Description>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {isEditing && (item?.secret || item?.login_data?.totp_seed) && (
                      <button
                        type="button"
                        onClick={() => setShowQrModal(true)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-blue-300 bg-blue-500/10 hover:bg-blue-500/20 hover:text-blue-200 border border-blue-500/20 transition-all"
                      >
                        <QrCode className="w-3.5 h-3.5 text-blue-400" />
                        <span>{isEn ? 'Show QR' : 'Ver QR'}</span>
                      </button>
                    )}
                    <Dialog.Close asChild>
                      <button
                        type="button"
                        aria-label={isEn ? 'Close' : 'Cerrar'}
                        className="p-1.5 rounded-md text-zinc-400 hover:text-white hover:bg-white/[0.06] transition-colors"
                      >
                        <X className="w-4 h-4" />
                      </button>
                    </Dialog.Close>
                  </div>
                </div>

                {/* Scrollable Body */}
                <form
                  id="edit-account-form"
                  onSubmit={handleSubmit}
                  className="flex-1 overflow-y-auto px-4 sm:px-6 py-4 space-y-4 custom-scrollbar"
                >
                  {isReadOnlyShared && (
                    <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-xs flex items-center gap-2">
                      <Lock className="w-4 h-4 shrink-0" />
                      <span>
                        {isEn
                          ? `Shared by @${item?.shared_meta?.owner_username} with read-only permissions. You can inspect values here, but edits are disabled.`
                          : `Compartido por @${item?.shared_meta?.owner_username} con permisos de solo lectura. Puedes consultar los valores aquí, pero la edición está deshabilitada.`}
                      </span>
                    </div>
                  )}

                  {/* TYPE SELECTOR TABS (Only shown in creation mode) */}
                  {!isEditing && (
                    <div className="grid grid-cols-3 sm:grid-cols-6 gap-1.5 p-1 rounded-xl bg-[#08090a] border border-white/[0.06]">
                      <button
                        type="button"
                        onClick={() => setItemType('login')}
                        className={`py-2 px-1.5 rounded-lg text-xs font-medium flex flex-col items-center gap-1 transition-all ${
                          itemType === 'login'
                            ? 'bg-[#16181d] text-white border border-white/[0.1] shadow-sm'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <Key className="w-3.5 h-3.5 text-blue-400" />
                        <span className="text-[11px]">Login</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setItemType('totp')}
                        className={`py-2 px-1.5 rounded-lg text-xs font-medium flex flex-col items-center gap-1 transition-all ${
                          itemType === 'totp'
                            ? 'bg-[#16181d] text-white border border-white/[0.1] shadow-sm'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <Shield className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-[11px]">2FA / TOTP</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setItemType('card')}
                        className={`py-2 px-1.5 rounded-lg text-xs font-medium flex flex-col items-center gap-1 transition-all ${
                          itemType === 'card'
                            ? 'bg-[#16181d] text-white border border-white/[0.1] shadow-sm'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <CreditCard className="w-3.5 h-3.5 text-amber-400" />
                        <span className="text-[11px]">{isEn ? 'Card' : 'Tarjeta'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setItemType('note')}
                        className={`py-2 px-1.5 rounded-lg text-xs font-medium flex flex-col items-center gap-1 transition-all ${
                          itemType === 'note'
                            ? 'bg-[#16181d] text-white border border-white/[0.1] shadow-sm'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <FileText className="w-3.5 h-3.5 text-purple-400" />
                        <span className="text-[11px]">{isEn ? 'Note' : 'Nota'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setItemType('server_key')}
                        className={`py-2 px-1.5 rounded-lg text-xs font-medium flex flex-col items-center gap-1 transition-all ${
                          itemType === 'server_key'
                            ? 'bg-[#16181d] text-white border border-white/[0.1] shadow-sm'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <Terminal className="w-3.5 h-3.5 text-indigo-400" />
                        <span className="text-[11px]">{isEn ? 'Server' : 'Servidor'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setItemType('identity')}
                        className={`py-2 px-1.5 rounded-lg text-xs font-medium flex flex-col items-center gap-1 transition-all ${
                          itemType === 'identity'
                            ? 'bg-[#16181d] text-white border border-white/[0.1] shadow-sm'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <User className="w-3.5 h-3.5 text-rose-400" />
                        <span className="text-[11px]">{isEn ? 'Identity' : 'Identidad'}</span>
                      </button>
                    </div>
                  )}

                  {/* Quick QR Scanner button for TOTP in creation mode */}
                  {!isEditing && itemType === 'totp' && onOpenQrScanner && (
                    <div className="p-3 rounded-xl bg-emerald-950/20 border border-emerald-500/20 flex items-center justify-between gap-3">
                      <div className="flex items-center gap-2.5 text-emerald-300 text-xs">
                        <QrCode className="w-4 h-4 text-emerald-400 shrink-0" />
                        <span>
                          {isEn
                            ? 'Have a 2FA QR code? You can scan it directly with your camera or image.'
                            : '¿Tienes un código QR de 2FA? Puedes escanearlo directamente con la cámara.'}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          onClose();
                          onOpenQrScanner();
                        }}
                        className="px-3 py-1.5 bg-emerald-500 hover:bg-emerald-400 text-black font-semibold rounded-lg text-xs shrink-0 transition-colors"
                      >
                        {isEn ? 'Scan QR' : 'Escanear QR'}
                      </button>
                    </div>
                  )}

                  <fieldset disabled={isReadOnlyShared} className="space-y-4 disabled:opacity-80">
                    {/* COMMON: TITLE / SERVICE NAME */}
                    <div>
                      <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                        <Building className="w-3.5 h-3.5 text-zinc-500" />
                        <span>
                          {itemType === 'note'
                            ? isEn
                              ? 'Note Title'
                              : 'Título de la Nota'
                            : itemType === 'identity'
                              ? isEn
                                ? 'Identity Name'
                                : 'Nombre de la Identidad'
                              : itemType === 'card'
                                ? isEn
                                  ? 'Card Name'
                                  : 'Nombre de la Tarjeta'
                                : itemType === 'server_key'
                                  ? isEn
                                    ? 'Server Name'
                                    : 'Nombre del Servidor'
                                  : t('itemModal.issuerLabel')}
                        </span>
                      </label>
                      <input
                        type="text"
                        required
                        value={issuer}
                        onChange={(e) => setIssuer(e.target.value)}
                        placeholder={
                          itemType === 'note'
                            ? isEn
                              ? 'e.g. Ledger Recovery Phrase'
                              : 'ej. Frase de recuperación Ledger'
                            : itemType === 'card'
                              ? isEn
                                ? 'e.g. Visa Platinum'
                                : 'ej. Visa Santander Platinum'
                              : itemType === 'server_key'
                                ? isEn
                                  ? 'e.g. Production AWS Bastion'
                                  : 'ej. Bastion Producción AWS'
                                : itemType === 'identity'
                                  ? isEn
                                    ? 'e.g. National ID / Passport'
                                    : 'ej. Documento Nacional / Pasaporte'
                                  : t('itemModal.issuerPlaceholder')
                        }
                        className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors"
                      />
                    </div>

                  {/* -------------------------------------------------------- */}
                  {/* TYPE-SPECIFIC FIELDS                                     */}
                  {/* -------------------------------------------------------- */}

                  {/* 1. LOGIN TYPE */}
                  {itemType === 'login' && (
                    <div className="space-y-3 p-3.5 rounded-xl bg-[#121419] border border-white/[0.06]">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <User className="w-3.5 h-3.5 text-zinc-500" />
                            <span>{isEn ? 'Username or Email' : 'Usuario o Correo'}</span>
                          </label>
                          <input
                            type="text"
                            value={account}
                            onChange={(e) => setAccount(e.target.value)}
                            placeholder={isEn ? 'user@domain.com' : 'usuario@dominio.com'}
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors"
                          />
                        </div>

                        <div>
                          <div className="flex items-center justify-between mb-1">
                            <label className="text-xs font-medium text-zinc-300 flex items-center gap-1.5">
                              <Lock className="w-3.5 h-3.5 text-zinc-500" />
                              <span>{isEn ? 'Password' : 'Contraseña'}</span>
                            </label>
                            <button
                              type="button"
                              onClick={handleGeneratePassword}
                              className="text-[11px] text-blue-400 hover:text-blue-300 flex items-center gap-1 transition-colors"
                            >
                              <Sparkles className="w-3 h-3" />
                              <span>{isEn ? 'Generate' : 'Generar'}</span>
                            </button>
                          </div>
                          <div className="relative">
                            <input
                              type={showPassword ? 'text' : 'password'}
                              value={password}
                              onChange={(e) => setPassword(e.target.value)}
                              placeholder="••••••••••••"
                              className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg pl-3 pr-8 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors"
                            />
                            <button
                              type="button"
                              onClick={() => setShowPassword(!showPassword)}
                              aria-label={isEn ? 'Toggle password visibility' : 'Mostrar u ocultar contraseña'}
                              className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300 p-1"
                            >
                              {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <Globe className="w-3.5 h-3.5 text-zinc-500" />
                            <span>{isEn ? 'Website URL' : 'URL del Sitio Web'}</span>
                          </label>
                          <input
                            type="url"
                            value={websiteUrl}
                            onChange={(e) => setWebsiteUrl(e.target.value)}
                            placeholder="https://app.example.com"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors"
                          />
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <Shield className="w-3.5 h-3.5 text-zinc-500" />
                            <span>
                              {isEn
                                ? 'Integrated 2FA / TOTP Seed (Optional)'
                                : 'Clave 2FA / TOTP Integrada (Opcional)'}
                            </span>
                          </label>
                          <input
                            type="text"
                            value={totpSeed}
                            onChange={(e) => handleSecretInputChange(e.target.value, 'login')}
                            placeholder="JBSWY3DPEHPK3PXP... / otpauth://..."
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors"
                          />
                        </div>
                      </div>

                      {/* Custom Fields Section (Login) */}
                      <div className="pt-2 border-t border-white/[0.04] space-y-2">
                        <span className="text-[11px] font-semibold text-zinc-300 block">
                          {isEn ? 'Custom Fields (Optional)' : 'Campos Personalizados (Opcional)'}
                        </span>
                        {customFields.length > 0 && (
                          <div className="space-y-1.5">
                            {customFields.map((cf, idx) => (
                              <div
                                key={cf.id || `${cf.name}-${idx}`}
                                className="flex items-center gap-2 p-1.5 rounded-lg bg-[#08090a] border border-white/[0.06] text-xs"
                              >
                                <span className="text-zinc-400 font-medium truncate max-w-[35%]">
                                  {cf.name}:
                                </span>
                                <span className="font-mono text-zinc-200 truncate flex-1">
                                  {cf.is_secret ? '••••••••' : cf.value}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => handleRemoveCustomField(idx)}
                                  className="p-1 text-zinc-500 hover:text-rose-400"
                                  aria-label={isEn ? 'Remove field' : 'Eliminar campo'}
                                >
                                  <Trash2 className="w-3 h-3" />
                                </button>
                              </div>
                            ))}
                          </div>
                        )}
                        <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_auto] gap-1.5 items-center">
                          <input
                            type="text"
                            value={newCustomLabel}
                            onChange={(e) => setNewCustomLabel(e.target.value)}
                            placeholder={isEn ? 'Field name (e.g. Tenant ID)' : 'Nombre (ej. Tenant ID)'}
                            className="bg-[#08090a] border border-white/[0.08] rounded-lg px-2.5 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                          <input
                            type={newCustomHidden ? 'password' : 'text'}
                            value={newCustomValue}
                            onChange={(e) => setNewCustomValue(e.target.value)}
                            placeholder={isEn ? 'Value' : 'Valor'}
                            className="bg-[#08090a] border border-white/[0.08] rounded-lg px-2.5 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                          <div className="flex items-center gap-1.5">
                            <label className="flex items-center gap-1 text-[10px] text-zinc-400 cursor-pointer shrink-0">
                              <input
                                type="checkbox"
                                checked={newCustomHidden}
                                onChange={(e) => setNewCustomHidden(e.target.checked)}
                                className="rounded bg-[#08090a] border-white/20"
                              />
                              <span>{isEn ? 'Secret' : 'Oculto'}</span>
                            </label>
                            <button
                              type="button"
                              onClick={handleAddCustomField}
                              disabled={!newCustomLabel.trim() || !newCustomValue.trim()}
                              className="px-2.5 py-1.5 rounded-lg bg-[#16181d] hover:bg-[#1c1f24] text-zinc-200 border border-white/[0.08] text-xs font-medium disabled:opacity-40"
                            >
                              <Plus className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      </div>

                      {/* Login Recovery Codes (when 2FA seed or codes exist) */}
                      {(totpSeed.trim() || recoveryCodes.length > 0) && (
                        <div className="pt-2 border-t border-white/[0.04] space-y-2">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-semibold text-zinc-200">
                              {t('itemModal.recoveryCodesTitle')}
                            </span>
                            {recoveryCodes.length > 0 && (
                              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20">
                                {availableCount} · {usedCount}
                              </span>
                            )}
                          </div>
                          <div className="flex gap-2">
                            <textarea
                              rows={2}
                              placeholder={t('itemModal.recoveryCodePlaceholder')}
                              value={codeInput}
                              onChange={(e) => setCodeInput(e.target.value)}
                              className="flex-1 bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 resize-none"
                            />
                            <button
                              type="button"
                              onClick={handleAddCodes}
                              disabled={!codeInput.trim()}
                              className="px-3 bg-[#16181d] hover:bg-[#1c1f24] text-zinc-200 border border-white/[0.08] rounded-lg text-xs font-medium flex items-center gap-1 disabled:opacity-40 shrink-0"
                            >
                              <Plus className="w-3.5 h-3.5" />
                              <span>{t('itemModal.addCodeButton')}</span>
                            </button>
                          </div>
                          {recoveryCodes.length > 0 && (
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-28 overflow-y-auto pr-1 custom-scrollbar">
                              {recoveryCodes.map((rc, idx) => (
                                <div
                                  key={idx}
                                  className={`flex items-center justify-between p-1.5 rounded-lg text-xs font-mono border ${
                                    rc.used
                                      ? 'bg-transparent border-white/[0.04] text-zinc-600 line-through'
                                      : 'bg-[#08090a] border-white/[0.08] text-zinc-200'
                                  }`}
                                >
                                  <span className="truncate mr-2 select-all">{rc.code}</span>
                                  <div className="flex items-center gap-1 shrink-0">
                                    <input
                                      type="checkbox"
                                      checked={rc.used}
                                      onChange={() => handleToggleCodeUsed(idx)}
                                      className="rounded bg-[#08090a] border-white/20 cursor-pointer"
                                    />
                                    <button
                                      type="button"
                                      onClick={() => handleRemoveCode(idx)}
                                      className="p-0.5 text-zinc-500 hover:text-rose-400"
                                    >
                                      <Trash2 className="w-3 h-3" />
                                    </button>
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      {/* Password History Drawer (If present) */}
                      {passwordHistory.length > 0 && (
                        <div className="pt-2 border-t border-white/[0.04]">
                          <button
                            type="button"
                            onClick={() => setShowPasswordHistory(!showPasswordHistory)}
                            className="flex items-center gap-1.5 text-xs text-blue-400 hover:text-blue-300 transition-colors"
                          >
                            <History className="w-3.5 h-3.5" />
                            <span>
                              {isEn
                                ? `Password History (${passwordHistory.length})`
                                : `Historial de Contraseñas (${passwordHistory.length})`}
                            </span>
                          </button>

                          {showPasswordHistory && (
                            <div className="mt-2 space-y-1.5 max-h-32 overflow-y-auto pr-1 custom-scrollbar">
                              {passwordHistory.map((ph, idx) => (
                                <div
                                  key={idx}
                                  className="flex items-center justify-between p-2 rounded-lg bg-[#08090a] border border-white/[0.06] text-xs font-mono"
                                >
                                  <span className="truncate text-zinc-300">{ph.password}</span>
                                  <div className="flex items-center gap-2 shrink-0 text-zinc-500 text-[10px]">
                                    <span>{new Date(ph.changed_at).toLocaleDateString()}</span>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        void copyToClipboardSecurely(ph.password, clipboardClearMs);
                                        toast.success(isEn ? 'Password copied' : 'Contraseña copiada');
                                      }}
                                      className="p-1 hover:text-zinc-300"
                                    >
                                      <Copy className="w-3 h-3" />
                                    </button>
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* 2. CARD TYPE */}
                  {itemType === 'card' && (
                    <div className="space-y-3 p-3.5 rounded-xl bg-[#121419] border border-white/[0.06]">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <User className="w-3.5 h-3.5 text-zinc-500" />
                            <span>Titular de la Tarjeta</span>
                          </label>
                          <input
                            type="text"
                            value={cardholderName}
                            onChange={(e) => setCardholderName(e.target.value)}
                            placeholder="NOMBRE APELLIDO"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors uppercase"
                          />
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <CreditCard className="w-3.5 h-3.5 text-zinc-500" />
                            <span>Número de Tarjeta</span>
                          </label>
                          <input
                            type="text"
                            value={cardNumber}
                            onChange={(e) => handleCardNumberChange(e.target.value)}
                            placeholder="4532 •••• •••• ••••"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors"
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-3 sm:grid-cols-4 gap-2.5 pt-1">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">Marca</label>
                          <select
                            value={cardBrand}
                            onChange={(e) => setCardBrand(e.target.value as CardBrand)}
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-2.5 py-1.5 text-xs text-zinc-200 focus:outline-none focus:border-white/30 transition-colors"
                          >
                            <option value="visa">Visa</option>
                            <option value="mastercard">Mastercard</option>
                            <option value="amex">Amex</option>
                            <option value="discover">Discover</option>
                            <option value="other">Otra</option>
                          </select>
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">Vencimiento</label>
                          <div className="flex items-center gap-1">
                            <input
                              type="text"
                              maxLength={2}
                              value={expMonth}
                              onChange={(e) => setExpMonth(e.target.value)}
                              placeholder="MM"
                              className="w-1/2 bg-[#08090a] border border-white/[0.08] rounded-lg px-2 py-1.5 text-xs font-mono text-center text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                            />
                            <span className="text-zinc-600">/</span>
                            <input
                              type="text"
                              maxLength={4}
                              value={expYear}
                              onChange={(e) => setExpYear(e.target.value)}
                              placeholder="AA"
                              className="w-1/2 bg-[#08090a] border border-white/[0.08] rounded-lg px-2 py-1.5 text-xs font-mono text-center text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                            />
                          </div>
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">CVV</label>
                          <div className="relative">
                            <input
                              type={showCvv ? 'text' : 'password'}
                              maxLength={4}
                              value={cvv}
                              onChange={(e) => setCvv(e.target.value)}
                              placeholder="123"
                              className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg pl-2 pr-7 py-1.5 text-xs font-mono text-center text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                            />
                            <button
                              type="button"
                              onClick={() => setShowCvv(!showCvv)}
                              className="absolute right-1 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300 p-1"
                            >
                              {showCvv ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                            </button>
                          </div>
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">
                            {isEn ? 'PIN (ATM)' : 'PIN (Cajero)'}
                          </label>
                          <div className="relative">
                            <input
                              type={showPin ? 'text' : 'password'}
                              maxLength={6}
                              value={pin}
                              onChange={(e) => setPin(e.target.value)}
                              placeholder="••••"
                              className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg pl-2 pr-7 py-1.5 text-xs font-mono text-center text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                            />
                            <button
                              type="button"
                              onClick={() => setShowPin(!showPin)}
                              className="absolute right-1 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300 p-1"
                            >
                              {showPin ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div>
                        <label className="text-xs font-medium text-zinc-300 mb-1 block">
                          {isEn ? 'Billing ZIP / Postal Code' : 'Código Postal de Facturación'}
                        </label>
                        <input
                          type="text"
                          value={zipCode}
                          onChange={(e) => setZipCode(e.target.value)}
                          placeholder={isEn ? 'e.g. 90210' : 'ej. C1000'}
                          className="w-full sm:w-1/2 bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                        />
                      </div>
                    </div>
                  )}

                  {/* 3. NOTE TYPE */}
                  {itemType === 'note' && (
                    <div className="space-y-2 p-3.5 rounded-xl bg-[#121419] border border-white/[0.06]">
                      <label className="text-xs font-medium text-zinc-300 flex items-center gap-1.5">
                        <FileText className="w-3.5 h-3.5 text-zinc-500" />
                        <span>Contenido Seguro (Cifrado de Extremo a Extremo)</span>
                      </label>
                      <textarea
                        rows={6}
                        value={contentMarkdown}
                        onChange={(e) => setContentMarkdown(e.target.value)}
                        placeholder="Escribe aquí tu información confidencial, claves mnemónicas, códigos o notas privadas..."
                        className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-2 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 resize-y transition-colors"
                      />
                    </div>
                  )}

                  {/* 4. SERVER KEY TYPE */}
                  {itemType === 'server_key' && (
                    <div className="space-y-3 p-3.5 rounded-xl bg-[#121419] border border-white/[0.06]">
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <div className="sm:col-span-2">
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <Server className="w-3.5 h-3.5 text-zinc-500" />
                            <span>Servidor / Host IP</span>
                          </label>
                          <input
                            type="text"
                            value={serverHost}
                            onChange={(e) => setServerHost(e.target.value)}
                            placeholder="192.168.1.100 o bastion.revolt.internal"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <Hash className="w-3.5 h-3.5 text-zinc-500" />
                            <span>Puerto</span>
                          </label>
                          <input
                            type="number"
                            value={serverPort}
                            onChange={(e) => setServerPort(e.target.value)}
                            placeholder="22"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>
                      </div>

                      <div>
                        <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                          <User className="w-3.5 h-3.5 text-zinc-500" />
                          <span>Usuario SSH</span>
                        </label>
                        <input
                          type="text"
                          value={serverUsername}
                          onChange={(e) => setServerUsername(e.target.value)}
                          placeholder="root o ubuntu"
                          className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                        />
                      </div>

                      <div>
                        <label className="text-xs font-medium text-zinc-300 mb-1 block">Clave Pública (ssh-rsa / ssh-ed25519)</label>
                        <textarea
                          rows={2}
                          value={publicKey}
                          onChange={(e) => setPublicKey(e.target.value)}
                          placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..."
                          className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 resize-none"
                        />
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <label className="text-xs font-medium text-zinc-300 block">Clave Privada (RSA / OpenSSH)</label>
                          <button
                            type="button"
                            onClick={() => setShowPrivateKey(!showPrivateKey)}
                            className="text-[11px] text-zinc-400 hover:text-zinc-200 flex items-center gap-1"
                          >
                            {showPrivateKey ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                            <span>{showPrivateKey ? 'Ocultar' : 'Revelar'}</span>
                          </button>
                        </div>
                        <textarea
                          rows={3}
                          value={privateKey}
                          onChange={(e) => setPrivateKey(e.target.value)}
                          placeholder="-----BEGIN OPENSSH PRIVATE KEY-----\n..."
                          className={`w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 resize-none ${
                            !showPrivateKey ? 'blur-sm select-none' : ''
                          }`}
                        />
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <label className="text-xs font-medium text-zinc-300 block">
                            {isEn ? 'Passphrase' : 'Frase de Contraseña (Passphrase)'}
                          </label>
                          <button
                            type="button"
                            onClick={() => setShowPassphrase(!showPassphrase)}
                            className="text-[11px] text-zinc-400 hover:text-zinc-200 flex items-center gap-1"
                          >
                            {showPassphrase ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                            <span>{showPassphrase ? (isEn ? 'Hide' : 'Ocultar') : isEn ? 'Reveal' : 'Revelar'}</span>
                          </button>
                        </div>
                        <input
                          type={showPassphrase ? 'text' : 'password'}
                          value={passphrase}
                          onChange={(e) => setPassphrase(e.target.value)}
                          placeholder={isEn ? 'Optional key passphrase' : 'Passphrase opcional para la clave'}
                          className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                        />
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <label className="text-xs font-medium text-zinc-300 block">
                            {isEn ? 'API Token / Secret Key (Optional)' : 'API Token / Clave Secreta (Opcional)'}
                          </label>
                          <button
                            type="button"
                            onClick={() => setShowApiToken(!showApiToken)}
                            className="text-[11px] text-zinc-400 hover:text-zinc-200 flex items-center gap-1"
                          >
                            {showApiToken ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                            <span>{showApiToken ? (isEn ? 'Hide' : 'Ocultar') : isEn ? 'Reveal' : 'Revelar'}</span>
                          </button>
                        </div>
                        <input
                          type={showApiToken ? 'text' : 'password'}
                          value={apiToken}
                          onChange={(e) => setApiToken(e.target.value)}
                          placeholder="sk_live_... / ghp_... / cf_..."
                          className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                        />
                      </div>
                    </div>
                  )}

                  {/* 5. IDENTITY TYPE */}
                  {itemType === 'identity' && (
                    <div className="space-y-3 p-3.5 rounded-xl bg-[#121419] border border-white/[0.06]">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">Nombre</label>
                          <input
                            type="text"
                            value={firstName}
                            onChange={(e) => setFirstName(e.target.value)}
                            placeholder="Juan"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">Apellido</label>
                          <input
                            type="text"
                            value={lastName}
                            onChange={(e) => setLastName(e.target.value)}
                            placeholder="Pérez"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1">
                            <Mail className="w-3 h-3 text-zinc-500" />
                            <span>Email</span>
                          </label>
                          <input
                            type="email"
                            value={email}
                            onChange={(e) => setEmail(e.target.value)}
                            placeholder="juan@ejemplo.com"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1">
                            <Phone className="w-3 h-3 text-zinc-500" />
                            <span>Teléfono</span>
                          </label>
                          <input
                            type="tel"
                            value={phone}
                            onChange={(e) => setPhone(e.target.value)}
                            placeholder="+54 9 11 ..."
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1">
                            <Hash className="w-3 h-3 text-zinc-500" />
                            <span>DNI / Pasaporte</span>
                          </label>
                          <input
                            type="text"
                            value={idNumber}
                            onChange={(e) => setIdNumber(e.target.value)}
                            placeholder="12345678"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">
                            {isEn ? 'Passport Number' : 'N° de Pasaporte'}
                          </label>
                          <input
                            type="text"
                            value={passportNumber}
                            onChange={(e) => setPassportNumber(e.target.value)}
                            placeholder="AA123456"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">
                            {isEn ? 'Driver License' : 'Licencia de Conducir'}
                          </label>
                          <input
                            type="text"
                            value={licenseNumber}
                            onChange={(e) => setLicenseNumber(e.target.value)}
                            placeholder="DL-987654"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 block">
                            {isEn ? 'Birthdate' : 'Fecha de Nacimiento'}
                          </label>
                          <input
                            type="date"
                            value={birthdate}
                            onChange={(e) => setBirthdate(e.target.value)}
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 focus:outline-none focus:border-white/30"
                          />
                        </div>
                      </div>

                      <div>
                        <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1">
                          <MapPin className="w-3 h-3 text-zinc-500" />
                          <span>{isEn ? 'Full Address' : 'Dirección Completa'}</span>
                        </label>
                        <input
                          type="text"
                          value={address}
                          onChange={(e) => setAddress(e.target.value)}
                          placeholder={
                            isEn
                              ? '123 Main St, City, State, Postal Code'
                              : 'Calle 123, Ciudad, Provincia, Código Postal'
                          }
                          className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                        />
                      </div>
                    </div>
                  )}

                  {/* 6. TOTP TYPE */}
                  {itemType === 'totp' && (
                    <div className="space-y-3 p-3.5 rounded-xl bg-[#121419] border border-white/[0.06]">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <User className="w-3.5 h-3.5 text-zinc-500" />
                            <span>{t('itemModal.accountLabel')}</span>
                          </label>
                          <input
                            type="text"
                            value={account}
                            onChange={(e) => setAccount(e.target.value)}
                            placeholder={t('itemModal.accountPlaceholder')}
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>

                        <div>
                          <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                            <Key className="w-3.5 h-3.5 text-zinc-500" />
                            <span>{isEn ? 'Base32 Secret' : 'Secreto Base32'}</span>
                          </label>
                          <input
                            type="text"
                            required
                            value={secret}
                            onChange={(e) => handleSecretInputChange(e.target.value, 'totp')}
                            placeholder="JBSWY3DPEHPK3PXP... / otpauth://..."
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-3 gap-2 pt-1">
                        <div>
                          <label className="text-[11px] text-zinc-400 block mb-1">
                            {isEn ? 'Digits' : 'Dígitos'}
                          </label>
                          <select
                            value={digits}
                            onChange={(e) => setDigits(Number(e.target.value) as 6 | 8)}
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-2.5 py-1.5 text-xs text-zinc-200 focus:outline-none focus:border-white/30"
                          >
                            <option value={6}>{isEn ? '6 digits' : '6 dígitos'}</option>
                            <option value={8}>{isEn ? '8 digits' : '8 dígitos'}</option>
                          </select>
                        </div>
                        <div>
                          <label className="text-[11px] text-zinc-400 block mb-1">
                            {isEn ? 'Period (s)' : 'Período'}
                          </label>
                          <input
                            type="number"
                            value={period}
                            onChange={(e) => setPeriod(Number(e.target.value))}
                            placeholder="30"
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-2.5 py-1.5 text-xs font-mono text-zinc-100 focus:outline-none focus:border-white/30"
                          />
                        </div>
                        <div>
                          <label className="text-[11px] text-zinc-400 block mb-1">
                            {isEn ? 'Algorithm' : 'Algoritmo'}
                          </label>
                          <select
                            value={algorithm}
                            onChange={(e) => setAlgorithm(e.target.value as TotpAlgorithm)}
                            className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-2.5 py-1.5 text-xs text-zinc-200 focus:outline-none focus:border-white/30"
                          >
                            <option value="SHA1">SHA-1</option>
                            <option value="SHA256">SHA-256</option>
                            <option value="SHA512">SHA-512</option>
                          </select>
                        </div>
                      </div>

                      {/* RECOVERY CODES MANAGER */}
                      <div className="pt-3 border-t border-white/[0.06] space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-white">
                            {t('itemModal.recoveryCodesTitle')}
                          </span>
                          {recoveryCodes.length > 0 && (
                            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20">
                              {availableCount} · {usedCount}
                            </span>
                          )}
                        </div>

                        <div className="flex gap-2">
                          <textarea
                            rows={2}
                            placeholder={t('itemModal.recoveryCodePlaceholder')}
                            value={codeInput}
                            onChange={(e) => setCodeInput(e.target.value)}
                            className="flex-1 bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 resize-none transition-colors"
                          />
                          <button
                            type="button"
                            onClick={handleAddCodes}
                            disabled={!codeInput.trim()}
                            className="px-3.5 bg-[#16181d] hover:bg-[#1c1f24] text-zinc-200 border border-white/[0.08] rounded-lg text-xs font-medium flex items-center justify-center gap-1.5 transition-all active:scale-[0.99] disabled:opacity-40 shrink-0"
                          >
                            <Plus className="w-3.5 h-3.5" />
                            <span>{t('itemModal.addCodeButton')}</span>
                          </button>
                        </div>

                        {recoveryCodes.length > 0 && (
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-36 overflow-y-auto pr-1 pt-1 custom-scrollbar">
                            {recoveryCodes.map((rc, idx) => (
                              <div
                                key={idx}
                                className={`flex items-center justify-between p-2 rounded-lg text-xs font-mono transition-colors border ${
                                  rc.used
                                    ? 'bg-transparent border-white/[0.04] text-zinc-600 line-through'
                                    : 'bg-[#08090a] border-white/[0.08] text-zinc-200'
                                }`}
                              >
                                <span className="truncate mr-2 select-all font-semibold tracking-wide">
                                  {rc.code}
                                </span>
                                <div className="flex items-center gap-1.5 shrink-0">
                                  {!rc.used && (
                                    <button
                                      type="button"
                                      onClick={() => handleCopyCode(rc.code, idx)}
                                      className="p-1 text-zinc-500 hover:text-zinc-200 transition-colors"
                                    >
                                      {copiedIndex === idx ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                                    </button>
                                  )}
                                  <input
                                    type="checkbox"
                                    checked={rc.used}
                                    onChange={() => handleToggleCodeUsed(idx)}
                                    className="rounded bg-[#08090a] border-white/20 text-white focus:ring-0 cursor-pointer"
                                  />
                                  <button
                                    type="button"
                                    onClick={() => handleRemoveCode(idx)}
                                    className="p-1 text-zinc-500 hover:text-rose-400 transition-colors"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* COMMON: LOGO / PHOTO CUSTOMIZATION */}
                  {itemType !== 'note' && (
                    <div className="p-3 rounded-lg bg-[#16181d]/40 border border-white/[0.06] space-y-2">
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                        <div className="flex items-center gap-3">
                          <div className="relative group/avatar">
                            <BrandIcon issuer={issuer || item?.issuer || 'Revolt'} iconUrl={iconUrl} size={38} className="shrink-0 ring-1 ring-white/10" />
                            {iconUrl && (
                              <button
                                type="button"
                                onClick={() => setIconUrl('')}
                                className="absolute -top-1.5 -right-1.5 p-0.5 rounded-full bg-zinc-800 border border-white/20 text-zinc-400 hover:text-rose-400 shadow-md transition-colors"
                              >
                                <X className="w-2.5 h-2.5" />
                              </button>
                            )}
                          </div>
                          <div>
                            <h4 className="text-xs font-semibold text-white flex items-center gap-1">
                              <ImageIcon className="w-3 h-3 text-indigo-400" />
                              <span>{t('itemModal.iconLabel')}</span>
                            </h4>
                            <p className="text-[10px] text-zinc-400">
                              {iconUrl ? 'Logo personalizado' : 'Subir imagen o URL'}
                            </p>
                          </div>
                        </div>

                        <div className="flex items-center gap-2">
                          <input
                            ref={fileInputRef}
                            type="file"
                            accept="image/*"
                            onChange={handleFileChange}
                            className="hidden"
                          />
                          <button
                            type="button"
                            onClick={() => fileInputRef.current?.click()}
                            disabled={isUploadingImage}
                            className="px-2.5 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 border border-white/10 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors"
                          >
                            <Upload className="w-3 h-3 text-zinc-400" />
                            <span>{isUploadingImage ? 'Cargando...' : 'Subir'}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => setShowUrlInput(!showUrlInput)}
                            className="px-2.5 py-1 bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 border border-white/10 rounded-lg text-xs font-medium flex items-center gap-1 transition-colors"
                          >
                            <Link className="w-3 h-3" />
                            <span>URL</span>
                          </button>
                        </div>
                      </div>

                      {showUrlInput && (
                        <div className="pt-2 border-t border-white/[0.06] flex gap-2">
                          <input
                            type="url"
                            value={iconUrl.startsWith('data:') ? '' : iconUrl}
                            onChange={(e) => setIconUrl(e.target.value)}
                            placeholder="https://ejemplo.com/logo.png"
                            className="flex-1 bg-zinc-950 border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-indigo-500/50"
                          />
                        </div>
                      )}
                    </div>
                  )}

                  {/* COMMON: FOLDER (Hidden for received shared items) */}
                  {!isReceivedShared && (folders.length > 0 || onCreateFolder) && (
                    <div>
                      <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                        <FolderIcon className="w-3.5 h-3.5 text-zinc-500" />
                        <span>{isEn ? 'Folder' : 'Carpeta'}</span>
                      </label>
                      <div className="flex items-center gap-2">
                        <select
                          value={folderId}
                          onChange={(e) => setFolderId(e.target.value)}
                          className="flex-1 bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 focus:outline-none focus:border-white/30 transition-colors"
                        >
                          <option value="">{isEn ? 'No folder' : 'Sin carpeta'}</option>
                          {folders.map((folder) => (
                            <option key={folder.id} value={folder.id}>
                              {folder.name}
                            </option>
                          ))}
                        </select>
                        {onCreateFolder && (
                          <button
                            type="button"
                            onClick={() => setIsAddingFolder((prev) => !prev)}
                            className="px-2.5 py-1.5 rounded-lg text-xs font-medium bg-[#16181d] border border-white/[0.08] text-zinc-300 hover:text-white hover:border-white/20 transition-colors shrink-0"
                          >
                            {isEn ? '+ New' : '+ Nueva'}
                          </button>
                        )}
                      </div>
                      {isAddingFolder && onCreateFolder && (
                        <div className="mt-2 flex items-center gap-2">
                          <input
                            type="text"
                            value={newFolderName}
                            onChange={(e) => setNewFolderName(e.target.value)}
                            placeholder={isEn ? 'Folder name...' : 'Nombre de la carpeta...'}
                            maxLength={50}
                            className="flex-1 bg-[#08090a] border border-white/[0.12] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30"
                          />
                          <button
                            type="button"
                            disabled={isCreatingFolder || !newFolderName.trim()}
                            onClick={() => void handleQuickCreateFolder()}
                            className="px-3 py-1.5 rounded-lg bg-white text-black text-xs font-semibold disabled:opacity-50"
                          >
                            {isCreatingFolder ? '...' : isEn ? 'Create' : 'Crear'}
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {/* COMMON: TAGS */}
                  <div>
                    <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                      <Tag className="w-3.5 h-3.5 text-zinc-500" />
                      <span>{t('itemModal.tagsLabel')}</span>
                    </label>
                    <input
                      type="text"
                      value={tagsInput}
                      onChange={(e) => setTagsInput(e.target.value)}
                      placeholder={t('itemModal.tagsPlaceholder')}
                      className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 transition-colors"
                    />
                  </div>

                  {/* COMMON: NOTES (If not note type) */}
                  {itemType !== 'note' && (
                    <div>
                      <label className="text-xs font-medium text-zinc-300 mb-1 flex items-center gap-1.5">
                        <FileText className="w-3.5 h-3.5 text-zinc-500" />
                        <span>{t('itemModal.notesLabel')}</span>
                      </label>
                      <textarea
                        rows={2}
                        value={notes}
                        onChange={(e) => setNotes(e.target.value)}
                        placeholder={t('itemModal.notesPlaceholder')}
                        className="w-full bg-[#08090a] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-white/30 resize-none transition-colors"
                      />
                    </div>
                  )}

                  </fieldset>
                </form>

                {/* Sticky Footer Action Buttons */}
                <div className="flex items-center justify-between gap-2.5 px-4 sm:px-6 py-3.5 border-t border-white/[0.08] bg-[#0f1013] shrink-0">
                  <div>
                    {isEditing && item && onShare && !item.shared_meta?.is_received && (
                      <button
                        type="button"
                        onClick={() => {
                          onClose();
                          onShare(item);
                        }}
                        className="px-3 py-1.5 text-xs font-medium text-indigo-300 bg-indigo-500/10 hover:bg-indigo-500/20 border border-indigo-500/30 rounded-lg flex items-center gap-1.5 transition-colors"
                      >
                        <Share2 className="w-3.5 h-3.5 text-indigo-400" />
                        <span>{isEn ? 'Share with...' : 'Compartir con...'}</span>
                      </button>
                    )}
                  </div>
                  <div className="flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={onClose}
                      className="px-3.5 py-1.5 text-xs font-medium text-zinc-400 hover:text-white rounded-lg hover:bg-white/[0.06] transition-colors"
                    >
                      {isReadOnlyShared ? t('common.close') : t('common.cancel')}
                    </button>
                    {!isReadOnlyShared && (
                      <button
                        type="submit"
                        form="edit-account-form"
                        disabled={isSaving}
                        className="px-4 py-1.5 bg-white text-black font-semibold hover:bg-zinc-200 active:scale-[0.99] rounded-lg text-xs shadow-sm flex items-center gap-1.5 transition-all disabled:opacity-50"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5 text-black" />
                        <span>
                          {isSaving
                            ? t('common.loading')
                            : isEditing
                              ? t('itemModal.saveChangesButton')
                              : isEn
                                ? 'Create Secret'
                                : 'Crear Secreto'}
                        </span>
                      </button>
                    )}
                  </div>
                </div>
              </motion.div>
            </Dialog.Content>
          </Dialog.Portal>

      {item && showQrModal && (
        <Suspense fallback={null}>
          <AccountQrModal
            isOpen={showQrModal}
            onClose={() => setShowQrModal(false)}
            item={item}
            clipboardClearMs={clipboardClearMs}
          />
        </Suspense>
      )}
    </>
  );
}
