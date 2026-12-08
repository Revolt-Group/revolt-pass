import { useState, useEffect, useCallback } from 'react';
import {
  Pin,
  MoreVertical,
  Copy,
  Check,
  Eye,
  EyeOff,
  Trash2,
  Edit3,
  ExternalLink,
  CreditCard,
  FileText,
  Terminal,
  User,
  RotateCcw,
  History,
  Clock,
  Shield,
  Key,
  Share2,
} from 'lucide-react';
import * as DropdownMenu from '@radix-ui/react-dropdown-menu';
import { toast } from 'sonner';
import { BrandIcon } from './BrandIcon.tsx';
import { TotpCard } from './TotpCard.tsx';
import { generateTotp, getTotpRemainingSeconds } from '../lib/crypto/totp.ts';
import { getTimeDriftOffsetMs } from '../lib/sync/timeSync.ts';
import { copyToClipboardSecurely } from '../lib/security/clipboardGuard.ts';
import { useTranslation } from '../i18n/index.ts';
import type { VaultItem } from '../types/vault.ts';

interface PolymorphicItemCardProps {
  item: VaultItem;
  viewMode?: 'grid' | 'list';
  clipboardClearMs?: number;
  folderName?: string;
  onTogglePin: (id: string) => void;
  onDelete: (id: string) => void;
  onRestore?: (id: string) => void;
  onPurge?: (id: string) => void;
  onToggleRecoveryCode?: (id: string, codeIndex: number) => void;
  onEdit?: (item: VaultItem) => void;
  onShare?: (item: VaultItem) => void;
}

/**
 * Sanitizes external URLs stored in Login items so `javascript:` / `data:` links can never
 * execute, while bare hostnames like `github.com` automatically open over `https://`.
 */
function sanitizeExternalHref(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  const candidate = /^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

export function PolymorphicItemCard({
  item,
  viewMode = 'grid',
  clipboardClearMs = 45000,
  folderName,
  onTogglePin,
  onDelete,
  onRestore,
  onPurge,
  onToggleRecoveryCode,
  onEdit,
  onShare,
}: PolymorphicItemCardProps) {
  const { lang } = useTranslation();
  const isEn = lang === 'en';
  const [showPassword, setShowPassword] = useState(false);
  const [showCvv, setShowCvv] = useState(false);
  const [showCardPin, setShowCardPin] = useState(false);
  const [revealedCustomFields, setRevealedCustomFields] = useState<Record<string, boolean>>({});
  const [revealedHistoryIdx, setRevealedHistoryIdx] = useState<Record<number, boolean>>({});
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [confirmPurge, setConfirmPurge] = useState(false);

  const [inlineTotp, setInlineTotp] = useState<string>('------');
  const [inlineRemaining, setInlineRemaining] = useState<number>(30);
  const [nowTs] = useState(() => Date.now());

  const isTrash = typeof item.deleted_at === 'number';
  const isReadOnlyShared =
    Boolean(item.shared_meta?.is_received) && item.shared_meta?.permissions === 'read';
  const clearSec = Math.round(clipboardClearMs / 1000);

  const totpSeed = item.login_data?.totp_seed || item.secret;
  const period = item.period || 30;
  const updateInlineTotp = useCallback(async () => {
    if (!totpSeed) return;
    try {
      const offsetMs = getTimeDriftOffsetMs();
      const code = await generateTotp(totpSeed, {
        digits: item.digits || 6,
        period,
        algorithm: item.algorithm || 'SHA1',
        timeDriftOffsetMs: offsetMs,
      });
      setInlineTotp(code);
      setInlineRemaining(getTotpRemainingSeconds(period, offsetMs));
    } catch {
      setInlineTotp('ERROR');
    }
  }, [totpSeed, item.digits, item.algorithm, period]);

  useEffect(() => {
    if (totpSeed && item.type === 'login' && !isTrash) {
      void Promise.resolve().then(() => updateInlineTotp());
      const interval = setInterval(() => {
        void updateInlineTotp();
      }, 1000);
      return () => clearInterval(interval);
    }
  }, [totpSeed, item.type, isTrash, updateInlineTotp]);

  if (item.type === 'totp' && !isTrash) {
    return (
      <TotpCard
        item={item}
        viewMode={viewMode}
        clipboardClearMs={clipboardClearMs}
        folderName={folderName}
        onTogglePin={onTogglePin}
        onDelete={onDelete}
        onToggleRecoveryCode={onToggleRecoveryCode || (() => {})}
        onEdit={onEdit}
        onShare={onShare}
      />
    );
  }

  const copyValue = async (value: string, fieldName: string, message: string) => {
    if (!value || value === '------' || value === 'ERROR') return;
    await copyToClipboardSecurely(value, clipboardClearMs);
    setCopiedField(fieldName);
    toast.success(message);
    setTimeout(() => setCopiedField(null), 2000);
  };

  const daysInTrash = isTrash
    ? Math.max(0, 30 - Math.floor((nowTs - (item.deleted_at || nowTs)) / (24 * 60 * 60 * 1000)))
    : 0;

  const displayTitle = item.issuer || item.name || item.note_data?.title || (isEn ? 'Secret' : 'Secreto');

  const renderTypeIcon = (size = 36) => {
    const dim = size <= 32 ? 'w-8 h-8' : 'w-9 h-9';
    if (item.type === 'card') {
      return (
        <div className={`${dim} rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400 shrink-0`}>
          <CreditCard className="w-4 h-4" />
        </div>
      );
    }
    if (item.type === 'note') {
      return (
        <div className={`${dim} rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0`}>
          <FileText className="w-4 h-4" />
        </div>
      );
    }
    if (item.type === 'server_key') {
      return (
        <div className={`${dim} rounded-lg bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-400 shrink-0`}>
          <Terminal className="w-4 h-4" />
        </div>
      );
    }
    if (item.type === 'identity') {
      return (
        <div className={`${dim} rounded-lg bg-amber-500/10 border border-amber-500/20 flex items-center justify-center text-amber-400 shrink-0`}>
          <User className="w-4 h-4" />
        </div>
      );
    }
    return (
      <BrandIcon
        issuer={item.issuer || item.name || 'Vault'}
        iconUrl={item.icon_url}
        size={size}
        className="shrink-0"
      />
    );
  };

  const renderDropdown = () => (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <button
          type="button"
          aria-label={isEn ? `Options for ${displayTitle}` : `Opciones de ${displayTitle}`}
          className="p-1.5 rounded-md text-zinc-500 hover:text-zinc-200 hover:bg-white/[0.06] transition-colors"
        >
          <MoreVertical className="w-3.5 h-3.5" />
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={4}
          className="w-48 bg-[#0f1013] border border-white/[0.1] rounded-lg p-1 shadow-2xl text-xs text-zinc-300 z-50 hairline-top"
        >
          <DropdownMenu.Item
            onClick={() => onTogglePin(item.id)}
            className="flex items-center gap-2 px-2.5 py-1.5 rounded-md hover:bg-white/[0.06] hover:text-white cursor-pointer outline-none"
          >
            <Pin className="w-3.5 h-3.5" />
            <span>
              {item.pinned
                ? isEn
                  ? 'Unpin'
                  : 'Desfijar'
                : isEn
                ? 'Pin to top'
                : 'Fijar arriba'}
            </span>
          </DropdownMenu.Item>
          {onEdit && !isReadOnlyShared && (
            <DropdownMenu.Item
              onClick={() => onEdit(item)}
              className="flex items-center gap-2 px-2.5 py-1.5 rounded-md hover:bg-white/[0.06] hover:text-white cursor-pointer outline-none"
            >
              <Edit3 className="w-3.5 h-3.5" />
              <span>{isEn ? 'Edit secret' : 'Editar secreto'}</span>
            </DropdownMenu.Item>
          )}
          {onShare && !item.shared_meta?.is_received && (
            <DropdownMenu.Item
              onClick={() => onShare(item)}
              className="flex items-center gap-2 px-2.5 py-1.5 rounded-md hover:bg-white/[0.06] hover:text-white cursor-pointer outline-none"
            >
              <Share2 className="w-3.5 h-3.5 text-indigo-400" />
              <span>{isEn ? 'Share with...' : 'Compartir con...'}</span>
            </DropdownMenu.Item>
          )}
          {item.login_data?.password_history && item.login_data.password_history.length > 0 && (
            <DropdownMenu.Item
              onClick={() => setShowHistory(!showHistory)}
              className="flex items-center gap-2 px-2.5 py-1.5 rounded-md hover:bg-white/[0.06] hover:text-white cursor-pointer outline-none"
            >
              <History className="w-3.5 h-3.5 text-blue-400" />
              <span>
                {isEn ? 'History' : 'Historial'} ({item.login_data.password_history.length})
              </span>
            </DropdownMenu.Item>
          )}
          <DropdownMenu.Separator className="h-[1px] bg-white/[0.08] my-1" />
          <DropdownMenu.Item
            onClick={() => onDelete(item.id)}
            className="flex items-center gap-2 px-2.5 py-1.5 rounded-md text-rose-400 hover:bg-rose-500/10 hover:text-rose-300 cursor-pointer outline-none"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>
              {item.shared_meta?.is_received
                ? isEn
                  ? 'Remove shared item'
                  : 'Quitar compartido'
                : isEn
                ? 'Move to trash'
                : 'Mover a papelera'}
            </span>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );

  // ---------------------------------------------------------------------------
  // TRASH BIN VIEW
  // ---------------------------------------------------------------------------
  if (isTrash) {
    return (
      <div className="bg-[#0c0d10] border border-red-500/20 rounded-xl p-4 flex flex-col justify-between gap-3 relative overflow-hidden transition-all opacity-90 hover:opacity-100">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-red-950/40 border border-red-500/30 flex items-center justify-center text-red-400 shrink-0">
              <Trash2 className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h4 className="text-sm font-semibold text-zinc-200 truncate">
                {item.issuer || (isEn ? 'Untitled secret' : 'Secreto sin título')}
              </h4>
              <p className="text-xs text-zinc-500 truncate">{item.account || item.type.toUpperCase()}</p>
            </div>
          </div>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-red-500/10 text-red-400 border border-red-500/20 shrink-0">
            {isEn ? `Purge in ${daysInTrash}d` : `Purga en ${daysInTrash}d`}
          </span>
        </div>

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-white/[0.04]">
          {onRestore && (
            <button
              type="button"
              onClick={() => onRestore(item.id)}
              className="px-2.5 py-1 rounded-lg bg-[#16181d] hover:bg-white/[0.08] text-xs text-zinc-300 flex items-center gap-1.5 transition-colors border border-white/[0.08]"
            >
              <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />
              <span>{isEn ? 'Restore' : 'Restaurar'}</span>
            </button>
          )}
          {onPurge && (
            confirmPurge ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setConfirmPurge(false)}
                  className="px-2 py-1 rounded-lg bg-white/[0.05] text-xs text-zinc-400 hover:text-white"
                >
                  {isEn ? 'Cancel' : 'Cancelar'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setConfirmPurge(false);
                    onPurge(item.id);
                  }}
                  className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 text-xs text-white font-semibold"
                >
                  {isEn ? 'Confirm purge' : 'Confirmar borrado'}
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmPurge(true)}
                className="px-2.5 py-1 rounded-lg bg-red-950/40 hover:bg-red-900/60 text-xs text-red-300 flex items-center gap-1.5 transition-colors border border-red-500/30"
              >
                <Trash2 className="w-3.5 h-3.5 text-red-400" />
                <span>{isEn ? 'Delete permanently' : 'Eliminar definitivamente'}</span>
              </button>
            )
          )}
        </div>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // COMPACT LIST ROW VIEW (Parity with TotpCard)
  // ---------------------------------------------------------------------------
  if (viewMode === 'list') {
    const primaryCopyAction = (): { label: string; value: string; field: string; msg: string } | null => {
      if (item.type === 'login' && item.login_data?.password) {
        return {
          label: isEn ? 'Password' : 'Clave',
          value: item.login_data.password,
          field: 'password',
          msg: isEn ? `Password copied (clears in ${clearSec}s)` : `Contraseña copiada (${clearSec}s)`,
        };
      }
      if (item.type === 'card' && item.card_data?.card_number) {
        return {
          label: `•••• ${item.card_data.card_number.replace(/\s+/g, '').slice(-4)}`,
          value: item.card_data.card_number,
          field: 'cardNumber',
          msg: isEn ? 'Card number copied' : 'Número de tarjeta copiado',
        };
      }
      if (item.type === 'server_key') {
        if (item.server_key_data?.api_token) {
          return {
            label: 'API Token',
            value: item.server_key_data.api_token,
            field: 'apitoken',
            msg: isEn ? `API token copied (${clearSec}s)` : `Token API copiado (${clearSec}s)`,
          };
        }
        if (item.server_key_data?.host) {
          const sshCmd = `ssh ${item.server_key_data.username || 'root'}@${item.server_key_data.host}${
            item.server_key_data.port && item.server_key_data.port !== 22 ? ` -p ${item.server_key_data.port}` : ''
          }`;
          return {
            label: 'SSH',
            value: sshCmd,
            field: 'ssh',
            msg: isEn ? 'SSH command copied' : 'Comando SSH copiado',
          };
        }
      }
      if (item.type === 'note' && (item.note_data?.content_markdown || item.notes)) {
        return {
          label: isEn ? 'Copy note' : 'Copiar nota',
          value: item.note_data?.content_markdown || item.notes || '',
          field: 'note',
          msg: isEn ? `Note copied (${clearSec}s)` : `Nota copiada (${clearSec}s)`,
        };
      }
      if (item.type === 'identity' && (item.identity_data?.id_number || item.identity_data?.email)) {
        const val = item.identity_data.id_number || item.identity_data.email || '';
        return {
          label: item.identity_data.id_number ? 'ID' : 'Email',
          value: val,
          field: 'idNumber',
          msg: isEn ? 'Identity field copied' : 'Dato copiado',
        };
      }
      return null;
    };

    const quick = primaryCopyAction();

    return (
      <div
        className={`group relative rounded-lg bg-[#0f1013] border ${
          item.pinned ? 'border-white/20' : 'border-white/[0.08]'
        } hairline-top px-3 sm:px-3.5 py-2.5 hover:border-white/[0.16] transition-colors flex items-center justify-between gap-2 sm:gap-3 w-full max-w-full`}
      >
        <div className="flex items-center gap-3 min-w-0 flex-1">
          {renderTypeIcon(32)}
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="font-medium text-xs text-white truncate">{displayTitle}</span>
              {item.pinned && (
                <span className="text-[10px] font-mono text-zinc-400 bg-white/[0.04] border border-white/[0.08] px-1 py-0.2 rounded shrink-0">
                  PIN
                </span>
              )}
              {item.shared_meta?.is_received && (
                <span className="hidden sm:inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-medium bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 shrink-0">
                  <Share2 className="w-2.5 h-2.5" />@{item.shared_meta.owner_username}
                </span>
              )}
            </div>
            <p className="text-[11px] text-zinc-400 truncate max-w-[160px] sm:max-w-[260px]">
              {item.account || item.login_data?.username || item.server_key_data?.host || item.type.toUpperCase()}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {quick && (
            <button
              type="button"
              onClick={() => void copyValue(quick.value, quick.field, quick.msg)}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#08090a] border border-white/[0.08] hover:border-white/20 text-xs font-mono text-zinc-200 transition-colors"
            >
              <span>{quick.label}</span>
              {copiedField === quick.field ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5 text-zinc-500" />
              )}
            </button>
          )}
          {totpSeed && item.type === 'login' && inlineTotp !== '------' && inlineTotp !== 'ERROR' && (
            <button
              type="button"
              onClick={() =>
                void copyValue(
                  inlineTotp,
                  'totp',
                  isEn ? '2FA code copied' : 'Código 2FA copiado'
                )
              }
              className="hidden sm:flex items-center gap-1.5 px-2 py-1 rounded-md bg-[#08090a] border border-white/[0.08] hover:border-white/20 text-xs font-mono text-white"
            >
              <span>{inlineTotp}</span>
              <span className="text-[10px] text-zinc-500">{inlineRemaining}s</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => onTogglePin(item.id)}
            aria-label={item.pinned ? (isEn ? 'Unpin' : 'Desfijar') : isEn ? 'Pin' : 'Fijar'}
            className={`p-1 rounded-md transition-colors ${
              item.pinned
                ? 'text-white bg-white/[0.08]'
                : 'text-zinc-500 hover:text-zinc-300 hover:bg-white/[0.04]'
            }`}
          >
            <Pin className={`w-3.5 h-3.5 transition-transform ${item.pinned ? 'rotate-45' : ''}`} />
          </button>
          {renderDropdown()}
        </div>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // ACTIVE POLYMORPHIC GRID CARD
  // ---------------------------------------------------------------------------
  const primarySafeHref = item.login_data?.urls?.[0]
    ? sanitizeExternalHref(item.login_data.urls[0])
    : null;

  return (
    <div
      className={`bg-[#0f1013] border ${
        item.pinned ? 'border-white/20 shadow-md' : 'border-white/[0.08]'
      } hairline-top rounded-xl p-4 flex flex-col justify-between gap-3 relative transition-all hover:border-white/[0.16]`}
    >
      <div>
        {/* Card Header */}
        <div className="flex items-start justify-between gap-2 mb-2.5">
          <div className="flex items-center gap-3 min-w-0">
            {renderTypeIcon(36)}

            <div className="min-w-0">
              <div className="flex items-center gap-1.5 flex-wrap">
                <h4 className="text-sm font-semibold text-white truncate">{displayTitle}</h4>
                {item.shared_meta?.is_received && (
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-medium bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 shrink-0">
                    <Share2 className="w-2.5 h-2.5" />@{item.shared_meta.owner_username}
                    {isReadOnlyShared && (
                      <span className="text-[8px] uppercase opacity-75">· RO</span>
                    )}
                  </span>
                )}
              </div>
              <p className="text-xs text-zinc-400 truncate">{item.account}</p>
            </div>
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => onTogglePin(item.id)}
              aria-label={item.pinned ? (isEn ? 'Unpin' : 'Desfijar') : isEn ? 'Pin' : 'Fijar'}
              className={`p-1.5 rounded-md transition-colors ${
                item.pinned
                  ? 'text-white bg-white/[0.08]'
                  : 'text-zinc-500 hover:text-zinc-300 hover:bg-white/[0.04]'
              }`}
              title={item.pinned ? (isEn ? 'Unpin' : 'Desfijar') : isEn ? 'Pin' : 'Fijar'}
            >
              <Pin className={`w-3.5 h-3.5 transition-transform ${item.pinned ? 'rotate-45' : ''}`} />
            </button>
            {renderDropdown()}
          </div>
        </div>

        {/* LOGIN ITEM */}
        {item.type === 'login' && (
          <div className="space-y-2 pt-1">
            {(item.login_data?.username || item.account) && (
              <div className="flex items-center justify-between bg-[#08090a]/60 border border-white/[0.04] rounded-lg px-2.5 py-1 text-xs">
                <span className="text-zinc-400 truncate">
                  {item.login_data?.username || item.account}
                </span>
                <button
                  type="button"
                  aria-label={isEn ? 'Copy username' : 'Copiar usuario'}
                  onClick={() =>
                    void copyValue(
                      item.login_data?.username || item.account,
                      'username',
                      isEn ? 'Username copied' : 'Usuario copiado'
                    )
                  }
                  className="p-1 rounded text-zinc-500 hover:text-zinc-300 transition-colors shrink-0"
                  title={isEn ? 'Copy username' : 'Copiar usuario'}
                >
                  {copiedField === 'username' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>
            )}

            {item.login_data?.password && (
              <div className="flex items-center justify-between bg-[#08090a] border border-white/[0.06] rounded-lg px-2.5 py-1.5 text-xs">
                <span className="font-mono text-zinc-300 tracking-wider truncate">
                  {showPassword ? item.login_data.password : '••••••••••••'}
                </span>
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    aria-label={showPassword ? (isEn ? 'Hide password' : 'Ocultar contraseña') : isEn ? 'Show password' : 'Mostrar contraseña'}
                    onClick={() => setShowPassword(!showPassword)}
                    className="p-1 rounded text-zinc-500 hover:text-zinc-300 transition-colors"
                  >
                    {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                  <button
                    type="button"
                    aria-label={isEn ? 'Copy password' : 'Copiar contraseña'}
                    onClick={() =>
                      void copyValue(
                        item.login_data?.password || '',
                        'password',
                        isEn
                          ? `Password copied (clears in ${clearSec}s)`
                          : `Contraseña copiada (se borrará en ${clearSec}s)`
                      )
                    }
                    className="p-1 rounded text-zinc-500 hover:text-zinc-300 transition-colors"
                  >
                    {copiedField === 'password' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>
              </div>
            )}

            {totpSeed && (
              <div className="flex items-center justify-between bg-white/[0.02] border border-white/[0.04] rounded-lg px-2.5 py-1 text-xs">
                <div className="flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-blue-400" />
                  <span className="font-mono font-bold text-white tracking-widest tabular-nums">
                    {inlineTotp}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] text-zinc-500 font-mono">{inlineRemaining}s</span>
                  <button
                    type="button"
                    disabled={inlineTotp === '------' || inlineTotp === 'ERROR'}
                    aria-label={isEn ? 'Copy 2FA code' : 'Copiar código 2FA'}
                    onClick={() =>
                      void copyValue(
                        inlineTotp,
                        'totp',
                        isEn ? '2FA code copied' : 'Código 2FA copiado'
                      )
                    }
                    className="p-1 text-zinc-500 hover:text-zinc-300 disabled:opacity-40"
                  >
                    {copiedField === 'totp' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>
              </div>
            )}

            {item.login_data?.custom_fields && item.login_data.custom_fields.length > 0 && (
              <div className="space-y-1 pt-0.5">
                {item.login_data.custom_fields.map((cf) => {
                  const isRevealed = Boolean(revealedCustomFields[cf.id]);
                  return (
                    <div
                      key={cf.id}
                      className="flex items-center justify-between bg-[#08090a]/60 border border-white/[0.04] rounded-md px-2 py-1 text-[11px]"
                    >
                      <span className="text-zinc-500 truncate mr-2">{cf.name}:</span>
                      <div className="flex items-center gap-1 min-w-0">
                        <span className="font-mono text-zinc-300 truncate max-w-[130px]">
                          {cf.is_secret && !isRevealed ? '••••••••' : cf.value}
                        </span>
                        {cf.is_secret && (
                          <button
                            type="button"
                            onClick={() =>
                              setRevealedCustomFields((prev) => ({
                                ...prev,
                                [cf.id]: !prev[cf.id],
                              }))
                            }
                            className="p-0.5 text-zinc-500 hover:text-zinc-300"
                          >
                            {isRevealed ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            void copyValue(
                              cf.value,
                              `cf-${cf.id}`,
                              isEn ? `${cf.name} copied` : `${cf.name} copiado`
                            )
                          }
                          className="p-0.5 text-zinc-500 hover:text-zinc-300"
                        >
                          {copiedField === `cf-${cf.id}` ? (
                            <Check className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {primarySafeHref && item.login_data?.urls?.[0] && (
              <div className="flex items-center gap-1 text-[11px] text-zinc-500 truncate pt-0.5">
                <ExternalLink className="w-3 h-3 shrink-0" />
                <a
                  href={primarySafeHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-blue-400 truncate hover:underline"
                >
                  {item.login_data.urls[0].replace(/^https?:\/\//i, '')}
                </a>
              </div>
            )}

            {showHistory && item.login_data?.password_history && (
              <div className="mt-2 p-2.5 bg-[#16181d] border border-white/[0.08] rounded-lg text-[11px] space-y-1.5">
                <div className="text-zinc-400 font-semibold flex items-center gap-1">
                  <Clock className="w-3 h-3" />
                  <span>
                    {isEn ? 'Previous passwords:' : 'Últimas contraseñas anteriores:'}
                  </span>
                </div>
                {item.login_data.password_history.map((h, i) => {
                  const shown = Boolean(revealedHistoryIdx[i]);
                  return (
                    <div key={i} className="flex items-center justify-between gap-2 py-0.5 font-mono text-zinc-300">
                      <span className="truncate max-w-[130px]">
                        {shown ? h.password : '••••••••••'}
                      </span>
                      <div className="flex items-center gap-1 shrink-0">
                        <span className="text-[10px] text-zinc-500">
                          {new Date(h.changed_at).toLocaleDateString()}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            setRevealedHistoryIdx((prev) => ({ ...prev, [i]: !prev[i] }))
                          }
                          className="p-0.5 text-zinc-500 hover:text-zinc-300"
                        >
                          {shown ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void copyValue(
                              h.password,
                              `hist-${i}`,
                              isEn ? `Previous password copied (${clearSec}s)` : `Clave anterior copiada (${clearSec}s)`
                            )
                          }
                          className="p-0.5 text-zinc-500 hover:text-zinc-300"
                        >
                          {copiedField === `hist-${i}` ? (
                            <Check className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* PAYMENT CARD ITEM */}
        {item.type === 'card' && (
          <div className="space-y-2 pt-1">
            {item.card_data?.cardholder_name && (
              <div className="text-[11px] text-zinc-400 px-1 truncate">
                {item.card_data.cardholder_name}
                {item.card_data.brand ? ` · ${item.card_data.brand.toUpperCase()}` : ''}
              </div>
            )}
            <div className="flex items-center justify-between bg-[#08090a] border border-white/[0.06] rounded-lg px-2.5 py-1.5 text-xs font-mono">
              <span className="tracking-widest text-zinc-200">
                {item.card_data?.card_number
                  ? `•••• •••• •••• ${item.card_data.card_number.replace(/\s+/g, '').slice(-4)}`
                  : '•••• •••• •••• ••••'}
              </span>
              {item.card_data?.card_number && (
                <button
                  type="button"
                  aria-label={isEn ? 'Copy card number' : 'Copiar número de tarjeta'}
                  onClick={() =>
                    void copyValue(
                      item.card_data?.card_number || '',
                      'cardNumber',
                      isEn ? 'Card number copied' : 'Número de tarjeta copiado'
                    )
                  }
                  className="p-1 text-zinc-500 hover:text-zinc-300"
                >
                  {copiedField === 'cardNumber' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              )}
            </div>
            <div className="flex items-center justify-between text-xs text-zinc-400 px-1">
              <span>
                {isEn ? 'Exp:' : 'Vence:'}{' '}
                <strong className="text-zinc-200 font-mono">
                  {item.card_data?.exp_month || 'MM'}/{item.card_data?.exp_year || 'YY'}
                </strong>
              </span>
              {item.card_data?.cvv && (
                <div className="flex items-center gap-1">
                  <span>CVV:</span>
                  <span className="font-mono text-zinc-200 font-bold">
                    {showCvv ? item.card_data.cvv : '•••'}
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowCvv(!showCvv)}
                    className="p-0.5 text-zinc-500 hover:text-zinc-300"
                  >
                    {showCvv ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void copyValue(
                        item.card_data?.cvv || '',
                        'cvv',
                        isEn ? `CVV copied (${clearSec}s)` : `CVV copiado (${clearSec}s)`
                      )
                    }
                    className="p-0.5 text-zinc-500 hover:text-zinc-300"
                  >
                    {copiedField === 'cvv' ? (
                      <Check className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                  </button>
                </div>
              )}
            </div>
            {(item.card_data?.pin || item.card_data?.zip_code) && (
              <div className="flex items-center justify-between text-[11px] text-zinc-400 px-1">
                {item.card_data?.pin && (
                  <div className="flex items-center gap-1">
                    <span>PIN:</span>
                    <span className="font-mono text-zinc-200">
                      {showCardPin ? item.card_data.pin : '••••'}
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowCardPin(!showCardPin)}
                      className="p-0.5 text-zinc-500 hover:text-zinc-300"
                    >
                      {showCardPin ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void copyValue(
                          item.card_data?.pin || '',
                          'cardPin',
                          isEn ? `PIN copied (${clearSec}s)` : `PIN copiado (${clearSec}s)`
                        )
                      }
                      className="p-0.5 text-zinc-500 hover:text-zinc-300"
                    >
                      {copiedField === 'cardPin' ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                    </button>
                  </div>
                )}
                {item.card_data?.zip_code && (
                  <span className="font-mono text-zinc-400">ZIP: {item.card_data.zip_code}</span>
                )}
              </div>
            )}
          </div>
        )}

        {/* SECURE NOTE ITEM */}
        {item.type === 'note' && (
          <div className="pt-1 space-y-1.5">
            <div className="relative bg-[#08090a] border border-white/[0.06] rounded-lg p-2.5 pr-8 text-xs text-zinc-300 font-mono max-h-24 overflow-y-auto custom-scrollbar leading-relaxed whitespace-pre-wrap">
              {item.note_data?.content_markdown ||
                item.notes ||
                (isEn ? 'Empty note' : 'Nota sin contenido')}
              {(item.note_data?.content_markdown || item.notes) && (
                <button
                  type="button"
                  aria-label={isEn ? 'Copy note' : 'Copiar nota'}
                  onClick={() =>
                    void copyValue(
                      item.note_data?.content_markdown || item.notes || '',
                      'note',
                      isEn ? `Note copied (${clearSec}s)` : `Contenido de nota copiado (${clearSec}s)`
                    )
                  }
                  className="absolute top-2 right-2 p-1 rounded bg-[#16181d] border border-white/[0.08] text-zinc-400 hover:text-white transition-colors"
                  title={isEn ? 'Copy note' : 'Copiar nota'}
                >
                  {copiedField === 'note' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              )}
            </div>
          </div>
        )}

        {/* SERVER / SSH KEY ITEM */}
        {item.type === 'server_key' && (
          <div className="space-y-1.5 pt-1 text-xs">
            {item.server_key_data?.host && (
              <div className="flex items-center justify-between bg-[#08090a] border border-white/[0.06] rounded-lg px-2.5 py-1.5 font-mono text-zinc-300">
                <span className="truncate">
                  ssh {item.server_key_data.username || 'root'}@{item.server_key_data.host}
                  {item.server_key_data.port && item.server_key_data.port !== 22
                    ? ` -p ${item.server_key_data.port}`
                    : ''}
                </span>
                <button
                  type="button"
                  aria-label={isEn ? 'Copy SSH command' : 'Copiar comando SSH'}
                  onClick={() =>
                    void copyValue(
                      `ssh ${item.server_key_data?.username || 'root'}@${item.server_key_data?.host}${
                        item.server_key_data?.port && item.server_key_data.port !== 22
                          ? ` -p ${item.server_key_data.port}`
                          : ''
                      }`,
                      'ssh',
                      isEn ? 'SSH command copied' : 'Comando SSH copiado'
                    )
                  }
                  className="p-1 text-zinc-500 hover:text-zinc-300 shrink-0"
                >
                  {copiedField === 'ssh' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>
            )}
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11px] text-zinc-500 px-1">
              {item.server_key_data?.public_key && (
                <button
                  type="button"
                  onClick={() =>
                    void copyValue(
                      item.server_key_data?.public_key || '',
                      'pubkey',
                      isEn ? 'SSH public key copied' : 'Clave pública SSH copiada'
                    )
                  }
                  className="text-purple-400 hover:underline flex items-center gap-1"
                >
                  <Key className="w-3 h-3" />
                  <span>{isEn ? 'Copy public key' : 'Copiar clave pública'}</span>
                </button>
              )}
              {item.server_key_data?.private_key && (
                <button
                  type="button"
                  onClick={() =>
                    void copyValue(
                      item.server_key_data?.private_key || '',
                      'privkey',
                      isEn ? `SSH private key copied (${clearSec}s)` : `Clave privada SSH copiada (${clearSec}s)`
                    )
                  }
                  className="text-amber-400 hover:underline flex items-center gap-1"
                >
                  <Key className="w-3 h-3" />
                  <span>{isEn ? 'Copy private key' : 'Copiar clave privada'}</span>
                </button>
              )}
              {item.server_key_data?.passphrase && (
                <button
                  type="button"
                  onClick={() =>
                    void copyValue(
                      item.server_key_data?.passphrase || '',
                      'passphrase',
                      isEn ? `Passphrase copied (${clearSec}s)` : `Passphrase copiada (${clearSec}s)`
                    )
                  }
                  className="text-sky-400 hover:underline flex items-center gap-1"
                >
                  <Key className="w-3 h-3" />
                  <span>{isEn ? 'Copy passphrase' : 'Copiar passphrase'}</span>
                </button>
              )}
              {item.server_key_data?.api_token && (
                <button
                  type="button"
                  onClick={() =>
                    void copyValue(
                      item.server_key_data?.api_token || '',
                      'apitoken',
                      isEn ? `API token copied (${clearSec}s)` : `Token API copiado (${clearSec}s)`
                    )
                  }
                  className="text-emerald-400 hover:underline flex items-center gap-1"
                >
                  <Copy className="w-3 h-3" />
                  <span>{isEn ? 'Copy API Token' : 'Copiar API Token'}</span>
                </button>
              )}
            </div>
          </div>
        )}

        {/* IDENTITY ITEM */}
        {item.type === 'identity' && (
          <div className="space-y-1.5 pt-1 text-xs text-zinc-400">
            {(item.identity_data?.first_name || item.identity_data?.last_name) && (
              <div className="px-1 text-zinc-200 font-medium truncate">
                {[item.identity_data.first_name, item.identity_data.last_name]
                  .filter(Boolean)
                  .join(' ')}
              </div>
            )}
            {[
              { key: 'idNumber', label: isEn ? 'ID Number' : 'DNI / Cédula', val: item.identity_data?.id_number },
              { key: 'passport', label: isEn ? 'Passport' : 'Pasaporte', val: item.identity_data?.passport_number },
              { key: 'license', label: isEn ? 'License' : 'Licencia', val: item.identity_data?.license_number },
              { key: 'birthdate', label: isEn ? 'Birthdate' : 'Nacimiento', val: item.identity_data?.birthdate },
              { key: 'email', label: 'Email', val: item.identity_data?.email },
              { key: 'phone', label: isEn ? 'Phone' : 'Teléfono', val: item.identity_data?.phone },
              { key: 'address', label: isEn ? 'Address' : 'Dirección', val: item.identity_data?.address },
            ]
              .filter((row) => Boolean(row.val))
              .map((row) => (
                <div
                  key={row.key}
                  className="flex items-center justify-between bg-[#08090a] border border-white/[0.06] rounded-lg px-2.5 py-1 text-[11px]"
                >
                  <span className="text-zinc-500 shrink-0 mr-2">{row.label}:</span>
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono text-zinc-200 truncate">{row.val}</span>
                    <button
                      type="button"
                      onClick={() =>
                        void copyValue(
                          row.val || '',
                          row.key,
                          isEn ? `${row.label} copied` : `${row.label} copiado`
                        )
                      }
                      className="p-0.5 text-zinc-500 hover:text-zinc-300 shrink-0"
                    >
                      {copiedField === row.key ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                    </button>
                  </div>
                </div>
              ))}
          </div>
        )}

        {/* Optional Folder & Tags */}
        {(folderName || (item.tags && item.tags.length > 0)) && (
          <div className="flex flex-wrap gap-1.5 mt-3">
            {folderName && (
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-blue-500/10 text-blue-300 border border-blue-500/20">
                {folderName}
              </span>
            )}
            {item.tags?.map((tag) => (
              <span
                key={tag}
                className="px-2 py-0.5 rounded text-[10px] font-mono bg-white/[0.04] text-zinc-300 border border-white/[0.08]"
              >
                #{tag}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
