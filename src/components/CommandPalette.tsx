import { useState, useEffect } from 'react';
import { Command } from 'cmdk';
import {
  Search,
  Pin,
  KeyRound,
  PlusCircle,
  RefreshCw,
  Lock,
  Copy,
  Globe,
  ShieldCheck,
  Download,
  QrCode,
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import { toast } from 'sonner';
import { BrandIcon } from './BrandIcon.tsx';
import { generateTotp } from '../lib/crypto/totp.ts';
import { getTimeDriftOffsetMs } from '../lib/sync/timeSync.ts';
import { copyToClipboardSecurely } from '../lib/security/clipboardGuard.ts';
import { useTranslation } from '../i18n/index.ts';
import type { VaultItem } from '../types/vault.ts';

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  items: VaultItem[];
  clipboardClearMs?: number;
  onOpenAddAccount: () => void;
  onOpenQrScanner?: () => void;
  onOpenGenerator: () => void;
  onOpenSecurity?: () => void;
  onOpenBackup?: () => void;
  onTriggerSync: () => void;
  onLockVault: () => void;
}

export function CommandPalette({
  isOpen,
  onClose,
  items,
  clipboardClearMs = 45000,
  onOpenAddAccount,
  onOpenQrScanner,
  onOpenGenerator,
  onOpenSecurity,
  onOpenBackup,
  onTriggerSync,
  onLockVault,
}: CommandPaletteProps) {
  const { t, lang, toggleLang } = useTranslation();
  const [tokens, setTokens] = useState<Record<string, string>>({});

  // Close Command Palette reliably with Escape key
  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const activeItems = items.filter((i) => !i.deleted_at);

  // Compute live tokens for palette search results
  useEffect(() => {
    if (!isOpen) return;

    let isMounted = true;
    const offsetMs = getTimeDriftOffsetMs();

    async function loadTokens() {
      const map: Record<string, string> = {};
      for (const item of items) {
        if (item.deleted_at) continue;
        const rawSecret = (item.secret || item.login_data?.totp_seed || '').replace(/\s+/g, '');
        if (!rawSecret) {
          map[item.id] = '------';
          continue;
        }
        try {
          const code = await generateTotp(rawSecret, {
            digits: item.digits || 6,
            period: item.period || 30,
            algorithm: item.algorithm || 'SHA1',
            timeDriftOffsetMs: offsetMs,
          });
          map[item.id] = code;
        } catch {
          map[item.id] = '------';
        }
      }
      if (isMounted) setTokens(map);
    }

    loadTokens();
    const interval = setInterval(loadTokens, 1000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [isOpen, items]);

  const getPrimaryCopyValue = (item: VaultItem): string => {
    const itemType = item.type || 'totp';
    const totpCode = tokens[item.id];
    const hasValidTotp = Boolean(totpCode && totpCode !== '------');

    switch (itemType) {
      case 'login':
        return (
          item.login_data?.password ||
          (hasValidTotp ? totpCode : '') ||
          item.login_data?.username ||
          item.account ||
          ''
        );
      case 'card':
        return (item.card_data?.card_number || '').replace(/\s+/g, '');
      case 'server_key':
        if (item.server_key_data?.api_token) return item.server_key_data.api_token;
        if (item.server_key_data?.private_key) return item.server_key_data.private_key;
        if (item.server_key_data?.host) {
          const portFlag =
            item.server_key_data.port && item.server_key_data.port !== 22
              ? ` -p ${item.server_key_data.port}`
              : '';
          return `ssh ${item.server_key_data.username || 'root'}@${item.server_key_data.host}${portFlag}`;
        }
        return '';
      case 'note':
        return item.note_data?.content_markdown || item.notes || '';
      case 'identity':
        return (
          item.identity_data?.id_number ||
          item.identity_data?.passport_number ||
          item.identity_data?.email ||
          item.account ||
          ''
        );
      case 'totp':
      default:
        return hasValidTotp ? totpCode : '';
    }
  };

  const getItemBadgeLabel = (item: VaultItem): string => {
    const itemType = item.type || 'totp';
    const totpCode = tokens[item.id];
    if (totpCode && totpCode !== '------') {
      return totpCode;
    }
    switch (itemType) {
      case 'login':
        return lang === 'es' ? 'Contraseña' : 'Password';
      case 'card': {
        const last4 = (item.card_data?.card_number || '').replace(/\s+/g, '').slice(-4);
        return last4 ? `•••• ${last4}` : 'CARD';
      }
      case 'server_key':
        return item.server_key_data?.host ? 'SSH' : 'API Key';
      case 'note':
        return lang === 'es' ? 'Nota' : 'Note';
      case 'identity':
        return lang === 'es' ? 'Identidad' : 'Identity';
      default:
        return '------';
    }
  };

  const handleCopyAndClose = async (item: VaultItem) => {
    const valueToCopy = getPrimaryCopyValue(item);
    if (!valueToCopy) return;

    await copyToClipboardSecurely(valueToCopy, clipboardClearMs);
    if (typeof navigator !== 'undefined' && 'vibrate' in navigator) {
      try {
        navigator.vibrate(40);
      } catch {}
    }

    toast.success(t('totpCard.copiedTimeout', { issuer: item.issuer }));
    onClose();
  };

  const pinnedItems = activeItems.filter((i) => i.pinned);
  const unpinnedItems = activeItems.filter((i) => !i.pinned);

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-50 flex items-start justify-center pt-[15vh] p-4">
          {/* Blurred overlay */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 bg-black/70 backdrop-blur-md"
          />

          {/* cmdk Floating Box */}
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label={t('commandPalette.placeholder')}
            initial={{ opacity: 0, scale: 0.96, y: -10 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -10 }}
            transition={{ type: 'spring', stiffness: 450, damping: 32 }}
            className="relative w-full max-w-xl bg-[#0f1013] border border-white/[0.08] hairline-top rounded-xl shadow-[0_24px_68px_rgba(0,0,0,0.8)] overflow-hidden z-10 text-zinc-100"
          >
            <Command
              className="w-full flex flex-col focus:outline-none"
              loop
            >
              {/* Top Search Input */}
              <div className="flex items-center px-4 py-3 border-b border-white/[0.08] gap-3 bg-[#08090a]">
                <Search className="w-4 h-4 text-zinc-400 shrink-0" />
                <Command.Input
                  autoFocus
                  placeholder={t('commandPalette.placeholder')}
                  className="w-full bg-transparent text-xs text-white placeholder-zinc-500 focus:outline-none"
                />
                <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono text-zinc-400 bg-[#16181d] border border-white/[0.08] rounded">
                  ESC
                </kbd>
              </div>

              {/* Results List */}
              <Command.List className="max-h-[55vh] overflow-y-auto p-2 text-xs space-y-1 custom-scrollbar">
                <Command.Empty className="py-8 text-center text-zinc-500">
                  {t('commandPalette.noResults')}
                </Command.Empty>

                {/* Quick Actions */}
                <Command.Group heading={t('commandPalette.systemActions')} className="text-zinc-500 font-semibold px-2 py-1 text-[11px] font-mono uppercase">
                  <Command.Item
                    onSelect={() => {
                      onClose();
                      onOpenAddAccount();
                    }}
                    className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                  >
                    <div className="flex items-center gap-2.5">
                      <PlusCircle className="w-4 h-4 text-white" />
                      <span className="font-medium text-xs">{t('commandPalette.addAccount')}</span>
                    </div>
                    <span className="text-[10px] text-zinc-500 font-mono">{t('commandPalette.addAccountSubtitle')}</span>
                  </Command.Item>

                  <Command.Item
                    onSelect={() => {
                      onClose();
                      onOpenGenerator();
                    }}
                    className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                  >
                    <div className="flex items-center gap-2.5">
                      <KeyRound className="w-4 h-4 text-white" />
                      <span className="font-medium text-xs">{t('commandPalette.openGenerator')}</span>
                    </div>
                    <span className="text-[10px] text-zinc-500 font-mono">{t('commandPalette.generatorSubtitle')}</span>
                  </Command.Item>

                  <Command.Item
                    onSelect={() => {
                      onClose();
                      onTriggerSync();
                    }}
                    className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                  >
                    <div className="flex items-center gap-2.5">
                      <RefreshCw className="w-4 h-4 text-white" />
                      <span className="font-medium text-xs">{t('commandPalette.syncVault')}</span>
                    </div>
                    <span className="text-[10px] text-zinc-500 font-mono">{t('commandPalette.syncSubtitle')}</span>
                  </Command.Item>

                  {onOpenQrScanner && (
                    <Command.Item
                      onSelect={() => {
                        onClose();
                        onOpenQrScanner();
                      }}
                      className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                    >
                      <div className="flex items-center gap-2.5">
                        <QrCode className="w-4 h-4 text-blue-400" />
                        <span className="font-medium text-xs">{lang === 'en' ? 'Scan QR Code' : 'Escanear Código QR'}</span>
                      </div>
                      <span className="text-[10px] text-zinc-500 font-mono">2FA / Migration</span>
                    </Command.Item>
                  )}

                  {onOpenSecurity && (
                    <Command.Item
                      onSelect={() => {
                        onClose();
                        onOpenSecurity();
                      }}
                      className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                    >
                      <div className="flex items-center gap-2.5">
                        <ShieldCheck className="w-4 h-4 text-emerald-400" />
                        <span className="font-medium text-xs">{t('nav.security')}</span>
                      </div>
                      <span className="text-[10px] text-zinc-500 font-mono">Sessions &amp; Passkeys</span>
                    </Command.Item>
                  )}

                  {onOpenBackup && (
                    <Command.Item
                      onSelect={() => {
                        onClose();
                        onOpenBackup();
                      }}
                      className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                    >
                      <div className="flex items-center gap-2.5">
                        <Download className="w-4 h-4 text-zinc-300" />
                        <span className="font-medium text-xs">{t('nav.backups')}</span>
                      </div>
                      <span className="text-[10px] text-zinc-500 font-mono">Import / Export</span>
                    </Command.Item>
                  )}

                  <Command.Item
                    onSelect={() => {
                      const nextLang = lang === 'es' ? 'en' : 'es';
                      toggleLang();
                      toast.success(
                        nextLang === 'en' ? 'Language switched to English' : 'Idioma cambiado a Español'
                      );
                    }}
                    className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                  >
                    <div className="flex items-center gap-2.5">
                      <Globe className="w-4 h-4 text-emerald-400" />
                      <span className="font-medium text-xs">{t('commandPalette.toggleLanguage')}</span>
                    </div>
                    <span className="text-[10px] text-zinc-500 font-mono">{t('commandPalette.langSubtitle')}</span>
                  </Command.Item>

                  <Command.Item
                    onSelect={() => {
                      onClose();
                      onLockVault();
                    }}
                    className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-300 hover:text-rose-400 hover:bg-rose-500/10 aria-selected:bg-rose-500/10 aria-selected:text-rose-400 cursor-pointer transition-colors"
                  >
                    <div className="flex items-center gap-2.5">
                      <Lock className="w-4 h-4 text-rose-400" />
                      <span className="font-medium text-xs">{t('commandPalette.lockVault')}</span>
                    </div>
                    <span className="text-[10px] text-zinc-500 font-mono">{t('commandPalette.lockSubtitle')}</span>
                  </Command.Item>
                </Command.Group>

                {/* Pinned Accounts */}
                {pinnedItems.length > 0 && (
                  <Command.Group heading={t('nav.pinnedVaults')} className="text-zinc-500 font-semibold px-2 py-1 mt-2 text-[11px] font-mono uppercase">
                    {pinnedItems.map((item) => {
                      const badge = getItemBadgeLabel(item);
                      return (
                        <Command.Item
                          key={item.id}
                          value={`${item.issuer} ${item.name || ''} ${item.account} ${item.login_data?.username || ''} ${(item.login_data?.urls || []).join(' ')} ${item.server_key_data?.host || ''} ${item.type || 'totp'} ${item.tags?.join(' ') || ''} ${item.id}`}
                          onSelect={() => handleCopyAndClose(item)}
                          className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-200 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <BrandIcon issuer={item.issuer} iconUrl={item.icon_url} size={28} className="shrink-0" />
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="font-medium text-xs text-white truncate">
                                  {item.issuer}
                                </span>
                                <Pin className="w-3 h-3 text-zinc-400 shrink-0 rotate-45" />
                              </div>
                              <p className="text-[11px] text-zinc-400 truncate">{item.account}</p>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 font-mono text-xs md:text-sm font-semibold text-white tracking-wider">
                            <span>{badge}</span>
                            <Copy className="w-3 h-3 text-zinc-500" />
                          </div>
                        </Command.Item>
                      );
                    })}
                  </Command.Group>
                )}

                {/* All Accounts */}
                <Command.Group heading={t('nav.allVaults')} className="text-zinc-500 font-semibold px-2 py-1 mt-2 text-[11px] font-mono uppercase">
                  {unpinnedItems.map((item) => {
                    const badge = getItemBadgeLabel(item);
                    return (
                      <Command.Item
                        key={item.id}
                        value={`${item.issuer} ${item.name || ''} ${item.account} ${item.login_data?.username || ''} ${(item.login_data?.urls || []).join(' ')} ${item.server_key_data?.host || ''} ${item.type || 'totp'} ${item.tags?.join(' ') || ''} ${item.id}`}
                        onSelect={() => handleCopyAndClose(item)}
                        className="flex items-center justify-between px-2.5 py-2 rounded-lg text-zinc-200 hover:text-white hover:bg-white/[0.06] aria-selected:bg-white/[0.06] aria-selected:text-white cursor-pointer transition-colors"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <BrandIcon issuer={item.issuer} iconUrl={item.icon_url} size={28} className="shrink-0" />
                          <div className="min-w-0">
                            <span className="font-medium text-xs text-white truncate block">
                              {item.issuer}
                            </span>
                            <p className="text-[11px] text-zinc-400 truncate">{item.account}</p>
                          </div>
                        </div>

                        <div className="flex items-center gap-2 font-mono text-xs md:text-sm font-semibold text-zinc-200 tracking-wider">
                          <span>{badge}</span>
                          <Copy className="w-3 h-3 text-zinc-500" />
                        </div>
                      </Command.Item>
                    );
                  })}
                </Command.Group>
              </Command.List>

              {/* Footer Keyboard Shortcuts Bar */}
              <div className="flex items-center justify-between px-4 py-2 border-t border-white/[0.08] bg-[#08090a] text-[11px] text-zinc-500 font-mono">
                <span>{t('commandPalette.footerNavigate')} <kbd className="px-1 py-0.2 rounded bg-[#16181d] border border-white/[0.08] text-zinc-300">↑</kbd> <kbd className="px-1 py-0.2 rounded bg-[#16181d] border border-white/[0.08] text-zinc-300">↓</kbd></span>
                <span>{t('commandPalette.footerSelect')} <kbd className="px-1.5 py-0.2 rounded bg-[#16181d] border border-white/[0.08] text-white">Enter</kbd></span>
              </div>
            </Command>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
