/**
 * Revolt Pass - Zero-Knowledge ECDH Item Sharing Modal (Milestone v2.5 / ADR-014)
 *
 * Allows a user to share an individual VaultItem with another Revolt Pass user:
 * 1. Resolves recipient's ECDH P-384 public key and displays its SHA-256 fingerprint
 *    for out-of-band verification (mitigating VEC-NEW-01 Key Substitution Attack).
 * 2. Lets the owner select 'read' or 'write' permissions.
 * 3. Performs client-side ECDH + HKDF-SHA256 + AES-256-GCM wrapping before uploading.
 */

import React, { useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  X,
  Share2,
  ShieldCheck,
  KeyRound,
  Lock,
  CheckCircle2,
  AlertTriangle,
  Search,
  Eye,
  Edit3,
} from 'lucide-react';
import type {
  VaultItem,
  LocalUserConfig,
  SharedItemPermission,
} from '../types/vault.ts';
import {
  fetchRecipientPublicKey,
  shareVaultItemWithUser,
} from '../lib/sync/sharingClient.ts';
import { useTranslation } from '../i18n/index.ts';

export interface ShareItemModalProps {
  isOpen: boolean;
  item: VaultItem | null;
  userConfig: LocalUserConfig | null;
  masterKey: CryptoKey | null;
  onClose: () => void;
  onSharedSuccess?: (recipientUsername: string) => void;
  onUserConfigUpdated?: (config: LocalUserConfig) => void;
}

export const ShareItemModal: React.FC<ShareItemModalProps> = ({
  isOpen,
  item,
  userConfig,
  masterKey,
  onClose,
  onSharedSuccess,
  onUserConfigUpdated,
}) => {
  const { lang } = useTranslation();
  const isEn = lang === 'en';

  const [recipientInput, setRecipientInput] = useState('');
  const [permissions, setPermissions] = useState<SharedItemPermission>('read');
  const [isLookingUp, setIsLookingUp] = useState(false);
  const [isSharing, setIsSharing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sharedDone, setSharedDone] = useState(false);

  const [verifiedRecipient, setVerifiedRecipient] = useState<{
    username: string;
    publicKeySpki: string;
    fingerprint: string;
  } | null>(null);

  const handleClose = () => {
    setRecipientInput('');
    setPermissions('read');
    setError(null);
    setSharedDone(false);
    setVerifiedRecipient(null);
    onClose();
  };

  if (!item) return null;

  const itemTitle =
    item.name || item.note_data?.title || item.issuer || (isEn ? 'Secret Item' : 'Secreto');

  const handleLookupRecipient = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!userConfig || !recipientInput.trim()) return;

    setIsLookingUp(true);
    setError(null);
    setVerifiedRecipient(null);

    try {
      const info = await fetchRecipientPublicKey(userConfig, recipientInput);
      setVerifiedRecipient({
        username: info.username,
        publicKeySpki: info.publicKeySpki,
        fingerprint: info.fingerprint,
      });
    } catch (err: unknown) {
      setError(
        err instanceof Error
          ? err.message
          : isEn
            ? 'Could not verify recipient ECDH public key'
            : 'No se pudo verificar la clave pública ECDH del destinatario'
      );
    } finally {
      setIsLookingUp(false);
    }
  };

  const handleConfirmShare = async () => {
    if (!userConfig || !masterKey) {
      setError(
        isEn
          ? 'Active cloud session required to share items between accounts.'
          : 'Se requiere una sesión sincronizada activa para compartir ítems entre cuentas.'
      );
      return;
    }

    if (!verifiedRecipient) {
      setError(
        isEn
          ? 'Please verify the recipient ECDH public key fingerprint before sharing.'
          : 'Por favor verifica primero la huella de clave pública ECDH del destinatario antes de compartir.'
      );
      return;
    }

    const targetUsername = verifiedRecipient.username;

    setIsSharing(true);
    setError(null);

    try {
      const res = await shareVaultItemWithUser({
        userConfig,
        item,
        recipientUsername: targetUsername,
        recipientPublicKeySpki: verifiedRecipient?.publicKeySpki,
        permissions,
        masterKey,
      });

      if (onUserConfigUpdated) {
        onUserConfigUpdated(res.updatedConfig);
      }
      setSharedDone(true);
      if (onSharedSuccess) {
        onSharedSuccess(res.recipientUsername);
      }
    } catch (err: unknown) {
      setError(
        err instanceof Error
          ? err.message
          : isEn
            ? 'Failed to share item'
            : 'Error al compartir el ítem'
      );
    } finally {
      setIsSharing(false);
    }
  };

  return (
    <Dialog.Root open={isOpen} onOpenChange={(open) => !open && handleClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm animate-fade-in" />
        <Dialog.Content className="fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 z-50 w-[calc(100vw-1.5rem)] sm:w-full max-w-md rounded-2xl border border-zinc-800 bg-zinc-950 p-5 sm:p-6 shadow-2xl max-h-[90dvh] overflow-y-auto focus:outline-none">
          {/* Header */}
          <div className="flex items-center justify-between border-b border-zinc-800/80 pb-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/10 border border-indigo-500/30 text-indigo-400">
                <Share2 className="h-5 w-5" />
              </div>
              <div>
                <Dialog.Title className="text-base font-bold text-zinc-100">
                  {isEn ? 'Zero-Knowledge Share (ECDH P-384)' : 'Compartir Secreto (ECDH P-384)'}
                </Dialog.Title>
                <Dialog.Description className="text-xs text-zinc-400 truncate max-w-[240px]">
                  {itemTitle} {item.account ? `· ${item.account}` : ''}
                </Dialog.Description>
              </div>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200 transition-colors"
                aria-label={isEn ? 'Close' : 'Cerrar'}
              >
                <X className="h-5 w-5" />
              </button>
            </Dialog.Close>
          </div>

          {sharedDone ? (
            <div className="py-6 text-center space-y-4">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
                <CheckCircle2 className="h-6 w-6" />
              </div>
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-zinc-100">
                  {isEn
                    ? `Shared encrypted with @${verifiedRecipient?.username || recipientInput}`
                    : `Compartido cifrado con @${verifiedRecipient?.username || recipientInput}`}
                </h3>
                <p className="text-xs text-zinc-400">
                  {isEn
                    ? 'The item key was encapsulated with ECDH P-384 + HKDF-SHA256. Cloudflare D1 never sees the plaintext.'
                    : 'La clave del ítem fue encapsulada con ECDH P-384 + HKDF-SHA256. Cloudflare D1 jamás conoce el contenido.'}
                </p>
              </div>
              <button
                type="button"
                onClick={handleClose}
                className="w-full rounded-xl bg-indigo-600 hover:bg-indigo-500 px-4 py-2.5 text-xs font-semibold text-white transition-colors"
              >
                {isEn ? 'Done' : 'Entendido'}
              </button>
            </div>
          ) : (
            <div className="mt-4 space-y-4">
              {/* Zero-Knowledge Info Banner */}
              <div className="rounded-xl border border-indigo-500/20 bg-indigo-950/20 p-3 flex items-start gap-2.5">
                <ShieldCheck className="h-4 w-4 text-indigo-400 shrink-0 mt-0.5" />
                <p className="text-[11px] text-indigo-200/90 leading-relaxed">
                  {isEn
                    ? 'End-to-End Encrypted via NIST P-384 ECDH + AES-256-GCM. Only the recipient private key can unwrap this secret.'
                    : 'Cifrado de extremo a extremo vía ECDH NIST P-384 + AES-256-GCM. Solo la clave privada del destinatario puede abrir este secreto.'}
                </p>
              </div>

              {/* Recipient Username Input */}
              <form onSubmit={handleLookupRecipient} className="space-y-1.5">
                <label
                  htmlFor="share-recipient-input"
                  className="block text-xs font-medium text-zinc-300"
                >
                  {isEn ? 'Recipient Username' : 'Usuario destinatario'}
                </label>
                <div className="flex gap-2">
                  <input
                    id="share-recipient-input"
                    type="text"
                    value={recipientInput}
                    onChange={(e) => {
                      setRecipientInput(e.target.value);
                      setVerifiedRecipient(null);
                      setError(null);
                    }}
                    placeholder={isEn ? 'e.g. bruno' : 'ej. bruno'}
                    className="flex-1 rounded-xl border border-zinc-800 bg-zinc-900/90 px-3.5 py-2 text-sm text-zinc-100 placeholder-zinc-500 focus:border-indigo-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={isLookingUp || !recipientInput.trim()}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 disabled:opacity-50 px-3 py-2 text-xs font-medium text-zinc-200 transition-colors shrink-0"
                  >
                    <Search className="h-3.5 w-3.5 text-indigo-400" />
                    {isLookingUp
                      ? isEn
                        ? 'Checking...'
                        : 'Verificando...'
                      : isEn
                        ? 'Verify Key'
                        : 'Verificar Clave'}
                  </button>
                </div>
                {recipientInput.trim() && !verifiedRecipient && !isLookingUp && (
                  <p className="text-[11px] text-amber-400/90">
                    {isEn
                      ? 'Press Enter or click "Verify Key" to confirm the recipient public key fingerprint.'
                      : 'Presiona Enter o haz clic en "Verificar Clave" para confirmar la huella pública del destinatario.'}
                  </p>
                )}
              </form>

              {/* ECDH Public Key Fingerprint Verification Box (VEC-NEW-01 Mitigation) */}
              {verifiedRecipient && (
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-3 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                      <KeyRound className="h-3.5 w-3.5" />
                      @{verifiedRecipient.username}
                    </span>
                    <span className="text-[10px] uppercase tracking-wider px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 font-semibold">
                      ECDH P-384
                    </span>
                  </div>
                  <p className="text-[11px] text-zinc-400">
                    {isEn
                      ? 'Public Key Fingerprint (SHA-256) — verify out-of-band for critical secrets:'
                      : 'Huella de Clave Pública (SHA-256) — verifica con el destinatario para secretos críticos:'}
                  </p>
                  <div className="rounded-lg bg-zinc-950/90 border border-zinc-800 px-2.5 py-1.5 font-mono text-[11px] text-emerald-400 tracking-wider break-all select-all">
                    {verifiedRecipient.fingerprint}
                  </div>
                </div>
              )}

              {/* Permissions Selector */}
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  {isEn ? 'Access Permissions' : 'Permisos de acceso'}
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => setPermissions('read')}
                    className={`flex items-center gap-2 rounded-xl border p-2.5 text-left transition-all ${
                      permissions === 'read'
                        ? 'border-indigo-500 bg-indigo-500/15 text-indigo-200'
                        : 'border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:border-zinc-700'
                    }`}
                  >
                    <Eye className="h-4 w-4 shrink-0 text-indigo-400" />
                    <div>
                      <div className="text-xs font-semibold">
                        {isEn ? 'Read only' : 'Solo lectura'}
                      </div>
                      <div className="text-[10px] opacity-75">
                        {isEn ? 'Can view & copy' : 'Ver y copiar'}
                      </div>
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setPermissions('write')}
                    className={`flex items-center gap-2 rounded-xl border p-2.5 text-left transition-all ${
                      permissions === 'write'
                        ? 'border-indigo-500 bg-indigo-500/15 text-indigo-200'
                        : 'border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:border-zinc-700'
                    }`}
                  >
                    <Edit3 className="h-4 w-4 shrink-0 text-indigo-400" />
                    <div>
                      <div className="text-xs font-semibold">
                        {isEn ? 'Read & Write' : 'Lectura y escritura'}
                      </div>
                      <div className="text-[10px] opacity-75">
                        {isEn ? 'Can update secret' : 'Puede actualizar'}
                      </div>
                    </div>
                  </button>
                </div>
              </div>

              {error && (
                <div className="rounded-xl border border-rose-500/30 bg-rose-950/30 p-3 flex items-start gap-2 text-xs text-rose-300">
                  <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              {/* Actions */}
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-zinc-800/80">
                <button
                  type="button"
                  onClick={handleClose}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-4 py-2 text-xs font-medium text-zinc-300 transition-colors"
                >
                  {isEn ? 'Cancel' : 'Cancelar'}
                </button>
                <button
                  type="button"
                  onClick={handleConfirmShare}
                  disabled={isSharing || !verifiedRecipient}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-indigo-600/20 transition-all"
                >
                  <Lock className="h-3.5 w-3.5" />
                  {isSharing
                    ? isEn
                      ? 'Encrypting & Sharing...'
                      : 'Cifrando y compartiendo...'
                    : isEn
                      ? 'Share Securely'
                      : 'Compartir de forma segura'}
                </button>
              </div>
            </div>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
};
