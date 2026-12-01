/**
 * Pure CLI argument parser & usage documentation for `rpctl` (Milestone v2.6.0 / ADR-021).
 * Runtime-agnostic (zero Node.js dependencies) for strict type safety and unit testability.
 */

import { APP_VERSION, VERSION_NAME } from '../../constants/version.ts';

export type CliCommand =
  | 'unlock'
  | 'lock'
  | 'status'
  | 'sync'
  | 'list'
  | 'get'
  | 'share'
  | 'run'
  | 'ssh-agent'
  | 'help'
  | 'version';

export interface ParsedCliArgs {
  command: CliCommand;
  positionals: string[];
  commandArgs: string[]; // Arguments after `--` (used by `rpctl run -- <cmd> [args...]`)
  flags: {
    instance?: string;
    username?: string;
    passwordStdin: boolean;
    ttl?: number;
    revoke: boolean;
    type?: string;
    folder?: string;
    shared: boolean;
    json: boolean;
    raw: boolean;
    totp: boolean;
    field?: string;
    clipTtl?: number;
    to?: string;
    permissions?: 'read' | 'write';
    env: string[];
    envFile?: string;
    mask: boolean;
    socket?: string;
    confirm: boolean;
    help: boolean;
    version: boolean;
  };
}

const VALID_COMMANDS = new Set<CliCommand>([
  'unlock',
  'lock',
  'status',
  'sync',
  'list',
  'get',
  'share',
  'run',
  'ssh-agent',
  'help',
  'version',
]);

function parsePositiveNumber(raw: string, flagName: string): number {
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid value for ${flagName}: expected a positive number, received "${raw}".`);
  }
  return parsed;
}

/**
 * Parses CLI argv tokens (excluding node binary and script path) into a structured object.
 */
export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const flags: ParsedCliArgs['flags'] = {
    passwordStdin: false,
    revoke: false,
    shared: false,
    json: false,
    raw: false,
    totp: false,
    env: [],
    mask: false,
    confirm: false,
    help: false,
    version: false,
  };

  const dashDashIdx = argv.indexOf('--');
  const cliTokens = dashDashIdx === -1 ? [...argv] : argv.slice(0, dashDashIdx);
  const commandArgs = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const positionals: string[] = [];

  for (let i = 0; i < cliTokens.length; i++) {
    const token = cliTokens[i];

    if (token === '-h' || token === '--help') {
      flags.help = true;
      continue;
    }
    if (token === '-v' || token === '--version') {
      flags.version = true;
      continue;
    }
    if (token === '--password-stdin') {
      flags.passwordStdin = true;
      continue;
    }
    if (token === '--revoke') {
      flags.revoke = true;
      continue;
    }
    if (token === '--shared') {
      flags.shared = true;
      continue;
    }
    if (token === '--json') {
      flags.json = true;
      continue;
    }
    if (token === '--raw') {
      flags.raw = true;
      continue;
    }
    if (token === '--totp') {
      flags.totp = true;
      continue;
    }
    if (token === '--mask') {
      flags.mask = true;
      continue;
    }
    if (token === '--confirm') {
      flags.confirm = true;
      continue;
    }

    const takeValue = (flagName: string): string => {
      const next = cliTokens[i + 1];
      if (next === undefined || next.startsWith('--')) {
        throw new Error(`Missing value for flag ${flagName}.`);
      }
      i += 1;
      return next;
    };

    if (token === '--instance' || token.startsWith('--instance=')) {
      flags.instance = token.includes('=') ? token.slice('--instance='.length) : takeValue('--instance');
      continue;
    }
    if (token === '--username' || token === '-u' || token.startsWith('--username=')) {
      flags.username = token.includes('=') ? token.slice('--username='.length) : takeValue('--username');
      continue;
    }
    if (token === '--ttl' || token.startsWith('--ttl=')) {
      const val = token.includes('=') ? token.slice('--ttl='.length) : takeValue('--ttl');
      flags.ttl = parsePositiveNumber(val, '--ttl');
      continue;
    }
    if (token === '--type' || token.startsWith('--type=')) {
      flags.type = token.includes('=') ? token.slice('--type='.length) : takeValue('--type');
      continue;
    }
    if (token === '--folder' || token.startsWith('--folder=')) {
      flags.folder = token.includes('=') ? token.slice('--folder='.length) : takeValue('--folder');
      continue;
    }
    if (token === '--field' || token === '-f' || token.startsWith('--field=')) {
      flags.field = token.includes('=') ? token.slice('--field='.length) : takeValue('--field');
      continue;
    }
    if (token === '--clip-ttl' || token.startsWith('--clip-ttl=')) {
      const val = token.includes('=') ? token.slice('--clip-ttl='.length) : takeValue('--clip-ttl');
      flags.clipTtl = parsePositiveNumber(val, '--clip-ttl');
      continue;
    }
    if (token === '--to' || token.startsWith('--to=')) {
      flags.to = token.includes('=') ? token.slice('--to='.length) : takeValue('--to');
      continue;
    }
    if (token === '--permissions' || token.startsWith('--permissions=')) {
      const val = token.includes('=') ? token.slice('--permissions='.length) : takeValue('--permissions');
      if (val !== 'read' && val !== 'write') {
        throw new Error(`Invalid value for --permissions: expected "read" or "write", received "${val}".`);
      }
      flags.permissions = val;
      continue;
    }
    if (token === '--env' || token === '-e' || token.startsWith('--env=')) {
      const val = token.includes('=') ? token.slice('--env='.length) : takeValue('--env');
      flags.env.push(val);
      continue;
    }
    if (token === '--env-file' || token.startsWith('--env-file=')) {
      flags.envFile = token.includes('=') ? token.slice('--env-file='.length) : takeValue('--env-file');
      continue;
    }
    if (token === '--socket' || token.startsWith('--socket=')) {
      flags.socket = token.includes('=') ? token.slice('--socket='.length) : takeValue('--socket');
      continue;
    }

    if (token.startsWith('-')) {
      throw new Error(`Unknown option: ${token}`);
    }

    positionals.push(token);
  }

  if (flags.version && positionals.length === 0) {
    return { command: 'version', positionals: [], commandArgs, flags };
  }

  if (flags.help || positionals.length === 0) {
    return { command: 'help', positionals, commandArgs, flags };
  }

  const rawCommand = positionals[0].toLowerCase() as CliCommand;
  if (!VALID_COMMANDS.has(rawCommand)) {
    throw new Error(`Unknown command "${positionals[0]}". Run "rpctl --help" for usage.`);
  }

  return {
    command: rawCommand,
    positionals: positionals.slice(1),
    commandArgs,
    flags,
  };
}

export function formatCliVersion(): string {
  return `Revolt Pass CLI (rpctl) ${VERSION_NAME} (${APP_VERSION})`;
}

export function formatCliHelp(): string {
  return [
    `${formatCliVersion()}`,
    'Zero-Knowledge CLI, Ephemeral Env Injector & OpenSSH Agent (ADR-021)',
    '',
    'Usage:',
    '  rpctl <command> [options]',
    '',
    'Commands:',
    '  unlock [options]                    Authenticate via ADR-020 ZK verifier and unlock into OS Keychain',
    '  lock [--revoke]                     Lock session and purge ephemeral key from OS Keychain',
    '  status [--json]                     Display current vault, sync, and OS Keychain session status',
    '  sync [--json]                       Bidirectional Zero-Knowledge sync with Cloudflare D1',
    '  list [--type <t>] [--folder <f>]    List active vault items and decrypted E2EE folders',
    '  get <item> [--raw|--totp]           Copy secret/TOTP (45s auto-clear) or print raw value',
    '  share <item> --to <@user>           Share an item E2EE via ECDH P-384 (ADR-014)',
    '  run [options] -- <cmd> [args...]    Inject rp:// secrets into child process memory (zero .env on disk)',
    '  ssh-agent <start|status|list-keys>  Expose server_key items via local OpenSSH Agent socket',
    '',
    'Common Options:',
    '  --instance <url>        Revolt Pass HTTPS instance URL (or localhost for dev)',
    '  --username <user>       Account username',
    '  --password-stdin        Read master password from stdin (for scripts/CI)',
    '  --ttl <minutes>         Ephemeral session / SSH agent auto-lock TTL (default: 30 / 15)',
    '  --raw                   Output raw secret/TOTP to stdout (no clipboard)',
    '  --totp                  Force RFC 6238 TOTP code generation',
    '  --field <name>          Extract specific field (password, username, totp, api_token, private_key, custom:<k>)',
    '  --clip-ttl <seconds>    Clipboard auto-clear timeout in seconds (default: 45)',
    '  --env <KEY=rp://...>    Inject an extra secret reference for `rpctl run` (repeatable)',
    '  --env-file <path>       Read-only template file of `KEY=rp://...` references for `rpctl run`',
    '  --mask                  Redact resolved secret values from piped child stdout/stderr',
    '  --socket <path>         Custom IPC socket / Windows Named Pipe for `rpctl ssh-agent`',
    '  --confirm               Require interactive confirmation before SSH signing',
    '  --json                  Machine-readable JSON output',
    '  -v, --version           Print version',
    '  -h, --help              Show this help message',
    '',
    'Examples:',
    '  rpctl unlock --instance https://pass.revoltgroup.com.ar --username alice',
    '  rpctl get github --totp',
    '  rpctl get aws --raw',
    '  DATABASE_URL="rp://prod-db/password" rpctl run -- npm start',
    '  rpctl ssh-agent start --ttl 15',
  ].join('\n');
}
