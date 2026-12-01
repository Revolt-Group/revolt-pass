import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import { build } from 'vite';

const rootDir = process.cwd();
const outDir = path.resolve(rootDir, 'dist-cli');
const outFile = path.join(outDir, 'rpctl.mjs');

const nodeExternals = new Set([
  ...builtinModules,
  ...builtinModules.map((mod) => `node:${mod}`),
]);

async function buildCli() {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  await build({
    configFile: false,
    root: rootDir,
    publicDir: false,
    ssr: {
      noExternal: true,
    },
    build: {
      outDir,
      emptyOutDir: false,
      minify: false,
      target: 'node20',
      ssr: path.resolve(rootDir, 'cli/rpctl.ts'),
      rollupOptions: {
        external: (id) => nodeExternals.has(id) || id.startsWith('node:'),
        output: {
          format: 'es',
          entryFileNames: 'rpctl.mjs',
          codeSplitting: false,
        },
      },
    },
  });

  const compiled = fs.readFileSync(outFile, 'utf8');
  if (!compiled.startsWith('#!/usr/bin/env node')) {
    fs.writeFileSync(outFile, `#!/usr/bin/env node\n${compiled}`, 'utf8');
  }

  if (process.platform !== 'win32') {
    fs.chmodSync(outFile, 0o755);
  }

  process.stdout.write('Revolt Pass CLI (rpctl) built cleanly to dist-cli/rpctl.mjs\n');
}

buildCli().catch((err) => {
  process.stderr.write(`CLI build failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
