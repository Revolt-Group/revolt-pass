import fs from 'node:fs';
import path from 'node:path';
import sharp from 'sharp';
import { build } from 'vite';

const rootDir = process.cwd();
const outDir = path.resolve(rootDir, 'dist-extension');

function assertVersionParity() {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(rootDir, 'package.json'), 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(path.resolve(rootDir, 'extension/manifest.json'), 'utf8'));
  const versionTs = fs.readFileSync(path.resolve(rootDir, 'src/constants/version.ts'), 'utf8');
  const tsMatch = versionTs.match(/APP_VERSION\s*=\s*['"]([^'"]+)['"]/);
  const tsVersion = tsMatch ? tsMatch[1] : '';

  if (pkg.version !== manifest.version || pkg.version !== tsVersion) {
    throw new Error(
      `Version mismatch detected: package.json=${pkg.version}, extension/manifest.json=${manifest.version}, version.ts=${tsVersion}`
    );
  }
}

async function buildExtension() {
  assertVersionParity();
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(outDir, 'icons'), { recursive: true });

  const entries = [
    { name: 'background', entry: path.resolve(rootDir, 'extension/background.ts'), format: 'es' },
    { name: 'popup', entry: path.resolve(rootDir, 'extension/popup.ts'), format: 'es' },
    { name: 'contentScript', entry: path.resolve(rootDir, 'extension/contentScript.ts'), format: 'iife' },
  ];

  for (const item of entries) {
    await build({
      configFile: false,
      root: rootDir,
      publicDir: false,
      build: {
        outDir,
        emptyOutDir: false,
        minify: true,
        target: 'es2022',
        lib: {
          entry: item.entry,
          name: `RevoltPass_${item.name}`,
          formats: [item.format],
          fileName: () => `${item.name}.js`,
        },
        ...(item.format !== 'iife'
          ? {
              rollupOptions: {
                output: {
                  codeSplitting: false,
                },
              },
            }
          : {}),
      },
    });
  }

  fs.copyFileSync(
    path.resolve(rootDir, 'extension/manifest.json'),
    path.join(outDir, 'manifest.json')
  );
  fs.copyFileSync(
    path.resolve(rootDir, 'extension/popup.html'),
    path.join(outDir, 'popup.html')
  );

  const sourceIcon = path.resolve(rootDir, 'public/pwa-512x512.png');
  if (fs.existsSync(sourceIcon)) {
    for (const size of [16, 32, 48, 128]) {
      await sharp(sourceIcon)
        .resize(size, size, { fit: 'contain', background: { r: 8, g: 9, b: 10, alpha: 0 } })
        .png({ compressionLevel: 9 })
        .toFile(path.join(outDir, `icons/icon-${size}.png`));
    }
  }

  process.stdout.write('Revolt Pass MV3 Extension built cleanly to dist-extension/\n');
}

buildExtension().catch((err) => {
  process.stderr.write(`Extension build failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
