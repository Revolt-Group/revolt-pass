import fs from 'node:fs';
import path from 'node:path';
import { build } from 'vite';

const rootDir = process.cwd();
const outDir = path.resolve(rootDir, 'dist-extension');

async function buildExtension() {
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

  const iconMappings = [
    ['public/pwa-192x192.png', 'icons/icon-192.png'],
    ['public/pwa-512x512.png', 'icons/icon-512.png'],
  ];
  for (const [srcRel, destRel] of iconMappings) {
    const srcPath = path.resolve(rootDir, srcRel);
    if (fs.existsSync(srcPath)) {
      fs.copyFileSync(srcPath, path.join(outDir, destRel));
    }
  }

  process.stdout.write('Revolt Pass MV3 Extension built cleanly to dist-extension/\n');
}

buildExtension().catch((err) => {
  process.stderr.write(`Extension build failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
