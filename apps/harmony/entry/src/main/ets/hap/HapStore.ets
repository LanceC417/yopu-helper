import { common } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';

export interface HapInfo {
  uri: string;
  path: string;
  fileName: string;
  size: number;
}

function extractFileName(uri: string): string {
  const clean: string = uri.split('?')[0];
  const raw: string = clean.substring(clean.lastIndexOf('/') + 1);
  try {
    return decodeURIComponent(raw);
  } catch (err) {
    return raw;
  }
}

export async function pickHap(ctx: common.UIAbilityContext): Promise<HapInfo | null> {
  const chooser: picker.DocumentViewPicker = new picker.DocumentViewPicker(ctx);
  const uris: string[] = await chooser.select({
    fileSuffixFilters: ['.hap'],
    maxSelectNumber: 1
  });
  if (uris.length === 0) {
    return null;
  }

  const uri: string = uris[0];
  const fileName: string = extractFileName(uri);
  if (!fileName.toLowerCase().endsWith('.hap')) {
    throw new Error('请选择 .hap 文件。');
  }

  const dir: string = `${ctx.filesDir}/hap`;
  if (!fs.accessSync(dir)) {
    fs.mkdirSync(dir, true);
  }
  const safeName: string = fileName.replace(/[\\/]/g, '_');
  const path: string = `${dir}/${safeName}`;
  if (fs.accessSync(path)) {
    fs.unlinkSync(path);
  }
  fs.copyFileSync(uri, path);

  const size: number = fs.statSync(path).size;
  if (size <= 0) {
    throw new Error('HAP 文件为空。');
  }

  const info: HapInfo = {
    uri: uri,
    path: path,
    fileName: fileName,
    size: size
  };
  return info;
}
