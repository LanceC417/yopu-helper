import { common } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';

export interface PickedMaterial {
  path: string;
  fileName: string;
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

/** 通过系统文件选择器选择一个文件并复制到应用沙箱固定文件名，返回路径与原始文件名。 */
export async function pickMaterial(ctx: common.UIAbilityContext, suffix: string,
  targetName: string): Promise<PickedMaterial | null> {
  const chooser: picker.DocumentViewPicker = new picker.DocumentViewPicker(ctx);
  const uris: string[] = await chooser.select({
    fileSuffixFilters: [suffix],
    maxSelectNumber: 1
  });
  if (uris.length === 0) {
    return null;
  }
  const uri: string = uris[0];
  const fileName: string = extractFileName(uri);
  const dir: string = `${ctx.filesDir}/imported`;
  if (!fs.accessSync(dir)) {
    fs.mkdirSync(dir, true);
  }
  const path: string = `${dir}/${targetName}`;
  if (fs.accessSync(path)) {
    fs.unlinkSync(path);
  }
  fs.copyFileSync(uri, path);
  const size: number = fs.statSync(path).size;
  if (size <= 0) {
    throw new Error('所选文件为空。');
  }
  return { path: path, fileName: fileName };
}

export function removeMaterial(path: string): void {
  try {
    if (fs.accessSync(path)) {
      fs.unlinkSync(path);
    }
  } catch (err) {
    // 文件不存在时忽略
  }
}
