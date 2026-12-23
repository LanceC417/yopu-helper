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

function sanitizeSegment(name: string): string {
  const clean: string = name.replace(/[\\/]/g, '_').trim();
  return clean === '' ? 'material' : clean;
}

function readDirNames(dir: string): string[] {
  try {
    const names: string[] = fs.listFileSync(dir);
    return names !== undefined && names !== null ? names : [];
  } catch (err) {
    return [];
  }
}

function removeDirIfEmpty(dir: string): void {
  try {
    if (!fs.accessSync(dir)) {
      return;
    }
    if (readDirNames(dir).length !== 0) {
      return;
    }
    fs.rmdirSync(dir);
  } catch (err) {
    // 清理临时目录失败不阻断主流程
  }
}

function removeFileIfExists(path: string): void {
  try {
    if (fs.accessSync(path)) {
      fs.unlinkSync(path);
    }
  } catch (err) {
    // 文件不存在时忽略
  }
}

let pickSequence: number = 0;

/** 清理 imported 下残留的 tmp-* 暂存目录（启动/下次选择时恢复）。 */
export function cleanupStaleImports(ctx: common.UIAbilityContext): void {
  const root: string = `${ctx.filesDir}/imported`;
  let names: string[] = [];
  try {
    if (!fs.accessSync(root)) {
      return;
    }
    names = readDirNames(root);
  } catch (err) {
    return;
  }
  for (let i = 0; i < names.length; i++) {
    const name: string = names[i];
    if (!name.startsWith('tmp-')) {
      continue;
    }
    const dir: string = `${root}/${name}`;
    try {
      const inner: string[] = readDirNames(dir);
      for (let j = 0; j < inner.length; j++) {
        removeFileIfExists(`${dir}/${inner[j]}`);
      }
      removeDirIfEmpty(dir);
    } catch (err) {
      // 单个残留目录清理失败不影响其他
    }
  }
}

/** 通过系统文件选择器选择一个文件并复制到应用沙箱唯一临时目录，返回路径与原始文件名。 */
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
  const safe: string = sanitizeSegment(targetName);
  const stamp: number = Date.now();
  pickSequence += 1;
  const rand: number = Math.floor(Math.random() * 1000000);
  // P0-1：每次选取使用独立会话目录，选材只替换对应槽位；绝不在此清掉其他槽位或服务账号暂存。
  const dir: string = `${ctx.filesDir}/imported/tmp-${stamp}-${rand}-${pickSequence}`;
  const path: string = `${dir}/${safe}`;
  try {
    fs.mkdirSync(dir, true);
    fs.copyFileSync(uri, path);
    const size: number = fs.statSync(path).size;
    if (size <= 0) {
      throw new Error('所选文件为空。');
    }
  } catch (err) {
    // 复制失败只清理本次新建的与会话目录，不影响已选的其他材料。
    removeFileIfExists(path);
    removeDirIfEmpty(dir);
    throw err as Error;
  }
  return { path: path, fileName: fileName };
}

export function removeMaterial(path: string): void {
  try {
    const slash: number = path.lastIndexOf('/');
    const parent: string = slash > 0 ? path.substring(0, slash) : '';
    removeFileIfExists(path);
    if (parent !== '' && parent.endsWith('imported') === false) {
      const base: string = parent.substring(parent.lastIndexOf('/') + 1);
      if (base.startsWith('tmp-')) {
        removeDirIfEmpty(parent);
      }
    }
  } catch (err) {
    // 文件不存在时忽略
  }
}
