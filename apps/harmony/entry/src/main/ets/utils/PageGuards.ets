/**
 * 页面决策逻辑（纯函数，无平台依赖，可在 Node 行为测试中直接执行）。
 *
 * struct Index 只做薄接线：所有“能否调用/是否过期/释放哪些会话”的判定都在这里，
 * 测试执行的是与线上相同的判定代码，而非复刻逻辑。
 */

export function normalizeEndpoint(input: string): string {
  return input.trim();
}

/** 输入地址是否偏离已确认的连接目标（P0-5）。未连接时永不判偏离。 */
export function isTargetStale(input: string, confirmed: string): boolean {
  const have: string = normalizeEndpoint(confirmed);
  if (have === '') {
    return false;
  }
  return normalizeEndpoint(input) !== have;
}

export interface TargetEdit {
  stale: boolean;
  installed: boolean;
  message: string;
}

/** 地址编辑后的目标状态：偏离即清完成标志（P0-5）。 */
export function onAddressEdited(input: string, confirmed: string, installed: boolean,
  message: string): TargetEdit {
  const stale: boolean = isTargetStale(input, confirmed);
  return {
    stale: stale,
    installed: stale ? false : installed,
    message: stale ? '' : message
  };
}

export interface ConnectApply {
  accepted: boolean;
  endpoint: string;
  model: string;
  installed: boolean;
}

/**
 * 应用一次连接结果。token 与最新发起不一致说明是乱序迟到结果，返回 null 要求调用方丢弃，
 * 不得覆盖新目标（P0-5）。失败结果同样清掉旧可操作状态。
 */
export function applyConnectResult(token: number, latest: number, ok: boolean,
  requested: string, model: string): ConnectApply | null {
  if (token !== latest) {
    return null;
  }
  if (ok) {
    return { accepted: true, endpoint: requested, model: model, installed: false };
  }
  return { accepted: true, endpoint: '', model: '', installed: false };
}

export interface InstallTarget {
  ok: boolean;
  target: string;
  stale: boolean;
}

/**
 * 安装/签名/续签调用前复核目标（P0-5）。
 * 未连接或偏离都返回 ok=false，调用方必须直接返回，对旧目标调用数为 0。
 */
export function resolveInstallTarget(input: string, confirmed: string): InstallTarget {
  const have: string = normalizeEndpoint(confirmed);
  if (have === '') {
    return { ok: false, target: '', stale: false };
  }
  if (normalizeEndpoint(input) !== have) {
    return { ok: false, target: '', stale: true };
  }
  return { ok: true, target: have, stale: false };
}

/** 缺 appId 时引导先保存（P1-1，OAuth 与服务账号两种模式共用）。 */
export function appIdGuideNeeded(appId: string): boolean {
  return appId.trim() === '';
}

export interface ImportSlots {
  p12: string;
  p7b: string;
  saJson: string;
}

export interface SlotChange {
  slots: ImportSlots;
  release: string[];
}

export function emptySlots(): ImportSlots {
  return { p12: '', p7b: '', saJson: '' };
}

/**
 * 选材只替换对应槽位，返回更新后的槽位与应释放的旧会话路径（P0-1）。
 * 调用方负责对 release 中的每条路径调用 removeMaterial。
 */
export function slotReplaced(slots: ImportSlots, slot: string, path: string): SlotChange {
  const release: string[] = [];
  const next: ImportSlots = { p12: slots.p12, p7b: slots.p7b, saJson: slots.saJson };
  if (slot === 'p12') {
    if (next.p12 !== '') {
      release.push(next.p12);
    }
    next.p12 = path;
  } else if (slot === 'p7b') {
    if (next.p7b !== '') {
      release.push(next.p7b);
    }
    next.p7b = path;
  } else {
    if (next.saJson !== '') {
      release.push(next.saJson);
    }
    next.saJson = path;
  }
  return { slots: next, release: release };
}

/** 导入成功/失败、取消、换页时按会话释放（P0-1）。 */
export function slotsReleased(slots: ImportSlots): SlotChange {
  const release: string[] = [];
  if (slots.p12 !== '') {
    release.push(slots.p12);
  }
  if (slots.p7b !== '') {
    release.push(slots.p7b);
  }
  if (slots.saJson !== '') {
    release.push(slots.saJson);
  }
  return { slots: emptySlots(), release: release };
}
