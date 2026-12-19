import { uiMaterial } from '@kit.ArkUI';

/**
 * API 26 沉浸光感。生效前提：module.json5 已配置
 * ohos.arkui.UIMaterial.state = enable；宿主只能是 Navigation 标题栏内的控件
 * 或横向 Tabs 的底部 TabBar，内容卡片继续使用实色面板。
 */
export function immersiveSupported(): boolean {
  try {
    if (!uiMaterial.isImmersiveMaterialSupported()) {
      return false;
    }
    return uiMaterial.getMaterialInfo().state !== uiMaterial.MaterialState.DISABLE;
  } catch (err) {
    return false;
  }
}

export function controlMaterial(): SystemUiMaterial | undefined {
  try {
    if (immersiveSupported()) {
      return new uiMaterial.ImmersiveMaterial({
        style: uiMaterial.ImmersiveStyle.ULTRA_THIN,
        interactive: true,
        lightEffect: {},
        applyShadow: false,
      });
    }
  } catch (err) {
    // 设备不支持时退回实色控件
  }
  return undefined;
}

export function panelMaterial(): SystemUiMaterial | undefined {
  try {
    if (immersiveSupported()) {
      return new uiMaterial.ImmersiveMaterial({
        style: uiMaterial.ImmersiveStyle.REGULAR,
        applyShadow: true,
      });
    }
  } catch (err) {
    // 设备不支持时退回实色菜单
  }
  return undefined;
}

/**
 * 标题栏沉浸材质（Navigation BarStyle.STACK 专用）。
 * 支持时返回 ULTRA_THIN 交互材质；否则返回 undefined，调用方须回退实色
 *（如 surface2），禁止使用 uiMaterial.Material.empty 造成透明穿透。
 */
export function titleMaterial(): SystemUiMaterial | undefined {
  return controlMaterial();
}

/** 外观选择用原生 bindMenu 的弹出层材质，触发器本身不绘制胶囊。 */
export function appearanceMenuMaterial(): SystemUiMaterial | undefined {
  try {
    if (immersiveSupported()) {
      return new uiMaterial.ImmersiveMaterial({ style: uiMaterial.ImmersiveStyle.THICK });
    }
  } catch (err) {
    // 不支持材质的设备保留原生菜单样式。
  }
  return undefined;
}
