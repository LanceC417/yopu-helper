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

export class SelectSurface implements AttributeModifier<SelectAttribute> {
  private fallback: ResourceColor;

  constructor(fallback: ResourceColor) {
    this.fallback = fallback;
  }

  applyNormalAttribute(instance: SelectAttribute): void {
    instance.backgroundColor(this.fallback);
    instance.menuSystemMaterial(panelMaterial());
  }
}
