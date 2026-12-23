import { AbilityConstant, Configuration, ConfigurationConstant, UIAbility, Want } from '@kit.AbilityKit';
import { BusinessError, deviceInfo } from '@kit.BasicServicesKit';
import { display, window } from '@kit.ArkUI';
import { resourceManager } from '@kit.LocalizationKit';
import { hilog } from '@kit.PerformanceAnalysisKit';

const DOMAIN: number = 0x0000;
const TAG: string = 'Yopu';
const THEME_MODE_CHANGED_EVENT: string = 'yopuThemeModeChanged';

export default class EntryAbility extends UIAbility {
  private mainWindow: window.Window | null = null;
  private requestedColorMode: ConfigurationConstant.ColorMode = ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET;
  private readonly onThemeModeChanged = (mode: ConfigurationConstant.ColorMode): void => {
    this.requestedColorMode = mode;
    if (this.mainWindow !== null) {
      this.applySystemBarStyle(this.mainWindow);
    }
  };

  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    AppStorage.setOrCreate('safeTop', 0);
    AppStorage.setOrCreate('safeBottom', 0);
    AppStorage.setOrCreate('safeLeft', 0);
    AppStorage.setOrCreate('safeRight', 0);
    AppStorage.setOrCreate('windowWidthPx', 0);
    AppStorage.setOrCreate('windowHeightPx', 0);
    AppStorage.setOrCreate('systemDark', false);
    try {
      this.context.eventHub.on(THEME_MODE_CHANGED_EVENT, this.onThemeModeChanged);
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'subscribe theme event failed: %{public}s', JSON.stringify(error));
    }
    hilog.info(DOMAIN, TAG, 'Ability onCreate');
  }

  onDestroy(): void {
    try {
      this.context.eventHub.off(THEME_MODE_CHANGED_EVENT, this.onThemeModeChanged);
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'unsubscribe theme event failed: %{public}s', JSON.stringify(error));
    }
    hilog.info(DOMAIN, TAG, 'Ability onDestroy');
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    let mainWindow: window.Window | null = null;
    try {
      mainWindow = windowStage.getMainWindowSync();
      this.mainWindow = mainWindow;
      this.enterFullScreen(mainWindow);
    } catch (error) {
      hilog.error(DOMAIN, TAG, 'getMainWindowSync failed: %{public}s', JSON.stringify(error));
    }

    const loadedWindow: window.Window | null = mainWindow;
    windowStage.loadContent('pages/Index', (err: BusinessError) => {
      if (err.code) {
        hilog.error(DOMAIN, TAG, 'Failed to load content: %{public}s', JSON.stringify(err));
        return;
      }
      if (loadedWindow !== null) {
        this.readInsets(loadedWindow);
        this.applySystemBarStyle(loadedWindow);
      }
      hilog.info(DOMAIN, TAG, 'Content loaded');
    });
  }

  onConfigurationUpdated(config: Configuration): void {
    if (this.mainWindow !== null) {
      AppStorage.setOrCreate('systemDark', this.systemUsesDarkColors(config.colorMode));
      this.applySystemBarStyle(this.mainWindow, config.colorMode);
      this.readInsets(this.mainWindow);
    }
  }

  onWindowStageDestroy(): void {
    this.mainWindow = null;
    hilog.info(DOMAIN, TAG, 'Ability onWindowStageDestroy');
  }

  onForeground(): void {
    if (this.mainWindow !== null) {
      this.applySystemBarStyle(this.mainWindow);
      this.readInsets(this.mainWindow);
    }
    hilog.info(DOMAIN, TAG, 'Ability onForeground');
  }

  onBackground(): void {
    hilog.info(DOMAIN, TAG, 'Ability onBackground');
  }

  private enterFullScreen(win: window.Window): void {
    if (deviceInfo.deviceType !== deviceInfo.DeviceTypes.TYPE_2IN1) {
      try {
        win.setWindowLayoutFullScreen(true).then(() => {
          this.readInsets(win);
        }).catch((error: BusinessError) => {
          hilog.warn(DOMAIN, TAG, 'setWindowLayoutFullScreen failed: %{public}s', JSON.stringify(error));
        });
      } catch (error) {
        hilog.warn(DOMAIN, TAG, 'setWindowLayoutFullScreen unavailable: %{public}s', JSON.stringify(error));
      }
    }
    this.applySystemBarStyle(win);
    this.readInsets(win);
    try {
      win.on('avoidAreaChange', () => {
        this.readInsets(win);
      });
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'avoidAreaChange failed: %{public}s', JSON.stringify(error));
    }
    try {
      const rect = win.getWindowProperties().windowRect;
      AppStorage.setOrCreate('windowWidthPx', rect.width);
      AppStorage.setOrCreate('windowHeightPx', rect.height);
      win.on('windowSizeChange', (size: window.Size) => {
        AppStorage.setOrCreate('windowWidthPx', size.width);
        AppStorage.setOrCreate('windowHeightPx', size.height);
        this.readInsets(win);
      });
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'windowSizeChange failed: %{public}s', JSON.stringify(error));
    }
  }

  private systemUsesDarkColors(configuredMode?: ConfigurationConstant.ColorMode): boolean {
    if (configuredMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK) {
      return true;
    }
    if (configuredMode === ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT) {
      return false;
    }
    try {
      const mode: resourceManager.ColorMode = resourceManager.getSysResourceManager()
        .getConfigurationSync().colorMode;
      return mode === resourceManager.ColorMode.DARK;
    } catch (error) {
      return this.context.config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    }
  }

  private applySystemBarStyle(win: window.Window, configuredMode?: ConfigurationConstant.ColorMode): void {
    if (deviceInfo.deviceType === deviceInfo.DeviceTypes.TYPE_2IN1) {
      return;
    }
    try {
      const forced: boolean = this.requestedColorMode !== ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET;
      const isDark: boolean = forced
        ? this.requestedColorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK
        : this.systemUsesDarkColors(configuredMode);
      const contentColor: string = isDark ? '#FFFFFF' : '#000000';
      // @SuppressWarnings syscap
      win.setWindowSystemBarProperties({
        statusBarColor: '#00000000',
        statusBarContentColor: contentColor,
        navigationBarColor: '#00000000',
        navigationBarContentColor: contentColor,
      }).catch((error: BusinessError) => {
        hilog.warn(DOMAIN, TAG, 'setWindowSystemBarProperties failed: %{public}s', JSON.stringify(error));
      });
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'setWindowSystemBarProperties unavailable: %{public}s', JSON.stringify(error));
    }
  }

  private readInsets(win: window.Window): void {
    let density: number = 1;
    try {
      const d: display.Display = display.getDefaultDisplaySync();
      density = d.densityPixels > 0 ? d.densityPixels : 1;
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'getDefaultDisplaySync failed: %{public}s', JSON.stringify(error));
    }

    let topPx: number = 0;
    let bottomPx: number = 0;
    let leftPx: number = 0;
    let rightPx: number = 0;
    let observed: boolean = false;

    try {
      const system: window.AvoidArea = win.getWindowAvoidArea(window.AvoidAreaType.TYPE_SYSTEM);
      topPx = Math.max(topPx, system.topRect.height);
      bottomPx = Math.max(bottomPx, system.bottomRect.height);
      leftPx = Math.max(leftPx, system.leftRect.width);
      rightPx = Math.max(rightPx, system.rightRect.width);
      observed = true;
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'system inset failed: %{public}s', JSON.stringify(error));
    }
    try {
      const cutout: window.AvoidArea = win.getWindowAvoidArea(window.AvoidAreaType.TYPE_CUTOUT);
      topPx = Math.max(topPx, cutout.topRect.height);
      bottomPx = Math.max(bottomPx, cutout.bottomRect.height);
      leftPx = Math.max(leftPx, cutout.leftRect.width);
      rightPx = Math.max(rightPx, cutout.rightRect.width);
      observed = true;
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'cutout inset failed: %{public}s', JSON.stringify(error));
    }
    try {
      const indicator: window.AvoidArea = win.getWindowAvoidArea(window.AvoidAreaType.TYPE_NAVIGATION_INDICATOR);
      bottomPx = Math.max(bottomPx, indicator.bottomRect.height);
      leftPx = Math.max(leftPx, indicator.leftRect.width);
      rightPx = Math.max(rightPx, indicator.rightRect.width);
      observed = true;
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'navigation indicator inset failed: %{public}s', JSON.stringify(error));
    }

    if (!observed) {
      return;
    }
    AppStorage.setOrCreate('safeTop', topPx / density);
    AppStorage.setOrCreate('safeBottom', bottomPx / density);
    AppStorage.setOrCreate('safeLeft', leftPx / density);
    AppStorage.setOrCreate('safeRight', rightPx / density);
  }
}
