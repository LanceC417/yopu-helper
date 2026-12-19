// The splash is an animation, never a gate for device discovery or cloud/auth I/O.
export interface SplashTimers {
  setTimeout(callback: () => void, delay: number): number;
  clearTimeout(handle: number): void;
}
export function scheduleDesktopSplash(timers: SplashTimers, fade: () => void, hide: () => void): () => void {
  let hideHandle: number | undefined;
  const holdHandle = timers.setTimeout(() => {
    fade();
    hideHandle = timers.setTimeout(hide, 280);
  }, 1000);
  return () => {
    timers.clearTimeout(holdHandle);
    if (hideHandle !== undefined) timers.clearTimeout(hideHandle);
  };
}
