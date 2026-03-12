// Provide safe mocks for Wails runtime so the app doesn't crash on boot
// if the Go backend is slow to inject window.runtime

const noop = () => {};

export function safeEventsOn(eventName: string, callback: (...args: unknown[]) => void) {
  if (typeof window !== 'undefined' && 'runtime' in window && (window as Record<string, unknown>).runtime) {
    import('../wailsjs/runtime/runtime').then((runtime) => {
      runtime.EventsOn(eventName, callback);
    }).catch(console.error);
    
    return () => {
      // Return a cleanup function
      if (typeof window !== 'undefined' && 'runtime' in window && (window as Record<string, unknown>).runtime) {
        import('../wailsjs/runtime/runtime').then((runtime) => {
          runtime.EventsOff(eventName);
        }).catch(console.error);
      }
    };
  }
  
  console.warn(`Wails runtime missing. Mocking event listener for ${eventName}`);
  return noop;
}
