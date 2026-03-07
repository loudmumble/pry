// Provide safe mocks for Wails runtime so the app doesn't crash on boot
// if the Go backend is slow to inject window.runtime

const noop = () => {};

export function safeEventsOn(eventName: string, callback: any) {
  if (typeof window !== 'undefined' && (window as any).runtime?.EventsOnMultiple) {
    import('../wailsjs/runtime/runtime').then((runtime) => {
      runtime.EventsOn(eventName, callback);
    }).catch(console.error);
    
    return () => {
      // Return a cleanup function
      if (typeof window !== 'undefined' && (window as any).runtime?.EventsOff) {
        import('../wailsjs/runtime/runtime').then((runtime) => {
          runtime.EventsOff(eventName);
        }).catch(console.error);
      }
    };
  }
  
  console.warn(`Wails runtime missing. Mocking event listener for ${eventName}`);
  return noop;
}
