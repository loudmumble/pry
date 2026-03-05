export function WebSocketHistory() {
  return (
    <div className="flex flex-col h-full">
      <div className="section-header">WebSocket History</div>
      <div className="flex flex-col h-full">
        {/* Table header */}
        <div className="flex border-b border-burp-border bg-burp-sidebar">
          <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-8">#</div>
          <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-20">Direction</div>
          <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-20">Opcode</div>
          <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-40">Host</div>
          <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium flex-1">Data Preview</div>
          <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-24">Time</div>
        </div>
        <div className="flex-1 flex items-center justify-center text-burp-text-muted text-sm">
          No WebSocket connections captured yet
        </div>
      </div>
    </div>
  )
}
