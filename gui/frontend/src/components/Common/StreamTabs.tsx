import { useMemo } from 'react'
import { parseSse, decodeGrpc, decodeProtobuf, isGrpc, isGrpcWebText, type ProtoField } from '../../utils/streams'
import { bodyToBytes } from '../../utils/decodeBody'

function pretty(data: string): string {
  if (!/^\s*[{[]/.test(data)) return data
  try {
    return JSON.stringify(JSON.parse(data), null, 2)
  } catch {
    return data
  }
}

/** Server-sent events: one row per event, in arrival order. */
export function EventsTab({ body }: { body: string }) {
  const events = useMemo(() => parseSse(body), [body])
  if (events.length === 0) {
    return <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">No events in this stream.</div>
  }
  return (
    <div className="h-full overflow-auto bg-burp-bg">
      <table className="w-full text-xs">
        <thead className="sticky top-0 bg-burp-sidebar text-burp-text-muted text-left">
          <tr>
            <th className="px-2 py-1 w-10 font-medium">#</th>
            <th className="px-2 py-1 w-32 font-medium">Event</th>
            <th className="px-2 py-1 w-24 font-medium">ID</th>
            <th className="px-2 py-1 font-medium">Data</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e, i) => (
            <tr key={i} className="border-b border-burp-border/30 align-top">
              <td className="px-2 py-1 text-burp-text-muted font-mono">{i + 1}</td>
              <td className="px-2 py-1 font-mono text-burp-accent">{e.event}</td>
              <td className="px-2 py-1 font-mono text-burp-text-muted break-all">{e.id}</td>
              <td className="px-2 py-1">
                <pre className="font-mono text-burp-text whitespace-pre-wrap break-all select-text">{pretty(e.data)}</pre>
                {e.retry !== null && <span className="text-[10px] text-burp-text-muted">retry {e.retry} ms</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const KIND_LABEL: Record<ProtoField['kind'], string> = {
  varint: 'varint', fixed64: '64-bit', fixed32: '32-bit', string: 'string', bytes: 'bytes', message: 'message',
}

function Fields({ fields, depth }: { fields: ProtoField[]; depth: number }) {
  return (
    <>
      {fields.map((f, i) => (
        <div key={i}>
          <div className="flex items-baseline gap-2 py-0.5 font-mono text-xs" style={{ paddingLeft: depth * 16 }}>
            <span className="text-burp-accent w-8 text-right shrink-0">{f.number}</span>
            <span className="text-burp-text-muted w-16 shrink-0">{KIND_LABEL[f.kind]}</span>
            {f.kind === 'message' ? (
              <span className="text-burp-text-muted">{'{'} {f.children.length} field{f.children.length === 1 ? '' : 's'} {'}'}</span>
            ) : (
              <span className="text-burp-text break-all select-text whitespace-pre-wrap">
                {f.kind === 'string' ? JSON.stringify(f.value) : f.value}
                {f.note && <span className="text-burp-text-muted ml-2">({f.note})</span>}
              </span>
            )}
          </div>
          {f.kind === 'message' && <Fields fields={f.children} depth={depth + 1} />}
        </div>
      ))}
    </>
  )
}

/**
 * gRPC and protobuf bodies decoded without a schema: field numbers, wire types
 * and the most plausible reading of each value.
 */
export function ProtobufTab({ bodyText, bodyBytes, contentType }: { bodyText: string; bodyBytes?: Uint8Array; contentType: string }) {
  const decoded = useMemo(() => {
    let bytes = bodyBytes ?? new TextEncoder().encode(bodyText)
    if (isGrpcWebText(contentType)) bytes = bodyToBytes(bodyText.trim(), 'base64')
    if (isGrpc(contentType)) {
      const grpc = decodeGrpc(bytes)
      if (grpc) return { grpc, plain: null, size: bytes.length }
    }
    return { grpc: null, plain: decodeProtobuf(bytes), size: bytes.length }
  }, [bodyText, bodyBytes, contentType])

  const hint = (
    <p className="px-3 py-1.5 text-[10px] text-burp-text-muted border-b border-burp-border bg-burp-panel">
      Decoded without the .proto schema: field names are unknown, and whether a length-delimited field is text, bytes or a nested message is inferred from its content.
      {!bodyBytes && ' The body was read as text, so non-UTF-8 bytes may not have survived.'}
    </p>
  )

  if (decoded.size === 0) {
    return <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">Empty body.</div>
  }
  if (decoded.grpc) {
    return (
      <div className="h-full overflow-auto bg-burp-bg">
        {hint}
        {decoded.grpc.messages.map((m, i) => (
          <div key={i} className="border-b border-burp-border px-3 py-2">
            <div className="text-[10px] uppercase tracking-wider text-burp-text-muted mb-1">
              Message {i + 1} · {m.length} bytes{m.compressed ? ' · compressed' : ''}
            </div>
            {m.compressed ? (
              <div className="text-xs text-burp-text-muted">Compressed message (see the grpc-encoding header); not decoded.</div>
            ) : m.fields ? (
              m.fields.length > 0 ? <Fields fields={m.fields} depth={0} /> : <div className="text-xs text-burp-text-muted">Empty message.</div>
            ) : (
              <div className="text-xs text-burp-text-muted">Not valid protobuf.</div>
            )}
          </div>
        ))}
        {decoded.grpc.trailing > 0 && (
          <div className="px-3 py-2 text-xs text-burp-text-muted">{decoded.grpc.trailing} trailing bytes do not form a complete message.</div>
        )}
      </div>
    )
  }
  if (!decoded.plain) {
    return <div className="flex items-center justify-center h-full text-burp-text-muted text-sm px-6 text-center">This body is not well-formed protobuf{isGrpc(contentType) ? ' or gRPC framing' : ''}. Use the Hex tab to inspect it.</div>
  }
  return (
    <div className="h-full overflow-auto bg-burp-bg">
      {hint}
      <div className="px-3 py-2"><Fields fields={decoded.plain} depth={0} /></div>
    </div>
  )
}
