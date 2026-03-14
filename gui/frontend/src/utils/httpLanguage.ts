import type { Monaco } from '@monaco-editor/react'

let registered = false

export function registerHttpLanguage(monaco: Monaco) {
  if (registered) return
  registered = true

  monaco.languages.register({ id: 'http' })

  monaco.languages.setMonarchTokensProvider('http', {
    tokenizer: {
      root: [
        [/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s/, 'keyword', '@requestLine'],
        [/^HTTP\/[\d.]+\s+(\d{3})/, 'keyword', '@statusLine'],
        [/^[A-Za-z][\w-]*:/, 'type', '@headerValue'],
        [/^\s*$/, '', '@body'],
      ],

      requestLine: [
        [/HTTP\/[\d.]+/, 'keyword'],
        [/[^\s]+/, 'string'],
        [/\s/, ''],
        [/$/, '', '@pop'],
      ],

      statusLine: [
        [/\d{3}/, 'number'],
        [/.*$/, 'string'],
        [/$/, '', '@pop'],
      ],

      headerValue: [
        [/.*$/, 'string'],
        [/$/, '', '@pop'],
      ],

      body: [
        [/[{[]/, 'delimiter.bracket', '@jsonBody'],
        [/<[!?/]?\w+/, 'tag', '@xmlBody'],
        [/./, 'string'],
      ],

      jsonBody: [
        [/"(?:[^"\\]|\\.)*"/, 'string'],
        [/\b(true|false|null)\b/, 'keyword'],
        [/-?\d+(\.\d+)?([eE][+-]?\d+)?/, 'number'],
        [/[{}[\],:]/, 'delimiter'],
        [/\s+/, ''],
        [/./, 'string'],
      ],

      xmlBody: [
        [/<[!?/]?\w+/, 'tag'],
        [/\w+\s*=/, 'attribute.name'],
        [/"[^"]*"/, 'attribute.value'],
        [/'[^']*'/, 'attribute.value'],
        [/\/?>/, 'tag'],
        [/[^<]+/, 'string'],
      ],
    },
  })
}
