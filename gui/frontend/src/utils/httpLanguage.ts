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
        [/<[!?/]?\w+/, 'tag', '@htmlBody'],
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

      htmlBody: [
        // Tags
        [/<\/?[\w-]+/, 'tag'],
        [/\/?>/, 'tag'],
        // Attributes
        [/[\w-]+(?=\s*=)/, 'attribute.name'],
        [/=/, 'delimiter'],
        [/"[^"]*"/, 'attribute.value'],
        [/'[^']*'/, 'attribute.value'],
        // Embedded CSS
        [/<style[\s>]/, 'tag', '@cssBlock'],
        // Embedded JS
        [/<script[\s>]/, 'tag', '@jsBlock'],
        // Comments
        [/<!--/, 'comment', '@htmlComment'],
        // Entities
        [/&[\w#]+;/, 'string.escape'],
        // Text content
        [/[^<&]+/, 'string'],
      ],

      htmlComment: [
        [/-->/, 'comment', '@pop'],
        [/./, 'comment'],
      ],

      cssBlock: [
        [/<\/style>/, 'tag', '@pop'],
        [/[\w-]+(?=\s*:)/, 'attribute.name'],
        [/:/, 'delimiter'],
        [/#[\da-fA-F]+/, 'number.hex'],
        [/\d+(\.\d+)?(px|em|rem|%|vh|vw)?/, 'number'],
        [/"[^"]*"/, 'string'],
        [/'[^']*'/, 'string'],
        [/[{}();,]/, 'delimiter'],
        [/./, ''],
      ],

      jsBlock: [
        [/<\/script>/, 'tag', '@pop'],
        [/"(?:[^"\\]|\\.)*"/, 'string'],
        [/'(?:[^'\\]|\\.)*'/, 'string'],
        [/`(?:[^`\\]|\\.)*`/, 'string'],
        [/\/\/.*$/, 'comment'],
        [/\b(function|var|let|const|return|if|else|for|while|class|new|this|true|false|null|undefined)\b/, 'keyword'],
        [/\d+(\.\d+)?/, 'number'],
        [/[{}()\[\];,.]/, 'delimiter'],
        [/./, ''],
      ],
    },
  })
}
