import type { Monaco } from '@monaco-editor/react'

let registered = false

export function registerHttpLanguage(monaco: Monaco) {
  if (registered) return
  registered = true

  monaco.languages.register({ id: 'http' })

  monaco.languages.setMonarchTokensProvider('http', {
    tokenizer: {
      // The head is tokenized one whole line at a time, with no per-line state,
      // so a header with an empty value or trailing spaces cannot leave the
      // tokenizer stuck in the wrong state for the lines that follow.
      root: [
        [/^([A-Z][A-Z-]*)(\s+)(\S+)(\s+)(HTTP\/[\d.]+)(\s*)$/, ['keyword', '', 'string', '', 'keyword', '']],
        [/^(HTTP\/[\d.]+)(\s+)(\d{3})(.*)$/, ['keyword', '', 'number', 'string']],
        [/^([A-Z][A-Z-]*)(\s+)(.*)$/, ['keyword', '', 'string']],
        [/^([^\s:]+:)(.*)$/, ['type', 'string']],
        [/^\s*$/, '', '@body'],
        [/.+$/, 'string'],
      ],

      // First non-blank characters of the body pick its highlighting.
      body: [
        [/^\s*$/, ''],
        [/(?=\s*[{[])/, { token: '', switchTo: '@jsonBody' }],
        [/(?=\s*<)/, { token: '', switchTo: '@htmlBody' }],
        [/(?=.)/, { token: '', switchTo: '@textBody' }],
      ],

      textBody: [
        [/.+$/, ''],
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
        // Embedded CSS
        [/<style[\s>]/, 'tag', '@cssBlock'],
        // Embedded JS
        [/<script[\s>]/, 'tag', '@jsBlock'],
        // Comments
        [/<!--/, 'comment', '@htmlComment'],
        // Tags
        [/<\/?[\w-]+/, 'tag'],
        [/\/?>/, 'tag'],
        // Attributes
        [/[\w-]+(?=\s*=)/, 'attribute.name'],
        [/=/, 'delimiter'],
        [/"[^"]*"/, 'attribute.value'],
        [/'[^']*'/, 'attribute.value'],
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
