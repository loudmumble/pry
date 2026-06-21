import Editor, { OnMount, loader } from '@monaco-editor/react'
import * as monaco from 'monaco-editor'
import { useRef, useEffect } from 'react'
import { useInspectorStore } from '../../store/inspectorStore'
import { useSettingsStore } from '../../store/settingsStore'
import { registerHttpLanguage } from '../../utils/httpLanguage'

loader.config({ monaco })

interface Props {
  onContextMenu?: (e: React.MouseEvent) => void;
  value: string
  onChange?: (value: string) => void
  onSelectionChange?: (startOffset: number, endOffset: number) => void
  language?: string
  readOnly?: boolean
  height?: string
  lineNumbers?: boolean
  minimap?: boolean
  wordWrap?: boolean
}

export function MonacoEditor({
  value,
  onChange,
  onSelectionChange,
  language = 'plaintext',
  readOnly = false,
  height = '100%',
  lineNumbers = true,
  minimap = false,
  wordWrap = true,
  onContextMenu,
}: Props) {
  const fontSize = useSettingsStore((s) => s.settings.font_size)
  const editorRef = useRef<Parameters<OnMount>[0] | null>(null)
  const onSelectionChangeRef = useRef(onSelectionChange)
  onSelectionChangeRef.current = onSelectionChange

  const handleMount: OnMount = (editor, monacoInstance) => {
    editor.updateOptions({ contextmenu: false })
    const domNode = editor.getDomNode()
    if (domNode) {
      domNode.addEventListener('contextmenu', (e: MouseEvent) => {
        if (onContextMenu) {
          e.preventDefault()
          e.stopPropagation()
          // Bridge native MouseEvent to React.MouseEvent shape expected by the handler
          const syntheticEvent = Object.assign(Object.create(e), {
            nativeEvent: e,
            currentTarget: e.currentTarget as EventTarget & Element,
            target: e.target as EventTarget & Element,
            isDefaultPrevented: () => e.defaultPrevented,
            isPropagationStopped: () => false,
            persist: () => {},
          }) as unknown as React.MouseEvent
          onContextMenu(syntheticEvent)
        }
      })
    }
    editorRef.current = editor
    registerHttpLanguage(monacoInstance)

    const setSelectedText = useInspectorStore.getState().setSelectedText
    editor.onDidChangeCursorSelection((e) => {
      const model = editor.getModel()
      if (!model) return
      const selection = model.getValueInRange(e.selection)
      if (selection && selection.length > 0) {
        setSelectedText(selection, language)
      }
      if (onSelectionChangeRef.current) {
        const startOffset = model.getOffsetAt(e.selection.getStartPosition())
        const endOffset = model.getOffsetAt(e.selection.getEndPosition())
        onSelectionChangeRef.current(startOffset, endOffset)
      }
    })

    monacoInstance.editor.defineTheme('pry-dark', {
      base: 'vs-dark',
      inherit: true,
      rules: [
        { token: '', foreground: 'abb2bf', background: '1a1d23' },
        { token: 'comment', foreground: '5c6370', fontStyle: 'italic' },
        { token: 'keyword', foreground: 'c678dd' },
        { token: 'string', foreground: '98c379' },
        { token: 'number', foreground: 'd19a66' },
        { token: 'delimiter', foreground: 'abb2bf' },
      ],
      colors: {
        'editor.background': '#1a1d23',
        'editor.foreground': '#abb2bf',
        'editor.lineHighlightBackground': '#2c313a',
        'editor.selectionBackground': '#3e4451',
        'editor.inactiveSelectionBackground': '#3a3f4b',
        'editorLineNumber.foreground': '#4b5263',
        'editorLineNumber.activeForeground': '#abb2bf',
        'editorCursor.foreground': '#e8612c',
        'editorWhitespace.foreground': '#3b3f4c',
        'editorIndentGuide.background': '#3b3f4c',
        'editor.selectionHighlightBackground': '#3e4451aa',
        'scrollbarSlider.background': '#4d515880',
        'scrollbarSlider.hoverBackground': '#5c636e80',
        'scrollbarSlider.activeBackground': '#e8612c80',
      },
    })
    monacoInstance.editor.setTheme('pry-dark')
  }

  useEffect(() => {
    // Update value if editor is mounted
    if (editorRef.current) {
      const currentValue = editorRef.current.getValue()
      if (currentValue !== value) {
        editorRef.current.setValue(value)
      }
    }
  }, [value])

  return (
    <Editor
      height={height}
      language={language}
      value={value}
      theme="pry-dark"
      onMount={handleMount}
      onChange={(val) => onChange?.(val ?? '')}
      options={{
        readOnly,
        fontSize: fontSize || 12,
        fontFamily: '"JetBrains Mono", "Fira Code", Consolas, monospace',
        fontLigatures: true,
        lineNumbers: lineNumbers ? 'on' : 'off',
        minimap: { enabled: minimap },
        scrollBeyondLastLine: false,
        wordWrap: wordWrap ? 'on' : 'off',
        automaticLayout: true,
        padding: { top: 8, bottom: 8 },
        renderLineHighlight: 'line',
        lineDecorationsWidth: 4,
        overviewRulerLanes: 0,
        hideCursorInOverviewRuler: true,
        scrollbar: {
          verticalScrollbarSize: 6,
          horizontalScrollbarSize: 6,
        },
        bracketPairColorization: { enabled: false },
        unicodeHighlight: {
          ambiguousCharacters: false,
          invisibleCharacters: false,
          nonBasicASCII: false,
          includeComments: false,
          includeStrings: false,
        },
        renderWhitespace: 'none',
        fixedOverflowWidgets: true,
      }}
    />
  )
}
