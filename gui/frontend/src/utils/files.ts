import { isWailsReady } from '../store/wailsEnv'

interface FileBackend {
  SaveTextFile?: (defaultName: string, content: string) => Promise<string>
  OpenTextFile?: (title: string) => Promise<{ name: string; content: string }>
}

function backend(): FileBackend {
  return (window as unknown as { go?: { main?: { App?: FileBackend } } }).go?.main?.App ?? {}
}

/**
 * Save text to a file the user picks. Returns the path, or '' when cancelled.
 * The desktop webview ignores browser-style downloads, so the backend's save
 * dialog is used there; the download link is the fallback in a browser.
 */
export async function saveTextFile(defaultName: string, content: string, mime = 'application/json'): Promise<string> {
  if (isWailsReady() && backend().SaveTextFile) {
    return (await backend().SaveTextFile!(defaultName, content)) || ''
  }
  const url = URL.createObjectURL(new Blob([content], { type: mime }))
  const a = document.createElement('a')
  a.href = url
  a.download = defaultName
  a.click()
  URL.revokeObjectURL(url)
  return defaultName
}

/** Ask for a text file. Returns null when cancelled or unavailable. */
export async function openTextFile(title: string): Promise<{ name: string; content: string } | null> {
  if (!isWailsReady() || !backend().OpenTextFile) {
    throw new Error('Opening files needs a rebuilt application (backend call missing)')
  }
  const file = await backend().OpenTextFile!(title)
  return file && file.name ? file : null
}
