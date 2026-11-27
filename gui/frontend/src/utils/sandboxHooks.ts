import { useEffect, useState } from 'react'
import { cachedGeneratorResult, runGeneratorScript, type GeneratorResult } from './sandbox'

/** Runs the script shortly after the user stops typing. */
export function useGeneratorResult(script: string, delayMs = 400): { result: GeneratorResult | null; running: boolean } {
  const [state, setState] = useState<{ script: string; result: GeneratorResult } | null>(null)
  useEffect(() => {
    if (!script.trim()) return
    const cached = cachedGeneratorResult(script)
    if (cached) {
      setState({ script, result: cached })
      return
    }
    let cancelled = false
    const timer = setTimeout(() => {
      void runGeneratorScript(script).then((result) => {
        if (!cancelled) setState({ script, result })
      })
    }, delayMs)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [script, delayMs])
  if (!script.trim()) return { result: null, running: false }
  const current = state && state.script === script ? state.result : null
  return { result: current, running: current === null }
}
