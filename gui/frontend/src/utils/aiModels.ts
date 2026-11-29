/**
 * Model selection helpers shared by the AI and Bug Bounty tools.
 *
 * pry ships no list of model names. "auto" (or "auto:<role>") asks the
 * backend to use the best model the provider offers right now, read from the
 * provider's own model list, so new releases and locally pulled models are
 * picked up without an update.
 */

export const AUTO_MODEL = 'auto'

export type ModelRole = '' | 'orchestrator' | 'coder' | 'oracle' | 'security' | 'critique'

/** True for "", "auto" and "auto:<role>". */
export function isAutoModel(model: string | undefined | null): boolean {
  const m = (model || '').trim().toLowerCase()
  return m === '' || m === AUTO_MODEL || m.startsWith(AUTO_MODEL + ':')
}

/** The stored value for automatic selection for a role. */
export function autoFor(role: ModelRole): string {
  return role ? `${AUTO_MODEL}:${role}` : AUTO_MODEL
}

export interface ModelChoices {
  /** Chat models, best first for the role. */
  models: string[]
  /** What automatic selection picks now ("" when unknown). */
  auto: string
  error?: string
}

interface ModelGoApp {
  AiModelChoices?: (provider: string, role: string, refresh: boolean) => Promise<ModelChoices>
  AiListModels?: (provider: string) => Promise<string[]>
}

function goApp(): ModelGoApp | undefined {
  if (typeof window === 'undefined') return undefined
  return (window as unknown as { go?: { main?: { App?: ModelGoApp } } }).go?.main?.App
}

/** Asks the backend for a provider's models ranked for role. */
export async function fetchModelChoices(provider: string, role: ModelRole = '', refresh = true): Promise<ModelChoices> {
  const app = goApp()
  if (!provider) return { models: [], auto: '', error: 'No provider selected' }
  if (!app) return { models: [], auto: '', error: 'AI backend not available' }
  try {
    if (app.AiModelChoices) {
      const c = await app.AiModelChoices(provider, role, refresh)
      return { models: c?.models || [], auto: c?.auto || '', error: c?.error || undefined }
    }
    // Older backend without ranking: plain list, first entry as the guess.
    const list = (await app.AiListModels?.(provider)) || []
    return { models: list, auto: list[0] || '' }
  } catch (e) {
    return { models: [], auto: '', error: `Could not reach ${provider}: ${e}` }
  }
}

/** A model setting as shown to the user. */
export function describeModel(model: string, resolved?: string): string {
  if (!isAutoModel(model)) return model
  return resolved ? `Auto (${resolved})` : 'Auto'
}
