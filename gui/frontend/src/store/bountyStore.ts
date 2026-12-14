import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

// ─── Types ───────────────────────────────────────────────────────────

export interface BountyAuthProfile {
  name: string
  type: string // bearer, cookie, basic, api_key
  headers: Record<string, string>
  token: string
  username: string
  password: string
}

export interface BountyTarget {
  id: string
  name: string
  type: string
  urls: string[]
  platform: string
  program: string
  notes: string
  in_scope: string[]
  out_of_scope: string[]
  rules: string
  auth_profiles: BountyAuthProfile[]
  docker_image: string
  source_path: string
}

export interface BountyHuntStep {
  phase: string
  message: string
  time: string
  data?: string
}

export interface BountyHuntSummary {
  status: string
  duration: string
  crawled_urls: number
  raw_findings: number
  validated_findings: number
  critiqued_findings: number
  reports: number
  submissions: number
  error?: string
}

export interface BountyValidationResult {
  validated: boolean
  validator_id: string
  evidence: string
  confidence: number
  metadata?: Record<string, string>
}

// ─── Rich hunt result (the confidence funnel surfaced) ───────────────────────

export interface BountyPOC {
  curl_command: string
  steps: string[]
  impact: string
  remediation: string
  critique_verified: boolean
}

export interface BountyFinding {
  check_name: string
  severity: string
  cvss: number
  confidence: string
  url: string
  parameter: string
  evidence: string
  description: string
  remediation: string
  raw_request: string
  raw_response: string
  validated: boolean
  validator_id: string
  validator_evidence: string
  validator_confidence: number
  reproduced: boolean
  critique_evidence: string
  critique_notes: string
  poc?: BountyPOC | null
}

export interface BountyReportView {
  program_id: string
  title: string
  severity: string
  vuln_type: string
  description: string
  steps_to_reproduce: string[]
  impact: string
  poc: string
  has_validator_proof: boolean
}

export interface BountySubmissionView {
  report_id: string
  url: string
  status: string
  platform: string
}

export interface BountyHuntResult {
  available: boolean
  status: string
  error?: string
  target_name: string
  duration: string
  counts: BountyHuntSummary
  critiqued_findings: BountyFinding[]
  validated_findings: BountyFinding[]
  raw_findings: BountyFinding[]
  reports: BountyReportView[]
  submissions: BountySubmissionView[]
  ledger?: BountyLedgerSummary
}

/** What the hunt sent: totals by source, the budget, and the full log's path. */
export interface BountyLedgerSummary {
  total: number
  discovery: number
  by_source: Record<string, number> | null
  budget: number
  exhausted: boolean
  file: string
}

/** The plan a hunt publishes when it stops to wait for approval. */
export interface BountyHuntPlan {
  urls: string[]
  total_urls: number
  scan_limit: number
  scan_profile: string
  nuclei: boolean
  ai_explore: boolean
  max_requests: number
}

export interface BountyPlatform {
  name: string
  enabled: boolean
  has_key: boolean
  is_default: boolean
}

// ─── Go App Interface ────────────────────────────────────────────────

interface BountyGoApp {
  GetBountyTargets?: () => Promise<BountyTarget[]>
  AddBountyTarget?: (name: string, type: string, platform: string, program: string, notes: string, urls: string[]) => Promise<void>
  UpdateBountyTarget?: (target: BountyTarget) => Promise<void>
  DeleteBountyTarget?: (id: string) => Promise<void>
  StartBountyHunt?: (targetID: string, critique: boolean, discovery: boolean, scanProfile: string, orchestratorModel: string, critiqueModel: string) => Promise<void>
  StopBountyHunt?: () => Promise<void>
  DecideBountyHunt?: (approve: boolean) => Promise<void>
  GetBountyHuntStatus?: () => Promise<string>
  GetBountyResult?: () => Promise<BountyHuntResult | null>
  ExportBountyFindings?: (path: string) => Promise<void>
  ValidateFinding?: (findingJSON: string) => Promise<BountyValidationResult[]>
  GetBountyPlatforms?: () => Promise<BountyPlatform[]>
  GetBountyHuntConfig?: () => Promise<BountyHuntConfig>
  SetBountyHuntConfig?: (cfg: BountyHuntConfig) => Promise<void>
  SavePlatformAPIKey?: (platform: string, apiKey: string, username: string) => Promise<void>
  SetDefaultPlatform?: (platform: string) => Promise<void>
  GetBountyModelRoles?: () => Promise<BountyModelRoles>
  SaveBountyModelRoles?: (roles: BountyModelRoles) => Promise<void>
  SetBountyModelRole?: (role: string, provider: string, model: string) => Promise<void>
  GetBountyProviderEndpoints?: () => Promise<BountyProviderEndpointsConfig>
  SaveBountyProviderEndpoints?: (cfg: BountyProviderEndpointsConfig) => Promise<void>
  GetBountyPresets?: () => Promise<BountyEngagementPreset[]>
}

export interface BountyHuntConfig {
	orch_provider: string
	orch_model: string
	crit_provider: string
	crit_model: string
	profile: string
	critique: boolean
	discovery: boolean
	auto_export: boolean
	export_path: string
	tiered_models: boolean
	hunt_timeout_minutes: number
	min_severity: string
	webhook_url: string
	provider_timeout: number
	/** Cap on discovery requests per hunt; 0 = unlimited. */
	max_requests: number
	/** Pause after recon until the plan is approved. */
	require_approval: boolean
	/** Also report findings no deterministic validator confirmed. */
	report_unconfirmed: boolean
}

export interface BountyRoleConfig {
	provider: string
	model: string
	base_url?: string
}

export interface BountyModelRoles {
	orchestrator: BountyRoleConfig
	coder: BountyRoleConfig
	oracle: BountyRoleConfig
	security: BountyRoleConfig
	critique: BountyRoleConfig
}

export interface BountyProviderEndpoint {
	type: string
	base_url: string
	api_token?: string
	timeout: number
	max_tokens?: number
	enabled: boolean
}

export interface BountyProviderEndpointsConfig {
	endpoints: Record<string, BountyProviderEndpoint>
}

export interface BountyEngagementPreset {
	id: string
	name: string
	description: string
	scan_profile: string
	roles: BountyModelRoles
	/** Whether the preset runs the independent critique pass. */
	critique?: boolean
}

/** What one bounty role will use, as resolved by the backend. */
export interface BountyRoleModel {
	role: string
	provider: string
	configured: string
	model: string
	error?: string
}

function getApp(): BountyGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as BountyGoApp
}

type WailsRuntime = {
  EventsOn: (event: string, callback: (...args: unknown[]) => void) => () => void
}
function getRuntime(): WailsRuntime | null {
  if (typeof window === 'undefined' || !('runtime' in window)) return null
  return (window as unknown as { runtime: WailsRuntime }).runtime
}

// ─── Store ───────────────────────────────────────────────────────────

let subscribed = false

/** A long hunt emits tens of thousands of steps; keep the log bounded. */
const MAX_HUNT_STEPS = 5000

function errorText(e: unknown): string {
  if (e instanceof Error) return e.message
  return typeof e === 'string' ? e : String(e)
}

export type BountyTab = 'targets' | 'hunt' | 'validation' | 'platforms' | 'models'

interface BountyStore {
  activeTab: BountyTab
  setActiveTab: (tab: BountyTab) => void

  // Targets
  targets: BountyTarget[]
  selectedTarget: BountyTarget | null
  loadTargets: () => Promise<void>
  addTarget: (name: string, type: string, platform: string, program: string, notes: string, urls: string[]) => Promise<void>
  updateTarget: (target: BountyTarget) => Promise<void>
  deleteTarget: (id: string) => Promise<void>
  selectTarget: (t: BountyTarget | null) => void

  // Hunt
  huntRunning: boolean
  /** Stop was requested; the backend is still winding the hunt down. */
  huntStopping: boolean
  /** Why the last hunt failed to start or ended in an error. */
  huntError: string | null
  huntSteps: BountyHuntStep[]
  huntSummary: BountyHuntSummary | null
  huntResult: BountyHuntResult | null
  /** Resolves true when the backend accepted the hunt. */
  startHunt: (targetID: string, critique: boolean, discovery: boolean, scanProfile: string, orchestratorModel: string, critiqueModel: string) => Promise<boolean>
  stopHunt: () => void
  /** Approve or reject the plan of a hunt that is awaiting approval. */
  decideHunt: (approve: boolean) => Promise<void>
  /** Bring huntRunning back in line with the backend (missed events, reloads). */
  syncHuntStatus: () => Promise<void>
  clearHunt: () => void
  loadResult: () => Promise<void>
  exportFindings: (path: string) => Promise<void>

  // Validation
  validationResults: BountyValidationResult[]
  validateFinding: (findingJSON: string) => Promise<void>

  // Platforms
  platforms: BountyPlatform[]
  loadPlatforms: () => Promise<void>
  savePlatformKey: (platform: string, apiKey: string, username: string) => Promise<void>
  setDefaultPlatform: (platform: string) => Promise<void>

  // Config persistence
  huntConfig: BountyHuntConfig
  loadHuntConfig: () => Promise<void>
  updateHuntConfig: (updates: Partial<BountyHuntConfig>) => Promise<void>

  // Model roles
  modelRoles: BountyModelRoles | null
  loadModelRoles: () => Promise<void>
  saveModelRoles: (roles: BountyModelRoles) => Promise<void>
  setModelRole: (role: string, provider: string, model: string) => Promise<void>

  // Provider endpoints
  providerEndpoints: BountyProviderEndpointsConfig | null
  loadProviderEndpoints: () => Promise<void>
  saveProviderEndpoints: (cfg: BountyProviderEndpointsConfig) => Promise<void>

  // Engagement presets
  presets: BountyEngagementPreset[]
  loadPresets: () => Promise<void>
  applyPreset: (presetId: string) => Promise<void>

  // Event subscription
  subscribe: () => () => void
}

export const useBountyStore = create<BountyStore>((set, get) => ({
  activeTab: 'targets',
  setActiveTab: (tab) => set({ activeTab: tab }),

  targets: [],
  selectedTarget: null,

  loadTargets: async () => {
    const app = getApp()
    if (!app.GetBountyTargets) return
    try {
      const targets = await app.GetBountyTargets()
      set({ targets: targets || [] })
    } catch { /* ignore */ }
  },

  addTarget: async (name, type, platform, program, notes, urls) => {
    const app = getApp()
    if (!app.AddBountyTarget) return
    await app.AddBountyTarget(name, type, platform, program, notes, urls)
    await get().loadTargets()
  },

  updateTarget: async (target) => {
    const app = getApp()
    if (!app.UpdateBountyTarget) return
    await app.UpdateBountyTarget(target)
    await get().loadTargets()
    set((s) => ({ selectedTarget: s.selectedTarget?.id === target.id ? target : s.selectedTarget }))
  },

  deleteTarget: async (id) => {
    const app = getApp()
    if (!app.DeleteBountyTarget) return
    await app.DeleteBountyTarget(id)
    set((s) => ({
      targets: s.targets.filter((t) => t.id !== id),
      selectedTarget: s.selectedTarget?.id === id ? null : s.selectedTarget,
    }))
  },

  selectTarget: (t) => set({ selectedTarget: t }),

  huntRunning: false,
  huntStopping: false,
  huntError: null,
  huntSteps: [],
  huntSummary: null,
  huntResult: null,

  startHunt: async (targetID, critique, discovery, scanProfile, orchestratorModel, critiqueModel) => {
    const app = getApp()
    if (!app.StartBountyHunt) {
      set({ huntError: 'The hunt backend is not available' })
      return false
    }
    if (get().huntRunning) {
      set({ huntError: 'A hunt is already running' })
      return false
    }
    // Events must be flowing before the first step is emitted.
    get().subscribe()
    set({ huntRunning: true, huntStopping: false, huntError: null, huntSteps: [], huntSummary: null, huntResult: null, activeTab: 'hunt' })
    try {
      await app.StartBountyHunt(targetID, critique, discovery, scanProfile, orchestratorModel, critiqueModel)
      return true
    } catch (e) {
      // The backend refused (unknown target, no URLs, a hunt already running…).
      set({ huntRunning: false, huntError: errorText(e) })
      return false
    }
  },

  // The hunt is over when the backend says so (bounty:done), not when Stop is
  // clicked: the step in flight has to finish first, and until then a new hunt
  // cannot start.
  stopHunt: () => {
    const app = getApp()
    if (!get().huntRunning) return
    set({ huntStopping: true })
    void Promise.resolve(app.StopBountyHunt?.()).catch((e) => set({ huntError: errorText(e) }))
  },

  decideHunt: async (approve) => {
    const app = getApp()
    if (!app.DecideBountyHunt) {
      set({ huntError: 'This build cannot approve hunts — rebuild the application' })
      return
    }
    try {
      if (!approve) set({ huntStopping: true })
      await app.DecideBountyHunt(approve)
    } catch (e) {
      set({ huntError: errorText(e), huntStopping: false })
    }
  },

  syncHuntStatus: async () => {
    const app = getApp()
    if (!app.GetBountyHuntStatus) return
    try {
      const status = await app.GetBountyHuntStatus()
      const backendRunning = !!status && !['idle', 'done', 'error', 'stopped'].includes(status)
      const { huntRunning, huntResult } = get()
      if (backendRunning && !huntRunning) {
        set({ huntRunning: true })
      } else if (!backendRunning && huntRunning) {
        // The hunt ended while nothing was listening.
        set({ huntRunning: false, huntStopping: false })
        await get().loadResult()
      } else if (!backendRunning && !huntResult) {
        await get().loadResult()
      }
    } catch { /* ignore */ }
  },

  clearHunt: () => set({ huntSteps: [], huntSummary: null, huntResult: null, huntError: null }),

  // Fetch the full structured result (findings, PoCs, reports, submissions).
  // Lightweight bounty:done event carries only counts; detail is pulled here.
  loadResult: async () => {
    const app = getApp()
    if (!app.GetBountyResult) return
    try {
      const result = await app.GetBountyResult()
      if (result && result.available) set({ huntResult: result })
    } catch { /* ignore */ }
  },

  exportFindings: async (path) => {
    const app = getApp()
    if (!app.ExportBountyFindings) {
      throw new Error('Export is unavailable (backend not ready)')
    }
    await app.ExportBountyFindings(path)
  },

  validationResults: [],

  validateFinding: async (findingJSON) => {
    const app = getApp()
    if (!app.ValidateFinding) return
    try {
      const results = await app.ValidateFinding(findingJSON)
      set({ validationResults: results || [] })
    } catch { /* ignore */ }
  },

  platforms: [],

  loadPlatforms: async () => {
    const app = getApp()
    if (!app.GetBountyPlatforms) return
    try {
      const platforms = await app.GetBountyPlatforms()
      set({ platforms: platforms || [] })
    } catch { /* ignore */ }
  },

  savePlatformKey: async (platform, apiKey, username) => {
    const app = getApp()
    if (!app.SavePlatformAPIKey) return
    await app.SavePlatformAPIKey(platform, apiKey, username)
    await get().loadPlatforms()
  },

  setDefaultPlatform: async (platform) => {
    const app = getApp()
    if (!app.SetDefaultPlatform) return
    await app.SetDefaultPlatform(platform)
    await get().loadPlatforms()
  },

  // The listeners are installed once and stay for the life of the app. They
  // used to be removed whenever the Bounty tool was hidden, so a hunt that
  // finished while another tool was open left the UI on "Hunting…" for good,
  // and every step emitted in the meantime was lost.
  subscribe: () => {
    if (subscribed) return () => {}
    const rt = getRuntime()
    if (!rt) return () => {}
    subscribed = true
    rt.EventsOn('bounty:step', (data: unknown) => {
      const step = data as BountyHuntStep | null
      if (!step) return
      set((s) => ({
        huntSteps: s.huntSteps.length >= MAX_HUNT_STEPS
          ? [...s.huntSteps.slice(s.huntSteps.length - MAX_HUNT_STEPS + 1), step]
          : [...s.huntSteps, step],
      }))
    })
    rt.EventsOn('bounty:done', (data: unknown) => {
      const summary = data as BountyHuntSummary | null
      set({
        huntRunning: false,
        huntStopping: false,
        huntSummary: summary,
        huntError: summary?.status === 'error' ? (summary.error || 'The hunt ended with an error') : null,
      })
      // Pull the full structured result (findings + PoCs + reports + submissions).
      void get().loadResult()
    })
    return () => {}
  },

	huntConfig: {
		// '' = the active AI provider; auto:<role> = the best model it offers.
		orch_provider: '',
		orch_model: 'auto:orchestrator',
		crit_provider: '',
		crit_model: 'auto:critique',
		profile: 'deep',
		critique: true,
		discovery: false,
		auto_export: false,
		export_path: 'findings.json',
		tiered_models: false,
		hunt_timeout_minutes: 180,
		min_severity: '',
		webhook_url: '',
		provider_timeout: 0,
		max_requests: 0,
		require_approval: false,
		report_unconfirmed: false,
	},

  loadHuntConfig: async () => {
    const app = getApp()
    if (!app.GetBountyHuntConfig) return
    try {
      const cfg = await app.GetBountyHuntConfig()
      if (cfg) set({ huntConfig: cfg })
    } catch { /* ignore */ }
  },

  updateHuntConfig: async (updates) => {
    const newCfg = { ...get().huntConfig, ...updates }
    set({ huntConfig: newCfg })
    const app = getApp()
    if (app.SetBountyHuntConfig) {
      try {
        await app.SetBountyHuntConfig(newCfg)
      } catch { /* ignore */ }
    }
  },

  modelRoles: null,

  loadModelRoles: async () => {
    const app = getApp()
    if (!app.GetBountyModelRoles) return
    try {
      const roles = await app.GetBountyModelRoles()
      if (roles) set({ modelRoles: roles })
    } catch { /* ignore */ }
  },

  saveModelRoles: async (roles) => {
    set({ modelRoles: roles })
    const app = getApp()
    if (app.SaveBountyModelRoles) {
      try { await app.SaveBountyModelRoles(roles) } catch { /* ignore */ }
    }
  },

  setModelRole: async (role, provider, model) => {
    const app = getApp()
    if (app.SetBountyModelRole) {
      try {
        await app.SetBountyModelRole(role, provider, model)
        await get().loadModelRoles()
      } catch { /* ignore */ }
    }
  },

  providerEndpoints: null,

  loadProviderEndpoints: async () => {
    const app = getApp()
    if (!app.GetBountyProviderEndpoints) return
    try {
      const ep = await app.GetBountyProviderEndpoints()
      if (ep) set({ providerEndpoints: ep })
    } catch { /* ignore */ }
  },

  saveProviderEndpoints: async (cfg) => {
    set({ providerEndpoints: cfg })
    const app = getApp()
    if (app.SaveBountyProviderEndpoints) {
      try { await app.SaveBountyProviderEndpoints(cfg) } catch { /* ignore */ }
    }
  },

  presets: [],

  loadPresets: async () => {
    const app = getApp()
    if (!app.GetBountyPresets) return
    try {
      const p = await app.GetBountyPresets()
      if (p) set({ presets: p })
    } catch { /* ignore */ }
  },

  applyPreset: async (presetId) => {
    const { presets } = get()
    const preset = presets.find((p) => p.id === presetId)
    if (!preset) return
    const roles: BountyModelRoles = {
      orchestrator: { ...preset.roles.orchestrator },
      coder: { ...preset.roles.coder },
      oracle: { ...preset.roles.oracle },
      security: { ...preset.roles.security },
      critique: { ...preset.roles.critique },
    }
    await get().saveModelRoles(roles)
    const updates: Partial<BountyHuntConfig> = {
      profile: preset.scan_profile,
      orch_provider: preset.roles.orchestrator.provider,
      orch_model: preset.roles.orchestrator.model,
      crit_provider: preset.roles.critique.provider,
      crit_model: preset.roles.critique.model,
      critique: preset.critique ?? true,
    }
    await get().updateHuntConfig(updates)
  },
}))
