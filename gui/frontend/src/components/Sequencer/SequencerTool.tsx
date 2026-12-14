import { useState, useEffect } from 'react'
import clsx from 'clsx'
import { Dices, RefreshCw, Trash2, Radio, ClipboardList } from 'lucide-react'
import { useSequencerStore, type SequencerResult, type FIPSResult, type CharPosition, type BitPosition } from '../../store/sequencerStore'

type Mode = 'manual' | 'capture'

function ScoreBadge({ score }: { score: number }) {
  const label =
    score >= 80 ? 'Excellent' : score >= 60 ? 'Good' : score >= 40 ? 'Weak' : 'Poor'
  const colorClass =
    score >= 80
      ? 'bg-burp-status-2xx/20 text-burp-status-2xx border-burp-status-2xx/40'
      : score >= 60
      ? 'bg-burp-status-3xx/20 text-burp-status-3xx border-burp-status-3xx/40'
      : score >= 40
      ? 'bg-burp-status-4xx/20 text-burp-status-4xx border-burp-status-4xx/40'
      : 'bg-burp-status-5xx/20 text-burp-status-5xx border-burp-status-5xx/40'

  return (
    <span className={clsx('inline-flex items-center px-2.5 py-0.5 rounded border text-xs font-semibold', colorClass)}>
      {score}/100 — {label}
    </span>
  )
}

const FIPS_TEST_KEYS: Array<keyof Omit<FIPSResult, 'all_passed'>> = [
  'monobit_test',
  'poker_test',
  'runs_test',
  'long_runs_test',
]

function FIPSBadge({ passed }: { passed: boolean }) {
  return (
    <span
      className={clsx(
        'inline-block px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider',
        passed
          ? 'bg-burp-status-2xx/15 text-burp-status-2xx'
          : 'bg-burp-status-5xx/15 text-burp-status-5xx'
      )}
    >
      {passed ? 'PASS' : 'FAIL'}
    </span>
  )
}

function ResultsPanel({ result }: { result: SequencerResult }) {
  const [activeTab, setActiveTab] = useState<'overview' | 'char' | 'bit'>('overview')

  return (
    <div className="flex flex-col h-full">
      {/* Result tabs */}
      <div className="flex border-b border-burp-border bg-burp-sidebar shrink-0">
        {(['overview', 'char', 'bit'] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={clsx('tool-tab capitalize', activeTab === tab && 'active')}
          >
            {tab === 'overview' ? 'Overview' : tab === 'char' ? 'Char Analysis' : 'Bit Analysis'}
          </button>
        ))}
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {activeTab === 'overview' && (
          <>
            {/* Score */}
            <div className="bg-burp-sidebar rounded border border-burp-border p-4">
              <div className="text-xs text-burp-text-muted uppercase tracking-wider font-semibold mb-2">
                Overall Randomness Score
              </div>
              <ScoreBadge score={result.overall_score} />
              {result.verdict && (
                <div className="mt-2 text-xs text-burp-text">Capped because {result.verdict}.</div>
              )}
              {result.predictability && result.predictability.pattern !== 'unknown' && (
                <div className="mt-1 text-xs text-burp-text-muted">
                  {result.predictability.explanation}
                  {result.predictability.next_tokens?.length ? ` Next: ${result.predictability.next_tokens.join(', ')}` : ''}
                </div>
              )}
            </div>

            {/* Stats grid */}
            <div className="grid grid-cols-2 gap-3">
              {[
                { label: 'Token Count', value: result.token_count },
                { label: 'Token Length', value: result.padded_tokens ? `${result.token_length} bytes (${result.padded_tokens} padded)` : `${result.token_length} bytes` },
                { label: 'Effective Entropy', value: `${(result.effective_entropy_bits ?? 0).toFixed(1)} bits` },
                { label: 'Unique Tokens', value: `${result.unique_tokens ?? 0} of ${result.token_count}` },
                { label: 'Compression Ratio', value: result.compression_ratio.toFixed(4) },
                { label: 'Autocorrelation', value: result.autocorrelation.toFixed(4) },
              ].map(({ label, value }) => (
                <div key={label} className="bg-burp-sidebar border border-burp-border rounded p-3">
                  <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">{label}</div>
                  <div className="text-sm font-mono text-burp-text-bright">{value}</div>
                </div>
              ))}
            </div>

            {/* FIPS Tests */}
            <div>
              <div className="section-header mb-0 rounded-t">FIPS 140-2 Tests</div>
              <div className="border border-burp-border border-t-0 rounded-b divide-y divide-burp-border/50">
                {FIPS_TEST_KEYS.map((key) => {
                  const test = result.fips_results[key]
                  return (
                    <div key={key} className="flex items-center justify-between px-3 py-2">
                      <div>
                        <div className="text-xs text-burp-text font-medium">{test.name}</div>
                        <div className="text-[10px] text-burp-text-muted mt-0.5">{test.details}</div>
                      </div>
                      <FIPSBadge passed={test.passed} />
                    </div>
                  )
                })}
              </div>
            </div>

            {/* Monte Carlo π Test */}
            <div>
              <div className="section-header mb-0 rounded-t">Monte Carlo π Test</div>
              <div className="border border-burp-border border-t-0 rounded-b px-3 py-2 flex items-center justify-between">
                <div>
                  <div className="text-xs text-burp-text font-medium">{result.monte_carlo.name}</div>
                  <div className="text-[10px] text-burp-text-muted mt-0.5">{result.monte_carlo.details}</div>
                </div>
                {result.monte_carlo.points > 0 && (
                  <FIPSBadge passed={result.monte_carlo.passed} />
                )}
              </div>
            </div>
          </>
        )}

        {activeTab === 'char' && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs border-collapse">
              <thead className="sticky top-0 z-10 bg-burp-sidebar">
                <tr>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Position</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Entropy (bits)</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Top Chars</th>
                </tr>
              </thead>
              <tbody>
                {result.char_analysis.map((row: CharPosition, i: number) => {
                  const topChars = Object.entries(row.char_count)
                    .sort((a, b) => b[1] - a[1])
                    .slice(0, 5)
                    .map(([ch, count]) => `'${ch === ' ' ? '⎵' : ch}'=${count}`)
                    .join(', ')
                  return (
                    <tr key={i} className="border-b border-burp-border/30 hover:bg-burp-selected/50">
                      <td className="px-3 py-1.5 font-mono text-burp-accent">{row.position}</td>
                      <td className="px-3 py-1.5 font-mono text-burp-text">{row.entropy.toFixed(4)}</td>
                      <td className="px-3 py-1.5 text-burp-text-muted font-mono truncate max-w-xs">{topChars}</td>
                    </tr>
                  )
                })}
                {result.char_analysis.length === 0 && (
                  <tr>
                    <td colSpan={3} className="text-center py-6 text-burp-text-muted">No character analysis data</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        {activeTab === 'bit' && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs border-collapse">
              <thead className="sticky top-0 z-10 bg-burp-sidebar">
                <tr>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Position</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Ones</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Zeros</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Bias %</th>
                </tr>
              </thead>
              <tbody>
                {result.bit_analysis.map((row: BitPosition, i: number) => {
                  const biasColor =
                    Math.abs(row.bias) < 5
                      ? 'text-burp-status-2xx'
                      : Math.abs(row.bias) < 15
                      ? 'text-burp-status-3xx'
                      : 'text-burp-status-4xx'
                  return (
                    <tr key={i} className="border-b border-burp-border/30 hover:bg-burp-selected/50">
                      <td className="px-3 py-1.5 font-mono text-burp-accent">{row.position}</td>
                      <td className="px-3 py-1.5 font-mono text-burp-text">{row.one_count}</td>
                      <td className="px-3 py-1.5 font-mono text-burp-text">{row.zero_count}</td>
                      <td className={clsx('px-3 py-1.5 font-mono', biasColor)}>{row.bias.toFixed(2)}%</td>
                    </tr>
                  )
                })}
                {result.bit_analysis.length === 0 && (
                  <tr>
                    <td colSpan={4} className="text-center py-6 text-burp-text-muted">No bit analysis data</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

export function SequencerTool() {
  const {
    tokens,
    result,
    loading,
    error,
    mode,
    manualInput,
    captureUrl,
    captureLocation,
    captureLocationName,
    captureCount,
    setMode,
    setManualInput,
    setCaptureUrl,
    setCaptureLocation,
    setCaptureLocationName,
    setCaptureCount,
    analyzeTokens,
    captureTokens,
    clearTokens,
    subscribeCaptureEvents,
  } = useSequencerStore()

  useEffect(() => subscribeCaptureEvents(), [subscribeCaptureEvents])

  // Clear pendingCapture marker once SequencerTool mounts (fields are already populated in store)
  const pendingCapture = useSequencerStore((s) => s.pendingCapture)
  useEffect(() => {
    if (!pendingCapture) return
    useSequencerStore.getState().setPendingCapture(null)
  }, [pendingCapture])

  const handleAnalyze = async () => {
    const tokenList =
      mode === 'manual'
        ? manualInput.split('\n').map((t) => t.trim()).filter(Boolean)
        : tokens

    if (tokenList.length === 0) return
    await analyzeTokens(tokenList)
  }

  const handleCapture = async () => {
    if (!captureUrl.trim()) return
    await captureTokens(captureUrl.trim(), `${captureLocation}:${captureLocationName.trim()}`, captureCount)
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        {/* Mode toggle */}
        <div className="flex rounded overflow-hidden border border-burp-border">
          <button
            onClick={() => setMode('manual')}
            className={clsx(
              'flex items-center gap-1.5 px-3 py-1 text-xs transition-colors',
              mode === 'manual'
                ? 'bg-burp-accent text-white'
                : 'text-burp-text-muted hover:text-burp-text bg-burp-sidebar'
            )}
          >
            <ClipboardList size={12} />
            Manual
          </button>
          <button
            onClick={() => setMode('capture')}
            className={clsx(
              'flex items-center gap-1.5 px-3 py-1 text-xs transition-colors border-l border-burp-border',
              mode === 'capture'
                ? 'bg-burp-accent text-white'
                : 'text-burp-text-muted hover:text-burp-text bg-burp-sidebar'
            )}
          >
            <Radio size={12} />
            Live Capture
          </button>
        </div>

        <div className="flex-1" />

        <button
          onClick={clearTokens}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
          title="Clear tokens and results"
        >
          <Trash2 size={12} />
          Clear
        </button>

        <button
          onClick={handleAnalyze}
          disabled={loading || (mode === 'manual' ? !manualInput.trim() : tokens.length === 0)}
          className="burp-btn-accent flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
        >
          {loading ? (
            <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
          ) : (
            <Dices size={12} />
          )}
          Analyze
        </button>
      </div>

      {/* Error banner */}
      {error && (
        <div className="px-3 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">
          {error}
        </div>
      )}

      {/* Main split: input / results */}
      <div className="flex flex-1 min-h-0">
        {/* Left: input panel */}
        <div className="flex flex-col w-80 shrink-0 border-r border-burp-border">
          {mode === 'manual' ? (
            <>
              <div className="section-header">Tokens (one per line)</div>
              <textarea
                value={manualInput}
                onChange={(e) => setManualInput(e.target.value)}
                placeholder="Paste tokens here, one per line…"
                className="flex-1 resize-none bg-burp-bg border-0 text-xs font-mono text-burp-text p-3 focus:outline-none placeholder:text-burp-text-muted/50"
              />
              <div className="px-3 py-1.5 bg-burp-sidebar border-t border-burp-border text-[10px] text-burp-text-muted">
                {manualInput.split('\n').filter((t) => t.trim()).length} tokens
              </div>
            </>
          ) : (
            <>
              <div className="section-header">Live Capture Config</div>
              <div className="flex-1 p-3 space-y-3 overflow-y-auto">
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Target URL</label>
                  <input
                    value={captureUrl}
                    onChange={(e) => setCaptureUrl(e.target.value)}
                    placeholder="https://example.com/login"
                    className="burp-input w-full text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Token Location</label>
                  <select
                    value={captureLocation}
                    onChange={(e) => setCaptureLocation(e.target.value)}
                    className="burp-input w-full text-xs"
                  >
                    <option value="cookie">Cookie</option>
                    <option value="header">Header</option>
                    <option value="body">Body</option>
                    <option value="query">Query Param</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">
                    Token Name <span className="text-burp-text-muted/50">(e.g., session, CSRF-Token)</span>
                  </label>
                  <input
                    value={captureLocationName}
                    onChange={(e) => setCaptureLocationName(e.target.value)}
                    placeholder={captureLocation === 'cookie' ? 'session' : captureLocation === 'header' ? 'X-CSRF-Token' : 'token'}
                    className="burp-input w-full text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">
                    Token Count: {captureCount}
                  </label>
                  <input
                    type="range"
                    min={10}
                    max={1000}
                    step={10}
                    value={captureCount}
                    onChange={(e) => setCaptureCount(Number(e.target.value))}
                    className="w-full accent-burp-accent"
                  />
                  <div className="flex justify-between text-[10px] text-burp-text-muted mt-0.5">
                    <span>10</span><span>1000</span>
                  </div>
                </div>
                <button
                  onClick={handleCapture}
                  disabled={loading || !captureUrl.trim()}
                  className="burp-btn-accent w-full flex items-center justify-center gap-1.5 text-xs py-1.5 disabled:opacity-60"
                >
                  {loading ? (
                    <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
                  ) : (
                    <RefreshCw size={12} />
                  )}
                  Capture Tokens
                </button>
                {tokens.length > 0 && (
                  <div className="text-xs text-burp-status-2xx text-center">
                    {tokens.length} tokens captured
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        {/* Right: results */}
        <div className="flex-1 min-w-0">
          {result ? (
            <ResultsPanel result={result} />
          ) : (
            <div className="flex flex-col items-center justify-center h-full text-burp-text-muted gap-3">
              <Dices size={40} className="opacity-20" />
              <div className="text-sm">
                {loading ? 'Analyzing tokens…' : 'Enter tokens and click Analyze'}
              </div>
              {loading && (
                <div className="w-5 h-5 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
