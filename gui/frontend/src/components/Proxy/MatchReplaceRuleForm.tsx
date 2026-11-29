import { MATCH_REPLACE_TARGETS, targetInfo, DEFAULT_MATCH_REPLACE_TARGET } from '../../utils/matchReplace'

/** A rule being edited; the fields the backend's MatchReplaceRule takes. */
export interface MatchReplaceRuleDraft {
  id?: string
  name?: string
  target?: string
  match?: string
  replace?: string
  is_regex?: boolean
  enabled?: boolean
  header_name?: string
  in_scope_only?: boolean
  comment?: string
}

export const emptyMatchReplaceRule = (): MatchReplaceRuleDraft => ({
  name: '', target: DEFAULT_MATCH_REPLACE_TARGET, match: '', replace: '', is_regex: false, enabled: true, header_name: '', in_scope_only: false,
})

/** The fields of the Add Match/Replace Rule dialog, shared by Proxy → Options and Settings. */
export function MatchReplaceRuleForm({ rule, onChange }: { rule: MatchReplaceRuleDraft; onChange: (r: MatchReplaceRuleDraft) => void }) {
  const info = targetInfo(rule.target ?? DEFAULT_MATCH_REPLACE_TARGET)
  return (
    <>
      <div>
        <label className="block text-xs text-burp-text-muted mb-1">Rule Name</label>
        <input
          value={rule.name || ''}
          onChange={(e) => onChange({ ...rule, name: e.target.value })}
          className="burp-input w-full text-xs"
          placeholder="My Rule"
        />
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Target</label>
          <select
            value={rule.target || DEFAULT_MATCH_REPLACE_TARGET}
            onChange={(e) => onChange({ ...rule, target: e.target.value })}
            className="burp-input w-full text-xs"
          >
            {MATCH_REPLACE_TARGETS.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
          </select>
        </div>
        <div className="flex flex-col justify-end gap-1">
          {info?.match !== null && (
            <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
              <input
                type="checkbox"
                checked={rule.is_regex || false}
                onChange={(e) => onChange({ ...rule, is_regex: e.target.checked })}
                className="accent-burp-accent"
              />
              Regex
            </label>
          )}
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer" title="Apply only to requests that match the target scope">
            <input
              type="checkbox"
              checked={rule.in_scope_only || false}
              onChange={(e) => onChange({ ...rule, in_scope_only: e.target.checked })}
              className="accent-burp-accent"
            />
            Only in scope
          </label>
        </div>
      </div>
      {info?.headerName && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Header name (optional)</label>
          <input
            value={rule.header_name || ''}
            onChange={(e) => onChange({ ...rule, header_name: e.target.value })}
            className="burp-input w-full text-xs font-mono"
            placeholder="Every header when empty, e.g. Cookie"
          />
        </div>
      )}
      {info?.match !== null && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Match</label>
          <input
            value={rule.match || ''}
            onChange={(e) => onChange({ ...rule, match: e.target.value })}
            className="burp-input w-full text-xs font-mono"
            placeholder={info?.match ?? 'Pattern to match'}
          />
        </div>
      )}
      {info?.replace !== '' && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">{info?.match === null ? 'Header' : 'Replace'}</label>
          <input
            value={rule.replace || ''}
            onChange={(e) => onChange({ ...rule, replace: e.target.value })}
            className="burp-input w-full text-xs font-mono"
            placeholder={info?.replace ?? 'Replacement text'}
          />
        </div>
      )}
    </>
  )
}
