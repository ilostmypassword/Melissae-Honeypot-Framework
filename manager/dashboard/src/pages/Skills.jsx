import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, NavLink, useParams } from 'react-router-dom'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { fetchInspektorSkills } from '../api'
import PageTabs from '../components/PageTabs'
import { mdComponents } from '../components/InspektorMarkdown'


export default function Skills() {
  const { name } = useParams()
  const [state, setState] = useState({ skills: null, loading: true, error: null })
  const [filter, setFilter] = useState('')

  const load = useCallback(() => {
    let cancelled = false
    setState(s => ({ ...s, loading: true }))
    fetchInspektorSkills()
      .then(skills => { if (!cancelled) setState({ skills, loading: false, error: null }) })
      .catch(err => { if (!cancelled) setState({ skills: null, loading: false, error: err.message }) })
    return () => { cancelled = true }
  }, [])

  useEffect(() => load(), [load])

  const skills = state.skills || []
  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase()
    if (!q) return skills
    return skills.filter(s => [s.name, s.title, s.summary, ...(s.tools || []).map(t => t.name)]
      .some(v => String(v || '').toLowerCase().includes(q)))
  }, [skills, filter])
  const selected = name ? skills.find(s => s.name === name) : skills[0]

  return (
    <div className="flex flex-col gap-6 animate-fade-in lg:h-[calc(100vh-3rem)]">
      <PageTabs
        title="Skills"
        meta={state.skills ? `${skills.length} skill${skills.length === 1 ? '' : 's'} loaded by Inspektor` : null}
      />

      {state.loading && !state.skills ? (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[320px_minmax(0,1fr)] flex-1 min-h-0">
          <div className="skeleton h-80 lg:h-full rounded-xl" />
          <div className="skeleton h-80 lg:h-full rounded-xl" />
        </div>
      ) : state.error && !state.skills ? (
        <Unavailable onRetry={load} />
      ) : skills.length === 0 ? (
        <div className="glass-card p-10 text-center text-sm text-text-muted">
          No skill is loaded. Add Markdown files to <code className="font-mono text-xs">manager/inspektor/skills/</code> and rebuild Inspektor.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[320px_minmax(0,1fr)] flex-1 min-h-0">
          <div className="glass-card p-2 flex flex-col min-h-0 max-h-[420px] lg:max-h-none">
            <input
              value={filter}
              onChange={e => setFilter(e.target.value)}
              placeholder="Filter skills or tools..."
              aria-label="Filter skills"
              className="m-1 mb-2 px-3 py-2 rounded-lg bg-surface-tertiary border border-border text-sm text-text-primary placeholder:text-text-muted outline-none focus:border-accent/50"
            />
            <nav className="panel-scroll flex-1 min-h-0 space-y-0.5">
              {visible.map(s => (
                <NavLink
                  key={s.name}
                  to={`/skills/${s.name}`}
                  className={() => `block px-3 py-2.5 rounded-lg transition-colors ${
                    selected?.name === s.name ? 'bg-surface-hover' : 'hover:bg-surface-hover/50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className={`text-[13px] font-medium truncate ${selected?.name === s.name ? 'text-text-primary' : 'text-text-secondary'}`}>
                      {s.title}
                    </span>
                    <span className="shrink-0 text-[11px] tabular-nums text-text-muted">
                      {s.tools.length} tool{s.tools.length === 1 ? '' : 's'}
                    </span>
                  </div>
                  {s.summary && <p className="mt-0.5 text-[11px] leading-snug text-text-muted line-clamp-2">{capitalize(s.summary)}</p>}
                </NavLink>
              ))}
              {visible.length === 0 && (
                <div className="px-3 py-6 text-center text-xs text-text-muted">No skill matches this filter.</div>
              )}
            </nav>
          </div>

          {selected ? <SkillDetail skill={selected} /> : (
            <div className="glass-card p-10 text-center">
              <div className="text-sm font-medium text-text-primary">Skill not found</div>
              <p className="mt-1 text-xs text-text-muted">
                <code className="font-mono">{name}</code> is not loaded by Inspektor.
              </p>
              <Link to="/skills" className="inline-block mt-3 text-xs font-semibold text-accent hover:text-accent-hover">
                Show all skills
              </Link>
            </div>
          )}
        </div>
      )}
    </div>
  )
}


const skillMd = {
  ...mdComponents,
  h2: ({ children }) => (
    <h3 className="text-[13px] font-semibold text-text-primary mt-6 mb-2 pb-1.5 border-b border-border/50">{children}</h3>
  ),
}

function capitalize(text) {
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : text
}


function SkillDetail({ skill }) {
  const body = useMemo(() => skill.markdown.replace(/^#\s+.*\n+/, ''), [skill.markdown])
  return (
    <article className="glass-card flex flex-col min-h-0 min-w-0">
      <header className="px-5 sm:px-6 pt-5 pb-4 border-b border-border/60">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h2 className="text-base font-semibold text-text-primary">{skill.title}</h2>
          <code className="font-mono text-[11px] text-text-muted">{skill.name}.md</code>
        </div>
        {skill.tools.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5">
            {skill.tools.map(t => (
              <span
                key={t.name}
                title={t.description || 'Unknown tool'}
                className={`font-mono text-[11px] px-2 py-0.5 rounded-md border ${
                  t.known
                    ? 'border-border bg-surface-tertiary text-text-secondary'
                    : 'border-verdict-malicious/40 bg-verdict-malicious/10 text-verdict-malicious'
                }`}
              >
                {t.name}
              </span>
            ))}
          </div>
        )}
      </header>
      <div className="panel-scroll flex-1 min-h-0 px-5 sm:px-6 py-4 max-h-[70vh] lg:max-h-none">
        <ReactMarkdown remarkPlugins={[remarkGfm]} components={skillMd}>
          {body}
        </ReactMarkdown>
      </div>
    </article>
  )
}


function Unavailable({ onRetry }) {
  return (
    <div className="glass-card p-8 sm:p-10 max-w-2xl mx-auto w-full text-center space-y-3">
      <div className="text-sm font-semibold text-text-primary">Skills are unavailable</div>
      <p className="text-[13px] text-text-secondary">
        Skills are served by Inspektor, which is not running or not reachable. Enable it from the
        <code className="font-mono text-xs bg-surface-tertiary px-1.5 py-0.5 rounded mx-1">manager/</code>
        directory on your host:
      </p>
      <pre className="inline-block text-left font-mono text-xs bg-surface-tertiary border border-border/50 rounded-lg px-3 py-2 text-text-primary">
        ./melissae-manager.sh inspektor
      </pre>
      <div>
        <button onClick={onRetry} className="btn">Check again</button>
      </div>
    </div>
  )
}
