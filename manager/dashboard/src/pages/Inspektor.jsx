import { useState, useEffect, useRef, useCallback } from 'react'
import { Link } from 'react-router-dom'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { useInspektor } from '../context/InspektorContext'
import { useDocumentTitle } from '../hooks'
import LoadError from '../components/LoadError'
import { mdComponents } from '../components/InspektorMarkdown'
import { timeAgo, copyText } from '../utils'
import { exportReportToPdf } from '../inspektorPdf'
import { STATUS_STALE_RECHECK_MS, cachedInspektorStatus, fetchInspektorStatus } from '../api'

const SETUP_COMMAND = './melissae-manager.sh inspektor'
const POLL_STARTING_MS = 5000
const POLL_IDLE_MS = 30000

export default function Inspektor() {
  const { messages, busy, error, lastMeta, send, runReport, clearChat, markActive } = useInspektor()
  const [input, setInput] = useState('')
  const scrollRef = useRef(null)
  const inputRef = useRef(null)
  useDocumentTitle('Inspektor')

  const [status, setStatus] = useState(() => cachedInspektorStatus())
  const [checking, setChecking] = useState(false)

  const checkStatus = useCallback(async (refresh = false) => {
    setChecking(true)
    try {
      setStatus(await fetchInspektorStatus({ refresh }))
    } finally {
      setChecking(false)
    }
  }, [])

  useEffect(() => { checkStatus() }, [checkStatus])

  useEffect(() => {
    if (!status?.stale) return undefined
    const id = setTimeout(() => checkStatus(), STATUS_STALE_RECHECK_MS)
    return () => clearTimeout(id)
  }, [status, checkStatus])

  const wasBusy = useRef(busy)
  useEffect(() => {
    if (wasBusy.current && !busy && (error || status?.modelIssue)) checkStatus(true)
    wasBusy.current = busy
  }, [busy, error, status, checkStatus])

  const usable = Boolean(status?.enabled && status?.configured && status?.ready)
  const starting = Boolean(status?.enabled && status?.configured && !status?.ready)

  useEffect(() => {
    if (!status || usable) return undefined
    const id = setInterval(() => {
      if (!document.hidden) checkStatus(starting)
    }, starting ? POLL_STARTING_MS : POLL_IDLE_MS)
    return () => clearInterval(id)
  }, [status, usable, starting, checkStatus])

  // Mark the conversation as actively watched while this page is mounted and
  // the tab is visible — this resets the unread badge and suppresses notifs.
  useEffect(() => {
    const sync = () => markActive(!document.hidden)
    sync()
    document.addEventListener('visibilitychange', sync)
    return () => {
      document.removeEventListener('visibilitychange', sync)
      markActive(false)
    }
  }, [markActive])

  // Keep the view pinned to the latest message
  useEffect(() => {
    const el = scrollRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [messages, busy])

  useEffect(() => {
    const el = inputRef.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = `${el.scrollHeight}px`
  }, [input])

  const onSend = useCallback(() => {
    const text = input.trim()
    if (!text || busy) return
    setInput('')
    send(text)
    inputRef.current?.focus()
  }, [input, busy, send])

  const onKeyDown = e => {
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault()
      onSend()
    }
  }

  const isEmpty = messages.length <= 1 && messages[0]?.id === 'intro'

  if (!status) {
    return <InspektorLoadingState />
  }

  if (status.failed) {
    return (
      <LoadError
        title="Unable to check Inspektor"
        message="The manager API did not answer. Your conversation is kept."
        onRetry={() => checkStatus(true)}
      />
    )
  }

  if (!usable) {
    return <InspektorSetupGuide status={status} checking={checking} onRetry={() => checkStatus(true)} />
  }

  return (
    <div className="flex flex-col flex-1 min-h-0 animate-fade-in">
      <div className="flex items-center justify-between gap-3 mb-4 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <div className="relative flex items-center justify-center w-11 h-11 rounded-xl bg-gradient-to-br from-accent/25 to-accent/5 ring-1 ring-accent/30 text-accent shrink-0">
            <InspektorGlyph />
            <span
              className={`absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full ring-2 ring-surface ${
                busy ? 'bg-verdict-suspicious animate-pulse' : 'bg-verdict-benign'
              }`}
            />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold text-text-primary tracking-tight">Inspektor</h1>
              <span className="text-[11px] font-medium px-1.5 py-0.5 rounded bg-accent/15 text-accent">
                AI Analyst
              </span>
            </div>
            <span className="text-[11px] text-text-muted">
              {busy
                ? 'Analyzing…'
                : lastMeta?.generated_at
                  ? `Last briefing ${timeAgo(lastMeta.generated_at)}`
                  : 'AI threat analyst — on demand'}
            </span>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={clearChat}
            disabled={busy || isEmpty}
            title="Clear conversation"
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-surface-tertiary text-text-secondary hover:text-verdict-malicious hover:bg-verdict-malicious/10 text-sm font-semibold transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <TrashIcon />
            <span className="hidden sm:inline">Clear</span>
          </button>
          <button
            onClick={runReport}
            disabled={busy}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-accent/15 text-accent hover:bg-accent/25 text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <ReportIcon />
            <span className="hidden sm:inline">Generate report</span>
            <span className="sm:hidden">Report</span>
          </button>
        </div>
      </div>

      {MODEL_ISSUES[status.modelIssue] && <ModelIssue issue={MODEL_ISSUES[status.modelIssue]} model={status.model} />}

      <div
        ref={scrollRef}
        role="log"
        aria-label="Conversation"
        className="glass-card flex-1 overflow-y-auto p-4 sm:p-6 space-y-5 min-h-0 scroll-smooth"
      >
        {messages.map(m => (
          <Message key={m.id} msg={m} onExport={exportReportToPdf} />
        ))}

        {busy && (
          <div className="flex items-center gap-2.5 text-text-muted text-sm">
            <span className="flex items-center justify-center w-7 h-7 rounded-lg bg-accent/15 text-accent shrink-0">
              <InspektorGlyph size={15} />
            </span>
            <span className="flex gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-accent animate-bounce" style={{ animationDelay: '0ms' }} />
              <span className="w-1.5 h-1.5 rounded-full bg-accent animate-bounce" style={{ animationDelay: '150ms' }} />
              <span className="w-1.5 h-1.5 rounded-full bg-accent animate-bounce" style={{ animationDelay: '300ms' }} />
            </span>
            <span className="text-xs">Inspektor is analyzing the data. You can keep browsing.</span>
          </div>
        )}

        {error && (
          <div className="text-xs text-verdict-malicious bg-verdict-malicious/10 border border-verdict-malicious/20 rounded-lg px-3 py-2">
            {error}
          </div>
        )}
      </div>


      <div className="mt-4 shrink-0">
        <div className="glass-card flex items-end gap-2 p-2 focus-within:ring-1 focus-within:ring-accent/40 transition-shadow">
          <textarea
            ref={inputRef}
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={onKeyDown}
            rows={1}
            aria-label="Message to Inspektor"
            placeholder="Ask Inspektor about attackers, alerts, kill-chains…"
            className="flex-1 resize-none bg-transparent px-3 py-2 text-sm text-text-primary placeholder:text-text-muted outline-none max-h-32"
          />
          <button
            onClick={onSend}
            disabled={busy || !input.trim()}
            className="shrink-0 inline-flex items-center justify-center w-9 h-9 rounded-lg bg-text-primary text-surface hover:bg-white transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            aria-label="Send"
          >
            <SendIcon />
          </button>
        </div>
        <p className="text-[10px] text-text-muted mt-1.5 px-1">
          Inspektor runs only when you ask — leave the page while it thinks, you'll get a notification when it answers.
        </p>
      </div>
    </div>
  )
}


function ModelIssue({ issue, model }) {
  return (
    <section
      role="alert"
      aria-labelledby="inspektor-model-issue"
      className="mb-4 shrink-0 max-h-[45vh] overflow-y-auto rounded-xl border border-verdict-suspicious/30 bg-verdict-suspicious/10 px-4 py-3 space-y-2 text-[13px] text-text-secondary"
    >
      <h2 id="inspektor-model-issue" className="font-semibold text-verdict-suspicious">{issue.title}</h2>
      {model && (
        <p>Configured model: <code className="font-mono text-xs text-text-primary break-all">{model}</code></p>
      )}
      <p>{issue.fix}</p>
      {issue.wizard && <CommandLine command={SETUP_COMMAND} />}
    </section>
  )
}

function InspektorLoadingState() {
  return (
    <div className="flex flex-col flex-1 min-h-0 animate-fade-in">
      <div className="flex items-center gap-3 mb-4 shrink-0">
        <div className="skeleton w-11 h-11 rounded-xl" />
        <div className="space-y-2">
          <div className="skeleton h-4 w-28" />
          <div className="skeleton h-3 w-40" />
        </div>
      </div>
      <div className="skeleton flex-1 rounded-xl" />
    </div>
  )
}

function InspektorSetupGuide({ status, checking, onRetry }) {
  const phase = !status.enabled ? 'disabled' : !status.configured ? 'nokey' : 'starting'
  const copy = PHASES[phase]

  return (
    <div className="flex flex-col gap-6 animate-fade-in">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="relative flex items-center justify-center w-11 h-11 rounded-xl bg-gradient-to-br from-accent/25 to-accent/5 ring-1 ring-accent/30 text-accent shrink-0">
            <InspektorGlyph />
            <span className={`absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full ring-2 ring-surface ${copy.dot}`} />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold text-text-primary tracking-tight">Inspektor</h1>
              <span className={`text-[11px] font-medium px-1.5 py-0.5 rounded ${copy.badgeTone}`}>{copy.badge}</span>
            </div>
            <span className="text-[11px] text-text-muted">
              AI threat analyst{status.checkedAt ? ` · checked ${checkedLabel(status.checkedAt)}` : ''}
            </span>
          </div>
        </div>
        <button
          onClick={onRetry}
          disabled={checking}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-surface-tertiary hover:bg-surface-hover text-text-secondary hover:text-text-primary text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed shrink-0"
        >
          <RefreshIcon spinning={checking} />
          {checking ? 'Checking…' : 'Check again'}
        </button>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_340px] items-start">
        <section className="glass-card p-5 sm:p-6 space-y-6" aria-labelledby="inspektor-setup-title">
          <div className="space-y-1.5">
            <h2 id="inspektor-setup-title" className="text-base font-semibold text-text-primary">{copy.title}</h2>
            <p className="text-sm text-text-secondary leading-relaxed max-w-2xl">{copy.lead}</p>
          </div>

          <ul className="grid grid-cols-1 sm:grid-cols-3 gap-2" aria-label="Setup status">
            <Check label="Container" state={status.enabled ? 'ok' : 'todo'} value={status.enabled ? 'Running' : 'Not running'} />
            <Check
              label="Bedrock API key"
              state={!status.enabled ? 'unknown' : status.configured ? 'ok' : 'todo'}
              value={!status.enabled ? 'Unknown' : status.configured ? 'Configured' : 'Missing'}
            />
            <Check
              label="Agent"
              state={phase === 'starting' ? 'wait' : 'unknown'}
              value={phase === 'starting' ? 'Starting…' : 'Waiting for setup'}
            />
          </ul>

          {phase === 'starting' ? (
            <div className="flex items-start gap-3 rounded-lg border border-border/60 bg-surface-tertiary/40 px-4 py-3 text-[13px] text-text-secondary">
              <RefreshIcon spinning />
              <p>
                The container is up and the key is set: Inspektor is connecting to MongoDB and loading its
                tools. This page opens the chat by itself as soon as it is ready.
              </p>
            </div>
          ) : (
            <ol className="space-y-5">
              <Step n={1} title="Run the setup wizard on the manager host">
                <p>From the <code className="font-mono text-xs bg-surface-tertiary px-1.5 py-0.5 rounded">manager/</code> directory:</p>
                <CommandLine command={SETUP_COMMAND} />
              </Step>
              <Step n={2} title="Enable it and paste a Bedrock API key">
                <p>
                  Answer <kbd className="font-mono text-xs bg-surface-tertiary px-1.5 py-0.5 rounded">y</kbd>, then
                  give the API key, the region and the model ID. Create the key in{' '}
                  <strong className="text-text-primary font-medium">AWS Console → Amazon Bedrock → API keys</strong> and
                  check that the model is granted in <strong className="text-text-primary font-medium">Model access</strong>.
                </p>
              </Step>
              <Step n={3} title="Come back here" last>
                <p>The wizard builds and starts the container. This page checks on its own; use <strong className="text-text-primary font-medium">Check again</strong> to skip the wait.</p>
              </Step>
            </ol>
          )}

          <p className="text-[11px] text-text-muted pt-4 border-t border-border/40 leading-relaxed">
            The key stays in <code className="font-mono">manager/.env</code> (mode 600) and never reaches the browser.
            Run the same command again to change it or to turn Inspektor off.
          </p>
        </section>

        <aside className="glass-card p-5 space-y-4" aria-labelledby="inspektor-about-title">
          <h2 id="inspektor-about-title" className="section-title">What Inspektor does</h2>
          <ul className="space-y-4">
            <Feature icon={<ChatIcon />} title="Answers questions about your hive">
              Attackers, alerts, campaigns and sensors, in plain language, with the queries it ran.
            </Feature>
            <Feature icon={<ReportIcon />} title="Writes threat briefings">
              One click for a full report of current threats, exportable to PDF.
            </Feature>
            <Feature icon={<BookIcon />} title="Follows written procedures">
              Investigation skills you can read and edit, available even before setup.
            </Feature>
          </ul>
          <Link
            to="/skills"
            className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-accent hover:text-accent-hover"
          >
            Browse the skills <span aria-hidden="true">→</span>
          </Link>
          <p className="text-[11px] text-text-muted leading-relaxed pt-3 border-t border-border/40">
            Runs only when you ask: nothing is sent to Amazon Bedrock until you chat or request a briefing.
          </p>
        </aside>
      </div>
    </div>
  )
}

function checkedLabel(iso) {
  return Date.now() - Date.parse(iso) < 10000 ? 'just now' : timeAgo(iso)
}

const MODEL_ISSUES = {
  retired: {
    title: 'AWS has retired this model: Inspektor cannot answer',
    fix: 'On the manager host, run the setup wizard again and press Enter at the model prompt to use the default model.',
    wizard: true,
  },
  access: {
    title: 'This AWS account has no access to the model',
    fix: 'Open the model in the Amazon Bedrock console and request access, or run the setup wizard again to choose another model.',
    wizard: true,
  },
  region: {
    title: 'This model cannot be called from the configured region',
    fix: 'Most models need an inference profile ID that matches the region, such as eu.anthropic… or us.anthropic…. Run the setup wizard again and type “default” at the model prompt, or enter another ID.',
    wizard: true,
  },
  key: {
    title: 'Amazon Bedrock rejected the API key',
    fix: 'The key may be expired or revoked. Create a new one in the AWS console, then run the setup wizard again to enter it.',
    wizard: true,
  },
  setting: {
    title: 'The model rejects the temperature setting',
    fix: 'Recent Claude models no longer accept it. Remove “temperature” from manager/inspektor/config.yml, then restart the manager.',
  },
}

const PHASES = {
  disabled: {
    badge: 'Not set up', badgeTone: 'bg-surface-tertiary text-text-muted', dot: 'bg-text-muted',
    title: 'Turn on the AI analyst',
    lead: 'Inspektor is optional and off on this manager. It needs an Amazon Bedrock API key; setup takes about a minute.',
  },
  nokey: {
    badge: 'API key missing', badgeTone: 'bg-verdict-suspicious/15 text-verdict-suspicious', dot: 'bg-verdict-suspicious',
    title: 'Add a Bedrock API key',
    lead: 'The Inspektor container is running but has no Amazon Bedrock API key, so it cannot answer yet.',
  },
  starting: {
    badge: 'Starting', badgeTone: 'bg-accent/15 text-accent', dot: 'bg-verdict-suspicious animate-pulse',
    title: 'Inspektor is starting',
    lead: 'Almost there.',
  },
}

const CHECK_TONES = {
  ok: { dot: 'bg-verdict-benign', text: 'text-verdict-benign', icon: '✓' },
  todo: { dot: 'bg-verdict-suspicious', text: 'text-verdict-suspicious', icon: '!' },
  wait: { dot: 'bg-accent animate-pulse', text: 'text-accent', icon: '…' },
  unknown: { dot: 'bg-text-muted/60', text: 'text-text-muted', icon: '–' },
}

function Check({ label, state, value }) {
  const tone = CHECK_TONES[state] || CHECK_TONES.unknown
  return (
    <li className="flex items-center gap-3 rounded-lg border border-border/60 bg-surface-tertiary/40 px-3 py-2.5">
      <span className={`flex items-center justify-center w-5 h-5 rounded-full text-[11px] font-bold text-surface ${tone.dot}`} aria-hidden="true">
        {tone.icon}
      </span>
      <div className="min-w-0">
        <div className="text-[11px] text-text-muted">{label}</div>
        <div className={`text-[13px] font-medium ${tone.text}`}>{value}</div>
      </div>
    </li>
  )
}

function Feature({ icon, title, children }) {
  return (
    <li className="flex gap-3">
      <span className="flex items-center justify-center w-8 h-8 rounded-lg bg-accent/15 text-accent shrink-0">{icon}</span>
      <div className="min-w-0">
        <div className="text-[13px] font-semibold text-text-primary">{title}</div>
        <p className="text-[12px] leading-relaxed text-text-secondary">{children}</p>
      </div>
    </li>
  )
}

function CommandLine({ command }) {
  const [copied, setCopied] = useState(false)
  const onCopy = async () => {
    if (await copyText(command)) {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    }
  }
  return (
    <div className="flex items-stretch rounded-lg border border-border/60 bg-surface-tertiary/80 overflow-hidden">
      <pre className="flex-1 min-w-0 text-[12.5px] font-mono px-3 py-2 whitespace-pre-wrap break-all text-text-primary">
        <span className="text-text-muted select-none">$ </span>{command}
      </pre>
      <button
        onClick={onCopy}
        className="shrink-0 px-3 text-[11px] font-semibold border-l border-border/60 text-text-secondary hover:text-text-primary hover:bg-surface-hover transition-colors"
        aria-label="Copy the command"
      >
        {copied ? '✓ Copied' : 'Copy'}
      </button>
    </div>
  )
}

function Step({ n, title, children, last }) {
  return (
    <li className="flex gap-3">
      <div className="flex flex-col items-center shrink-0">
        <span className="flex items-center justify-center w-7 h-7 rounded-full bg-accent/15 text-accent text-xs font-bold">
          {n}
        </span>
        {!last && <span className="w-px flex-1 bg-border/50 mt-1" />}
      </div>
      <div className="min-w-0 flex-1 pb-1 space-y-2">
        <div className="text-sm font-semibold text-text-primary">{title}</div>
        <div className="text-[13px] leading-relaxed text-text-secondary space-y-2">{children}</div>
      </div>
    </li>
  )
}

function ChatIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
    </svg>
  )
}

function BookIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z" />
      <path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5" />
    </svg>
  )
}

// A single chat bubble (user or assistant; assistant reports get a PDF action)
function Message({ msg, onExport }) {
  const isUser = msg.role === 'user'
  if (isUser) {
    return (
      <div className="flex justify-end">
        <div className="max-w-[85%] rounded-2xl rounded-br-sm bg-accent/15 text-text-primary px-4 py-2.5 text-sm whitespace-pre-wrap">
          {msg.content}
        </div>
      </div>
    )
  }
  return (
    <div className="flex gap-3">
      <span className="flex items-center justify-center w-7 h-7 rounded-lg bg-accent/15 text-accent shrink-0 mt-0.5">
        <InspektorGlyph size={15} />
      </span>
      <div className="min-w-0 flex-1">
        {msg.kind === 'report' && (
          <div className="flex items-center justify-between gap-2 mb-2">
            <span className="text-[11px] font-medium text-text-muted">
              Threat briefing
              {msg.meta?.threats_analyzed != null ? ` · ${msg.meta.threats_analyzed} threats` : ''}
            </span>
            <button
              onClick={() => onExport(msg.content, msg.meta || {})}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-surface-tertiary hover:bg-surface-hover text-text-secondary hover:text-text-primary text-[11px] font-semibold transition-colors"
            >
              <PdfIcon />
              Export PDF
            </button>
          </div>
        )}
        {Array.isArray(msg.trace) && msg.trace.length > 0 && (
          <TracePanel trace={msg.trace} />
        )}
        <div
          className={`max-w-none ${
            msg.kind === 'report'
              ? 'glass-card p-4 border border-border/50'
              : 'rounded-2xl rounded-bl-sm bg-surface-tertiary/50 px-4 py-2.5'
          }`}
        >
          <ReactMarkdown remarkPlugins={[remarkGfm]} components={mdComponents}>
            {msg.content}
          </ReactMarkdown>
        </div>
      </div>
    </div>
  )
}

function TracePanel({ trace }) {
  const [open, setOpen] = useState(false)
  const [expanded, setExpanded] = useState(() => new Set())

  const toggleStep = i => {
    setExpanded(prev => {
      const next = new Set(prev)
      if (next.has(i)) next.delete(i)
      else next.add(i)
      return next
    })
  }

  return (
    <div className="mb-2 border border-border/50 rounded-lg bg-surface-tertiary/30 overflow-hidden">
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center justify-between gap-2 px-3 py-2 text-[11px] font-medium text-text-muted hover:text-text-primary transition-colors"
      >
        <span className="flex items-center gap-2">
          <BrainIcon />
          Thinking · {trace.length} step{trace.length === 1 ? '' : 's'}
        </span>
        <ChevronIcon open={open} />
      </button>
      {open && (
        <div className="border-t border-border/50 px-3 py-2 space-y-2">
          {trace.map((step, i) => {
            const isOpen = expanded.has(i)
            return (
              <div key={i} className="rounded-md bg-surface/60 border border-border/40">
                <button
                  onClick={() => toggleStep(i)}
                  className="w-full flex items-center justify-between gap-2 px-3 py-1.5 text-left hover:bg-surface-hover/40 transition-colors"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[10px] font-mono text-text-muted shrink-0">#{step.step}</span>
                    <span className="text-[11px] font-mono text-accent truncate">
                      {step.tool || '(no tool)'}
                    </span>
                  </div>
                  <ChevronIcon open={isOpen} small />
                </button>
                {isOpen && (
                  <div className="px-3 pb-2 pt-1 space-y-2 border-t border-border/30">
                    {step.thought && (
                      <TraceBlock label="Reasoning" body={step.thought} />
                    )}
                    {step.input && (
                      <TraceBlock label="Input" body={step.input} mono />
                    )}
                    {step.output && (
                      <TraceBlock label="Output" body={step.output} mono />
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

function TraceBlock({ label, body, mono }) {
  return (
    <div>
      <div className="text-[11px] font-medium text-text-muted mb-0.5">
        {label}
      </div>
      <pre
        className={`text-[11px] leading-snug whitespace-pre-wrap break-words text-text-secondary bg-surface-tertiary/60 rounded px-2 py-1.5 max-h-60 overflow-auto ${
          mono ? 'font-mono' : ''
        }`}
      >
        {body}
      </pre>
    </div>
  )
}

function BrainIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 5a3 3 0 0 0-3 3v.5a3 3 0 0 0-2 5.2A3 3 0 0 0 9 19a3 3 0 0 0 3-3V5Z" />
      <path d="M12 5a3 3 0 0 1 3 3v.5a3 3 0 0 1 2 5.2A3 3 0 0 1 15 19a3 3 0 0 1-3-3" />
    </svg>
  )
}

function ChevronIcon({ open, small }) {
  const s = small ? 11 : 13
  return (
    <svg
      width={s} height={s} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"
      className={`transition-transform ${open ? 'rotate-180' : ''}`}
    >
      <path d="m6 9 6 6 6-6" />
    </svg>
  )
}

// Inspektor brand glyph: a magnifier with a check, matching the navbar item
function InspektorGlyph({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="10.5" cy="10.5" r="6.5" />
      <path d="m20 20-4.5-4.5" />
      <path d="m8 10.5 1.8 1.8L13 9" />
    </svg>
  )
}

function ReportIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <path d="M14 2v6h6M8 13h8M8 17h8M8 9h2" />
    </svg>
  )
}

function TrashIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6" />
      <line x1="10" y1="11" x2="10" y2="17" />
      <line x1="14" y1="11" x2="14" y2="17" />
    </svg>
  )
}

function SendIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M22 2 11 13M22 2l-7 20-4-9-9-4 20-7z" />
    </svg>
  )
}

function PdfIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <path d="M14 2v6h6" />
      <path d="M9 15h6M9 18h3" />
    </svg>
  )
}

function RefreshIcon({ spinning }) {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={spinning ? 'animate-spin' : ''}>
      <path d="M21 12a9 9 0 1 1-3-6.7L21 8" />
      <path d="M21 3v5h-5" />
    </svg>
  )
}
