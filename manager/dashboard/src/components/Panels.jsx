import { useState } from 'react'
import { copyText } from '../utils'

export function Section({ title, subtitle, actions, children, className = '' }) {
  return (
    <section className={`glass-card p-5 ${className}`}>
      <div className="flex items-start justify-between gap-3 mb-4">
        <div className="min-w-0">
          <h3 className="section-title">{title}</h3>
          {subtitle && <p className="text-[11px] text-text-muted mt-1">{subtitle}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  )
}

export function Empty({ children }) {
  return <p className="text-sm text-text-muted italic text-center py-10">{children}</p>
}

export function defang(value) {
  return String(value).replace(/^http/i, 'hxxp').replace(/\./g, '[.]')
}

const defaultCount = i => (i.count > 1 ? `×${i.count}` : null)

export function IocPanel({ iocs, subtitle = 'Extracted from shell commands, defanged when copied', renderCount = defaultCount }) {
  const [copied, setCopied] = useState('')
  const copy = async (key, value) => {
    if (await copyText(value)) {
      setCopied(key)
      setTimeout(() => setCopied(''), 1200)
    }
  }
  const all = [...iocs.urls, ...iocs.domains, ...iocs.ips].map(i => i.value)
  const groups = [['URLs', iocs.urls], ['Domains', iocs.domains], ['IPs', iocs.ips]].filter(([, l]) => l.length > 0)
  return (
    <Section
      title="Network indicators"
      subtitle={subtitle}
      actions={
        <button onClick={() => copy('__all', all.map(defang).join('\n'))} className="text-[11px] font-semibold text-accent hover:text-accent-hover whitespace-nowrap">
          {copied === '__all' ? '✓ Copied' : 'Copy all'}
        </button>
      }
    >
      <div className="panel-scroll max-h-[360px] -mr-3 pr-1 space-y-4">
        {groups.map(([label, list]) => (
          <div key={label}>
            <div className="text-[11px] text-text-muted mb-1.5">{label}</div>
            <div className="space-y-1">
              {list.map(i => {
                const count = renderCount(i)
                return (
                  <div key={i.value} className="flex items-center gap-2">
                    <code className="flex-1 min-w-0 text-[11px] font-mono text-verdict-malicious break-all">{defang(i.value)}</code>
                    {count && <span className="text-[11px] text-text-muted font-mono whitespace-nowrap">{count}</span>}
                    <button onClick={() => copy(i.value, defang(i.value))} className="text-[11px] text-text-muted hover:text-text-primary shrink-0">
                      {copied === i.value ? '✓' : 'copy'}
                    </button>
                  </div>
                )
              })}
            </div>
          </div>
        ))}
      </div>
    </Section>
  )
}
