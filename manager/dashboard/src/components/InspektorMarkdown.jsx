export const mdComponents = {
  h1: ({ children }) => (
    <h1 className="text-base font-bold text-text-primary mt-2 mb-3">{children}</h1>
  ),
  h2: ({ children }) => (
    <h2 className="text-sm font-medium text-text-secondary mt-1 mb-2">
      {children}
    </h2>
  ),
  h3: ({ children }) => (
    <h3 className="text-xs font-medium text-accent mt-4 mb-2">
      {children}
    </h3>
  ),
  p: ({ children }) => (
    <p className="text-sm text-text-secondary leading-relaxed mb-2">{children}</p>
  ),
  strong: ({ children }) => (
    <strong className="font-semibold text-text-primary">{children}</strong>
  ),
  ul: ({ children }) => <ul className="space-y-1.5 mb-2 pl-5 list-disc marker:text-accent">{children}</ul>,
  ol: ({ children }) => <ol className="space-y-1.5 mb-2 pl-5 list-decimal marker:text-accent">{children}</ol>,
  li: ({ children }) => (
    <li className="text-sm text-text-secondary leading-snug pl-0.5">{children}</li>
  ),
  pre: ({ children }) => (
    <pre className="my-2 overflow-x-auto rounded-lg bg-surface-tertiary border border-border/50 px-3 py-2.5 text-[12px] leading-relaxed [&>code]:bg-transparent [&>code]:p-0 [&>code]:rounded-none">
      {children}
    </pre>
  ),
  code: ({ children }) => (
    <code className="font-mono text-[12px] px-1.5 py-0.5 rounded bg-surface-tertiary text-text-primary">
      {children}
    </code>
  ),
  table: ({ children }) => (
    <div className="overflow-x-auto my-2 rounded-lg border border-border/50">
      <table className="w-full text-xs">{children}</table>
    </div>
  ),
  thead: ({ children }) => <thead className="bg-surface-tertiary/60">{children}</thead>,
  th: ({ children }) => (
    <th className="text-left font-medium text-[11px] text-text-muted px-3 py-2">
      {children}
    </th>
  ),
  td: ({ children }) => (
    <td className="px-3 py-2 text-text-secondary border-t border-border/40 align-top">
      {children}
    </td>
  ),
  a: ({ children, href }) => {
    if (!isTrustedLink(href)) {
      return (
        <span className="text-text-secondary">
          {children}
          {href && String(children) !== href ? <code className="ml-1 font-mono text-[11px] text-text-muted">{href}</code> : null}
        </span>
      )
    }
    return (
      <a href={href} className="text-accent hover:text-accent-hover underline" target="_blank" rel="noopener noreferrer">
        {children}
      </a>
    )
  },
}

const TRUSTED_LINK_HOSTS = [
  'attack.mitre.org',
  'cve.mitre.org',
  'www.cve.org',
  'nvd.nist.gov',
  'www.cisa.gov',
  'melissae-documentation.readthedocs.io',
]

function isTrustedLink(href) {
  if (!href) return false
  try {
    const url = new URL(href)
    if (url.protocol !== 'https:') return false
    return TRUSTED_LINK_HOSTS.includes(url.hostname.toLowerCase())
  } catch {
    return false
  }
}
