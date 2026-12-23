export default function LoadError({ message, onRetry, stale = false, text, title = 'Unable to load data' }) {
  const retry = onRetry && <button onClick={onRetry} className="btn py-1">Retry</button>
  if (stale || text) {
    return (
      <div role="alert" className="glass-card px-4 py-2 flex items-center gap-3 text-xs text-verdict-suspicious border-verdict-suspicious/25">
        <span className="flex-1 min-w-0">{text || `Refresh failed (${message}): showing the last data received.`}</span>
        {retry}
      </div>
    )
  }
  return (
    <div role="alert" className="glass-card text-verdict-malicious p-6 text-center border-verdict-malicious/20 animate-fade-in">
      <div className="font-medium">{title}</div>
      <div className="text-sm mt-1 opacity-75">{message}</div>
      {retry && <div className="mt-3">{retry}</div>}
    </div>
  )
}
