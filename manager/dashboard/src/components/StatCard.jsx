import { useState, useEffect, useRef } from 'react'
import { formatNumber } from '../utils'

// Animate integer values from their previous value to the new target.
// Non-integer values are returned untouched; reduced-motion users get no animation.
function useCountUp(target, duration = 700) {
  const animatable = Number.isInteger(target)
  const [display, setDisplay] = useState(animatable ? 0 : target)
  const fromRef = useRef(animatable ? 0 : target)

  useEffect(() => {
    if (!animatable) return undefined
    const reduced = typeof window !== 'undefined'
      && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    if (reduced || fromRef.current === target) {
      fromRef.current = target
      setDisplay(target)
      return undefined
    }
    const from = fromRef.current
    const start = performance.now()
    let raf = 0
    const tick = now => {
      const t = Math.min(1, (now - start) / duration)
      const eased = 1 - Math.pow(1 - t, 3)
      const v = t >= 1 ? target : Math.round(from + (target - from) * eased)
      fromRef.current = v
      setDisplay(v)
      if (t < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [target, animatable, duration])

  return animatable ? display : target
}


export default function StatCard({ value, label, onClick, variant, trend }) {
  const valueTone = {
    alert: 'text-verdict-malicious',
    critical: 'text-verdict-malicious',
    warning: 'text-verdict-suspicious',
    success: 'text-verdict-benign',
  }[variant] || 'text-text-primary'
  const shownValue = useCountUp(value)
  const Tag = onClick ? 'button' : 'div'

  return (
    <Tag
      type={onClick ? 'button' : undefined}
      className={`glass-card px-5 py-4 text-left w-full ${onClick ? 'transition-colors hover:border-border-light hover:bg-surface-tertiary/60' : ''}`}
      onClick={onClick}
    >
      <div className="text-xs text-text-muted">{label}</div>
      <div className="mt-1.5 flex items-baseline gap-2">
        <span className={`text-2xl font-semibold tabular-nums tracking-tight ${valueTone}`}>
          {typeof shownValue === 'number' ? formatNumber(shownValue) : shownValue}
        </span>
        {trend != null && trend !== 0 && (
          <span
            className={`text-[11px] font-medium tabular-nums ${trend > 0 ? 'text-verdict-malicious' : 'text-verdict-benign'}`}
            title="vs previous 24h"
          >
            {trend > 0 ? '+' : '−'}{Math.abs(trend)}%
          </span>
        )}
      </div>
    </Tag>
  )
}
