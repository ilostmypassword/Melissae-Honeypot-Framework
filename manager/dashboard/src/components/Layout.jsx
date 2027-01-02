import { useState, useEffect, useMemo } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { ALERTS_CHANGED, fetchSensors, fetchAlertCounts } from '../api'
import { IS_MAC, every } from '../utils'
import { useInspektor } from '../context/InspektorContext'
import { FleetContext } from '../context/FleetContext'
import CommandPalette from './CommandPalette'
import HealthBanner, { fleetIssues } from './HealthBanner'

const ALERT_BADGE_REFRESH = 20_000
const FLEET_REFRESH = 30_000

const navSections = [
  {
    label: 'Monitor',
    items: [
      { to: '/', label: 'Overview', icon: DashboardIcon },
      { to: '/alerts', label: 'Alerts', icon: AlertIcon, badge: 'alerts' },
      { to: '/sensors', label: 'Sensors', icon: SensorIcon, badge: 'sensors' },
    ],
  },
  {
    label: 'Investigate',
    items: [
      { to: '/attackers', label: 'Attackers', icon: AttackerIcon },
      { to: '/campaigns', label: 'Campaigns', icon: CampaignIcon },
      { to: '/search', label: 'Search', icon: SearchIcon },
    ],
  },
  {
    label: 'AI',
    items: [
      { to: '/inspektor', label: 'Inspektor', icon: InspektorIcon, badge: 'inspektor' },
      { to: '/skills', label: 'Skills', icon: SkillsIcon },
    ],
  },
]


export default function Layout({ children }) {
  const location = useLocation()
  const { unread: inspektorUnread } = useInspektor()
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [alertBadge, setAlertBadge] = useState(0)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [sensors, setSensors] = useState([])
  const [now, setNow] = useState(() => Date.now())


  useEffect(() => {
    setSidebarOpen(false)
  }, [location.pathname])


  useEffect(() => {
    const handler = e => { if (e.key === 'Escape') setSidebarOpen(false) }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [])

  // Ctrl/Cmd+K toggles the command palette
  useEffect(() => {
    const handler = e => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen(o => !o)
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [])

  // Poll the number of attackers with new alerts for the navbar badge
  useEffect(() => {
    let cancelled = false
    const tick = async () => {
      try {
        const c = await fetchAlertCounts()
        if (!cancelled) setAlertBadge(c?.new_attackers ?? 0)
      } catch {
        /* ignore: best-effort */
      }
    }
    tick()
    const stop = every(tick, ALERT_BADGE_REFRESH)
    window.addEventListener(ALERTS_CHANGED, tick)
    return () => {
      cancelled = true
      stop()
      window.removeEventListener(ALERTS_CHANGED, tick)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    const tick = async () => {
      try {
        const data = await fetchSensors()
        if (!cancelled && Array.isArray(data)) setSensors(data)
      } catch {
        /* ignore: best-effort */
      }
      if (!cancelled) setNow(Date.now())
    }
    tick()
    const stop = every(tick, FLEET_REFRESH)
    return () => { cancelled = true; stop() }
  }, [])

  const fillsWindow = /^\/inspektor\/?$/.test(location.pathname)

  const issues = useMemo(() => fleetIssues(sensors, now), [sensors, now])

  const badgeValue = key => {
    if (key === 'alerts') return alertBadge
    if (key === 'inspektor') return inspektorUnread
    if (key === 'sensors') return issues.length
    return 0
  }

  return (
    <FleetContext.Provider value={sensors}>
    <div className="min-h-screen flex">
      <a href="#content" className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-[60] btn">
        Skip to content
      </a>

      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}


      <nav aria-label="Main" style={{ viewTransitionName: 'melissae-sidebar' }} className={`w-[230px] bg-surface-secondary border-r border-border flex flex-col fixed top-0 left-0 h-screen z-50 transition-[transform,visibility] duration-300 ease-in-out
        ${sidebarOpen ? 'translate-x-0' : '-translate-x-full invisible lg:visible lg:translate-x-0'}`}>

        <div className="flex items-center justify-between gap-3 px-5 py-5">
          <div className="flex items-center gap-3 min-w-0">
            <img src="/logo.svg" alt="" className="h-9 w-9 shrink-0" />
            <div className="min-w-0">
              <span className="text-base font-semibold text-text-primary tracking-tight block truncate">
                Melissae
              </span>
              <span className="text-[11px] text-text-muted">
                Honeypot framework
              </span>
            </div>
          </div>

          <button
            onClick={() => setSidebarOpen(false)}
            className="lg:hidden shrink-0 p-1 rounded-md text-text-muted hover:text-text-primary hover:bg-surface-hover/50 transition-colors"
            aria-label="Close menu"
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><path d="M18 6L6 18M6 6l12 12"/></svg>
          </button>
        </div>

        <div className="glow-line mx-4" />


        <div className="px-3 pt-4">
          <button
            type="button"
            onClick={() => { setSidebarOpen(false); setPaletteOpen(true) }}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-lg bg-surface-tertiary border border-border text-[12px] text-text-muted hover:text-text-secondary hover:border-border-light transition-colors"
            aria-label="Open command palette"
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><line x1="16.5" y1="16.5" x2="21" y2="21" /></svg>
            <span className="flex-1 text-left">Quick jump</span>
            <kbd className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-surface border border-border">{IS_MAC ? '⌘ K' : 'Ctrl K'}</kbd>
          </button>
        </div>


        <div className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {navSections.map(section => (
            <div key={section.label}>
              <p className="section-title px-3 mb-2">
                {section.label}
              </p>
              <div className="flex flex-col gap-0.5">
                {section.items.map(item => {
                  const isActive = item.to === '/'
                    ? location.pathname === '/'
                    : location.pathname.startsWith(item.to)
                  const badgeCount = item.badge ? badgeValue(item.badge) : 0
                  const badgeTone = item.badge === 'inspektor'
                    ? 'bg-accent/20 text-accent-hover'
                    : item.badge === 'sensors' && !issues.some(i => i.level === 'critical')
                      ? 'bg-verdict-suspicious/15 text-verdict-suspicious'
                      : 'bg-verdict-malicious/15 text-[#dba3a3]'
                  const badgeTitle = item.badge === 'alerts'
                    ? `${badgeCount} attacker${badgeCount > 1 ? 's' : ''} with new alerts`
                    : `${badgeCount} pending`
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      viewTransition
                      aria-current={isActive ? 'page' : undefined}
                      className={`flex items-center gap-3 px-3 py-2 rounded-lg text-[13px] font-medium transition-colors group ${
                        isActive
                          ? 'bg-surface-hover text-text-primary'
                          : 'text-text-secondary hover:text-text-primary hover:bg-surface-hover/50'
                      }`}
                    >
                      <item.icon active={isActive} />
                      <span className="truncate flex-1">{item.label}</span>
                      {badgeCount > 0 && (
                        <span aria-label={badgeTitle} title={badgeTitle} className={`shrink-0 ml-auto inline-flex items-center justify-center min-w-[18px] h-[18px] px-1.5 rounded-full text-[11px] font-medium tabular-nums leading-none ${badgeTone}`}>
                          {badgeCount > 99 ? '99+' : badgeCount}
                        </span>
                      )}
                    </NavLink>
                  )
                })}
              </div>
            </div>
          ))}
        </div>


        <div className="px-5 py-4 border-t border-border">
          <p className="text-[11px] text-text-muted tabular-nums">
            Melissae v2.18
          </p>
        </div>
      </nav>


      <div className={`flex-1 flex flex-col min-w-0 lg:ml-[230px] ${fillsWindow ? 'h-dvh' : ''}`}>

        <header className="lg:hidden flex items-center gap-3 px-4 py-3 bg-surface-secondary border-b border-border sticky top-0 z-30">
          <button
            onClick={() => setSidebarOpen(true)}
            className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-surface-hover/50 transition-colors"
            aria-label="Open menu"
            aria-expanded={sidebarOpen}
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
          </button>
          <img src="/logo.svg" alt="" className="h-7 w-7" />
          <span className="text-sm font-semibold text-text-primary tracking-tight">Melissae</span>
        </header>

        <HealthBanner issues={issues} />

        <main id="content" tabIndex={-1} className={`flex-1 px-4 py-5 sm:px-8 sm:py-6 min-w-0 w-full max-w-[1680px] mx-auto outline-none ${fillsWindow ? 'min-h-0 flex flex-col overflow-y-auto' : ''}`}>
          {children}
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
    </FleetContext.Provider>
  )
}

function DashboardIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <rect x="3" y="3" width="7" height="9" rx="1.5" />
      <rect x="14" y="3" width="7" height="5" rx="1.5" />
      <rect x="14" y="12" width="7" height="9" rx="1.5" />
      <rect x="3" y="16" width="7" height="5" rx="1.5" />
    </svg>
  )
}

function SensorIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <rect x="2" y="6" width="20" height="12" rx="2" />
      <line x1="6" y1="10" x2="6" y2="14" />
      <line x1="10" y1="10" x2="10" y2="14" />
      <line x1="14" y1="10" x2="14" y2="14" />
      <line x1="18" y1="10" x2="18" y2="14" />
    </svg>
  )
}

function SearchIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <circle cx="11" cy="11" r="7" />
      <line x1="16.5" y1="16.5" x2="21" y2="21" />
    </svg>
  )
}



function InspektorIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <circle cx="11" cy="11" r="7" />
      <line x1="21" y1="21" x2="16.65" y2="16.65" />
      <path d="M8.5 11.5l2 2 3-3.5" />
    </svg>
  )
}


function SkillsIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <path d="M4 19.5V5a2 2 0 0 1 2-2h13v15H6.5A2.5 2.5 0 0 0 4 20.5 2.5 2.5 0 0 0 6.5 23H19v-5" />
      <line x1="8" y1="7.5" x2="15" y2="7.5" />
      <line x1="8" y1="11" x2="13" y2="11" />
    </svg>
  )
}


function AttackerIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <circle cx="12" cy="12" r="10" />
      <circle cx="12" cy="12" r="4" />
      <line x1="12" y1="2" x2="12" y2="6" />
      <line x1="12" y1="18" x2="12" y2="22" />
      <line x1="2" y1="12" x2="6" y2="12" />
      <line x1="18" y1="12" x2="22" y2="12" />
    </svg>
  )
}


function CampaignIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <circle cx="12" cy="5" r="2.5" />
      <circle cx="5" cy="18" r="2.5" />
      <circle cx="19" cy="18" r="2.5" />
      <line x1="10.8" y1="7.2" x2="6.2" y2="15.8" />
      <line x1="13.2" y1="7.2" x2="17.8" y2="15.8" />
      <line x1="7.5" y1="18" x2="16.5" y2="18" />
    </svg>
  )
}


function AlertIcon({ active }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 transition-colors ${active ? 'text-text-primary' : 'text-text-muted group-hover:text-text-secondary'}`}>
      <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </svg>
  )
}

