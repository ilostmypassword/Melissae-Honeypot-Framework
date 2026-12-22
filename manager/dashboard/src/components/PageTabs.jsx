import { NavLink, useLocation } from 'react-router-dom'
import { isScopedPath } from '../context/ScopeContext'
import { useFleet } from '../context/FleetContext'
import ScopeBar from './ScopeBar'
import { useDocumentTitle } from '../hooks'

export default function PageHeader({ title, tabs, meta, children }) {
  const location = useLocation()
  const sensors = useFleet()
  const scoped = isScopedPath(location.pathname)
  const tab = tabs?.find(t => t.to === location.pathname.replace(/\/$/, ''))
  useDocumentTitle(tab && tab !== tabs[0] ? `${title}: ${tab.label}` : title)
  return (
    <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-x-6 gap-y-3 border-b border-border lg:min-h-[52px]">
      <div className="flex items-end gap-6 min-w-0">
        <div className="pb-3 min-w-0">
          <h1 className="text-lg font-semibold text-text-primary tracking-tight leading-7">{title}</h1>
        </div>
        {tabs && (
          <nav aria-label={`${title} views`} className="flex gap-1 -mb-px overflow-x-auto scrollbar-none">
            {tabs.map(t => (
              <NavLink
                key={t.to}
                to={t.to}
                end
                viewTransition
                className={({ isActive }) => `px-3 pb-3 pt-1 text-[13px] font-medium border-b-2 whitespace-nowrap transition-colors ${
                  isActive ? 'border-accent text-text-primary' : 'border-transparent text-text-muted hover:text-text-secondary'
                }`}
              >
                {t.label}
                {t.count != null && <span className="ml-1.5 text-[11px] tabular-nums text-text-muted">{t.count}</span>}
              </NavLink>
            ))}
          </nav>
        )}
      </div>
      {(meta || children || scoped) && (
        <div className="pb-2.5 flex items-center gap-3 flex-wrap lg:justify-end">
          {meta && <span className="text-xs text-text-muted">{meta}</span>}
          {children}
          {scoped && <ScopeBar sensors={sensors} />}
        </div>
      )}
    </div>
  )
}
