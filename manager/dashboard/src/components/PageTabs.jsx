import { NavLink } from 'react-router-dom'

export default function PageTabs({ title, tabs, children }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-3 border-b border-border">
      <div className="flex items-end gap-6 min-w-0">
        <h1 className="text-xl font-semibold text-text-primary tracking-tight pb-2.5">{title}</h1>
        <nav className="flex gap-1 overflow-x-auto">
          {tabs.map(t => (
            <NavLink
              key={t.to}
              to={t.to}
              end
              viewTransition
              className={({ isActive }) => `px-3 pb-2.5 pt-1 text-[13px] font-medium border-b-2 -mb-px whitespace-nowrap transition-colors ${
                isActive ? 'border-accent text-text-primary' : 'border-transparent text-text-muted hover:text-text-secondary'
              }`}
            >
              {t.label}
              {t.count != null && <span className="ml-1.5 text-[10px] font-mono text-text-muted">{t.count}</span>}
            </NavLink>
          ))}
        </nav>
      </div>
      {children && <div className="pb-2.5 flex items-center gap-2 flex-wrap">{children}</div>}
    </div>
  )
}
