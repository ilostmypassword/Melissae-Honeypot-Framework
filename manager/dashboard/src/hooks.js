import { useCallback, useEffect, useRef, useState } from 'react'
import { every } from './utils'

export function useDocumentTitle(title) {
  useEffect(() => {
    document.title = title ? `${title} · Melissae` : 'Melissae'
  }, [title])
}

export function useLatestRequest() {
  const seq = useRef(0)
  useEffect(() => () => { seq.current++ }, [])
  return useCallback(() => {
    const id = ++seq.current
    return () => id === seq.current
  }, [])
}

// Runs `request` now and every `interval` ms. `fresh` says whether `data` answers
// the current request: data of an earlier one (another period, another address)
// stays available while the new one loads, and is dropped if that load fails
export function useRemote(request, interval) {
  const [state, setState] = useState({ request: null, data: null, error: null })
  const [loading, setLoading] = useState(true)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let sent = 0
    let shown = 0
    const load = () => {
      const id = ++sent
      const settle = change => {
        if (id < shown) return
        shown = id
        setState(change)
        setLoading(false)
      }
      request().then(
        data => settle({ request, data, error: null }),
        error => settle(s => ({ request, data: s.request === request ? s.data : null, error })),
      )
    }
    setLoading(true)
    load()
    const stop = every(load, interval)
    return () => { shown = Infinity; stop() }
  }, [request, interval, attempt])
  return {
    ...state,
    loading,
    fresh: state.request === request,
    retry: useCallback(() => setAttempt(n => n + 1), []),
  }
}
