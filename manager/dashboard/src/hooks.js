import { useCallback, useEffect, useRef } from 'react'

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
