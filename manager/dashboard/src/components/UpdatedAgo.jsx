import { useEffect, useState } from 'react'

export default function UpdatedAgo({ at }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    setNow(Date.now())
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [at])
  if (!at) return null
  const s = Math.max(0, Math.floor((now - at) / 1000))
  if (s < 5) return 'updated just now'
  return s < 120 ? `updated ${s}s ago` : `updated ${Math.floor(s / 60)} min ago`
}
