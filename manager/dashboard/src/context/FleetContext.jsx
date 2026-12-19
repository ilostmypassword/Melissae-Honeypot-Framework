import { createContext, useContext } from 'react'

export const FleetContext = createContext([])

export function useFleet() {
  return useContext(FleetContext)
}
