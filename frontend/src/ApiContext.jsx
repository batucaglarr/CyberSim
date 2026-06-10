import { createContext, useContext } from 'react';
import { useStats, useCVEs, useRisk, useMitre } from './useApi';

const ApiCtx = createContext(null);

export function ApiProvider({ children }) {
  const stats = useStats();
  const cves  = useCVEs();
  const risk  = useRisk();
  const mitre = useMitre();
  return (
    <ApiCtx.Provider value={{ stats, cves, risk, mitre }}>
      {children}
    </ApiCtx.Provider>
  );
}

export function useApiData() {
  return useContext(ApiCtx);
}
