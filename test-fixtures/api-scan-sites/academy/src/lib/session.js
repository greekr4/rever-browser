import { createContext } from 'preact';
import { useContext, useEffect } from 'preact/hooks';

export const Session = createContext({ viewer: null, setViewer() {} });
export const useSession = () => useContext(Session);

export function useTitle(title) {
  useEffect(() => { document.title = `${title} at Academy`; }, [title]);
}
