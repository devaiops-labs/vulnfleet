import { useCallback, useEffect, useState } from 'react';

/**
 * Width of an element in pixels, kept up to date (charts draw in real pixels). A callback
 * ref, so an element that appears after the first render (data loaded later) is measured.
 */
export function useWidth(initial = 640, min = 280) {
  const [element, setElement] = useState<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(initial);
  const ref = useCallback((node: HTMLDivElement | null) => {
    setElement(node);
  }, []);
  useEffect(() => {
    if (!element || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry) setWidth(Math.max(min, Math.floor(entry.contentRect.width)));
    });
    observer.observe(element);
    return () => {
      observer.disconnect();
    };
  }, [element, min]);
  return { ref, width };
}
