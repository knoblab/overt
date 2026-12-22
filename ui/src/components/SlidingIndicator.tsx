import { useLayoutEffect, useRef, useState } from 'react';

export function useSlidingIndicator(
  containerRef: React.RefObject<HTMLDivElement | null>,
  activeKey: string,
) {
  const [rect, setRect] = useState<{
    left: number;
    width: number;
    ready: boolean;
    animate: boolean;
  }>({ left: 0, width: 0, ready: false, animate: false });

  const hasMountedRef = useRef(false);
  const prevKeyRef = useRef(activeKey);

  useLayoutEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const measure = (shouldAnimate: boolean) => {
      const activeEl = container.querySelector<HTMLElement>('[data-active="true"]');
      if (!activeEl) return;
      setRect({
        left: activeEl.offsetLeft,
        width: activeEl.offsetWidth,
        ready: true,
        animate: shouldAnimate,
      });
    };

    const keyChanged = hasMountedRef.current && prevKeyRef.current !== activeKey;
    prevKeyRef.current = activeKey;
    hasMountedRef.current = true;

    measure(keyChanged);

    const observer = new ResizeObserver(() => {
      measure(false);
    });
    observer.observe(container);
    return () => observer.disconnect();
  }, [containerRef, activeKey]);

  return rect;
}
