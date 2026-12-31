import { Check, Copy } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';

/** Commands or a file to paste elsewhere, with a copy button. Always dark, like a terminal. */
export function CodeBlock({ title, code, label }: { title: string; code: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const pre = useRef<HTMLPreElement>(null);

  useEffect(() => {
    if (state !== 'copied') return;
    const timer = setTimeout(() => {
      setState('idle');
    }, 2_500);
    return () => {
      clearTimeout(timer);
    };
  }, [state]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setState('copied');
    } catch {
      // No clipboard (plain HTTP, denied): select the text so Ctrl+C works.
      if (pre.current) window.getSelection()?.selectAllChildren(pre.current);
      setState('failed');
    }
  };

  return (
    <div className="grid min-w-0 overflow-hidden rounded-md border border-zinc-800 bg-zinc-950 text-zinc-100">
      <div className="flex items-center justify-between gap-3 border-b border-zinc-800 py-1.5 pr-1.5 pl-3">
        <span className="truncate font-mono text-xs text-zinc-400">{title}</span>
        <Button
          size="sm"
          variant="ghost"
          className="text-zinc-300 hover:bg-zinc-800 hover:text-zinc-50"
          aria-label={`Copy ${label}`}
          onClick={() => {
            void copy();
          }}
        >
          {state === 'copied' ? <Check aria-hidden /> : <Copy aria-hidden />}
          <span role="status">
            {state === 'copied' ? 'Copied' : state === 'failed' ? 'Press Ctrl+C' : 'Copy'}
          </span>
        </Button>
      </div>
      <pre
        ref={pre}
        aria-label={label}
        tabIndex={0}
        className="overflow-x-auto p-3 font-mono text-[13px] leading-relaxed [color-scheme:dark] outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:ring-inset"
      >
        <code>{code}</code>
      </pre>
    </div>
  );
}
