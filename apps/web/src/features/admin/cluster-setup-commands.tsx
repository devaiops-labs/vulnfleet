import { Check, Copy } from 'lucide-react';
import { useId, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Field, Input } from '@/components/ui/input';
import {
  clusterSetupScript,
  DEFAULT_SETUP_NAMESPACE,
  isValidNamespace,
} from '@/features/admin/cluster-setup-script';

type CopyState = 'idle' | 'copied' | 'failed';

/** Ready-to-paste kubectl commands that create the read-only access and print the form values. */
export function ClusterSetupCommands({ id }: { id: string }) {
  const [context, setContext] = useState('');
  const [namespace, setNamespace] = useState(DEFAULT_SETUP_NAMESPACE);
  const [copy, setCopy] = useState<CopyState>('idle');
  const codeRef = useRef<HTMLPreElement>(null);
  const titleId = useId();
  const namespaceValid = isValidNamespace(namespace);
  const script = clusterSetupScript(context.trim(), namespace);

  const selectScript = () => {
    const node = codeRef.current;
    const selection = window.getSelection();
    if (!node || !selection) return;
    const range = document.createRange();
    range.selectNodeContents(node);
    selection.removeAllRanges();
    selection.addRange(range);
  };

  const copyScript = async () => {
    try {
      await navigator.clipboard.writeText(script);
      setCopy('copied');
    } catch {
      selectScript();
      setCopy('failed');
    }
  };

  return (
    <section
      id={id}
      aria-labelledby={titleId}
      className="grid min-w-0 gap-3 rounded-md border bg-muted/30 p-4"
    >
      <div className="grid gap-1">
        <h3 id={titleId} className="text-sm font-semibold">
          Setup commands
        </h3>
        <p className="text-xs text-muted-foreground">
          Run in a terminal with kubectl and admin access to the cluster (sh, bash or zsh; on
          Windows, WSL or Git Bash). It selects the context, checks that the Trivy Operator is
          installed, applies the read-only ServiceAccount, ClusterRole, binding and token Secret
          from deploy/cluster-rbac, checks the permissions, and prints the API server URL, CA
          certificate and token to paste below. Nothing is written to disk.
        </p>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Kube context" hint="As listed by kubectl config get-contexts.">
          {(props) => (
            <Input
              {...props}
              value={context}
              placeholder="my-cluster"
              spellCheck={false}
              autoComplete="off"
              onChange={(e) => {
                setContext(e.target.value);
                setCopy('idle');
              }}
            />
          )}
        </Field>
        <Field
          label="Namespace"
          hint={
            namespaceValid
              ? 'The namespace of the Trivy Operator. Another one is created if it does not exist.'
              : 'Use lowercase letters, digits and hyphens (at most 63).'
          }
        >
          {(props) => (
            <Input
              {...props}
              value={namespace}
              spellCheck={false}
              autoComplete="off"
              aria-invalid={!namespaceValid}
              onChange={(e) => {
                setNamespace(e.target.value);
                setCopy('idle');
              }}
            />
          )}
        </Field>
      </div>
      {/* The script block uses the opposite theme of the page, like a terminal. */}
      <div
        data-testid="setup-script-block"
        className="grid min-w-0 overflow-hidden rounded-md border border-zinc-800 bg-zinc-950 text-zinc-100 dark:border-zinc-300 dark:bg-zinc-50 dark:text-zinc-900"
      >
        <div className="flex items-center justify-between gap-3 border-b border-zinc-800 px-3 py-2 dark:border-zinc-300">
          <span className="font-mono text-xs text-zinc-400 dark:text-zinc-600">sh / bash</span>
          <Button
            variant="outline"
            size="sm"
            className="border-zinc-700 bg-zinc-900 text-zinc-100 hover:bg-zinc-800 hover:text-zinc-50 dark:border-zinc-300 dark:bg-white dark:text-zinc-900 dark:hover:bg-zinc-200 dark:hover:text-zinc-950"
            disabled={!namespaceValid}
            onClick={() => {
              void copyScript();
            }}
          >
            {copy === 'copied' ? <Check aria-hidden /> : <Copy aria-hidden />}
            {copy === 'copied' ? 'Copied' : 'Copy'}
          </Button>
        </div>
        <pre
          ref={codeRef}
          aria-label="Setup script"
          tabIndex={0}
          className="max-h-96 overflow-auto p-3 font-mono text-xs leading-relaxed [color-scheme:dark] outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:[color-scheme:light]"
        >
          <code>{script}</code>
        </pre>
      </div>
      <p role="status" className="text-xs text-muted-foreground">
        {copy === 'copied' && 'Script copied to the clipboard.'}
        {copy === 'failed' &&
          'Could not reach the clipboard. The script is selected: press Ctrl+C.'}
      </p>
    </section>
  );
}
