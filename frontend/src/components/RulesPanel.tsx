import { useEffect, useState } from 'react';
import { api } from '../api';
import type { RuleInfo } from '../types';
import { ShieldIcon } from './icons';

function windowLabel(seconds: number): string {
  if (seconds >= 3600) {
    const hours = seconds / 3600;
    return `${Number.isInteger(hours) ? hours : hours.toFixed(1)}h`;
  }
  if (seconds >= 60) {
    const minutes = seconds / 60;
    return `${Number.isInteger(minutes) ? minutes : minutes.toFixed(1)}m`;
  }
  return `${seconds}s`;
}

export function RulesPanel() {
  const [rules, setRules] = useState<RuleInfo[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void api
      .rules()
      .then((list) => {
        if (!cancelled) {
          setRules(list);
          setError(null);
        }
      })
      .catch((reason: unknown) => {
        if (!cancelled) {
          setError(reason instanceof Error ? reason.message : 'Rules unavailable');
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (error) {
    return (
      <p className="empty">
        Cannot load the rule catalogue: {error}. The analyzer may still be starting up.
      </p>
    );
  }

  return (
    <section className="rules-panel" aria-labelledby="rules-heading">
      <div className="rules-head">
        <div>
          <h2 id="rules-heading">Active detection rules</h2>
          <p>Every rule the engine is currently evaluating against the audit stream.</p>
        </div>
        <span className="rules-count">{rules.length} loaded</span>
      </div>

      {rules.length === 0 ? (
        <p className="empty">Waiting for the engine to report its rule catalogue…</p>
      ) : (
        <div className="rule-grid">
          {rules.map((rule) => (
            <article key={rule.id} className="rule-card" data-severity={rule.severity}>
              <span className="rule-icon" aria-hidden="true">
                <ShieldIcon width={22} height={22} />
              </span>
              <div className="rule-copy">
                <div className="rule-title-row">
                  <h3>{rule.name}</h3>
                  <span className="badge" data-severity={rule.severity}>
                    {rule.severity}
                  </span>
                </div>
                <p>
                  <span className="mono">{rule.id}</span>
                  <span className="dot-sep" aria-hidden="true">·</span>
                  {rule.mitreTechnique}
                </p>
              </div>
              <span className="rule-window">Suppressed {windowLabel(rule.suppressionWindowSeconds)}</span>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
