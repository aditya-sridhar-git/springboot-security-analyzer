import { Fragment, useEffect, useRef, useState } from 'react';
import { clockTime, evidenceValue, humanizeKey } from '../format';
import type { AlertStatus, AlertView } from '../types';
import { ShieldIcon } from './icons';

interface Props {
  alert: AlertView;
  isFresh: boolean;
  onSettled: (id: string) => void;
  onStatusChange: (id: string, status: AlertStatus) => Promise<void>;
}

const TRIAGE: Array<[string, AlertStatus]> = [
  ['Acknowledge', 'ACKNOWLEDGED'],
  ['Resolve', 'RESOLVED'],
  ['Mark false positive', 'FALSE_POSITIVE'],
];

const STATUS_LABEL: Record<AlertStatus, string> = {
  OPEN: 'OPEN',
  ACKNOWLEDGED: 'ACKNOWLEDGED',
  RESOLVED: 'RESOLVED',
  FALSE_POSITIVE: 'FALSE POSITIVE',
};

const FLASH_MS = 2000;

export function AlertStrip({ alert, isFresh, onSettled, onStatusChange }: Props) {
  const [pending, setPending] = useState<AlertStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const settledRef = useRef(onSettled);
  settledRef.current = onSettled;

  useEffect(() => {
    if (!isFresh) {
      return;
    }
    const timer = window.setTimeout(() => settledRef.current(alert.id), FLASH_MS);
    return () => window.clearTimeout(timer);
  }, [isFresh, alert.id]);

  const triage = async (status: AlertStatus) => {
    setPending(status);
    setFailed(false);
    try {
      await onStatusChange(alert.id, status);
    } catch {
      setFailed(true);
    } finally {
      setPending(null);
    }
  };

  const evidence = Object.entries(alert.evidence ?? {});

  return (
    <li
      className={isFresh ? 'strip is-new' : 'strip'}
      data-severity={alert.severity}
      data-status={alert.status}
    >
      <div className="keel" />

      <div className="strip-icon" aria-hidden="true">
        <ShieldIcon width={22} height={22} />
      </div>

      <div className="strip-body">
        <div className="strip-heading">
          <h3 className="strip-title">{alert.title}</h3>
          <span className="status-badge" data-status={alert.status}>
            {STATUS_LABEL[alert.status]}
          </span>
        </div>

        <p className="strip-line">
          <span className="sev">{alert.severity}</span>
          <span>Detected {clockTime(alert.detectedAt)}</span>
          <span className="mono">{alert.ruleId}</span>
          <span>{alert.region ?? 'global'}</span>
          <span>{alert.sourceIp ?? 'no source ip'}</span>
          {alert.mitreTechnique && <span>{alert.mitreTechnique}</span>}
        </p>

        <details>
          <summary>Why this fired</summary>
          <div className="detail">
            <p>{alert.description}</p>

            {evidence.length > 0 && (
              <dl className="evidence">
                {evidence.map(([key, value]) => (
                  <Fragment key={key}>
                    <dt>{humanizeKey(key)}</dt>
                    <dd>{evidenceValue(value)}</dd>
                  </Fragment>
                ))}
              </dl>
            )}

            <div className="triage">
              {TRIAGE.map(([label, status]) => (
                <button
                  key={status}
                  type="button"
                  disabled={pending !== null || alert.status === status}
                  onClick={() => void triage(status)}
                >
                  {pending === status ? 'Saving…' : label}
                </button>
              ))}
            </div>
            {failed && <p className="triage-error">That did not save. Try again.</p>}
          </div>
        </details>
      </div>

      <div className="strip-score">
        {alert.riskScore}
        <small>risk</small>
      </div>
    </li>
  );
}
