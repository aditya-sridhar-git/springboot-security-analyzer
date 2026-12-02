import { useEffect, useRef, useState } from 'react';
import { count, dateTime } from '../format';
import type { LinkState, StatsSnapshot } from '../types';
import { CalendarIcon, CopyIcon, HashIcon, LayersIcon } from './icons';

interface Props {
  stats: StatsSnapshot | null;
  link: LinkState;
}

const PIPELINE_ID = 'sentinel-cloudsec-01';

function numberFrom(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function windowLabel(stats: StatsSnapshot | null): string {
  const timeline = stats?.ingestTimeline ?? [];
  if (timeline.length < 2) {
    return 'Waiting for the first event';
  }
  const first = timeline[0]!;
  const last = timeline[timeline.length - 1]!;
  return `${dateTime(first.epochSecond)} – ${dateTime(last.epochSecond)}`;
}

function phaseLabel(link: LinkState, stats: StatsSnapshot | null): string {
  if (link === 'connecting') {
    return 'Connecting to pipeline';
  }
  if (link === 'lost') {
    return 'Reconnecting';
  }
  return stats?.pipelineHealth?.source === 'simulator' ? 'Live monitoring' : 'CloudTrail ingest';
}

export function Hero({ stats, link }: Props) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  const copyPipelineId = async () => {
    try {
      await navigator.clipboard.writeText(PIPELINE_ID);
      setCopied(true);
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard access can be denied; the id is still visible on screen.
    }
  };

  const activeRules = numberFrom(stats?.pipelineHealth?.activeRules, 10);
  const eventsPerSecond = stats ? stats.eventsPerSecond.toFixed(1) : '—';

  return (
    <section className="hero" aria-labelledby="hero-heading">
      <div className="hero-copy">
        <h1 id="hero-heading">Sentinel — Cloud Threat Console</h1>
        <p className="hero-sub">
          Manage your detections, triage findings, and watch the cloud control plane in real time.
        </p>

        <div className="hero-pills">
          <span className="hero-pill">
            <CalendarIcon width={19} height={19} aria-hidden="true" />
            {windowLabel(stats)}
          </span>

          <button type="button" className="hero-pill hero-pill-action" onClick={() => void copyPipelineId()}>
            <HashIcon width={19} height={19} aria-hidden="true" />
            <span>
              Pipeline ID: <span className="hero-pill-mono">{PIPELINE_ID}</span>
            </span>
            <CopyIcon width={17} height={17} aria-hidden="true" />
            <span className="hero-copied" aria-live="polite">
              {copied ? 'Copied' : ''}
            </span>
          </button>

          <span className="hero-pill">
            <LayersIcon width={19} height={19} aria-hidden="true" />
            Current phase: {phaseLabel(link, stats)}
          </span>
        </div>
      </div>

      <div className="hero-visual">
        <div className="hero-banner" data-state={link}>
          <div className="hero-banner-top">
            <span>SENTINEL // LIVE</span>
            <span>{link === 'live' ? 'ONLINE' : 'SYNCING'}</span>
          </div>

          <div className="hero-banner-body">
            <div>
              <p className="hero-banner-kicker">CLOUD DEFENSE</p>
              <p className="hero-banner-title">Threat Radar</p>
              <p className="hero-banner-sub">
                {eventsPerSecond} events / sec
                <br />
                {count(stats?.eventsIngested)} observed
              </p>
            </div>

            <div className="radar" aria-hidden="true">
              <span className="radar-ring radar-ring-one" />
              <span className="radar-ring radar-ring-two" />
              <span className="radar-cross radar-cross-x" />
              <span className="radar-cross radar-cross-y" />
              <span className="radar-sweep" />
              <span className="radar-blip radar-blip-one" />
              <span className="radar-blip radar-blip-two" />
            </div>
          </div>

          <div className="hero-banner-stats">
            <div>
              <span>Alerts</span>
              <strong>{count(stats?.alertsRaised)}</strong>
            </div>
            <div>
              <span>Open</span>
              <strong>{count(stats?.openAlerts)}</strong>
            </div>
            <div>
              <span>Rules</span>
              <strong>{activeRules}</strong>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
