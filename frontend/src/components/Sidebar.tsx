import type { DashboardView, StatsSnapshot } from '../types';
import {
  ActivityIcon,
  ArrowLeftIcon,
  BoltIcon,
  ListIcon,
  ShieldIcon,
  TerminalIcon,
} from './icons';

interface Props {
  view: DashboardView;
  stats: StatsSnapshot | null;
  onNavigate: (view: DashboardView) => void;
}

function numberFrom(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export function Sidebar({ view, stats, onNavigate }: Props) {
  const activeRules = numberFrom(stats?.pipelineHealth?.activeRules, 10);

  const items: Array<{
    view: DashboardView;
    title: string;
    subtitle: string;
    icon: typeof BoltIcon;
  }> = [
    { view: 'overview', title: 'Overview', subtitle: 'Details & updates', icon: BoltIcon },
    { view: 'board', title: 'Threat Board', subtitle: 'Live detections', icon: ShieldIcon },
    { view: 'analytics', title: 'Analytics', subtitle: 'Pipeline instruments', icon: ActivityIcon },
    { view: 'rules', title: 'Detection Rules', subtitle: `${activeRules} active rules`, icon: ListIcon },
    { view: 'tape', title: 'Event Tape', subtitle: 'Raw audit stream', icon: TerminalIcon },
  ];

  return (
    <aside className="sidebar">
      <div className="side-program">
        <span className="program-logo" aria-hidden="true">
          <ShieldIcon width={22} height={22} />
        </span>
        <div>
          <p className="program-title">Cloud Security</p>
          <p className="program-sub">Analyzer Dashboard</p>
        </div>
      </div>

      <nav className="side-nav" aria-label="Dashboard sections">
        {items.map((item) => {
          const ItemIcon = item.icon;
          return (
            <button
              key={item.view}
              type="button"
              className={view === item.view ? 'side-item is-active' : 'side-item'}
              aria-current={view === item.view ? 'page' : undefined}
              onClick={() => onNavigate(item.view)}
            >
              <span className="side-icon" aria-hidden="true">
                <ItemIcon width={21} height={21} />
              </span>
              <span>
                <span className="side-title">{item.title}</span>
                <span className="side-sub">{item.subtitle}</span>
              </span>
            </button>
          );
        })}
      </nav>

      <div className="side-footer">
        <button type="button" className="side-back" onClick={() => onNavigate('overview')}>
          <ArrowLeftIcon width={17} height={17} aria-hidden="true" />
          Back to overview
        </button>
      </div>
    </aside>
  );
}
