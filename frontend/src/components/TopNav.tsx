import type { DashboardView, LinkState } from '../types';
import { ShieldIcon } from './icons';

interface Props {
  view: DashboardView;
  link: LinkState;
  onNavigate: (view: DashboardView) => void;
  onRunDrill: () => void;
}

const LINKS: Array<{ view: DashboardView; label: string }> = [
  { view: 'overview', label: 'Overview' },
  { view: 'board', label: 'Threat Board' },
  { view: 'analytics', label: 'Analytics' },
  { view: 'rules', label: 'Rules' },
];

const LINK_LABEL: Record<LinkState, string> = {
  connecting: 'Connecting',
  live: 'Live',
  lost: 'Reconnecting',
};

export function TopNav({ view, link, onNavigate, onRunDrill }: Props) {
  return (
    <header className="topbar">
      <button type="button" className="brand" onClick={() => onNavigate('overview')}>
        <span className="brand-mark" aria-hidden="true">
          <ShieldIcon width={22} height={22} />
        </span>
        <span className="brand-name">Sentinel</span>
      </button>

      <nav className="topnav-links" aria-label="Primary">
        {LINKS.map((item) => (
          <button
            key={item.view}
            type="button"
            className={view === item.view ? 'topnav-link is-active' : 'topnav-link'}
            aria-current={view === item.view ? 'page' : undefined}
            onClick={() => onNavigate(item.view)}
          >
            {item.label}
          </button>
        ))}
      </nav>

      <div className="topbar-actions">
        <span className="link-pill" data-state={link}>
          <span className="beacon" aria-hidden="true" />
          <span>{LINK_LABEL[link]}</span>
        </span>
        <button type="button" className="btn-primary" onClick={onRunDrill}>
          <span aria-hidden="true">+</span> Run drill
        </button>
        <span className="avatar" title="Sentinel analyst" aria-label="Signed in as Sentinel analyst">
          S
        </span>
      </div>
    </header>
  );
}
