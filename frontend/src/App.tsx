import { useCallback, useState } from 'react';
import { Drills } from './components/Drills';
import { EventTape } from './components/EventTape';
import { Hero } from './components/Hero';
import { Instruments } from './components/Instruments';
import { PageHead } from './components/PageHead';
import { RulesPanel } from './components/RulesPanel';
import { Sidebar } from './components/Sidebar';
import { ThreatBoard } from './components/ThreatBoard';
import { TopNav } from './components/TopNav';
import { useDashboard } from './hooks/useDashboard';
import type { DashboardView, OverviewTab } from './types';

export function App() {
  const { state, setAlertStatus, markSettled } = useDashboard();
  const [view, setView] = useState<DashboardView>('overview');
  const [overviewTab, setOverviewTab] = useState<OverviewTab>('alerts');

  const navigate = useCallback((next: DashboardView) => {
    setView(next);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const runDrill = useCallback(() => {
    setView('analytics');
    window.setTimeout(() => {
      document.getElementById('drills')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 60);
  }, []);

  const board = (
    <ThreatBoard
      alerts={state.alerts}
      freshAlertIds={state.freshAlertIds}
      error={state.error}
      onSettled={markSettled}
      onStatusChange={setAlertStatus}
    />
  );

  return (
    <div className="app">
      <TopNav view={view} link={state.link} onNavigate={navigate} onRunDrill={runDrill} />

      <div className="shell">
        <Sidebar view={view} stats={state.stats} onNavigate={navigate} />

        <main className="content">
          {view === 'overview' && (
            <>
              <Hero stats={state.stats} link={state.link} />

              <div className="tabs" role="tablist" aria-label="Overview panes">
                <button
                  type="button"
                  role="tab"
                  aria-selected={overviewTab === 'alerts'}
                  className={overviewTab === 'alerts' ? 'tab is-active' : 'tab'}
                  onClick={() => setOverviewTab('alerts')}
                >
                  Alerts
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={overviewTab === 'analytics'}
                  className={overviewTab === 'analytics' ? 'tab is-active' : 'tab'}
                  onClick={() => setOverviewTab('analytics')}
                >
                  Analytics
                </button>
              </div>

              {overviewTab === 'alerts' ? (
                <div className="tab-pane" role="tabpanel">
                  {board}
                  <Drills />
                </div>
              ) : (
                <div className="tab-pane" role="tabpanel">
                  <Instruments stats={state.stats} />
                  <EventTape events={state.events} />
                  <Drills />
                </div>
              )}
            </>
          )}

          {view === 'board' && (
            <>
              <PageHead
                eyebrow="Detections"
                title="Threat board"
                subtitle="Every finding raised by the detection engine, newest first. Open a card to see the evidence and triage it."
                action={<span className="page-chip">{state.alerts.length} in view</span>}
              />
              {board}
              <Drills />
            </>
          )}

          {view === 'analytics' && (
            <>
              <PageHead
                eyebrow="Pipeline"
                title="Analytics"
                subtitle="Ingest volume, severity mix, rule activity and the loudest source addresses from the last 24 hours."
              />
              <Instruments stats={state.stats} />
              <EventTape events={state.events} />
              <Drills />
            </>
          )}

          {view === 'rules' && (
            <>
              <PageHead
                eyebrow="Detection catalogue"
                title="Rules"
                subtitle="The rule set the analyzer loads at boot. Thresholds and windows are configuration, not code."
              />
              <RulesPanel />
            </>
          )}

          {view === 'tape' && (
            <>
              <PageHead
                eyebrow="Raw telemetry"
                title="Event tape"
                subtitle="The unfiltered audit stream as it arrives from Kafka, newest event first."
                action={<span className="page-chip">{state.events.length} events</span>}
              />
              <div className="tape-view">
                <EventTape events={state.events} />
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
