/// <reference types="vite/client" />
import {
  ArrowRight, Database, FileSearch, House, Info, Layers3, LayoutDashboard, Network,
  Plug, Settings, ShieldCheck,
} from 'lucide-react';
import { StrictMode, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { CatalogView } from './catalog-view';
import { useCatalogControls } from './catalog-state';
import type { CatalogScope } from './generated/contracts';
import { SourcesView } from './sources-view';
import { commandErrorMessage } from './lib/api/errors';
import { getNetworkEnabled, setNetworkEnabled } from './lib/api/network';
import { NvdKeySettings } from './nvd-key-settings';
import { Badge, Button, Dialog } from './ui';
import { UpdateScheduleSettings } from './update-settings';
import uiNotices from '../docs/ui-notices.txt?raw';
import './style.css';

type Screen = 'home' | 'catalog' | 'sources' | 'settings';

const screenLabels: Record<Screen, string> = {
  home: 'Начало работы', catalog: 'Каталог', sources: 'Источники', settings: 'Настройки',
};

const upcoming = [
  { label: 'Обзор', icon: LayoutDashboard },
  { label: 'Активы и ПО', icon: Layers3 },
  { label: 'Архитектура', icon: Network },
];

function WelcomeHub({ openCatalog }: { openCatalog: () => void }) {
  return (
    <div className="workspace welcome">
      <header className="workspace-heading">
        <div>
          <h1 tabIndex={-1}>Начало работы</h1>
          <p>Выберите рабочее пространство VulnPulse.</p>
        </div>
      </header>
      <section className="panel welcome-panel" aria-labelledby="demo-heading">
        <div className="welcome-description">
          <Badge tone="accent">Демо</Badge>
          <h2 id="demo-heading">Локальный каталог</h2>
          <p>Попробуйте поиск и фильтры, затем откройте карточку, чтобы увидеть оценку и исходные записи. Каталог использует вымышленные данные и работает офлайн.</p>
          <Button variant="primary" onClick={openCatalog}>Открыть демо <ArrowRight aria-hidden="true" /></Button>
        </div>
        <div className="welcome-icon" aria-hidden="true"><Database /></div>
      </section>
    </div>
  );
}

function App() {
  const [screen, setScreen] = useState<Screen>('home');
  const [scope, setScope] = useState<CatalogScope>('demo');
  const [about, setAbout] = useState(false);
  const [networkEnabled, setEnabled] = useState<boolean>();
  const [networkError, setNetworkError] = useState('');
  const [savingNetwork, setSavingNetwork] = useState(false);
  const main = useRef<HTMLElement>(null);
  const aboutTrigger = useRef<HTMLButtonElement>(null);
  const previousScreen = useRef(screen);

  useEffect(() => {
    let mounted = true;
    void getNetworkEnabled()
      .then((enabled) => { if (mounted) setEnabled(enabled); })
      .catch((error: unknown) => { if (mounted) setNetworkError(commandErrorMessage(error)); });
    return () => { mounted = false; };
  }, []);

  async function changeNetwork(enabled: boolean) {
    setSavingNetwork(true);
    setNetworkError('');
    try {
      setEnabled(await setNetworkEnabled(enabled));
    } catch (error: unknown) {
      setNetworkError(commandErrorMessage(error));
    } finally {
      setSavingNetwork(false);
    }
  }

  useLayoutEffect(() => {
    if (previousScreen.current === screen) return;
    previousScreen.current = screen;
    main.current?.querySelector('h1')?.focus();
  }, [screen]);

  function closeAbout() {
    setAbout(false);
    requestAnimationFrame(() => aboutTrigger.current?.focus());
  }

  function changeScope(next: CatalogScope) {
    if (next === scope) return;
    useCatalogControls.getState().resetFilters();
    useCatalogControls.getState().selectEntry(null);
    setScope(next);
  }

  function openCatalog(next: CatalogScope) {
    changeScope(next);
    setScreen('catalog');
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Боковая панель">
        <div className="brand">
          <span className="brand-icon"><ShieldCheck aria-hidden="true" /></span>
          <strong>Vuln<span>Pulse</span></strong>
        </div>

        <nav aria-label="Рабочее пространство" className="main-nav">
          <Button variant="ghost" className="nav-item" aria-label="Начало работы" title="Начало работы"
            aria-current={screen === 'home' ? 'page' : undefined} onClick={() => setScreen('home')}>
            <House aria-hidden="true" /><span>Начало работы</span>
          </Button>
          <Button variant="ghost" className="nav-item" aria-label="Каталог" title="Каталог"
            aria-current={screen === 'catalog' ? 'page' : undefined} onClick={() => setScreen('catalog')}>
            <FileSearch aria-hidden="true" /><span>Каталог</span>
          </Button>
          <Button variant="ghost" className="nav-item" aria-label="Источники" title="Источники"
            aria-current={screen === 'sources' ? 'page' : undefined} onClick={() => setScreen('sources')}>
            <Plug aria-hidden="true" /><span>Источники</span>
          </Button>
          <div className="nav-upcoming">
            {upcoming.map(({ label, icon: Icon }) => (
              <Button key={label} variant="ghost" className="nav-item" disabled
                aria-label={label + ', в разработке'} title={label + ' · В разработке'}>
                <Icon aria-hidden="true" /><span>{label}</span>
              </Button>
            ))}
            <Button variant="ghost" className="nav-item" aria-label="Настройки" title="Настройки"
              aria-current={screen === 'settings' ? 'page' : undefined} onClick={() => setScreen('settings')}>
              <Settings aria-hidden="true" /><span>Настройки</span>
            </Button>
          </div>
        </nav>

        <div className="sidebar-footer">
          <div className="storage-indicator" title="Локальная база">
            <Database aria-hidden="true" />
            <div><strong>Локальная база</strong><span>На этом устройстве</span></div>
          </div>
          <Button variant="ghost" className="nav-item about-button" aria-label="О дизайне" aria-haspopup="dialog"
            title="О дизайне" ref={aboutTrigger} onClick={() => setAbout(true)}>
            <Info aria-hidden="true" /><span>О дизайне</span>
          </Button>
        </div>
      </aside>

      <div className="app-content">
        <div className="topbar">
          <div className="breadcrumb" aria-hidden="true"><span>VulnPulse</span><span>/</span><strong>{screenLabels[screen]}</strong></div>
          <span className={networkEnabled ? 'offline network-enabled' : 'offline'}><span aria-hidden="true" />
            {networkEnabled ? 'Сеть разрешена' : 'Без сети'}
          </span>
        </div>
        <main ref={main}>
          {screen === 'home' && <WelcomeHub openCatalog={() => openCatalog('demo')} />}
          {screen === 'catalog' && <CatalogView scope={scope} onScopeChange={changeScope} />}
          {screen === 'sources' && <SourcesView openCatalog={() => openCatalog('imported')} networkEnabled={networkEnabled} />}
          {screen === 'settings' && (
            <div className="workspace settings-workspace">
              <header className="workspace-heading"><h1 tabIndex={-1}>Настройки</h1></header>
              <section className="panel import-panel" aria-labelledby="network-heading">
                <h2 id="network-heading">Сеть приложения</h2>
                <p className="source-note">Режим «Без сети» блокирует загрузку источников. Локальный каталог и импорт из файлов доступны в обоих режимах.</p>
                {networkError && <p className="error-text" role="alert">{networkError}</p>}
                {networkEnabled === undefined && !networkError && <p role="status">Чтение настройки…</p>}
                <div className="import-actions">
                  <Button variant="primary" disabled={savingNetwork || (networkEnabled === undefined && !networkError)}
                    onClick={() => { void changeNetwork(!networkEnabled); }}>
                    {networkEnabled ? 'Включить режим «Без сети»' : 'Разрешить сеть'}
                  </Button>
                </div>
              </section>
              <UpdateScheduleSettings networkEnabled={networkEnabled} />
              <NvdKeySettings />
            </div>
          )}
        </main>
        {screen === 'catalog' && <footer className="workspace-footer">Даты записей показаны в UTC</footer>}
      </div>

      {about && (
        <Dialog labelId="about-heading" onDismiss={closeAbout}>
          <h2 id="about-heading">О дизайне</h2>
          <p>Рабочее пространство VulnPulse адаптирует Mint — Free Admin Dashboard UI Kit от Ali (@malik_ali), CC BY 4.0.</p>
          <p className="attribution-url" aria-label="Адрес исходного набора">figma.com/community/file/1244293267600418871</p>
          <p>Компоненты Button и Badge адаптированы из shadcn/ui. Значки — Lucide.</p>
          <details className="license-details">
            <summary>Лицензии компонентов</summary>
            <pre>{uiNotices}</pre>
          </details>
        </Dialog>
      )}
    </div>
  );
}

createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
