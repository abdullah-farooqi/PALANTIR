import { useEffect, useState } from 'react';
import { api } from '../../api';
import { useConnection } from '../../lib/connection';
import { formatTime } from '../../lib/format';
import { CommandList } from './ErrorPanel';

const RETRY_SECONDS = 5;

// Shown while the server does not answer. It retries by itself and goes away on the first answer.
export const MASTER_STEPS = [
  { cmd: 'docker compose ps', note: 'Lists the containers. The backend, worker, beat scheduler, Postgres and Redis should all say Up.' },
  { cmd: 'docker compose up -d postgres redis backend celery_worker celery_beat', note: 'Starts any that stopped. It is safe to run when they are already running.' },
  { cmd: 'docker logs --tail 50 palantir-backend', note: 'If the backend stops again, the last lines say why.' },
];

export default function ConnectionBanner({ screen = false }) {
  const { down, since } = useConnection();
  const [lastTry, setLastTry] = useState(null);
  const [trying, setTrying] = useState(false);

  const retry = async () => {
    setTrying(true);
    try { await api.getOpsHealth(); } catch (err) { /* still down: the store keeps the state */ }
    setLastTry(new Date().toISOString());
    setTrying(false);
  };
  useEffect(() => {
    if (!down) return undefined;
    const timer = setInterval(retry, RETRY_SECONDS * 1000);
    return () => clearInterval(timer);
  }, [down]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!down && !screen) return null;
  return (
    <section role="alert" className={`ev-card err-panel bad ${screen ? 'screen' : ''}`}>
      <h3 className="err-title">{down ? 'Can’t reach the PALANTIR server' : 'The PALANTIR server did not answer'}</h3>
      <div className="err-text">
        <p>This page can’t show new data until the server answers. Nothing stored on the master is lost.</p>
        <p className="ev-dim">
          {down && since ? `Down since ${formatTime(new Date(since).toISOString())}. ` : ''}
          Trying again every {RETRY_SECONDS} seconds{lastTry ? `, last at ${formatTime(lastTry)}` : ''}.
        </p>
      </div>
      <h4 className="err-sub">On the master machine, in the PALANTIR folder</h4>
      <CommandList items={MASTER_STEPS} />
      <p className="ev-dim err-foot">Opening the UI from another computer? Check that it can reach the master’s address on port 8000 (or the port you set), and that no firewall is in the way.</p>
      <div className="err-actions"><button type="button" className="btn sm" onClick={retry} disabled={trying}>{trying ? 'Trying…' : 'Try now'}</button></div>
    </section>
  );
}
