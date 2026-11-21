import { CloudDownload, Play, PowerOff } from 'lucide-react';
import { ENGINE_NAME } from '../../lib/analysis';

export function StateNotAnalysed({ evidence, onTrigger, canWrite }) {
  const targetName = evidence?.filename || evidence?.file_name || 'file name not recorded';
  const sha256 = evidence?.sha256 || evidence?.collector_sha256 || '';

  return (
    <div
      style={{
        background: '#14171B',
        border: '1px solid #262B32',
        borderRadius: 8,
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
        maxWidth: 600,
        margin: '20px auto',
        fontFamily: "'Space Grotesk', sans-serif",
      }}
    >
      <div style={{ padding: '12px 16px', borderBottom: '1px solid #262B32', background: '#101215', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#C6FF00' }} />
          <span style={{ fontSize: 11, fontFamily: "'JetBrains Mono', monospace", fontWeight: 600, color: '#C6FF00', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
            STATE 01 · NO ANALYSIS EXECUTED
          </span>
        </div>
        <span style={{ fontSize: 11, fontFamily: "'JetBrains Mono', monospace", color: '#8D9479' }}>ID: ST-01</span>
      </div>

      <div style={{ padding: 24, display: 'flex', flexDirection: 'column', alignItems: 'center', textAlign: 'center' }}>
        {/* Radar Wireframe Graphic */}
        <div
          style={{
            width: 72,
            height: 72,
            borderRadius: '50%',
            background: '#1F2022',
            border: '1px solid #434933',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            position: 'relative',
            marginBottom: 16,
          }}
        >
          <svg width="48" height="48" viewBox="0 0 40 40" fill="none" style={{ color: '#C6FF00' }}>
            <circle cx="20" cy="20" r="18" stroke="currentColor" strokeWidth="1" strokeDasharray="2 2" opacity="0.4" />
            <circle cx="20" cy="20" r="12" stroke="currentColor" strokeWidth="1" opacity="0.6" />
            <circle cx="20" cy="20" r="6" stroke="currentColor" strokeWidth="1.5" />
            <line x1="20" y1="2" x2="20" y2="38" stroke="currentColor" strokeWidth="0.75" opacity="0.3" />
            <line x1="2" y1="20" x2="38" y2="20" stroke="currentColor" strokeWidth="0.75" opacity="0.3" />
            <circle cx="27" cy="14" r="2.5" fill="#C6FF00" />
          </svg>
          <span style={{ position: 'absolute', top: 4, right: 4, width: 8, height: 8, borderRadius: '50%', background: '#C6FF00' }} />
        </div>

        <h3 style={{ fontSize: 16, fontWeight: 600, color: '#FFFFFF', margin: '0 0 8px 0' }}>
          This capture hasn't been analysed
        </h3>
        <p style={{ fontSize: 13, color: '#BFC7D5', maxWidth: 440, lineHeight: 1.5, margin: '0 0 16px 0' }}>
          PCAP payload (<span style={{ fontFamily: "'JetBrains Mono', monospace", color: '#FFFFFF' }}>{targetName}</span>) has been verified and stored. Run the {ENGINE_NAME} to extract flows, sessions, files and IOCs.
        </p>

        <div style={{ width: '100%', background: '#0D0E10', border: '1px solid #262B32', borderRadius: 6, padding: 12, textAlign: 'left', fontFamily: "'JetBrains Mono', monospace", fontSize: 11, display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 18 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: '#8B93A0' }}>
            <span>Target Hash (SHA256):</span>
            <span style={{ color: '#FFFFFF' }}>{sha256 ? `${sha256.slice(0, 16)}…` : '—'}</span>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: '#8B93A0' }}>
            <span>Evidence ID:</span>
            <span style={{ color: '#C6FF00' }}>{evidence?.file_id || evidence?.id || '—'}</span>
          </div>
        </div>
      </div>

      <div style={{ padding: '14px 20px', borderTop: '1px solid #262B32', background: '#101215', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <button
          type="button"
          onClick={onTrigger}
          disabled={!canWrite}
          style={{
            padding: '8px 18px',
            borderRadius: 4,
            border: 'none',
            background: canWrite ? '#C6FF00' : '#272B20',
            color: canWrite ? '#151F00' : '#888D79',
            fontSize: 12,
            fontWeight: 700,
            cursor: canWrite ? 'pointer' : 'not-allowed',
            display: 'flex',
            alignItems: 'center',
            gap: 6,
          }}
        >
          <Play size={15} fill={canWrite ? '#151F00' : '#888D79'} />
          <span>Run analysis</span>
        </button>
        {!canWrite && <span style={{ fontSize: 11, color: '#8D9479' }}>An admin role is required to start analysis.</span>}
      </div>
    </div>
  );
}

function EdgeCard({ icon: Icon, title, children }) {
  return (
    <div role="status" style={{ background: '#14171B', border: '1px solid #262B32', borderRadius: 8, maxWidth: 600, margin: '20px auto', padding: 24, textAlign: 'center' }}>
      <Icon size={30} style={{ color: '#8D9479' }} aria-hidden="true" />
      <h3 style={{ fontSize: 16, fontWeight: 600, color: '#FFFFFF', margin: '12px 0 8px' }}>{title}</h3>
      <div style={{ fontSize: 13, color: '#BFC7D5', lineHeight: 1.5 }}>{children}</div>
    </div>
  );
}

export function StateInFlightTransfer({ status }) {
  return (
    <EdgeCard icon={CloudDownload} title={status === 'queued' ? 'Capture transfer is queued' : 'Capture is transferring'}>
      Analysis starts once the capture is stored and its SHA-256 matches the collector manifest. This view updates
      automatically. If it stays here for several minutes, check that the Celery worker and the host collector are running.
    </EdgeCard>
  );
}

export function StateNoCapture({ failed = [] }) {
  return (
    <EdgeCard icon={PowerOff} title={failed.length ? 'Capture evidence is not usable' : 'No capture stored for this investigation'}>
      {failed.length ? (
        <>
          <ul style={{ textAlign: 'left' }}>
            {failed.map((item) => (
              <li key={item.file_id}>Evidence #{item.file_id} ({item.status}): {item.error_message || 'no error detail recorded'}</li>
            ))}
          </ul>
          Use “Retry transfer” in the evidence table where it is offered, or take a new snapshot.
        </>
      ) : (
        'Start packet capture on the host (the collector needs PCAP_ENABLED=1 to capture automatically), then choose “Capture snapshot” above.'
      )}
    </EdgeCard>
  );
}
