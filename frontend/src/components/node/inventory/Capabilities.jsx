import { Empty } from '../../ui/ui';
import { renderStateBadge } from './shared';

export function Capabilities({ caps }) {
  const entries = Object.entries(caps || {});
  if (entries.length === 0) {
    return <Empty>No collector capabilities stored for this node yet.</Empty>;
  }

  return (
    <div>
      <div style={{ marginBottom: 12, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <span style={{ fontSize: 13, fontWeight: 600, color: '#8B93A0', }}>
          Host collector capability matrix
        </span>
        <span style={{ fontSize: 12, color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace' }}>
          {entries.length} features probed
        </span>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 12 }}>
        {entries.map(([name, item]) => {
          const status = (item && item.status) || 'unknown';
          const isAvail = status === 'available';
          const isNotConfig = status === 'not_configured';
          const isDenied = status === 'permission_denied';

          const cardBg = isAvail
            ? 'rgba(16, 18, 21, 0.7)'
            : isNotConfig
            ? 'rgba(255, 255, 255, 0.02)'
            : isDenied
            ? 'rgba(229, 72, 77, 0.08)'
            : 'rgba(245, 158, 11, 0.08)';

          const borderColor = isAvail
            ? '#30363D'
            : isNotConfig
            ? '#1B1F24'
            : isDenied
            ? '#ef444455'
            : '#e5c07b44';

          return (
            <div
              key={name}
              style={{
                background: cardBg,
                border: `1px solid ${borderColor}`,
                borderRadius: 10,
                padding: '12px 14px',
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: 13, fontWeight: 600, color: '#fff', }}>
                  {name}
                </span>
                {renderStateBadge(status)}
              </div>

              {item?.source && (
                <div style={{ fontSize: 12, color: '#8B93A0' }}>
                  source: <span style={{ color: '#E8EAED', fontFamily: 'JetBrains Mono, monospace' }}>{item.source}</span>
                </div>
              )}

              {item?.sources && (
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 2 }}>
                  {Array.isArray(item.sources)
                    ? item.sources.map((s) => (
                        <span key={s} style={{ fontSize: 12, background: 'rgba(255,255,255,0.04)', border: '1px solid #1B1F24', padding: '1px 6px', borderRadius: 4, color: '#8B93A0' }}>
                          {s}
                        </span>
                      ))
                    : Object.entries(item.sources).map(([k, active]) => (
                        <span
                          key={k}
                          style={{
                            fontSize: 12,
                            background: active ? 'rgba(57,229,105,0.1)' : 'rgba(255,255,255,0.03)',
                            border: `1px solid ${active ? '#3D444F' : '#1B1F24'}`,
                            padding: '1px 6px',
                            borderRadius: 4,
                            color: active ? '#4CC38A' : '#8B93A0',
                            fontWeight: active ? 700 : 500,
                          }}
                        >
                          {k}: {active ? 'active' : 'inactive'}
                        </span>
                      ))}
                </div>
              )}

              {item?.reason && (
                <div style={{ fontSize: 12, color: isDenied ? '#fca5a5' : '#8B93A0', fontStyle: 'italic', marginTop: 2 }}>
                  {item.reason}
                </div>
              )}

              {item?.buffer_seconds && (
                <div style={{ fontSize: 12, color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', marginTop: 2 }}>
                  buffer: {item.buffer_seconds}s • interval: {item.interval_seconds}s
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
