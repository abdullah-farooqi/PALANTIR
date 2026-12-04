const MUTED = { color: '#8B93A0', fontSize: 12 };

// A labelled grid of facts; values are shown as given, '—' when missing.
export function Facts({ items }) {
  return (
    <dl style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 180px), 1fr))', gap: '10px 18px', margin: 0 }}>
      {items.map(([name, value]) => (
        <div key={name} style={{ minWidth: 0 }}>
          <dt style={MUTED}>{name}</dt>
          <dd style={{ margin: '2px 0 0', color: '#E8EAED', fontSize: 12, fontFamily: 'JetBrains Mono, monospace', overflowWrap: 'anywhere' }}>{value ?? '—'}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Note({ tone = 'muted', children }) {
  const color = { muted: '#8B93A0', warn: '#F5A524', danger: '#fca5a5' }[tone];
  return <div role={tone === 'danger' ? 'alert' : 'status'} style={{ color, fontSize: 12, lineHeight: 1.5 }}>{children}</div>;
}
